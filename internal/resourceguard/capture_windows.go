package resourceguard

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A pagefile-backed section and a fresh per-lease event live only in kernel
// memory. Readers cannot write, signal or choose the owner. The writer lock
// is separate so a reader of the old section cannot block the next publisher.
type announcement struct {
	ID   adapterID
	Live [16]byte
}

const announcementSize = unsafe.Sizeof(announcement{})

var openFileMapping = windows.NewLazySystemDLL("kernel32.dll").NewProc("OpenFileMappingW")
var copyView = windows.NewLazySystemDLL("kernel32.dll").NewProc("RtlMoveMemory")

func trustedObject(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if owner == nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return ErrCapture
	}
	return nil
}

func liveName(key string, token [16]byte) *uint16 {
	return windows.StringToUTF16Ptr(fmt.Sprintf("Global\\%s.%x", key, token))
}

func publish(key string, id adapterID) (_ func() error, err error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, windows.ERROR_ACCESS_DENIED
	}
	release, err := reserve(key + ".Writer")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			release()
		}
	}()
	// BA can own the object only in an elevated token. AU can read metadata.
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00020004;;;AU)")
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, e := windows.CreateFileMapping(windows.InvalidHandle, &sa, windows.PAGE_READWRITE, 0, uint32(announcementSize), windows.StringToUTF16Ptr("Global\\"+key))
	if e != nil && !errors.Is(e, windows.ERROR_ALREADY_EXISTS) {
		return nil, e
	}
	defer func() {
		if err != nil {
			windows.CloseHandle(h)
		}
	}()
	if err = trustedObject(h); err != nil {
		return nil, err
	}
	a := announcement{ID: id}
	rand.Read(a.Live[:])
	sd, err = windows.SecurityDescriptorFromString("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120000;;;AU)")
	if err != nil {
		return nil, err
	}
	sa.SecurityDescriptor = sd
	live, err := windows.CreateEvent(&sa, 1, 1, liveName(key, a.Live))
	if err != nil {
		if live != 0 {
			windows.CloseHandle(live)
		}
		return nil, err
	}
	defer func() {
		if err != nil {
			windows.CloseHandle(live)
		}
	}()
	addr, err := windows.MapViewOfFile(h, windows.FILE_MAP_WRITE, 0, 0, announcementSize)
	if err != nil {
		return nil, err
	}
	copyView.Call(addr, uintptr(unsafe.Pointer(&a)), announcementSize)
	if err = windows.UnmapViewOfFile(addr); err != nil {
		return nil, err
	}
	return func() error {
		return errors.Join(windows.ResetEvent(live), windows.CloseHandle(live), windows.CloseHandle(h), release())
	}, nil
}

func readAnnouncement(key string) (announcement, bool, error) {
	var a announcement
	name := windows.StringToUTF16Ptr("Global\\" + key)
	raw, _, err := openFileMapping.Call(windows.FILE_MAP_READ|windows.READ_CONTROL, 0, uintptr(unsafe.Pointer(name)))
	if raw == 0 {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return a, false, nil
		}
		return a, false, err
	}
	h := windows.Handle(raw)
	defer windows.CloseHandle(h)
	if err := trustedObject(h); err != nil {
		return a, false, err
	}
	addr, e := windows.MapViewOfFile(h, windows.FILE_MAP_READ, 0, 0, announcementSize)
	if e != nil {
		return a, false, e
	}
	copyView.Call(uintptr(unsafe.Pointer(&a)), addr, announcementSize)
	if err := windows.UnmapViewOfFile(addr); err != nil {
		return a, false, err
	}
	live, e := windows.OpenEvent(windows.SYNCHRONIZE|windows.READ_CONTROL, false, liveName(key, a.Live))
	if errors.Is(e, windows.ERROR_FILE_NOT_FOUND) {
		return a, false, nil
	}
	if e != nil {
		return a, false, e
	}
	defer windows.CloseHandle(live)
	if e = trustedObject(live); e != nil {
		return a, false, e
	}
	state, e := windows.WaitForSingleObject(live, 0)
	return a, state == windows.WAIT_OBJECT_0, e
}

func captureInterface(key string, list listInterfaces) (*net.Interface, error) {
	a, active, err := readAnnouncement(key)
	if err != nil {
		return nil, errors.Join(ErrCapture, err)
	}
	if !active {
		return nil, nil
	}
	return locate(a.ID, list)
}
