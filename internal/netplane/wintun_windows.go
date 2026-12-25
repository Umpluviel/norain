//go:build windows

package netplane

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Wintun 0.14 API. All calls are resolved before adapter creation. Keep the
// library mapped until the last packet buffer, session and adapter are gone.
type wintunNative struct {
	module                  windows.Handle
	procs                   map[string]uintptr
	adapter, session, event uintptr
	luid                    uint64
}

var winCopy = windows.NewLazySystemDLL("kernel32.dll").NewProc("RtlMoveMemory")

func loadPinnedWintun(driver WindowsDriver) (windows.Handle, error) {
	path := filepath.Clean(driver.Path)
	sum, err := hex.DecodeString(driver.SHA256)
	if err != nil || len(sum) != sha256.Size || !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 || !strings.EqualFold(filepath.Base(path), "wintun.dll") {
		return 0, errors.New("invalid Wintun location or digest")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, errors.New("Wintun must be a regular file")
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return 0, errors.New("Wintun changed during validation")
	}
	digest := sha256.New()
	if _, err = io.Copy(digest, f); err != nil {
		return 0, err
	}
	if !strings.EqualFold(hex.EncodeToString(digest.Sum(nil)), driver.SHA256) {
		return 0, errors.New("Wintun digest mismatch")
	}
	return windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
}

func openWintun(name string, driver WindowsDriver) (winSession, error) {
	if runtime.GOARCH != "amd64" {
		return nil, errors.New("Windows TUN requires amd64")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("Windows TUN requires an elevated caller")
	}
	if err := winCopy.Find(); err != nil {
		return nil, err
	}
	module, err := loadPinnedWintun(driver)
	if err != nil {
		return nil, err
	}
	d := &wintunNative{module: module, procs: make(map[string]uintptr)}
	fail := func(err error) (winSession, error) { return nil, errors.Join(err, d.shutdown()) }
	for _, name := range []string{"GetRunningDriverVersion", "CreateAdapter", "CloseAdapter", "GetAdapterLUID", "StartSession", "EndSession", "GetReadWaitEvent", "ReceivePacket", "ReleaseReceivePacket", "AllocateSendPacket", "SendPacket"} {
		proc, err := windows.GetProcAddress(module, "Wintun"+name)
		if err != nil {
			return fail(err)
		}
		d.procs[name] = proc
	}
	if v, _, _ := syscall.SyscallN(d.procs["GetRunningDriverVersion"]); v == 0 {
		return fail(errors.New("Wintun driver must already be running"))
	}
	alias, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return fail(err)
	}
	kind, _ := windows.UTF16PtrFromString("Norain")
	d.adapter, _, err = syscall.SyscallN(d.procs["CreateAdapter"], uintptr(unsafe.Pointer(alias)), uintptr(unsafe.Pointer(kind)), 0)
	if d.adapter == 0 {
		return fail(fmt.Errorf("WintunCreateAdapter: %w", err))
	}
	syscall.SyscallN(d.procs["GetAdapterLUID"], d.adapter, uintptr(unsafe.Pointer(&d.luid)))
	if d.luid == 0 {
		return fail(errors.New("missing Wintun interface identifier"))
	}
	d.session, _, err = syscall.SyscallN(d.procs["StartSession"], d.adapter, 0x400000)
	if d.session == 0 {
		return fail(fmt.Errorf("WintunStartSession: %w", err))
	}
	d.event, _, err = syscall.SyscallN(d.procs["GetReadWaitEvent"], d.session)
	if d.event == 0 {
		return fail(fmt.Errorf("WintunGetReadWaitEvent: %w", err))
	}
	return d, nil
}

func (d *wintunNative) receive() ([]byte, error) {
	var n uint32
	addr, _, err := syscall.SyscallN(d.procs["ReceivePacket"], d.session, uintptr(unsafe.Pointer(&n)))
	if addr == 0 {
		return nil, err
	}
	defer syscall.SyscallN(d.procs["ReleaseReceivePacket"], d.session, addr)
	if n == 0 || n > 65535 {
		return nil, errors.New("invalid Wintun packet size")
	}
	buf := make([]byte, n)
	winCopy.Call(uintptr(unsafe.Pointer(&buf[0])), addr, uintptr(n))
	return buf, nil
}

func (d *wintunNative) wait() error {
	state, err := windows.WaitForSingleObject(windows.Handle(d.event), 25)
	if err != nil {
		return err
	}
	if state != windows.WAIT_OBJECT_0 && state != uint32(windows.WAIT_TIMEOUT) {
		return errors.New("unexpected Wintun read event")
	}
	return nil
}

func (d *wintunNative) send(pkt []byte) error {
	addr, _, err := syscall.SyscallN(d.procs["AllocateSendPacket"], d.session, uintptr(len(pkt)))
	if addr == 0 {
		return err
	}
	winCopy.Call(addr, uintptr(unsafe.Pointer(&pkt[0])), uintptr(len(pkt)))
	syscall.SyscallN(d.procs["SendPacket"], d.session, addr)
	return nil
}

func (d *wintunNative) shutdown() error {
	if d.session != 0 {
		syscall.SyscallN(d.procs["EndSession"], d.session)
	}
	if d.adapter != 0 {
		syscall.SyscallN(d.procs["CloseAdapter"], d.adapter)
	}
	return windows.FreeLibrary(d.module)
}
