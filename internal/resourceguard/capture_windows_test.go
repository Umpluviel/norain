package resourceguard

import (
	"errors"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsCapture(t *testing.T) {
	key := isolatedKey()
	if windows.GetCurrentProcessToken().IsElevated() {
		checkPublished(t, key)
		dev := fakeInterface()
		first, err := acquireCapture(key, &dev, fakeList)
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		// A reader still has the last section open when a later writer starts.
		name := windows.StringToUTF16Ptr("Global\\" + key)
		raw, _, e := openFileMapping.Call(windows.FILE_MAP_READ|windows.READ_CONTROL, 0, uintptr(unsafe.Pointer(name)))
		if raw == 0 {
			t.Fatal(e)
		}
		defer windows.CloseHandle(windows.Handle(raw))
		if err := first.Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := captureInterface(key, fakeList); got != nil || err != nil {
			t.Fatalf("stale section %v %v", got, err)
		}
		next, err := acquireCapture(key, &dev, fakeList)
		if err != nil {
			t.Fatal(err)
		}
		defer next.Close()
		if got, err := captureInterface(key, fakeList); got == nil || err != nil {
			t.Fatalf("replacement not visible %v %v", got, err)
		}
		return
	}
	dev := fakeInterface()
	if l, err := acquireCapture(key, &dev, fakeList); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("non-elevated publisher not refused: %v", err)
	}
	t.Log("ordinary token denied publishing as required")
}

func TestWindowsRejectsUntrustedSection(t *testing.T) {
	// Normal users can create a section in their local namespace. It must
	// never pass the owner check for a privileged global announcement.
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + token.User.Sid.String() + "D:P(A;;GA;;;OW)")
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, e := windows.CreateFileMapping(windows.InvalidHandle, &sa, windows.PAGE_READWRITE, 0, uint32(announcementSize), windows.StringToUTF16Ptr("Local\\"+isolatedKey()))
	if e != nil {
		t.Fatal(e)
	}
	defer windows.CloseHandle(h)
	if err := trustedObject(h); !errors.Is(err, ErrCapture) {
		t.Fatalf("untrusted section: %v", err)
	}
}
