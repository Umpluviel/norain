//go:build windows

package platform

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const winRunSubkey = `Software\Microsoft\Windows\CurrentVersion\Run`

type windowsAutostartStore struct{}

func defaultAutostartStore() AutostartStore { return windowsAutostartStore{} }

func (windowsAutostartStore) Backend() string { return "windows-hkcu-run" }

func (windowsAutostartStore) Get(name string) (string, bool, error) {
	subkey, err := windows.UTF16PtrFromString(winRunSubkey)
	if err != nil {
		return "", false, err
	}
	var h windows.Handle
	if err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, subkey, 0, windows.KEY_QUERY_VALUE, &h); err != nil {
		if err == syscall.ENOENT || err == windows.ERROR_FILE_NOT_FOUND {
			return "", false, nil
		}
		return "", false, err
	}
	defer windows.RegCloseKey(h)

	valName, _ := windows.UTF16PtrFromString(name)
	var typ uint32
	var size uint32
	err = windows.RegQueryValueEx(h, valName, nil, &typ, nil, &size)
	if err == syscall.ENOENT || err == windows.ERROR_FILE_NOT_FOUND {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if size == 0 {
		return "", true, nil
	}
	buf := make([]uint16, size/2+1)
	if err := windows.RegQueryValueEx(h, valName, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size); err != nil {
		return "", false, err
	}
	return windows.UTF16ToString(buf), true, nil
}

func (windowsAutostartStore) Set(name, commandLine string) error {
	subkey, err := windows.UTF16PtrFromString(winRunSubkey)
	if err != nil {
		return err
	}
	advapi32 := windows.NewLazySystemDLL("advapi32.dll")
	regCreateKeyExW := advapi32.NewProc("RegCreateKeyExW")
	regSetValueExW := advapi32.NewProc("RegSetValueExW")

	var h windows.Handle
	var disp uint32
	r1, _, _ := regCreateKeyExW.Call(
		uintptr(windows.HKEY_CURRENT_USER),
		uintptr(unsafe.Pointer(subkey)),
		0, 0, 0,
		uintptr(windows.KEY_SET_VALUE),
		0,
		uintptr(unsafe.Pointer(&h)),
		uintptr(unsafe.Pointer(&disp)),
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}
	defer windows.RegCloseKey(h)

	valName, _ := windows.UTF16PtrFromString(name)
	utf16, err := windows.UTF16FromString(commandLine)
	if err != nil {
		return err
	}
	r2, _, _ := regSetValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(valName)),
		0,
		uintptr(windows.REG_SZ),
		uintptr(unsafe.Pointer(&utf16[0])),
		uintptr(len(utf16)*2),
	)
	if r2 != 0 {
		return syscall.Errno(r2)
	}
	return nil
}

func (windowsAutostartStore) Delete(name string) error {
	subkey, err := windows.UTF16PtrFromString(winRunSubkey)
	if err != nil {
		return err
	}
	var h windows.Handle
	if err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, subkey, 0, windows.KEY_SET_VALUE, &h); err != nil {
		if err == syscall.ENOENT || err == windows.ERROR_FILE_NOT_FOUND {
			return nil
		}
		return err
	}
	defer windows.RegCloseKey(h)

	advapi32 := windows.NewLazySystemDLL("advapi32.dll")
	regDeleteValueW := advapi32.NewProc("RegDeleteValueW")
	valName, _ := windows.UTF16PtrFromString(name)
	r1, _, _ := regDeleteValueW.Call(uintptr(h), uintptr(unsafe.Pointer(valName)))
	if r1 != 0 && syscall.Errno(r1) != windows.ERROR_FILE_NOT_FOUND {
		return syscall.Errno(r1)
	}
	return nil
}
