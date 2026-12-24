//go:build windows

package platform

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func DefaultInstallDir() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(base, "Norain", "bin"), nil
}

type windowsPathStore struct{}

func defaultPathStore() PathStore { return windowsPathStore{} }

func (windowsPathStore) Backend() string { return "windows-hkcu-registry" }

func (windowsPathStore) GetPath() (string, error) {
	subkey, err := windows.UTF16PtrFromString(`Environment`)
	if err != nil {
		return "", err
	}
	var h windows.Handle
	if err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, subkey, 0, windows.KEY_QUERY_VALUE, &h); err != nil {
		if err == syscall.ENOENT || err == windows.ERROR_FILE_NOT_FOUND {
			return "", nil
		}
		return "", err
	}
	defer windows.RegCloseKey(h)

	name, _ := windows.UTF16PtrFromString("Path")
	var typ uint32
	var size uint32
	err = windows.RegQueryValueEx(h, name, nil, &typ, nil, &size)
	if err == syscall.ENOENT || err == windows.ERROR_FILE_NOT_FOUND {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if size == 0 {
		return "", nil
	}
	buf := make([]uint16, size/2+1)
	if err := windows.RegQueryValueEx(h, name, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf), nil
}

func (windowsPathStore) SetPath(value string) error {
	subkey, err := windows.UTF16PtrFromString(`Environment`)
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

	name, _ := windows.UTF16PtrFromString("Path")
	utf16, err := windows.UTF16FromString(value)
	if err != nil {
		return err
	}
	r2, _, _ := regSetValueExW.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(name)),
		0,
		uintptr(windows.REG_EXPAND_SZ),
		uintptr(unsafe.Pointer(&utf16[0])),
		uintptr(len(utf16)*2),
	)
	if r2 != 0 {
		return syscall.Errno(r2)
	}

	// Broadcast WM_SETTINGCHANGE so new shells pick up updated user PATH immediately.
	const (
		hwndBroadcast   = 0xffff
		wmSettingChange = 0x001a
		smtoAbortIfHung = 0x0002
	)
	user32 := windows.NewLazySystemDLL("user32.dll")
	sendMsg := user32.NewProc("SendMessageTimeoutW")
	envPtr, _ := windows.UTF16PtrFromString("Environment")
	var result uintptr
	_, _, _ = sendMsg.Call(
		hwndBroadcast,
		wmSettingChange,
		0,
		uintptr(unsafe.Pointer(envPtr)),
		smtoAbortIfHung,
		1000,
		uintptr(unsafe.Pointer(&result)),
	)
	return nil
}
