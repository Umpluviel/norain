//go:build norain_setup && windows

package main

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const pathBackend = "windows-hkcu-registry"

func setupWindowsMessage(msg string, flags uint32) int32 {
	text, err := windows.UTF16PtrFromString(msg)
	if err != nil {
		return 0
	}
	title, _ := windows.UTF16PtrFromString("Norain 安装程序")
	result, _ := windows.MessageBox(0, text, title, flags|windows.MB_SETFOREGROUND)
	return result
}

func notify(msg string, failed bool) {
	icon := uint32(windows.MB_ICONINFORMATION)
	if failed {
		icon = windows.MB_ICONERROR
	}
	setupWindowsMessage(msg, windows.MB_OK|icon)
}

// Preserve the registry value exactly, including a possible trailing NUL.
// A zero kind denotes an absent value rather than an empty string.
type setupWindowsPath struct {
	kind uint32
	raw  []uint16
}

func setupWindowsReadPath(key windows.Handle) (setupWindowsPath, error) {
	name, _ := windows.UTF16PtrFromString("Path")
	buf := make([]uint16, 32767)
	size := uint32(2 * len(buf))
	var kind uint32
	err := windows.RegQueryValueEx(key, name, nil, &kind, (*byte)(unsafe.Pointer(&buf[0])), &size)
	if err == windows.ERROR_FILE_NOT_FOUND {
		return setupWindowsPath{}, nil
	}
	if err != nil {
		return setupWindowsPath{}, err
	}
	if (kind != windows.REG_SZ && kind != windows.REG_EXPAND_SZ) || size%2 != 0 {
		return setupWindowsPath{}, errors.New("用户 PATH 的注册表格式异常，已停止修改")
	}
	value := setupWindowsPath{kind: kind, raw: buf[:size/2]}
	buf = value.raw
	if len(buf) > 0 && buf[len(buf)-1] == 0 {
		buf = buf[:len(buf)-1]
	}
	if slices.Contains(buf, 0) {
		return setupWindowsPath{}, errors.New("用户 PATH 包含无效字符，已停止修改")
	}
	return value, nil
}

func setupWindowsPathIndex(parts []string, dir string, expand bool) int {
	dir = filepath.Clean(dir)
	for i := len(parts) - 1; i >= 0; i-- {
		entry := strings.Trim(strings.TrimSpace(parts[i]), `"`)
		// Expand only for comparison. An uninstall removes a literal path
		// previously added by setup and leaves variable-based entries alone.
		if expand && strings.Contains(entry, "%") && !strings.Contains(strings.ToUpper(entry), "%PATH%") {
			src, _ := windows.UTF16PtrFromString(entry)
			dst := make([]uint16, 32767)
			if n, err := windows.ExpandEnvironmentStrings(src, &dst[0], uint32(len(dst))); err == nil && n <= uint32(len(dst)) {
				entry = windows.UTF16ToString(dst[:n])
			}
		}
		if strings.EqualFold(filepath.Clean(entry), dir) {
			return i
		}
	}
	return -1
}

// Never substitute the shell's PATH, which also includes machine entries.
func setupWindowsUserPath() (setupWindowsPath, error) {
	subkey, _ := windows.UTF16PtrFromString("Environment")
	var key windows.Handle
	err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, subkey, 0, windows.KEY_QUERY_VALUE, &key)
	if err == windows.ERROR_FILE_NOT_FOUND {
		return setupWindowsPath{}, nil
	}
	if err != nil {
		return setupWindowsPath{}, err
	}
	defer windows.RegCloseKey(key)
	return setupWindowsReadPath(key)
}

func pathAvailable(dir string) (bool, error) {
	value, err := setupWindowsUserPath()
	if err != nil {
		return false, err
	}
	raw := windows.UTF16ToString(value.raw)
	return setupWindowsPathIndex(strings.Split(raw, ";"), dir, value.kind == windows.REG_EXPAND_SZ) >= 0, nil
}

func changePath(dir string, add bool) (changed bool, undo func() error, err error) {
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, ";%\"\x00\r\n") {
		return false, nil, errors.New("安装目录无法安全写入用户 PATH")
	}
	before, err := setupWindowsUserPath()
	if err != nil {
		return false, nil, err
	}
	var parts []string
	if raw := windows.UTF16ToString(before.raw); raw != "" {
		parts = strings.Split(raw, ";")
	}
	idx := setupWindowsPathIndex(parts, dir, add && before.kind == windows.REG_EXPAND_SZ)
	if add == (idx >= 0) {
		return false, nil, nil
	}
	if add {
		parts = append(parts, filepath.Clean(dir))
	} else {
		parts = slices.Delete(parts, idx, idx+1)
	}
	data, err := windows.UTF16FromString(strings.Join(parts, ";"))
	if err != nil {
		return false, nil, err
	}
	if len(data) > 32767 {
		return false, nil, errors.New("用户 PATH 超出长度限制，已停止修改")
	}
	after := setupWindowsPath{kind: before.kind, raw: data}
	if after.kind == 0 {
		after.kind = windows.REG_EXPAND_SZ
	}
	if err := setupWindowsReplacePath(before, after); err != nil {
		return false, nil, err
	}
	return true, func() error { return setupWindowsReplacePath(after, before) }, nil
}

// Reopen the key and compare the exact expected value on both write and undo.
func setupWindowsReplacePath(expected, next setupWindowsPath) error {
	subkey, _ := windows.UTF16PtrFromString("Environment")
	var key windows.Handle
	if err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, subkey, 0, windows.KEY_QUERY_VALUE|windows.KEY_SET_VALUE, &key); err != nil {
		return err
	}
	defer windows.RegCloseKey(key)
	current, err := setupWindowsReadPath(key)
	if err != nil {
		return err
	}
	if current.kind != expected.kind || !slices.Equal(current.raw, expected.raw) {
		return errors.New("用户 PATH 已被其他程序更改，已保留当前设置")
	}
	name, _ := windows.UTF16PtrFromString("Path")
	api := windows.NewLazySystemDLL("advapi32.dll")
	var status uintptr
	if next.kind == 0 {
		status, _, _ = api.NewProc("RegDeleteValueW").Call(uintptr(key), uintptr(unsafe.Pointer(name)))
	} else {
		status, _, _ = api.NewProc("RegSetValueExW").Call(uintptr(key), uintptr(unsafe.Pointer(name)), 0,
			uintptr(next.kind), uintptr(unsafe.Pointer(unsafe.SliceData(next.raw))), uintptr(len(next.raw)*2))
	}
	if status != 0 {
		return syscall.Errno(status)
	}
	// The registry write has succeeded. A hung window cannot undo it.
	const hwndBroadcast, wmSettingChange, abortIfHung = 0xffff, 0x001a, 0x0002
	send := windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")
	send.Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(subkey)), abortIfHung, 200, 0)
	return nil
}
