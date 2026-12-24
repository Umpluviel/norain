//go:build windows && (norain_setup || norain_settings)

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const consoleRunPath = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
const settingsName = "norain-settings.exe"

type loginPlan struct {
	Binary, Home, Peer, Allow, Port, Bind string
	Proxy, Mesh, Quiet                    bool
}

func loginFile(dir string) string { return filepath.Join(filepath.Dir(dir), "login.json") }
func readPlan(dir string) (loginPlan, error) {
	var p loginPlan
	path := loginFile(dir)
	f, err := os.Lstat(path)
	if err != nil {
		return p, err
	}
	if !f.Mode().IsRegular() || f.Size() > 64<<10 {
		return p, errors.New("登录设置文件异常")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	err = json.Unmarshal(data, &p)
	return p, err
}

var consolePrograms = []string{"norain.exe", "norain-server.exe", "norains.exe"}

func consoleCommand(dir, binary string) ([]uint16, error) {
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "\"\r\n\x00") || !(slices.Contains(consolePrograms, binary) || binary == settingsName) {
		return nil, errors.New("无效的控制台自启路径或程序")
	}
	// Only the dedicated settings program accepts a saved login plan.
	args := " gui"
	if binary == settingsName {
		args = " --login"
	}
	cmd, err := windows.UTF16FromString("\"" + filepath.Join(dir, binary) + "\"" + args)
	if err != nil {
		return nil, err
	}
	if len(cmd)-1 > 260 {
		return nil, errors.New("控制台自启路径过长")
	}
	return cmd, nil
}

func managedRunValue(h windows.Handle, name *uint16, dir string) (string, error) {
	var raw [261]uint16
	var typ uint32
	size := uint32(len(raw) * 2)
	err := windows.RegQueryValueEx(h, name, nil, &typ, (*byte)(unsafe.Pointer(&raw[0])), &size)
	if err == windows.ERROR_FILE_NOT_FOUND {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	// Compare the entire REG_SZ, including its terminator. An unrecognized
	// command or a value owned by another installation is never modified.
	if typ == windows.REG_SZ && size%2 == 0 && size <= uint32(len(raw)*2) {
		for _, binary := range append(slices.Clone(consolePrograms), settingsName) {
			cmd, err := consoleCommand(dir, binary)
			if err == nil && slices.Equal(cmd, raw[:size/2]) {
				return binary, nil
			}
		}
	}
	return "", errors.New("NorainConsole 登录项不属于此安装目录，已保留原值")
}

func readStartup(dir string) (string, error) {
	key, _ := windows.UTF16PtrFromString(consoleRunPath)
	var h windows.Handle
	err := windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, key, 0, windows.KEY_QUERY_VALUE, &h)
	if err == windows.ERROR_FILE_NOT_FOUND {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer windows.RegCloseKey(h)
	name, _ := windows.UTF16PtrFromString("NorainConsole")
	return managedRunValue(h, name, dir)
}

func updateStartup(dir, binary string) error {
	var cmd []uint16
	var err error
	if binary != "" {
		cmd, err = consoleCommand(dir, binary)
		if err != nil {
			return err
		}
	}
	key, _ := windows.UTF16PtrFromString(consoleRunPath)
	api := windows.NewLazySystemDLL("advapi32.dll")
	const access = windows.KEY_QUERY_VALUE | windows.KEY_SET_VALUE
	var h windows.Handle
	err = windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, key, 0, access, &h)
	if err == windows.ERROR_FILE_NOT_FOUND {
		if binary == "" {
			return nil
		}
		status, _, _ := api.NewProc("RegCreateKeyExW").Call(
			uintptr(windows.HKEY_CURRENT_USER), uintptr(unsafe.Pointer(key)),
			0, 0, 0, access, 0, uintptr(unsafe.Pointer(&h)), 0)
		if status != 0 {
			return syscall.Errno(status)
		}
	} else if err != nil {
		return err
	}
	defer windows.RegCloseKey(h)
	name, _ := windows.UTF16PtrFromString("NorainConsole")
	current, err := managedRunValue(h, name, dir)
	if err != nil || current == binary {
		return err
	}
	var status uintptr
	if binary == "" {
		status, _, _ = api.NewProc("RegDeleteValueW").Call(uintptr(h), uintptr(unsafe.Pointer(name)))
		if syscall.Errno(status) == windows.ERROR_FILE_NOT_FOUND {
			return nil
		}
	} else {
		status, _, _ = api.NewProc("RegSetValueExW").Call(uintptr(h), uintptr(unsafe.Pointer(name)),
			0, windows.REG_SZ, uintptr(unsafe.Pointer(&cmd[0])), uintptr(len(cmd)*2))
	}
	if status != 0 {
		return syscall.Errno(status)
	}
	return nil
}
