package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func dialog(title, msg string, flags uint32) int32 {
	t, _ := windows.UTF16PtrFromString("Norain · " + title)
	m, _ := windows.UTF16PtrFromString(strings.ReplaceAll(msg, "\x00", ""))
	v, _ := windows.MessageBox(0, m, t, flags|0x10000)
	return v
}
func confirmRecovery(msg string) bool { return dialog("确认操作", msg, 0x124) == 6 }
func notifyResult(title string, err error) {
	if err != nil {
		dialog(title, "未能完全完成，请保留程序及恢复记录。\n"+err.Error(), 0x30)
		return
	}
	dialog(title, title+"完成。", 0x40)
}

// An independently downloaded recovery tool should also find the installed
// profile. An explicit path or a portable copy beside the tool takes priority.
func recoveryProfile(dir string, args []string) (profile, error) {
	if len(args) != 0 {
		if len(args) == 2 && args[0] == "-dir" && filepath.IsAbs(args[1]) {
			return profile(filepath.Clean(args[1])), nil
		}
		return "", fmt.Errorf("用法 Norain-Recover.exe [-dir 原配置目录绝对路径]")
	}
	d, err := installedProfile(dir)
	if err != nil || d != ".norain" {
		return d, err
	}
	local := profile(filepath.Join(dir, ".norain"))
	if _, err := os.Lstat(string(local)); !os.IsNotExist(err) {
		return local, err
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, productKey, registry.QUERY_VALUE)
	if e == nil {
		defer k.Close()
		if folder, _, e := k.GetStringValue("Profile"); e == nil && filepath.IsAbs(folder) {
			return profile(filepath.Clean(folder)), nil
		}
	}
	return local, nil
}

func launchMaintenance() bool {
	exe, err := os.Executable()
	if err != nil || !strings.EqualFold(filepath.Base(exe), "Norain-Recover.exe") {
		return false
	}
	d, err := recoveryProfile(filepath.Dir(exe), os.Args[1:])
	if err != nil {
		notifyResult("读取配置", err)
		return true
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		op, _ := windows.UTF16PtrFromString("runas")
		file, _ := windows.UTF16PtrFromString(exe)
		params, _ := windows.UTF16PtrFromString("-dir " + windows.EscapeArg(string(d)))
		if err := windows.ShellExecute(0, op, file, params, nil, 0); err != nil {
			notifyResult("提权", err)
		}
		return true
	}
	if !confirmRecovery(fmt.Sprintf("强制恢复会停止本机全部 Norain 节点和代理，恢复 Norain 改动的全局网络。未完成的传输会中断，保留程序和身份。继续？\n%s", d)) {
		return true
	}
	notifyResult("强制恢复网络", d.forceRecovery())
	return true
}
