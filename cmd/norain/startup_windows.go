package main

import (
	"errors"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"os"
	"path/filepath"
	"strings"
)

const runPath = `Software\Microsoft\Windows\CurrentVersion\Run`
const runName = "Norain3"

func (d profile) startup(op string) (string, error) {
	exe, e := os.Executable()
	if e != nil {
		return "", e
	}
	gui := filepath.Join(filepath.Dir(exe), "Norain-Desktop.exe")
	if p := os.Getenv("NORAIN_DESKTOP"); filepath.IsAbs(p) && strings.EqualFold(filepath.Base(p), "Norain-Desktop.exe") {
		gui = p
	}
	return d.startupSetting(op, gui, runPath)
}
func (d profile) startupSetting(op, gui, key string) (string, error) {
	dir, e := filepath.Abs(string(d))
	if e != nil {
		return "", e
	}
	if _, child := d.parentProfile(); child && op != "status" {
		return "", errors.New("子网络不能修改默认网络的登录启动项")
	}
	cmd := "\"" + gui + "\" -login -dir " + windows.EscapeArg(dir)
	rights := uint32(registry.QUERY_VALUE)
	if op == "on" || op == "off" {
		rights |= registry.SET_VALUE
	} else if op != "status" {
		return "", errors.New("用法 norain3 startup on|off|status")
	}
	k, e := registry.OpenKey(registry.CURRENT_USER, key, rights)
	if errors.Is(e, registry.ErrNotExist) {
		if op != "on" {
			return "off", nil
		}
		k, _, e = registry.CreateKey(registry.CURRENT_USER, key, rights)
	}
	if e != nil {
		return "", e
	}
	defer k.Close()
	prev, _, e := k.GetStringValue(runName)
	if e != nil && !errors.Is(e, registry.ErrNotExist) {
		return "", e
	}
	if prev != "" && !strings.Contains(strings.ToLower(prev), `\norain-desktop.exe" -login -dir `) {
		return "", errors.New("同名登录项已被其他程序使用")
	}
	switch op {
	case "on":
		if _, e := os.Stat(gui); e != nil {
			return "", e
		}
		if len([]rune(cmd)) > 259 {
			return "", errors.New("登录启动路径过长，请使用较短目录")
		}
		if prev != "" && !strings.EqualFold(prev, cmd) {
			return "", errors.New("已有其他目录启用登录启动，请先运行 norain3 startup off")
		}
		return "on", k.SetStringValue(runName, cmd)
	case "off":
		if prev == "" {
			return "off", nil
		}
		if !strings.EqualFold(prev, cmd) {
			return "", errors.New("该登录项属于其他目录，已保留")
		}
		return "off", k.DeleteValue(runName)
	}
	if strings.EqualFold(prev, cmd) {
		return "on", nil
	}
	if prev != "" {
		return "other-profile", nil
	}
	return "off", nil
}
