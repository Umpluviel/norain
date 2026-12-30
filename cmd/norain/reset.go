package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/proxy"
	"norain.local/norain/internal/resourceguard"
)

// An explicit allowlist, never a recursive directory delete. In particular,
// transferred files, user documents and exported credentials stay in place.
func (d profile) settingsFiles(purge bool) ([]string, error) {
	names := []string{"provider.key", "provider-paused", "app-proxy.key", "acme.key", "proxy-settings.json", "enhanced-rules.txt", "tun-name.txt", "desktop-reconnect", "desktop-retry", "desktop-tray-exit", "control-cache.json"}
	if purge {
		if _, e := os.Lstat(d.path("device.key")); e == nil {
			if _, e = d.keys(); e != nil {
				return nil, errors.New("无法确认设备身份，已保留配置")
			}
		}
		names = append(names, "status.json", "control.key", "node-errors.log", batchFile, slotsFile, "transfers.json", membershipFile, "network.nri", "device.key")
	}
	var files []string
	for _, name := range names {
		path := d.path(name)
		i, e := os.Lstat(path)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || !i.Mode().IsRegular() {
			return nil, fmt.Errorf("拒绝清除非普通文件 %s", path)
		}
		files = append(files, path)
	}
	return files, nil
}

func clearKnown(files []string) error {
	if err := checkRemovable(files); err != nil {
		return err
	}
	for _, path := range files {
		if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	return nil
}

func (d profile) resetPreferences(args []string) (result error) {
	f := flag.NewFlagSet("reset", flag.ContinueOnError)
	apply := f.Bool("apply", false, "清除本网络偏好及出口授权")
	ui := f.Bool("ui", false, "显示结果")
	root := f.String("root", "", "程序目录")
	if e := f.Parse(args); e != nil {
		return e
	}
	if *ui {
		defer func() { notifyResult("恢复初始设置", result) }()
	}
	if f.NArg() != 0 {
		return errors.New("用法 reset [-apply]")
	}
	info, e := os.Lstat(string(d))
	if e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("请指定实际配置目录")
	}
	files, e := d.settingsFiles(false)
	if e != nil {
		return e
	}
	fmt.Printf("恢复 %s 的初始设置，撤销出口及授权，清除托管证书、ACME 账户密钥、应用代理凭据和偏好。保留程序、设备身份、成员和传输记录。\n", d)
	for _, path := range files {
		fmt.Println(filepath.Base(path))
	}
	if !*apply {
		return nil
	}
	lock, e := instancelock.Acquire(string(d))
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = d.checkParentLock(); e != nil {
		return e
	}
	writer, e := instancelock.AcquireWriter(string(d))
	if e != nil {
		return errors.New("配置正在写入或升级")
	}
	defer writer.Close()
	if e = d.checkParentLock(); e != nil {
		return e
	}
	files, e = d.settingsFiles(false)
	if e != nil {
		return e
	}
	lease, e := resourceguard.AcquireRecovery()
	if e != nil {
		return e
	}
	defer lease.Close()
	name := d.tunnelName()
	if e = errors.Join(proxy.RecoverDNS(string(d), name), proxy.RecoverRoutes(string(d), name), proxy.RecoverManualProxy(string(d))); e != nil {
		return e
	}
	if _, child := d.parentProfile(); !child && runtime.GOOS == "windows" {
		if *root != "" {
			os.Setenv("NORAIN_DESKTOP", filepath.Join(*root, "Norain-Desktop.exe"))
		}
		if state, err := d.startup("status"); err == nil && state == "on" {
			if _, e = d.startup("off"); e != nil {
				return e
			}
		}
	}
	if e = clearKnown(files); e != nil {
		return e
	}
	fmt.Println("已恢复初始设置，保留程序和成员身份。")
	return nil
}
