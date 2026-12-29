package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/networks"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const inventory = "docs/Norain3-files.md"

func fileDigest(path string) (string, error) {
	i, e := os.Lstat(path)
	if e != nil {
		return "", e
	}
	if !i.Mode().IsRegular() {
		return "", fmt.Errorf("文件类型已变更 %s", path)
	}
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return fmt.Sprintf("%x", h.Sum(nil)), e
}
func productFiles(core string) []string {
	// The manifest may match only these product files, never arbitrary paths.
	names := []string{"README.md", "THIRD-PARTY-NOTICES.txt", "Norain3.0开发目标.md", "docs/组网Demo验收.md", "docs/使用与验收.md", "docs/Norain3-版本兼容与无损升级.md", "docs/Norain3-兼容升级与多网络调研.md", "docs/Norain3.3开发目标与验收标准.md"}
	if core == "norain3.exe" {
		names = append(names, "Norain-Desktop.exe", "Norain-Recover.exe", "Norain3-Login.ps1", "wintun.dll", "Wintun-LICENSE.txt")
	}
	return append(names, core)
}

func removalPlan(dir, core string) ([]string, error) {
	names := productFiles(core)
	if e := networks.CheckRoot(dir); e != nil {
		return nil, e
	}
	if e := networks.CheckRoot(filepath.Join(dir, "docs")); e != nil {
		return nil, e
	}
	path := filepath.Join(dir, inventory)
	if info, e := os.Lstat(path); e != nil || !info.Mode().IsRegular() || info.Size() > 32768 {
		return nil, errors.New("缺少有效的 3.3 安装清单，未卸载")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	raw = bytes.TrimPrefix(raw, []byte{239, 187, 191})
	hashes, e := parseInventory(raw, names)
	if e != nil {
		return nil, e
	}
	var paths []string
	for _, name := range names {
		target := filepath.Join(dir, name)
		current, e := fileDigest(target)
		if os.IsNotExist(e) && name != core {
			continue
		}
		if e != nil || current != hashes[name] {
			return nil, fmt.Errorf("文件发生变化，已保留安装，请检查 %s", target)
		}
		paths = append(paths, target)
	}
	return paths, nil
}

func parseInventory(raw []byte, names []string) (map[string]string, error) {
	hashes := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n") {
		if line == "" {
			continue
		}
		h, name, ok := strings.Cut(line, "  ")
		if !ok || len(h) != 64 || !slices.Contains(names, name) || hashes[name] != "" {
			return nil, errors.New("安装清单异常")
		}
		hashes[name] = h
	}
	if len(hashes) != len(names) {
		return nil, errors.New("安装清单缺失项目")
	}
	return hashes, nil
}
func (d profile) uninstall(args []string) (result error) {
	f := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	apply := f.Bool("apply", false, "执行卸载")
	purge := f.Bool("purge", false, "完全卸载，清除全部网络身份、授权及偏好")
	ui := f.Bool("ui", false, "显示卸载结果")
	root := f.String("root", "", "安装目录")
	if e := f.Parse(args); e != nil {
		return e
	}
	if *ui {
		label := "保留配置卸载"
		if *purge {
			label = "完全卸载"
		}
		defer func() { notifyResult(label, result) }()
	}
	if f.NArg() != 0 {
		return errors.New("用法 uninstall [-purge] [-apply]")
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	dir := filepath.Dir(exe)
	if *root != "" {
		dir = filepath.Clean(*root)
	}
	if !filepath.IsAbs(dir) || filepath.Dir(dir) == dir {
		return errors.New("安装目录无效")
	}
	core := "norain3"
	if runtime.GOOS == "windows" {
		core += ".exe"
	}
	profilePath, e := installedProfile(dir)
	if e != nil || profilePath == ".norain" {
		return errors.New("没有安装标记。便携版请先恢复网络，再自行移除程序文件")
	}
	if !strings.EqualFold(string(profilePath), string(d)) || runtime.GOOS != "windows" && d != profilePath {
		return errors.New("请在原安装和主配置目录卸载")
	}
	paths, e := removalPlan(dir, core)
	if e != nil {
		return e
	}
	same, e := fileDigest(exe)
	if e != nil {
		return e
	}
	installed, e := fileDigest(filepath.Join(dir, core))
	if e != nil || same != installed {
		return errors.New("卸载工具与安装版本不匹配")
	}
	mode := "保留配置卸载"
	if *purge {
		mode = "完全卸载，将永久删除主网络和子网络的本机身份、成员表、授权、偏好及传输记录，保留收发的文件"
	}
	fmt.Printf("%s\n程序目录 %s，清单文件 %d 个，配置目录 %s\n", mode, dir, len(paths), d)
	if !*apply {
		return nil
	}
	if e = networks.CheckRoot(string(d)); e != nil {
		return e
	}
	children, e := d.childNetworks()
	if e != nil {
		return e
	}
	children["default"] = d
	for _, p := range children {
		if busy, err := instancelock.Busy(string(p)); err != nil || busy {
			return errors.New("请先退出所有网络及升级程序")
		}
		if _, e := os.Lstat(p.path("write.lock")); !os.IsNotExist(e) {
			return errors.New("检测到写入或升级操作")
		}
	}
	for _, p := range children {
		lock, err := instancelock.Acquire(string(p))
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	var purgeFiles []string
	if *purge {
		for _, p := range children {
			files, e := p.settingsFiles(true)
			if e != nil {
				return e
			}
			purgeFiles = append(purgeFiles, files...)
		}
	}
	remaining := len(children)
	for _, p := range children {
		remaining--
		if e = p.repairLocked(true, remaining == 0, "", false); e != nil {
			return e
		}
	}
	// Repeat verification after waiting for locks and DNS recovery.
	verified, e := removalPlan(dir, core)
	if e != nil || !slices.Equal(paths, verified) {
		return errors.New("文件清单在卸载时发生变化")
	}
	marker := filepath.Join(dir, "norain.profile")
	raw, e := os.ReadFile(marker)
	if e != nil || !bytes.Equal(bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{239, 187, 191})), []byte(d)) {
		return errors.New("安装标记已变更")
	}
	if e = d.removeIntegrations(dir); e != nil {
		return e
	}
	for _, file := range paths {
		if runtime.GOOS == "windows" && strings.EqualFold(exe, file) {
			if e = removeAfterExit(exe, same); e != nil {
				return e
			}
			continue
		}
		if e = os.Remove(file); e != nil {
			return e
		}
	}
	if e = os.Remove(filepath.Join(dir, inventory)); e != nil {
		return e
	}
	if e = os.Remove(marker); e != nil {
		return e
	}
	// Only empty directories may be removed. Logs, user files and profiles stay.
	os.Remove(filepath.Join(dir, "docs"))
	os.Remove(dir)
	if *purge {
		if e = clearKnown(purgeFiles); e != nil {
			return e
		}
		fmt.Println("已完全卸载，清除本机网络身份和设置，保留收发的文件。")
	} else {
		fmt.Println("已卸载清单内程序文件并保留个人配置")
	}
	return nil
}
