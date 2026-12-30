package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/networks"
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
	purge := f.Bool("purge", false, "完全卸载，清除全部网络和归档的身份、授权及偏好")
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
		mode = "完全卸载，将永久删除主网络、子网络和已归档网络的本机身份、成员表、授权、偏好及传输记录，保留收发的文件"
	}
	fmt.Printf("%s\n程序目录 %s，清单文件 %d 个，配置目录 %s\n", mode, dir, len(paths), d)
	if !*apply {
		return nil
	}
	return d.withUninstallProfiles(*purge, func(active []profile, purgeFiles []string) error {
		for i, p := range active {
			if err := p.repairLocked(true, i == len(active)-1, "", false); err != nil {
				return err
			}
		}
		if err := d.removeProgram(dir, core, exe, same, paths); err != nil {
			return err
		}
		if *purge {
			if err := clearKnown(purgeFiles); err != nil {
				return err
			}
			fmt.Println("已完全卸载，清除本机网络身份和设置，保留收发的文件。")
		} else {
			fmt.Println("已卸载清单内程序文件并保留个人配置")
		}
		return nil
	})
}

func (d profile) withUninstallProfiles(purge bool, apply func(active []profile, purgeFiles []string) error) error {
	if e := networks.CheckRoot(string(d)); e != nil {
		return e
	}
	// A core lock alone does not exclude offline commands. Reserve the catalog
	// before listing it, then all members of the plan before reading any keys.
	// Unlike a normal initialization, never create a missing profile directory.
	lockWrite := func(p profile) (*instancelock.Writer, error) {
		f, err := instancelock.AcquireWriter(string(p))
		if err != nil {
			return nil, fmt.Errorf("配置目录缺失、不可写或正在写入，请先核对再卸载: %w", err)
		}
		return f, nil
	}
	rootLock, e := lockWrite(d)
	if e != nil {
		return e
	}
	defer rootLock.Close()
	children, e := d.childNetworks()
	if e != nil {
		return e
	}
	children[networks.Default] = d
	active := slices.Sorted(maps.Values(children))
	all := active
	if purge {
		archived, err := d.archivedNetworks()
		if err != nil {
			return err
		}
		all = append(all, slices.Sorted(maps.Values(archived))...)
	}
	for i, p := range all {
		if p != d {
			w, err := lockWrite(p)
			if err != nil {
				return err
			}
			defer w.Close()
		}
		lock, err := instancelock.Acquire(string(p))
		if err != nil {
			return err
		}
		defer lock.Close()
		if busy, err := p.legacyRunning(); err != nil || busy {
			return errors.New("检测到旧节点或无法核实控制端口，未卸载")
		}
		if i >= len(active) {
			if err := p.checkNoLeases(); err != nil {
				return err
			}
		}
	}
	var purgeFiles []string
	if purge {
		for i, p := range all {
			files, e := p.settingsFiles(true)
			if e != nil {
				return e
			}
			purgeFiles = append(purgeFiles, files...)
			if i >= len(active) {
				purgeFiles = append(purgeFiles, p.path(archiveMarker))
			}
		}
	}
	if err := checkRemovable(purgeFiles); err != nil {
		return err
	}
	return apply(active, purgeFiles)
}

func (d profile) removeProgram(dir, core, exe, same string, paths []string) error {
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
	return nil
}
