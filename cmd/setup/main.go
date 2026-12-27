//go:build norain_setup && (windows || linux)

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"norain.local/norain/internal/platform"
	"norain.local/norain/internal/version"
)

const title = version.Product + " 安装助手"
const manifestName = "install-manifest.json"

var components = consolePrograms

func main() {
	dir, err := platform.DefaultInstallDir()
	if err == nil && !filepath.IsAbs(dir) {
		err = errors.New("安装目录必须是绝对路径")
	}
	if err == nil {
		err = runSetup(filepath.Clean(dir), os.Args[1:])
	}
	if err != nil {
		notify(err.Error(), true)
		os.Exit(1)
	}
}

type record struct {
	platform.Manifest
	SetupVersion   string `json:"setup_version,omitempty"`
	KeepLicenseDir bool   `json:"keep_license_dir,omitempty"`
}
type state struct {
	record
	original    []byte
	pathPresent bool
	startup     string
	startupErr  error
}

func readRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("保留非标准文件 %s", path)
	}
	return os.ReadFile(path)
}

// Keep system changes scoped to one installation. Tests substitute in-memory
// login and PATH stores while exercising the real file and manifest operations.
type installer struct {
	readPayload   func() (map[string][]byte, error)
	readStartup   func(string) (string, error)
	updateStartup func(string, string) error
	pathAvailable func(string) (bool, error)
	changePath    func(string, bool) (bool, func() error, error)
}

func systemInstaller() installer {
	return installer{
		readPayload: readPayload, readStartup: readStartup, updateStartup: updateStartup,
		pathAvailable: pathAvailable, changePath: changePath,
	}
}

func inspect(dir string) (state, error) {
	return systemInstaller().inspect(dir)
}

func (in installer) inspect(dir string) (state, error) {
	var s state
	raw, err := readRegular(filepath.Join(dir, manifestName), 64<<10)
	if err == nil {
		s.original = raw
		if json.Unmarshal(raw, &s.record) != nil || s.Dir != dir || len(s.Binaries) == 0 || (s.PathAdded && s.PathBackend != pathBackend) {
			return s, errors.New("安装记录无效或来自其他版本，请先检查清单")
		}
		if s.SetupVersion == version.Previous {
			return s, fmt.Errorf("检测到 %s。请用 %s 原安装器维护或卸载旧版，再安装 %s。可另解压便携包试用，旧文件已保留", version.Previous, version.Previous, version.Current)
		}
		if s.SetupVersion != "" && s.SetupVersion != version.Current && upgradeFiles(s.SetupVersion) == nil {
			return s, errors.New("安装记录无效或来自其他版本，请先检查清单")
		}
		for i, b := range s.Binaries {
			if !slices.Contains(components, b) || slices.Contains(s.Binaries[:i], b) {
				return s, errors.New("清单中有未知或重复的组件")
			}
		}
	} else if !os.IsNotExist(err) {
		return s, err
	} else {
		s.Dir = dir
	}
	s.startup, s.startupErr = in.readStartup(dir)
	s.pathPresent, err = in.pathAvailable(dir)
	return s, err
}

type options struct {
	selected      []string
	path, startup bool
}
type progress func(int, string)

func checkDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("请使用非链接目录 %s", path)
	}
	return nil
}

func removeOriginalDirectory(path string, original os.FileInfo) error {
	current, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !current.IsDir() || !os.SameFile(original, current) {
		return fmt.Errorf("保留已被替换的目录 %s", path)
	}
	return os.Remove(path)
}

// Publish only to vacant paths. Backups are kept until the manifest commits.
// If rollback fails, leave the backup directory for manual recovery.
type transaction struct {
	stage string
	undo  []func() error
}

func (t *transaction) finish(result *error) {
	if *result != nil {
		var restore error
		for i := len(t.undo) - 1; i >= 0; i-- {
			restore = errors.Join(restore, t.undo[i]())
		}
		if restore != nil {
			*result = errors.Join(*result, fmt.Errorf("回退未完成，备份位于 %s：%w", t.stage, restore))
			return
		}
	}
	if err := os.RemoveAll(t.stage); err != nil {
		*result = errors.Join(*result, fmt.Errorf("请检查临时目录：%w", err))
	}
}

func (t *transaction) swap(path string, old, next []byte, mode os.FileMode) error {
	if old != nil {
		backup := filepath.Join(t.stage, "old-"+filepath.Base(path))
		if err := os.Rename(path, backup); err != nil {
			return fmt.Errorf("请先退出正在运行的程序：%w", err)
		}
		t.undo = append(t.undo, func() error { return os.Link(backup, path) })
		found, err := readRegular(backup, int64(len(old)))
		if err != nil || !bytes.Equal(found, old) {
			return fmt.Errorf("文件已变更，请检查 %s", path)
		}
	}
	if next == nil {
		return nil
	}
	temp := filepath.Join(t.stage, "new-"+filepath.Base(path))
	if err := os.WriteFile(temp, next, mode); err != nil {
		return err
	}
	if err := os.Link(temp, path); err != nil {
		return fmt.Errorf("无法创建 %s，需空闲路径和支持硬链接的文件系统：%w", path, err)
	}
	t.undo = append(t.undo, func() error {
		a, e := os.Lstat(temp)
		if e != nil {
			return e
		}
		b, e := os.Lstat(path)
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		// Writing through the published hard link also modifies the staging
		// inode. Compare against the original bytes before undoing the link.
		if !os.SameFile(a, b) {
			return fmt.Errorf("保留外部变动 %s", path)
		}
		current, err := readRegular(path, int64(len(next)))
		if err != nil || !bytes.Equal(current, next) {
			return fmt.Errorf("保留外部变动 %s", path)
		}
		return os.Remove(path)
	})
	return nil
}

func apply(before state, want options, report progress) error {
	return systemInstaller().apply(before, want, report)
}

func (in installer) apply(before state, want options, report progress) (err error) {
	dir := before.Dir
	removing := len(want.selected) == 0
	if removing && len(before.Binaries) == 0 {
		return errors.New("没有可卸载的组件")
	}
	for i, b := range want.selected {
		if !slices.Contains(components, b) || slices.Contains(want.selected[:i], b) {
			return errors.New("无效的组件选择")
		}
	}
	report(5, "正在校验内嵌发行包")
	files, err := in.readPayload()
	if err != nil {
		return err
	}
	addSettings(files)
	report(26, "正在核对安装清单和文件归属")
	if err = os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err = checkDirectory(dir); err != nil {
		return err
	}
	lock := filepath.Join(dir, ".norain-setup.lock")
	if err = os.Mkdir(lock, 0700); err != nil {
		return fmt.Errorf("无法独占安装目录，请关闭其他安装或设置窗口：%w", err)
	}
	defer os.Remove(lock)
	current, err := in.inspect(dir)
	if err != nil {
		return err
	}
	if !bytes.Equal(current.original, before.original) || current.pathPresent != before.pathPresent || current.startup != before.startup || (current.startupErr == nil) != (before.startupErr == nil) {
		return errors.New("安装状态已改变，请刷新后重试")
	}
	auto, err := desiredStartup(before, want)
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(dir, ".norain-stage-")
	if err != nil {
		return err
	}
	tx := transaction{stage: stage}
	defer tx.finish(&err)
	licenseDir := filepath.Join(dir, "norain-licenses")
	created := false
	if !removing {
		if err = os.Mkdir(licenseDir, 0755); err != nil && !os.IsExist(err) {
			return err
		}
		created = err == nil
	}
	licenseInfo, statErr := os.Lstat(licenseDir)
	if statErr != nil && (!removing || !os.IsNotExist(statErr)) {
		return statErr
	}
	if licenseInfo != nil && (!licenseInfo.IsDir() || licenseInfo.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("请使用非链接目录 %s", licenseDir)
	}
	if created {
		tx.undo = append(tx.undo, func() error { return removeOriginalDirectory(licenseDir, licenseInfo) })
	}
	var keys []string
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		report(30+40*i/len(keys), "正在处理 "+filepath.Base(k))
		data := files[k]
		path := filepath.Join(dir, k)
		previousFiles := upgradeFiles(before.SetupVersion)
		upgrading := previousFiles != nil
		owned, needed := before.SetupVersion == version.Current || upgrading, !removing
		mode := os.FileMode(0755)
		if strings.HasPrefix(k, "licenses/") {
			path = filepath.Join(licenseDir, filepath.Base(k))
			mode = 0644
		} else if k == "norain-desktop.exe" {
			owned, needed = owned && slices.Contains(before.Binaries, "norain.exe"), slices.Contains(want.selected, "norain.exe")
		} else if slices.Contains(components, k) {
			owned, needed = slices.Contains(before.Binaries, k), slices.Contains(want.selected, k)
		}
		if !owned && !needed {
			continue
		}
		limit := int64(len(data))
		previous, known := previousFiles[k]
		if upgrading && owned && known {
			limit = max(limit, previous.size)
		}
		found, e := readRegular(path, limit)
		if e == nil {
			same := bytes.Equal(found, data)
			if !owned || upgrading && (!known || !previous.matches(found)) || !upgrading && !same {
				return fmt.Errorf("保留未登记或已修改的文件 %s", path)
			}
			if needed && same {
				continue
			}
			var replacement []byte
			if needed {
				replacement = data
			}
			if err = tx.swap(path, found, replacement, mode); err != nil {
				return err
			}
		} else if !os.IsNotExist(e) {
			return e
		} else if needed {
			if err = tx.swap(path, nil, data, mode); err != nil {
				return err
			}
		}
	}
	report(74, "正在核对当前用户登录项")
	if auto != before.startup {
		check, e := in.readStartup(dir)
		if e != nil || check != before.startup {
			return errors.New("登录项已更改，请重新打开安装器")
		}
		if err = in.updateStartup(dir, auto); err != nil {
			return err
		}
		tx.undo = append(tx.undo, func() error {
			now, e := in.readStartup(dir)
			if e != nil {
				return e
			}
			if now != auto {
				return errors.New("登录项已被其他程序更改")
			}
			return in.updateStartup(dir, before.startup)
		})
	}
	report(84, "正在核对用户 PATH")
	keepPath := !removing && want.path
	owned := before.PathAdded
	if (keepPath && !before.pathPresent) || (!keepPath && owned) {
		changed, undo, e := in.changePath(dir, keepPath)
		if e != nil {
			return e
		}
		owned = keepPath && changed
		if changed {
			tx.undo = append(tx.undo, undo)
		}
	}
	report(95, "正在更新安装清单")
	var next []byte
	if !removing {
		r := record{
			Manifest:       platform.Manifest{Dir: dir, Binaries: want.selected, PathAdded: owned, PathBackend: pathBackend, UpdatedAt: time.Now().UTC()},
			SetupVersion:   version.Current,
			KeepLicenseDir: !created && (before.SetupVersion == "" || before.KeepLicenseDir),
		}
		if next, err = json.MarshalIndent(r, "", "  "); err != nil {
			return err
		}
	}
	if err = tx.swap(filepath.Join(dir, manifestName), before.original, next, 0644); err != nil {
		return err
	}
	if removing && before.SetupVersion != "" && !before.KeepLicenseDir && licenseInfo != nil {
		// The manifest is committed. Leave nonempty or replaced directories alone.
		_ = removeOriginalDirectory(licenseDir, licenseInfo)
	}
	return nil
}
