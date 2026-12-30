package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/networks"
)

func (d profile) repairFiles(args []string) (result error) {
	f := flag.NewFlagSet("repair", flag.ContinueOnError)
	apply := f.Bool("apply", false, "从同版 ZIP 恢复缺失或已修改的程序文件")
	root := f.String("root", "", "原程序目录")
	pkg := f.String("package", "", "同版同平台便携 ZIP")
	digest := f.String("sha256", "", "从发布页校验清单获取的 ZIP SHA-256")
	ui := f.Bool("ui", false, "显示结果")
	if e := f.Parse(args); e != nil {
		return e
	}
	if *ui {
		defer func() { notifyResult("修复程序文件", result) }()
	}
	if f.NArg() != 0 || *pkg == "" && (*apply || *digest != "") {
		return errors.New("用法 repair [-package 同版ZIP [-sha256 摘要] [-apply]]")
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
		return errors.New("请指定程序目录绝对路径")
	}
	if e = networks.CheckRoot(dir); e != nil {
		return e
	}
	if e = networks.CheckRoot(filepath.Join(dir, "docs")); e != nil {
		return e
	}
	installed, e := installedProfile(dir)
	if e != nil {
		return e
	}
	if installed != ".norain" {
		d = installed
	} else if d == ".norain" {
		d = profile(filepath.Join(dir, ".norain"))
	}
	core := "norain3"
	if runtime.GOOS == "windows" {
		core += ".exe"
	}
	names := productFiles(core)
	manifest := filepath.Join(dir, inventory)
	var raw []byte
	if i, e := os.Lstat(manifest); e == nil {
		if !i.Mode().IsRegular() || i.Size() > 32768 {
			return errors.New("安装清单类型或长度异常")
		}
		raw, e = os.ReadFile(manifest)
		if e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	var files = map[string]*zip.File{}
	restoreManifest := false
	if *pkg != "" {
		src, e := os.Open(*pkg)
		if e != nil {
			return e
		}
		defer src.Close()
		info, e := src.Stat()
		if e != nil || !info.Mode().IsRegular() || info.Size() > packageLimit {
			return errors.New("无效的 ZIP 安装包")
		}
		if *digest != "" {
			h := sha256.New()
			if _, e = io.Copy(h, src); e != nil || !strings.EqualFold(fmt.Sprintf("%x", h.Sum(nil)), *digest) {
				return errors.New("ZIP 摘要不匹配")
			}
		}
		z, e := zip.NewReader(src, info.Size())
		if e != nil {
			return e
		}
		for _, entry := range z.File {
			if files[entry.Name] != nil || !entry.Mode().IsRegular() || entry.UncompressedSize64 > packageLimit {
				return errors.New("ZIP 含异常或重复文件")
			}
			files[entry.Name] = entry
		}
		if files[inventory] == nil || len(files) != len(names)+1 {
			return errors.New("请选择同版同平台的官方便携 ZIP")
		}
		r, e := files[inventory].Open()
		if e != nil {
			return e
		}
		data, e := io.ReadAll(io.LimitReader(r, 32769))
		r.Close()
		if e != nil || len(data) > 32768 {
			return errors.New("无法核对 ZIP 清单")
		}
		restoreManifest = !bytes.Equal(data, raw)
		if restoreManifest && *digest == "" {
			return errors.New("本机清单缺失或与 ZIP 不符，请核对版本并指定可信的 -sha256")
		}
		raw = data
	}
	hashes, e := parseInventory(bytes.TrimPrefix(raw, []byte{239, 187, 191}), names)
	if e != nil {
		return e
	}
	if current, e := fileDigest(exe); e != nil || hashes[core] != current {
		return errors.New("修复工具、清单或平台版本不匹配，请使用同一版本的 norain3")
	}
	var changed []string
	for _, name := range names {
		if *pkg != "" && files[name] == nil {
			return fmt.Errorf("ZIP 缺少 %s", name)
		}
		h, e := fileDigest(filepath.Join(dir, name))
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if h != hashes[name] {
			changed = append(changed, name)
			fmt.Println("缺失或已修改", name)
		}
	}
	if restoreManifest {
		changed = append(changed, inventory)
		hashes[inventory] = fmt.Sprintf("%x", sha256.Sum256(raw))
		fmt.Println("需恢复安装清单")
	}
	if len(changed) == 0 {
		fmt.Println("清单文件完整")
		return nil
	}
	if !*apply {
		fmt.Println("仅检查，未修改文件")
		return nil
	}
	if e = networks.CheckRoot(string(d)); e != nil {
		return e
	}
	if _, e = os.Stat(string(d)); e == nil {
		children, e := d.childNetworks()
		if e != nil {
			return e
		}
		children["default"] = d
		for _, p := range children {
			lock, e := instancelock.Acquire(string(p))
			if e != nil {
				return e
			}
			defer lock.Close()
			w, e := instancelock.AcquireWriter(string(p))
			if e != nil {
				return errors.New("配置正在更新，请稍后再试")
			}
			defer w.Close()
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	// Stage and verify every replacement before touching the existing files.
	tmp, e := os.MkdirTemp(dir, ".norain-repair-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	for _, name := range changed {
		target := filepath.Join(tmp, name)
		if e = os.MkdirAll(filepath.Dir(target), 0700); e != nil {
			return e
		}
		mode := os.FileMode(0644)
		if name == core {
			mode = 0755
		}
		out, e := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if e != nil {
			return e
		}
		in, e := files[name].Open()
		if e != nil {
			out.Close()
			return e
		}
		_, e = io.Copy(out, io.LimitReader(in, packageLimit+1))
		if e = errors.Join(e, in.Close(), out.Sync(), out.Close()); e != nil {
			return e
		}
		if h, e := fileDigest(target); e != nil || h != hashes[name] {
			return fmt.Errorf("ZIP 文件校验失败 %s", name)
		}
	}
	if e = os.MkdirAll(filepath.Join(dir, "docs"), 0755); e != nil {
		return e
	}
	for _, name := range changed {
		if e = os.Rename(filepath.Join(tmp, name), filepath.Join(dir, name)); e != nil {
			return e
		}
		fmt.Println("已恢复", name)
	}
	return nil
}
