package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/networks"
)

func (d profile) parentProfile() (profile, bool) {
	parent, child := networks.Parent(string(d))
	return profile(parent), child
}

func (d profile) checkParentLock() error {
	if parent, child := d.parentProfile(); child {
		if err := instancelock.CheckWriter(string(parent)); err != nil {
			return errors.New("主网络正在升级或更新配置，请稍后启动子网络")
		}
	}
	return nil
}

func (d profile) checkChildren() error {
	children, err := d.childNetworks()
	if err != nil {
		return err
	}
	for name, child := range children {
		if err := child.inspect(&upgradeReport{OfflineCheck: true}, true); err != nil {
			return fmt.Errorf("子网络 %s 升级检查未通过，请确认已正常退出并核对数据: %w", name, err)
		}
	}
	return nil
}

// Deliberately exclude live API tokens, locks, derived status, transfer payloads
// and arbitrary files in the user's profile. Recovery never replays a roster,
// a grant, or a lease merely because the executable was rolled back.
func profileFilesToSave() []string {
	return []string{"device.key", "network.nri", membershipFile, slotsFile, "provider.key", "app-proxy.key", "acme.key", "proxy-settings.json", "transfers.json", "provider-paused", "desktop-reconnect", "desktop-tray-exit", "enhanced-rules.txt", "tun-name.txt", "manual-proxy-lease.json", "dns-lease.json", "routes-recovery.json"}
}

type recoveryManifest struct {
	Schema  int
	Program string
	Files   map[string]string
}

func (d profile) snapshotProfile(dest string, original upgradeReport) error {
	if dest == "" || !filepath.IsAbs(dest) {
		return errors.New("请用 -out 指定新的绝对目录")
	}
	dest = filepath.Clean(dest)
	children, err := d.childNetworks()
	if err != nil {
		return err
	}
	if _, isChild := d.parentProfile(); isChild && len(children) > 0 {
		return errors.New("不能备份嵌套的网络目录")
	}
	// Compare actual directory names as well as the selected profile. A
	// sibling of a selected child, even via a junction, must never appear
	// as a new network carrying the same private identity.
	src, err := filepath.Abs(string(d))
	if err != nil {
		return err
	}
	src, err = networks.ResolveDirectory(src)
	if err != nil {
		return err
	}
	if base, child := networks.Parent(src); child {
		src = base
	}
	outParent, err := networks.ResolveDirectory(filepath.Dir(dest))
	if err != nil {
		return errors.New("无法核实恢复目录的上级路径")
	}
	dest = filepath.Join(outParent, filepath.Base(dest))
	for _, catalog := range []string{networks.Directory, networks.ArchiveDirectory} {
		if rel, err := filepath.Rel(filepath.Join(src, catalog), dest); err == nil && filepath.IsLocal(rel) {
			return errors.New("不能把快照保存为子网络或存入网络归档目录")
		}
	}
	source, err := os.OpenRoot(string(d))
	if err != nil {
		return errors.New("无法打开原配置目录")
	}
	defer source.Close()
	if err = privateDirectory(dest); err != nil {
		return errors.New("无法创建独占私有恢复目录，请检查路径、剩余空间和权限")
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.RemoveAll(dest)
		}
	}()
	manifest := recoveryManifest{Schema: profileFormat, Program: version, Files: map[string]string{}}
	for _, name := range profileFilesToSave() {
		digest, err := copyState(source, name, dest)
		if err != nil {
			return fmt.Errorf("无法备份 %s，请检查权限和剩余空间", name)
		}
		if digest != "" {
			manifest.Files[name] = digest
		}
	}
	// Supported 3.0.x installations all use format 1. Validate on the copy
	// without re-encoding JSON: this also retains future extension properties.
	cp := profile(dest)
	check := upgradeReport{}
	if err = cp.inspect(&check, true); err != nil {
		return err
	}
	if check.DeviceID != original.DeviceID || check.OwnerID != original.OwnerID || check.RosterVersion != original.RosterVersion || check.IP != original.IP || check.State != original.State || check.Dissolved != original.Dissolved {
		return errors.New("创建恢复点期间身份或名单发生变化")
	}
	backup, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer backup.Close()
	for _, root := range []*os.Root{source, backup} {
		hashes := map[string]string{}
		for _, name := range profileFilesToSave() {
			value, err := copyState(root, name, "")
			if err != nil {
				return fmt.Errorf("恢复点核对失败 %s", name)
			}
			if value != "" {
				hashes[name] = value
			}
		}
		if !maps.Equal(hashes, manifest.Files) {
			return errors.New("原配置在复制期间变化或副本损坏，请重试")
		}
	}
	if len(children) > 0 {
		if err = privateDirectory(cp.path(networks.Directory)); err != nil {
			return err
		}
		for name, child := range children {
			state := upgradeReport{OfflineCheck: true}
			if err = child.inspect(&state, true); err != nil {
				return err
			}
			if err = child.snapshotProfile(filepath.Join(dest, networks.Directory, name), state); err != nil {
				return err
			}
		}
		if err = syncPoint(cp.path(networks.Directory)); err != nil {
			return err
		}
	}
	if updated, err := d.childNetworks(); err != nil || !maps.Equal(children, updated) {
		return errors.New("备份期间网络目录发生变化")
	}
	if err = identity.Write(cp.path("manifest.json"), manifest); err != nil {
		return errors.New("无法保存恢复点清单")
	}
	if err = syncPoint(dest); err != nil {
		return err
	}
	complete = true
	return nil
}

func copyState(root *os.Root, name, dest string) (string, error) {
	info, err := root.Lstat(name)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("无效配置文件")
	}
	src, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer src.Close()
	if f, err := src.Stat(); err != nil || !os.SameFile(f, info) {
		return "", errors.New("配置文件已变更")
	}
	hash := sha256.New()
	var writer io.Writer = hash
	var target *os.File
	if dest != "" {
		target, err = os.OpenFile(filepath.Join(dest, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return "", err
		}
		writer = io.MultiWriter(target, hash)
	}
	n, err := io.Copy(writer, src)
	if target != nil {
		err = errors.Join(err, target.Sync(), target.Close())
	}
	if err != nil || n != info.Size() {
		return "", errors.New("文件写入或长度核对失败")
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}
