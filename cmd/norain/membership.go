package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"norain.local/norain/internal/identity"
)

func installedProfile(dir string) (profile, error) {
	path := filepath.Join(dir, "norain.profile")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return ".norain", nil
	}
	b, err := os.ReadFile(path)
	v := strings.TrimSpace(strings.TrimPrefix(string(b), "\uFEFF"))
	if err != nil || !utf8.ValidString(v) || !filepath.IsAbs(v) || strings.ContainsAny(v, "\r\n\x00") {
		return "", errors.New("安装目录中的 norain.profile 无效或无法读取，请检查原配置路径或明确指定 -dir")
	}
	return profile(filepath.Clean(v)), nil
}

// A desktop can save display preferences before it creates its first identity.
// A roster or role-specific state, however, must never get a replacement key.
func (d profile) canInitialize() error {
	for _, name := range []string{"device.key", "network.nri", membershipFile, "provider.key", "transfers.json", "proxy-settings.json", "status.json"} {
		if _, err := os.Lstat(d.path(name)); !os.IsNotExist(err) {
			return errors.New("检测到原设备数据或文件无法检查，拒绝生成替代身份，请核对目录并恢复原 device.key")
		}
	}
	return nil
}

// This local checkpoint is separate from signed invitations. Old programs
// can advance the roster without understanding the checkpoint. Never copy a
// checkpoint out of a backup over a newer one.
const membershipFile = "membership.guard"

type membershipMark struct {
	Device, Owner string
	Version       uint64
	Signature     []byte
}

func (d profile) mark() (membershipMark, error) {
	m, err := identity.Read[membershipMark](d.path(membershipFile))
	if os.IsNotExist(err) {
		if _, e := os.Lstat(d.path(membershipFile)); os.IsNotExist(e) {
			return membershipMark{}, nil
		}
	}
	if err != nil || len(m.Device) != 64 || len(m.Owner) != 64 || m.Version == 0 || len(m.Signature) != 64 {
		return membershipMark{}, errors.New("成员版本记录 membership.guard 损坏或无法读取")
	}
	return m, nil
}

func (d profile) checkMembership(r identity.Roster) error {
	m, err := d.mark()
	if err != nil || m.Version == 0 {
		return err
	}
	if m.Owner != r.Owner() || r.Version < m.Version || r.Version == m.Version && !bytes.Equal(m.Signature, r.Signature) {
		return errors.New("网络身份变化、成员表倒退或同版本签名冲突，请核对最新签名成员表")
	}
	k, err := d.keys()
	if err != nil || k.Device.ID() != m.Device {
		return errors.New("原设备密钥缺失或身份已更换，请恢复原 device.key")
	}
	return nil
}

// Called under the same write.lock as network.nri. Persist the roster first:
// after an interrupted checkpoint update a valid newer roster remains usable.
func (d profile) rememberMembership(r identity.Roster) error {
	k, err := d.keys()
	if err != nil {
		return err
	}
	mark := membershipMark{k.Device.ID(), r.Owner(), r.Version, r.Signature}
	if err := identity.Write(d.path(membershipFile), mark); err != nil {
		return errors.New("成员表已保存，但未能写入 membership.guard，请检查磁盘空间和目录权限并重新启动节点")
	}
	return nil
}

func (d profile) pinMembership(r identity.Roster) error {
	m, err := d.mark()
	if err != nil {
		return err
	}
	if m.Version == r.Version {
		return nil
	} // d.read already checked this signature.
	return d.locked(func() error {
		latest, err := d.read()
		if err != nil {
			return err
		}
		if !bytes.Equal(latest.Signature, r.Signature) {
			return errors.New("启动时成员表已变化，请重试")
		}
		return d.rememberMembership(latest)
	})
}
