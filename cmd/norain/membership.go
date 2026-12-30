package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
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
	for _, name := range []string{"device.key", "network.nri", membershipFile, "provider.key", "app-proxy.key", "acme.key", "transfers.json", "proxy-settings.json", "status.json"} {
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
	// Owner is the trust anchor. For a shared network this remains the
	// original fingerprint even after the creator leaves the roster.
	Device, Owner string
	Version       uint64
	Signature     []byte
	Managed       bool   `json:",omitempty"`
	Invites       []byte `json:",omitempty"`
	// A prepared write pins both sides of the atomic network.nri rename.
	// The roster on disk selects the committed side after an interruption.
	Next *membershipMark `json:",omitempty"`
}

func (m membershipMark) valid() bool {
	return len(m.Device) == 64 && len(m.Owner) == 64 && m.Version != 0 && len(m.Signature) == 64
}

func (m membershipMark) matches(r identity.Roster) bool {
	return m.Version == r.Version && m.Owner == r.Owner() && bytes.Equal(m.Signature, r.Signature)
}

func (d profile) mark() (membershipMark, error) {
	m, err := identity.Read[membershipMark](d.path(membershipFile))
	if os.IsNotExist(err) {
		if _, e := os.Lstat(d.path(membershipFile)); os.IsNotExist(e) {
			return membershipMark{}, nil
		}
	}
	valid := m.valid()
	if n := m.Next; n != nil {
		initial := m.Version == 0 && m.Owner == "" && len(m.Signature) == 0 && !m.Managed
		valid = (valid || initial) && n.valid() && n.Next == nil && n.Device == m.Device && n.Version > m.Version
	}
	if err != nil || !valid {
		return membershipMark{}, errors.New("成员版本记录 membership.guard 损坏或无法读取")
	}
	return m, nil
}

func (d profile) markFor(r identity.Roster) (membershipMark, error) {
	m, err := d.mark()
	if err != nil || m.Next == nil {
		return m, err
	}
	if m.matches(r) {
		return m, nil
	}
	if !m.Next.matches(r) || m.Next.Managed != (r.Authority != nil) {
		return membershipMark{}, errors.New("签名成员表与中断写入的两个版本均不符，请核对原配置")
	}
	if m.Version > 0 {
		if err := r.VerifyAdvance(m.Owner, m.Version, m.Signature, m.Managed, m.Invites); err != nil {
			return membershipMark{}, err
		}
	}
	return *m.Next, nil
}

func (d profile) checkMembership(r identity.Roster) error {
	m, err := d.markFor(r)
	if err != nil {
		return err
	}
	if m.Version == 0 {
		return r.Verify(r.Owner())
	}
	// Once this profile has seen an authority chain, even the original owner
	// cannot bypass it by supplying a higher-version legacy roster.
	if err := r.VerifyAdvance(m.Owner, m.Version, m.Signature, m.Managed, m.Invites); err != nil {
		return err
	}
	k, err := d.keys()
	if err != nil || k.Device.ID() != m.Device {
		return errors.New("原设备密钥缺失或身份已更换，请恢复原 device.key")
	}
	return nil
}

func checkpoint(device string, r identity.Roster) membershipMark {
	return membershipMark{Device: device, Owner: r.Owner(), Version: r.Version, Signature: r.Signature, Managed: r.Authority != nil, Invites: r.InvitationWitness()}
}

// Publish the intent before the roster. A blocked guard cannot leave a
// revoked device with a newer roster and no proof of its own departure.
func (d profile) commitMembership(old, r identity.Roster) error {
	k, err := d.keys()
	if err != nil {
		return err
	}
	id := k.Device.ID()
	before := membershipMark{Device: id}
	if old.Version != 0 {
		before = checkpoint(id, old)
	}
	after := checkpoint(id, r)
	before.Next = &after
	if err := d.writeMark(before); err != nil {
		return fmt.Errorf("未能准备成员版本记录，未更改成员表: %w", err)
	}
	if err := identity.Write(d.path("network.nri"), r); err != nil {
		// A prepared pair is also valid if restoring the old marker fails.
		before.Next = nil
		if before.Version == 0 {
			return errors.Join(err, os.Remove(d.path(membershipFile)))
		}
		return errors.Join(err, d.writeMark(before))
	}
	if err := syncPoint(string(d)); err != nil {
		return fmt.Errorf("成员表已替换，目录同步失败: %w", err)
	}
	if err := d.writeMark(after); err != nil {
		return fmt.Errorf("成员表已提交，已保留可恢复的双版本记录，请重新启动完成写入: %w", err)
	}
	return nil
}

func (d profile) writeMark(m membershipMark) error {
	if err := identity.Write(d.path(membershipFile), m); err != nil {
		return err
	}
	return syncPoint(string(d))
}

func (d profile) rememberMembership(r identity.Roster) error {
	k, err := d.keys()
	if err != nil {
		return err
	}
	return d.writeMark(checkpoint(k.Device.ID(), r))
}

func (d profile) pinMembership(r identity.Roster) error {
	m, err := d.mark()
	if err != nil {
		return err
	}
	if m.Version == r.Version && m.Next == nil {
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

// The membership API and a peer can deliver the same signed update during
// the short interval between committing network.nri and reloading the node.
// Accept duplicates only here, never when importing a stale invitation.
func (d profile) syncRoster(next identity.Roster) error {
	for attempt := 0; ; attempt++ {
		acquired := false
		err := d.locked(func() error {
			acquired = true
			current, err := d.read()
			if err != nil {
				return err
			}
			if current.Version < next.Version && next.VerifySuccessor(current) == nil {
				return d.save(next)
			}
			if err := next.Verify(next.Owner()); err != nil {
				return err
			}
			if current.Version == next.Version && bytes.Equal(current.Signature, next.Signature) {
				return nil
			}
			if current.Version > next.Version && current.VerifySuccessor(next) == nil {
				// A later update is already durable. Reload without relaying
				// the intermediate (possibly superseded) authorization.
				return network.ErrUpdated
			}
			if current.Shared() && next.Shared() {
				merged, err := current.MergeInvitations(next)
				if err != nil {
					return err
				}
				if err = d.save(merged); err != nil {
					return err
				}
				// Reload the durable union. Relaying next would omit a local write.
				return network.ErrUpdated
			}
			return errors.New("本地与对方的签名成员表分支冲突，请核对管理记录")
		})
		if acquired || attempt >= 5 {
			return err
		}
		time.Sleep((10 << attempt) * time.Millisecond)
	}
}
