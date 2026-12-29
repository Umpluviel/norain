package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/proxy"
	"norain.local/norain/internal/resourceguard"
)

// 3.0.0/1 kept the consumer policy only in memory. The installer stores
// this private file in its protected transaction directory. Only its digest
// goes into the journal. No authorization, public subscription or endpoint
// token is copied out of the running core.
type policyMigration struct{ save, restore, digest string }

type handoffPolicy struct {
	Format                               int
	Device, Owner, IP, Roster, Adapter   string
	Mode, Peer, Interface, Rules, Family string
	Capture                              []string
	PauseSystemProxy                     bool
}

func (p policyMigration) valid(pid int) bool {
	if p.save != "" {
		return pid > 0 && filepath.IsAbs(p.save) && p.restore == "" && p.digest == ""
	}
	if p.restore == "" {
		return p.digest == ""
	}
	raw, err := hex.DecodeString(p.digest)
	return pid > 0 && filepath.IsAbs(p.restore) && err == nil && len(raw) == sha256.Size
}

func (p policyMigration) read() (*handoffPolicy, error) {
	if p.restore == "" {
		return nil, nil
	}
	invalid := errors.New("原代理恢复文件异常或摘要不符，已停止接管")
	info, err := os.Lstat(p.restore)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return nil, invalid
	}
	data, err := identity.ReadFile(p.restore)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != p.digest {
		return nil, invalid
	}
	var state handoffPolicy
	if json.Unmarshal(data, &state) != nil || state.Format != 1 {
		return nil, invalid
	}
	return &state, nil
}

func (p handoffPolicy) request() app.Request {
	return app.Request{Action: "use", Mode: p.Mode, Peer: p.Peer, Interface: p.Interface, Rules: p.Rules,
		Family: p.Family, Capture: p.Capture, PauseSystemProxy: p.PauseSystemProxy}
}

func (p handoffPolicy) write(path string) (string, error) {
	data, err := json.Marshal(p)
	if err != nil || len(data) > 2<<20 {
		return "", errors.New("原代理策略过大或无法保存")
	}
	f, err := os.OpenFile(path, os.O_EXCL|os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return "", errors.New("无法独占创建代理恢复文件")
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close(), syncPoint(filepath.Dir(path)))
	if err != nil {
		_ = os.Remove(path)
		return "", errors.New("代理恢复文件写入失败")
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func readPolicy(report upgradeReport, roster identity.Roster) (handoffPolicy, error) {
	var p handoffPolicy
	state := report.liveState
	ip, err := netip.ParseAddr(report.IP)
	if err != nil || state == nil || !state.System || state.TunName == "" {
		return p, errors.New("请核对旧节点当前使用的 TUN 和虚拟地址")
	}
	routes := resourceguard.LegacyCapture
	if report.CoreVersion != "" {
		routes = resourceguard.ConfirmedCapture
	}
	prefixes, err := routes(state.TunName, ip)
	if err != nil {
		return p, errors.New("无法确认旧策略的精确接管范围，请检查 TUN、路由和权限")
	}
	q, err := app.LegacyProxyRequest(*state, roster, prefixes)
	if err != nil {
		return p, errors.New("无法无损迁移活动代理策略，请核对原出口、规则及接管范围")
	}
	return newPolicy(report, roster, q), nil
}

func newPolicy(report upgradeReport, roster identity.Roster, q app.Request) handoffPolicy {
	capture := slices.Clone(q.Capture)
	slices.Sort(capture)
	return handoffPolicy{Format: 1, Device: report.DeviceID, Owner: report.OwnerID, IP: report.IP,
		Roster: fmt.Sprintf("%x", sha256.Sum256(roster.Signature)), Adapter: report.liveState.TunName,
		Mode: q.Mode, Peer: q.Peer, Interface: q.Interface, Rules: q.Rules, Family: q.Family, Capture: capture, PauseSystemProxy: q.PauseSystemProxy}
}

func (d profile) savePolicy(report *upgradeReport, path string) error {
	if report.CoreVersion != "" {
		return nil
	} // current cores already persist their policy
	if _, err := os.Lstat(d.path("proxy-settings.json")); !report.ProxyActive && !os.IsNotExist(err) {
		if saved, e := identity.Read[struct{ Enabled bool }](d.path("proxy-settings.json")); e != nil || saved.Enabled && report.System {
			return errors.New("旧核心当前未启用代理，已有设置可能会重新开启代理，请先核对")
		}
	}
	if !report.ProxyActive {
		return nil
	}
	r, err := d.read()
	if err != nil || r.Version != report.RosterVersion {
		return errors.New("保存代理期间成员表已变化")
	}
	p, err := readPolicy(*report, r)
	if err != nil {
		return err
	}
	// A previous candidate may have persisted this exact policy before
	// rollback. Never discard or replace a user's subsequent edits.
	if err := app.CheckHandoffPreference(string(d), p.request(), r); err != nil {
		return err
	}
	report.PolicySHA256, err = p.write(path)
	return err
}

// Called by the installer under its two profile locks, after a candidate
// exited. Legacy binaries cannot interpret the new OS resource journals.
func (d profile) cleanupPolicy(m policyMigration) error {
	p, err := m.read()
	if err != nil || p == nil {
		return errors.New("无法校验原代理策略")
	}
	dir := string(d)
	lock, err := os.Lstat(d.path("write.lock"))
	busy, lockErr := instancelock.Busy(dir)
	if err != nil || !lock.Mode().IsRegular() || lockErr != nil || !busy {
		return errors.New("恢复系统资源前必须持有安装事务锁")
	}
	var report upgradeReport
	if err := d.inspect(&report, false); err != nil {
		return err
	}
	r, err := d.read()
	if err != nil || p.Device != report.DeviceID || p.Owner != report.OwnerID || p.IP != report.IP ||
		p.Roster != fmt.Sprintf("%x", sha256.Sum256(r.Signature)) || app.ValidateHandoff(p.request(), r) != nil {
		return errors.New("恢复系统资源前无法确认原设备或授权")
	}
	if err := app.CheckHandoffPreference(dir, p.request(), r); err != nil {
		return err
	}
	lease, err := resourceguard.AcquireSystem(p.Adapter)
	if err != nil {
		return err
	}
	return errors.Join(proxy.RecoverDNS(dir, p.Adapter), proxy.RecoverRoutes(dir, p.Adapter), proxy.RecoverManualProxy(dir), lease.Close())
}

// A rollback may encounter an original process which never stopped, or
// a restored process after a second interruption. Compare before applying
// and require the authenticated API and OS routes to agree afterwards.
func (d profile) restorePolicy(ctx context.Context, report upgradeReport, p handoffPolicy) (bool, error) {
	r, err := d.read()
	if err != nil || report.liveState == nil || !report.System || report.RosterVersion != r.Version ||
		p.Device != report.DeviceID || p.IP != report.IP || p.Owner != report.OwnerID || p.Adapter != report.liveState.TunName ||
		p.Roster != fmt.Sprintf("%x", sha256.Sum256(r.Signature)) {
		return false, errors.New("设备、成员资格或虚拟网卡已变化，已暂停恢复旧代理权限")
	}
	q := p.request()
	if err = app.ValidateHandoff(q, r); err != nil {
		return false, errors.New("旧代理策略已失效，拒绝自动接管")
	}
	if report.ProxyActive {
		active, err := readPolicy(report, r)
		if err != nil {
			return false, err
		}
		if !reflect.DeepEqual(p, active) {
			return false, errors.New("当前代理策略与原策略不同，保留现有设置并停止交接")
		}
		return true, nil
	}
	if report.CoreVersion != "" {
		q.Action = "restore-upgrade"
	}
	// On a legacy rollback the selected exit may not yet be discovered.
	// Both success and transient failure must be followed by another state
	// check. Do not let an unverified response commit the upgrade.
	_, _, _ = d.verifiedRequest(ctx, report.endpoint, report.PID, q)
	return false, nil
}
