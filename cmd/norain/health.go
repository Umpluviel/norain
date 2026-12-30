package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/controlowner"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
)

// Verify ownership after connecting, but before exposing the local bearer token.
// 3.0.0/1 do not include PID in control.key. Installers must pin the process
// they identified or just launched when probing those versions.
func (d profile) runningState(ctx context.Context, ep endpoint, want int) (*app.Snapshot, int, error) {
	return d.verifiedAction(ctx, ep, want, "state")
}

func (d profile) stopVerified(pid int) error {
	if pid <= 0 {
		return errors.New("需要已核实的节点进程号")
	}
	ep, err := d.readEndpoint()
	if err != nil {
		return err
	}
	return d.stopEndpoint(ep, pid)
}

func (d profile) stopEndpoint(ep endpoint, pid int) error {
	if pid <= 0 {
		return errors.New("需要已核实的节点进程号")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, _, err := d.verifiedAction(ctx, ep, pid, "shutdown"); err != nil {
		return err
	}
	return d.waitShutdown(ctx, ep)
}

func (d profile) verifiedAction(ctx context.Context, ep endpoint, want int, action string) (*app.Snapshot, int, error) {
	return d.verifiedRequest(ctx, ep, want, app.Request{Action: action})
}

func (d profile) verifiedRequest(ctx context.Context, ep endpoint, want int, q app.Request) (*app.Snapshot, int, error) {
	reply, pid, err := d.verifiedReply(ctx, ep, want, q)
	if err != nil {
		return nil, 0, err
	}
	return reply.State, pid, nil
}

// Check the process and profile again on the connected socket before sending
// the bearer token. Commands returning local credentials use this path too.
func (d profile) verifiedReply(ctx context.Context, ep endpoint, want int, q app.Request) (*app.Reply, int, error) {
	if want == 0 {
		want = ep.PID
	}
	if want <= 0 || ep.PID != 0 && want != ep.PID {
		return nil, 0, errors.New("旧核心需要指定已核实的 -pid，或控制进程与预期不符")
	}
	fail := errors.New("无法核实控制端口的进程归属")
	if pid, err := controlowner.PID(ep.Addr); err != nil || pid != want {
		return nil, 0, fail
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		c, err := dialer.DialContext(ctx, "tcp4", ep.Addr)
		if err != nil {
			return nil, err
		}
		pid, err := controlowner.PID(ep.Addr)
		current, readErr := d.readEndpoint()
		if err != nil || pid != want || readErr != nil || current != ep {
			c.Close()
			return nil, fail
		}
		return c, nil
	}}
	body, err := json.Marshal(q)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+ep.Addr+"/api", strings.NewReader(string(body)))
	if err != nil {
		return nil, 0, fail
	}
	req.Header.Set("Authorization", "Bearer "+ep.Token)
	res, err := tr.RoundTrip(req)
	if err != nil {
		return nil, 0, errors.New("本机控制通道尚未就绪")
	}
	defer res.Body.Close()
	var reply app.Reply
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(&reply) != nil {
		return nil, 0, errors.New("控制接口未返回有效的节点状态")
	}
	if reply.Error != "" {
		return nil, 0, errors.New(reply.Error)
	}
	return &reply, want, nil
}

func (d profile) health(report *upgradeReport, pid int, timeout time.Duration, migration policyMigration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var last error
	var first upgradeReport
	var observed time.Time
	restore, err := migration.read()
	if err != nil {
		return err
	}
	var pinned endpoint
	for {
		current := *report
		last = d.healthOnce(ctx, &current, pid)
		if current.State == "revoked" {
			// A desktop may be waiting for a new invitation. It has no
			// active network to hand over, even when its local API answers.
			return errors.New("本机已退出或被移除，请先停止该节点，再进行离线升级")
		}
		if last == nil && restore != nil {
			if pinned == (endpoint{}) {
				pinned = current.endpoint
			}
			if pinned != current.endpoint {
				return errors.New("恢复代理期间控制端点变化，已停止交接")
			}
			ready, err := d.restorePolicy(ctx, current, *restore)
			if err != nil {
				return err
			}
			if !ready {
				last = errors.New("未能确认原代理策略已恢复，已保留恢复点")
			}
		}
		if last == nil {
			// A stale status cache or a core that dies immediately after
			// opening the API must not commit an installation.
			if current.IP != "" && pid > 0 && observed.IsZero() {
				first = current
				observed = time.Now()
				select {
				case <-ctx.Done():
					return errors.New("健康检查超时，核心尚未连续刷新状态")
				case <-time.After(time.Second):
				}
				continue
			}
			if !observed.IsZero() {
				if first.endpoint != current.endpoint || first.DeviceID != current.DeviceID || first.OwnerID != current.OwnerID || first.IP != current.IP || first.RosterVersion > current.RosterVersion {
					return errors.New("连续核对期间进程、身份、网络或签名版本变化")
				}
				if !current.refreshed.After(first.refreshed) {
					select {
					case <-ctx.Done():
						return errors.New("核心状态停止刷新")
					case <-time.After(200 * time.Millisecond):
						continue
					}
				}
			}
			if migration.save != "" {
				if err := d.savePolicy(&current, migration.save); err != nil {
					return err
				}
			}
			*report = current
			return nil
		}
		select {
		case <-ctx.Done():
			return last
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (d profile) healthOnce(ctx context.Context, report *upgradeReport, pid int) error {
	ep, err := d.readEndpoint()
	if err != nil {
		return errors.New("等待节点建立本机控制通道超时")
	}
	if err = d.inspect(report, true); err != nil {
		return err
	}
	if ep.CoreVersion != "" {
		busy, err := instancelock.Busy(string(d))
		if err != nil || !busy {
			return errors.New("新核心未持有配置目录独占锁")
		}
	}
	state, actual, err := d.runningState(ctx, ep, pid)
	if err != nil {
		return err
	}
	report.PID, report.CoreVersion, report.DesktopAPI = actual, ep.CoreVersion, ep.DesktopAPI
	report.endpoint = ep
	report.liveState = state
	report.Verification = "ready"
	if report.IP == "" && state == nil {
		return nil
	}
	if state == nil || report.IP != state.IP || report.RosterVersion != state.Version {
		return errors.New("节点未就绪，或虚拟地址、成员版本与磁盘配置不一致")
	}
	r, err := d.read()
	if err != nil || r.Owner() != report.OwnerID || r.Version != state.Version || len(r.Members) == 0 || state.Shared != r.Shared() || state.Owner != r.Members[0].Name {
		return errors.New("无法核对网络身份、管理模式及成员版本")
	}
	me, ok := r.Find(report.DeviceID)
	if !ok || me.Name != state.Device {
		return errors.New("运行节点身份不符")
	}
	// Never hold an open handle on an old core's replace-on-tick file.
	// The authenticated API above supplies the live address and version.
	if ep.CoreVersion == "" {
		info, err := os.Lstat(d.path("status.json"))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return errors.New("旧节点尚未发布状态")
		}
		report.refreshed = info.ModTime()
	} else {
		snap, err := identity.Read[snapshot](d.path("status.json"))
		if err != nil || snap.Version != state.Version || snap.IP != me.IP {
			return errors.New("状态记录与当前成员版本或虚拟地址不符")
		}
		report.refreshed = snap.At
	}
	if time.Since(report.refreshed) > 5*time.Second || report.refreshed.After(time.Now().Add(time.Second)) {
		return errors.New("节点没有有效的近期状态记录")
	}
	if state.BypassError != "" || state.FirewallError != "" {
		return errors.New("本地路由或防火墙恢复失败")
	}
	report.System = state.System
	report.ProxyActive = state.Mode != ""
	report.ProviderActive = state.Port != 0
	report.Jobs = len(state.Jobs)
	for _, p := range state.Peers {
		if p.Path != "" && p.Path != "unreachable" {
			report.PeersOnline++
		}
	}
	for _, exit := range state.Exits {
		if exit.State == "ready" {
			report.ExitReady = true
		}
	}
	saved, err := identity.Read[struct{ Enabled bool }](d.path("proxy-settings.json"))
	if err != nil && !os.IsNotExist(err) {
		return errors.New("无法核实代理偏好")
	}
	if report.PeersOnline < len(r.Members)-1 || state.ProxyPreferenceError != "" || saved.Enabled && (!report.ProxyActive || !report.ExitReady) {
		report.Verification = "pending"
	}
	return nil
}
