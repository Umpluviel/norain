package app

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/proxy"
)

// proxyPreference is the policy saved by 3.0.x. Unknown properties survive
// edits, including nested objects and numeric values too large for float64.
type proxyPreference struct {
	probes           *selector
	Enabled          bool
	Mode             string
	Peer             string
	Interface        string
	Family           string
	Rules            string
	Capture          []string
	PauseSystemProxy bool
	RuleBindings     map[string]string
}

const proxySettingsFile = "proxy-settings.json"

func (p proxyPreference) request() Request {
	return Request{Action: "use", Peer: p.Peer, Interface: p.Interface, Mode: p.Mode, Rules: p.Rules, Family: p.Family, Capture: p.Capture, PauseSystemProxy: p.PauseSystemProxy}
}

// ValidateProxyPreference checks the local policy without touching the network,
// opening a tunnel, inspecting credentials, or rewriting the profile. Availability
// and permission for individual exits must still be checked when applying it.
func ValidateProxyPreference(dir string) error {
	_, _, err := readPreference(dir)
	return err
}

func readPreference(dir string) (proxyPreference, map[string]json.RawMessage, error) {
	var p proxyPreference
	var fields map[string]json.RawMessage
	if dir == "" {
		return p, nil, nil
	}
	path := filepath.Join(dir, proxySettingsFile)
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return p, nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return p, nil, errors.New("无法检查 proxy-settings.json 或文件类型不受支持")
	}
	b, err := identity.ReadFile(path)
	if err != nil {
		return p, nil, errors.New("无法读取 proxy-settings.json")
	}
	invalid := errors.New("proxy-settings.json 格式无效，已保留原文件")
	if !jsontext.Value(b).IsValid() || json.Unmarshal(b, &fields) != nil || json.Unmarshal(b, &p) != nil {
		return proxyPreference{}, nil, invalid
	}
	// Older readers matched field names case-insensitively. Never choose
	// between conflicting values or treat null as an implicit default.
	for _, key := range []string{"OnAvailable", "Enabled", "Mode", "Peer", "Interface", "Family", "Rules", "Capture", "PauseSystemProxy", "RuleBindings"} {
		for name, value := range fields {
			if !strings.EqualFold(name, key) {
				continue
			}
			if key != "Capture" && key != "RuleBindings" && string(value) == "null" {
				return proxyPreference{}, nil, invalid
			}
			if name != key {
				if _, duplicate := fields[key]; duplicate {
					return proxyPreference{}, nil, invalid
				}
				delete(fields, name)
				fields[key] = value
			}
		}
	}
	if v, ok := fields["OnAvailable"]; ok && string(v) != "true" && string(v) != "false" {
		return proxyPreference{}, nil, invalid
	}
	if fields["Enabled"] == nil {
		return proxyPreference{}, nil, invalid
	}
	if p.Enabled {
		if err := p.validate(); err != nil {
			return proxyPreference{}, nil, fmt.Errorf("proxy-settings.json 无法恢复，已保留原文件 (%w)", err)
		}
	}
	return p, fields, nil
}

func (p proxyPreference) validate() error {
	for name, id := range p.RuleBindings {
		if data, err := hex.DecodeString(id); err != nil || len(data) != 32 || strings.TrimSpace(name) == "" {
			return errors.New("分流规则绑定的成员身份无效")
		}
	}
	if strings.TrimSpace(p.Interface) == "" {
		return errors.New("缺少物理网卡名称")
	}
	q := p.request()
	if _, err := proxyCapture(q); err != nil {
		return err
	}
	_, _, err := proxyPolicy(q, fastest, func(name string) bool { return name != "" })
	return err
}

// Each edit re-reads the file under Runtime.change. Overlay only the changed
// properties so updating rules or disabling a policy never resets other fields.
func (a *Runtime) writePreference(fields map[string]json.RawMessage) error {
	if err := identity.Write(filepath.Join(a.dir, proxySettingsFile), fields); err != nil {
		return fmt.Errorf("无法保存代理设置 (%w)", err)
	}
	return nil
}

func (a *Runtime) savePreference(q Request) error {
	return a.persistPreference(q, false)
}

// An upgrade handoff carries a running TUN policy. Its exact legacy
// representation is also used to recognize an interrupted migration.
func (a *Runtime) persistPreference(q Request, legacyHandoff bool) error {
	if a.dir == "" {
		return nil
	}
	p := proxyPreference{Enabled: true, Mode: q.Mode, Peer: q.Peer, Interface: q.Interface, Family: q.Family, Rules: q.Rules, Capture: q.Capture, PauseSystemProxy: q.PauseSystemProxy, RuleBindings: a.ruleBindings}
	if err := p.validate(); err != nil {
		return err
	}
	_, fields, err := readPreference(a.dir)
	if err != nil {
		return err
	}
	// New installations opt in explicitly. Do not silently migrate an
	// existing TUN-only policy to conditional startup.
	if fields == nil && !legacyHandoff {
		fields = map[string]json.RawMessage{"OnAvailable": json.RawMessage("false")}
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	if string(fields["OnAvailable"]) == "false" {
		fields["Enabled"] = json.RawMessage("false")
	}
	return a.writePreference(fields)
}

func (a *Runtime) saveRules(rules string) error {
	if a.dir == "" {
		return nil
	}
	p, fields, err := readPreference(a.dir)
	if err != nil {
		return err
	}
	if p.Mode != "enhanced" {
		return errors.New("本地代理设置已变更，请重新启用增强自动分流")
	}
	fields["Rules"], err = json.Marshal(rules)
	if err != nil {
		return err
	}
	return a.writePreference(fields)
}

// DisableSavedProxy requires the caller to hold the offline profile lock.
func DisableSavedProxy(dir string) error { return (&Runtime{dir: dir}).clearPreference() }

func (a *Runtime) clearPreference() error {
	p, fields, err := readPreference(a.dir)
	if err != nil || !p.Enabled {
		return err
	}
	fields["Enabled"] = json.RawMessage("false")
	if _, ok := fields["OnAvailable"]; ok {
		fields["OnAvailable"] = json.RawMessage("false")
	}
	return a.writePreference(fields)
}

// A manual stop or use always supersedes startup recovery, even if the
// user's new preference cannot be persisted. Recovery itself never writes.
func (a *Runtime) cancelStartup() {
	a.preferenceOverridden = true
	a.proxyPending = false
	a.requestTunnel = false
	a.startupStatus = ""
}

// Probe outside the change lock so Stop stays available during slow discovery.
// Only a previously selected fixed exit may satisfy a fixed policy.
func (a *Runtime) startupProbe(ctx context.Context, p *proxyPreference) (proxy.Exit, bool) {
	if p.Peer != "" && p.Peer != "auto" && p.Peer != fastest {
		x, ok := a.lookup(p.Peer)
		if !ok {
			return proxy.Exit{}, false
		}
		return x, a.probe(ctx, x).Reachable > 0
	}
	s := newSelector()
	p.probes = s
	s.refresh(ctx, a)
	list := s.rank(a.available())
	if len(list) == 0 {
		return proxy.Exit{}, false
	}
	return list[0].x, true
}

func (a *Runtime) restorePreference() {
	a.change.Lock()
	defer a.change.Unlock()
	if a.preferenceOverridden || a.engine != nil || a.ctx.Err() != nil {
		return
	}
	p, fields, err := readPreference(a.dir)
	if err != nil {
		a.preferenceError = err.Error()
		return
	}
	if !p.Enabled {
		return
	}
	if string(fields["OnAvailable"]) != "true" {
		// Keep the legacy TUN-only fail-closed policy until an explicit choice.
		if a.node.Tunnel.Net == nil && fields["OnAvailable"] == nil {
			if err := a.use(p.request(), &p); err != nil {
				a.preferenceError = err.Error()
			}
		}
		return
	}
	a.proxyPending = true
	defer func() { a.proxyPending = false }()
	a.startupStatus = "正在等待已授权出口通过连通性检查，尚未接管网络"
	ctx, cancel := context.WithTimeout(a.ctx, 90*time.Second)
	defer cancel()
	for {
		a.change.Unlock()
		probe, stop := context.WithTimeout(ctx, 15*time.Second)
		x, ok := a.startupProbe(probe, &p)
		stop()
		if !ok {
			select {
			case <-ctx.Done():
			case <-time.After(3 * time.Second):
			}
		}
		a.change.Lock()
		if a.preferenceOverridden || a.engine != nil || a.ctx.Err() != nil {
			return
		}
		if ctx.Err() != nil {
			a.startupStatus = "未检测到可用出口，未启动代理。请检查授权或手动启用。"
			return
		}
		if !ok {
			continue
		}
		current, ready := a.lookup(x.ID)
		if !ready || current != x {
			continue
		}
		if a.node.Tunnel.Net != nil {
			a.requestTunnel = true
			a.startupStatus = "出口可用，启用系统网卡后可启动代理"
			return
		}
		a.startupStatus = ""
		if err := a.use(p.request(), &p); err != nil {
			a.preferenceError = err.Error()
		} else {
			a.preferenceError = ""
		}
		return
	}
}

// Keep preflight and live policy parsing identical. Only live application
// resolves the actual exit and verifies its current authorization.
func proxyPolicy(q Request, exit string, valid func(string) bool) (proxy.Policy, string, error) {
	text := strings.TrimSpace(q.Rules)
	var policy proxy.Policy
	var err error
	switch q.Mode {
	case "enhanced":
		policy, err = proxy.Enhanced(text, exit)
	case "auto":
		policy, err = proxy.Automatic(text, exit, valid)
	case "global", "include", "exclude", "custom":
		if q.Mode == "global" {
			text = "MATCH," + exit
		} else if q.Mode == "include" || q.Mode == "exclude" {
			if text == "" {
				return policy, "", errors.New("请填写分流规则")
			}
			if q.Mode == "include" {
				text += "\nMATCH,DIRECT"
			} else {
				text += "\nMATCH," + exit
			}
		}
		policy, err = proxy.Parse(text, valid)
	default:
		return policy, "", errors.New("无效的代理模式")
	}
	return policy, text, err
}

func proxyCapture(q Request) ([]netip.Prefix, error) {
	var capture []netip.Prefix
	for _, v := range q.Capture {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, errors.New("无效的代理网段")
		}
		capture = append(capture, p)
	}
	if q.Family != "" && q.Family != "auto" && q.Family != "both" && q.Family != "4" && q.Family != "6" {
		return nil, errors.New("地址族可选 auto / both / 4 / 6")
	}
	if q.Family != "" && len(capture) > 0 {
		return nil, errors.New("不能同时指定 -family 和 -capture")
	}
	return capture, nil
}
