// Package app ties services to one authenticated mesh. Only the local operator
// can change settings. Remote members see their own grant or a file offer.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"norain.local/norain/internal/network/physical"
	"norain.local/norain/internal/proxy"
	"norain.local/norain/internal/resourceguard"
	"norain.local/norain/internal/transfer"
)

type Request struct {
	TLS                                                           *proxy.TLSOptions `json:",omitempty"`
	Startup                                                       bool
	PauseSystemProxy                                              bool
	Action, Name, Peer, ID, Folder, Interface, Rules, Mode, Label string
	Family                                                        string
	Paths, Allow, Capture                                         []string
	Port                                                          uint16
	Public                                                        proxy.Public
}
type ExitView struct {
	ID, Device, Name, State, Address string
	Reachable                        int
	LatencyMS, KiBps                 int64
	Checked                          time.Time
}
type Snapshot struct {
	Shared                                                                                                                  bool
	TLS                                                                                                                     proxy.TLSStatus
	StartupSupported, HasProxyPolicy, LegacyProxy, AutoProxy, ProxyPending, RequestTunnel, AutoProvider, RegisteredProvider bool
	StartupStatus                                                                                                           string
	ProxyPreferenceError                                                                                                    string
	FirewallError                                                                                                           string
	SelectedExit, SelectionReason, PhysicalInterface                                                                        string
	AutomaticExit                                                                                                           bool
	BypassError                                                                                                             string
	WholeNetwork                                                                                                            bool
	TunName                                                                                                                 string
	SystemProxyPaused                                                                                                       bool
	Device, IP, Owner, Mode, Rules, ProxyStats, ExitName, ExitInterface                                                     string
	Family                                                                                                                  string
	Version                                                                                                                 uint64
	System                                                                                                                  bool
	Peers                                                                                                                   []network.Status
	Exits                                                                                                                   []ExitView
	Port                                                                                                                    uint16
	Allow, Interfaces, Labels                                                                                               []string
	Jobs                                                                                                                    []transfer.Job
	Public                                                                                                                  proxy.Public
}
type Reply struct {
	TLS            *proxy.TLSStatus `json:",omitempty"`
	AppProxy       *AppProxyStatus  `json:",omitempty"`
	Message, Error string
	State          *Snapshot
}
type record struct {
	exit  proxy.Exit
	at    time.Time
	state string
}
type Runtime struct {
	appProxy                    appProxy
	selection                   *selector
	physicalInterface           string
	bypassError                 string
	exitID                      string
	family                      string
	dir                         string
	dnsRestore                  func() error
	membership                  Membership
	departure                   leaveAttempt
	ctx                         context.Context
	cancel                      context.CancelFunc
	node                        *network.Node
	r                           identity.Roster
	me                          identity.Member
	clients                     map[string]*http.Client
	api                         io.Closer
	files                       *transfer.Manager
	provider                    *proxy.Provider
	mu                          sync.RWMutex
	exits                       map[string]record
	busy                        map[string]bool
	change                      sync.Mutex
	preferenceOverridden        bool
	startupStatus               string
	proxyPending, requestTunnel bool
	preferenceError             string
	engine                      *proxy.Engine
	routes                      *proxy.RouteSet
	capture                     *resourceguard.Lease
	restoreProxy                func() error
	rules, mode                 string
	ruleBindings                map[string]string
}

func New(ctx context.Context, n *network.Node, r identity.Roster, dir string) (*Runtime, error) {
	return NewWithMembership(ctx, n, r, dir, nil)
}

// Only the local profile can sign a newer roster or commit a verified one.
type Membership interface {
	RemoveSelf(identity.Member) (identity.Roster, error)
	RecordLeave(identity.Roster) error
}

func NewWithMembership(ctx context.Context, n *network.Node, r identity.Roster, dir string, membership Membership) (*Runtime, error) {
	// Only a system-mode node holding the installation's exclusive lease
	// can recover system state. Do not touch a different profile's changes.
	if n.Tunnel.Net == nil {
		if err := errors.Join(proxy.RecoverDNS(dir, n.Tunnel.Name), proxy.RecoverRoutes(dir, n.Tunnel.Name), proxy.RecoverManualProxy(dir)); err != nil {
			return nil, fmt.Errorf("上次代理退出未能完整恢复，请先核对系统设置: %w", err)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	me, _ := r.ByIP(n.Tunnel.IP)
	a := &Runtime{ctx: ctx, cancel: cancel, node: n, r: r, me: me, dir: dir, clients: map[string]*http.Client{}, exits: map[string]record{}, busy: map[string]bool{}}
	ok := false
	defer func() {
		if !ok {
			a.Close()
		}
	}()
	for _, m := range r.Members {
		if m.IP != me.IP {
			a.clients[m.ID()] = n.MemberClient(m)
		}
	}
	var e error
	a.files, e = transfer.New(ctx, dir, func(id string) *http.Client { return a.clients[id] })
	if e != nil {
		return nil, e
	}
	a.membership = membership
	if e = a.files.Bind(r, me); e != nil {
		return nil, e
	}
	a.provider, e = proxy.NewProvider(ctx, n.Tunnel, r, dir)
	if e != nil {
		return nil, e
	}
	a.api, e = n.ServeMembers(a.member)
	if e != nil {
		return nil, e
	}
	a.files.Start()
	a.restoreAppProxy()
	go a.discover()
	ok = true
	go a.restorePreference()
	return a, nil
}
func (a *Runtime) Close() error {
	a.cancel()
	a.change.Lock()
	defer a.change.Unlock()
	a.appProxy.stop()
	e := a.stopProxy()
	if a.provider != nil {
		a.provider.Close()
		if msg := a.provider.FirewallError(); msg != "" {
			e = errors.Join(e, errors.New(msg))
		}
	}
	if a.api != nil {
		e = errors.Join(e, a.api.Close())
	}
	if a.files != nil {
		a.files.Wait()
	}
	for _, c := range a.clients {
		c.CloseIdleConnections()
	}
	return e
}
func (a *Runtime) member(m identity.Member, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/membership/self" && r.Method == http.MethodDelete && a.membership != nil {
		a.confirmLeave(m, w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/files/") {
		a.files.Handle(m, w, r)
		return
	}
	if r.URL.Path == "/exit" && r.Method == "GET" {
		x, ok := a.provider.Advertise(m.ID())
		if !ok {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(x)
		return
	}
	http.NotFound(w, r)
}
func (a *Runtime) discover() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-t.C:
			rows := a.node.Status()
			if a.change.TryLock() {
				if a.routes != nil {
					a.syncBypass(rows)
				}
				a.change.Unlock()
			}
			for _, s := range rows {
				m, _ := a.r.ByIP(s.IP)
				id := m.ID()
				a.mu.Lock()
				if s.Path == "unreachable" {
					if old, ok := a.exits[id]; ok {
						old.state = "offline"
						a.exits[id] = old
					}
				} else if !a.busy[id] {
					a.busy[id] = true
					go a.poll(m)
				}
				a.mu.Unlock()
			}
		}
	}
}
func (a *Runtime) poll(m identity.Member) {
	ctx, cancel := context.WithTimeout(a.ctx, 5*time.Second)
	defer cancel()
	id := m.ID()
	state := "unreachable"
	var x proxy.Exit
	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		delete(a.busy, id)
		switch state {
		case "withdrawn":
			delete(a.exits, id)
		case "ready":
			a.exits[id] = record{x, time.Now(), state}
		default:
			if old, ok := a.exits[id]; ok {
				old.state = state
				a.exits[id] = old
			}
		}
	}()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://norain.invalid/exit", nil)
	res, e := a.clients[id].Do(req)
	if e != nil {
		return
	}
	defer res.Body.Close()
	if res.StatusCode == 204 || res.StatusCode == 403 {
		state = "withdrawn"
		return
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&x) != nil {
		return
	}
	if x.ID != id || x.Address.Addr() != m.IP || x.Address.Port() == 0 || x.Grant.User == "" || len(x.Grant.User) > 255 || x.Grant.Password == "" || len(x.Grant.Password) > 255 {
		return
	}
	c, e := a.node.Tunnel.Dial(ctx, "tcp", x.Address)
	if e != nil {
		return
	}
	c.Close()
	state = "ready"
}
func (a *Runtime) memberByName(s string) (identity.Member, bool) {
	for _, m := range a.r.Members {
		if m.IP != a.me.IP && (s == m.ID() || s == m.Name || s == m.IP.String()) {
			return m, true
		}
	}
	return identity.Member{}, false
}
func (a *Runtime) lookup(s string) (proxy.Exit, bool) {
	m, ok := a.memberByName(s)
	if !ok {
		return proxy.Exit{}, false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	rec, ok := a.exits[m.ID()]
	return rec.exit, ok && rec.state == "ready" && time.Since(rec.at) < 10*time.Second
}
func (a *Runtime) state() Snapshot {
	a.change.Lock()
	defer a.change.Unlock()
	cfg := a.provider.Config()
	s := Snapshot{Device: a.me.Name, IP: a.me.IP.String(), Owner: a.r.Members[0].Name, Version: a.r.Version, System: a.node.Tunnel.Net == nil, Mode: a.mode, Rules: a.rules, Port: cfg.Port, ExitName: cfg.Name, ExitInterface: cfg.Interface, Labels: a.provider.Labels(), Public: cfg.Public, Jobs: a.files.List(), Peers: a.node.Status()}
	if a.engine != nil {
		s.ProxyStats = a.engine.Stats()
	}
	s.Shared = a.r.Shared()
	s.SystemProxyPaused = a.restoreProxy != nil
	s.ProxyPreferenceError = a.preferenceError
	s.StartupSupported = true
	s.ProxyPending, s.RequestTunnel, s.StartupStatus = a.proxyPending, a.requestTunnel, a.startupStatus
	if a.engine != nil && len(a.available()) == 0 {
		s.StartupStatus = "出口不可用，代理流量已阻止。点击“停止代理”可恢复系统网络。"
	}
	if p, fields, err := readPreference(a.dir); err == nil {
		s.HasProxyPolicy = p.Mode != "" && p.validate() == nil
		s.LegacyProxy = p.Enabled && fields["OnAvailable"] == nil
		s.AutoProxy = p.Enabled && string(fields["OnAvailable"]) == "true"
	}
	s.RegisteredProvider, s.AutoProvider = a.provider.Startup()
	if why := a.provider.StartupError(); why != "" {
		s.StartupStatus = why
	}
	if s.StartupStatus == "" {
		s.StartupStatus = a.me.Device.ExpiryWarning()
	}
	s.FirewallError = a.provider.FirewallError()
	s.TLS = a.provider.TLSStatus()
	s.BypassError = a.bypassError
	s.Family = a.family
	s.WholeNetwork = cfg.WholeNetwork
	s.TunName = a.node.Tunnel.Name
	for _, m := range a.r.Members {
		if _, ok := cfg.Members[m.ID()]; ok {
			s.Allow = append(s.Allow, m.Name)
		}
	}
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 && !strings.EqualFold(i.Name, a.node.Tunnel.Name) && !physical.IsSharedInterface(i.Name) {
			s.Interfaces = append(s.Interfaces, i.Name)
		}
	}
	a.mu.RLock()
	for _, m := range a.r.Members {
		if rec, ok := a.exits[m.ID()]; ok {
			state := rec.state
			if state == "ready" && time.Since(rec.at) >= 10*time.Second {
				state = "offline"
			}
			s.Exits = append(s.Exits, ExitView{ID: m.ID(), Device: m.Name, Name: rec.exit.Name, State: state, Address: rec.exit.Address.String()})
		}
	}
	a.mu.RUnlock()
	s.PhysicalInterface = a.physicalInterface
	if a.selection != nil {
		s.AutomaticExit = true
		a.selection.describe(a, &s)
	} else if m, ok := a.memberByName(a.exitID); ok {
		s.SelectedExit = m.Name
		s.SelectionReason = "手动固定出口"
		if _, ready := a.lookup(a.exitID); !ready {
			s.SelectionReason = "固定出口离线或授权不可用，需代理的流量已阻止"
		}
	} else if a.exitID != "" {
		s.SelectionReason = "原出口已不在成员表，需代理的流量已阻止"
	}
	return s
}

func (a *Runtime) stopProxy() error {
	var restoreErr error
	if a.restoreProxy != nil {
		restoreErr = a.restoreProxy()
		if restoreErr == nil {
			a.restoreProxy = nil
		}
	}
	if a.dnsRestore != nil {
		if err := a.dnsRestore(); err != nil {
			restoreErr = errors.Join(restoreErr, err)
		} else {
			a.dnsRestore = nil
		}
	}
	if a.routes != nil {
		if e := a.routes.Close(); e != nil {
			restoreErr = errors.Join(restoreErr, e)
		} else {
			a.routes = nil
		}
	}
	// Keep the engine serving any still-captured traffic until a successful
	// retry, but never retain it after the enclosing node has been cancelled.
	if (a.dnsRestore != nil || a.routes != nil) && a.ctx.Err() == nil {
		return restoreErr
	}
	if a.capture != nil {
		restoreErr = errors.Join(restoreErr, a.capture.Close())
		a.capture = nil
	}
	if a.engine != nil {
		a.engine.Close()
		a.engine = nil
	}
	a.mode = ""
	if a.selection != nil {
		a.selection.cancel()
		a.selection = nil
	}
	a.physicalInterface = ""
	if a.provider != nil {
		a.provider.SetCapture("", nil)
	}
	a.node.SetPhysical(nil)
	a.bypassError = ""
	a.exitID = ""
	a.rules = ""
	a.ruleBindings = nil
	a.family = ""
	return restoreErr
}

// The text of a custom rule stays readable. Store device IDs separately,
// and preserve a blocked rule in its original position after a revocation.
func (a *Runtime) bindRules(policy proxy.Policy, selected string, saved *proxyPreference) map[string]string {
	bindings := map[string]string{}
	for i, r := range policy.Rules {
		switch r.Action {
		case "PROXY":
			policy.Rules[i].Action = selected
		case proxy.Direct, proxy.Reject, fastest, selected:
		default:
			name := r.Action
			if saved != nil && saved.RuleBindings[name] != "" {
				name = saved.RuleBindings[name]
			}
			m, found := a.memberByName(name)
			if !found {
				policy.Rules[i].Action = "@unavailable"
				continue
			}
			policy.Rules[i].Action = m.ID()
			bindings[r.Action] = m.ID()
		}
	}
	return bindings
}

func (a *Runtime) use(q Request, saved *proxyPreference) error {
	restoring := saved != nil
	if a.node.Tunnel.Net != nil {
		return errors.New("使用代理需要系统 TUN，请先以 up -tun 启动")
	}
	if a.engine != nil {
		return errors.New("请先停止当前代理策略")
	}
	if a.restoreProxy != nil || a.routes != nil || a.dnsRestore != nil {
		return errors.New("请先重试停止代理，恢复上次的系统设置")
	}
	if q.Mode == "" {
		q.Mode = "global"
	}
	auto := q.Peer == "" || q.Peer == "auto" || q.Peer == fastest
	x := proxy.Exit{ID: fastest}
	if !auto {
		var ok bool
		x, ok = a.lookup(q.Peer)
		if !ok {
			if !restoring {
				return errors.New("所选出口未授权或离线")
			}
			// Restore the policy before discovery. No grant is manufactured:
			// every proxied flow must pass lookup again when it is opened.
			x.ID = "@unavailable"
			if m, found := a.memberByName(q.Peer); found {
				x.ID = m.ID()
			}
		}
	}
	valid := func(s string) bool {
		if s == "PROXY" || auto && s == fastest || restoring && s == x.ID {
			return true
		}
		if restoring {
			return s != ""
		}
		_, ok := a.lookup(s)
		return ok
	}
	policy, text, e := proxyPolicy(q, x.ID, valid)
	if e != nil {
		return e
	}
	bindings := a.bindRules(policy, x.ID, saved)
	capture, e := proxyCapture(q)
	if e != nil {
		return e
	}
	var exclude []netip.Addr
	for _, m := range a.r.Members {
		if ep, e := netip.ParseAddrPort(m.Address); e == nil {
			exclude = append(exclude, ep.Addr())
		}
	}
	dev, e := net.InterfaceByName(q.Interface)
	if e != nil {
		return e
	}
	if physical.IsSharedInterface(dev.Name) {
		return errors.New("共享虚拟网卡不能用作物理出口")
	}
	family := "custom"
	var dns netip.Addr
	if len(capture) == 0 {
		family, capture, dns = chooseCapture(q.Family, func() bool { return usableIPv6(a.ctx, dev) })
	}
	a.node.SetPhysical(dev)
	defer func() {
		if a.engine == nil {
			a.node.SetPhysical(nil)
		}
	}()
	var selected proxy.DialFunc
	var selector *selector
	if auto {
		selector = newSelector()
		if restoring && saved.probes != nil {
			selector = saved.probes
		}
		if !restoring {
			ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
			selector.refresh(ctx, a)
			cancel()
			if len(selector.rank(a.available())) == 0 {
				return errors.New("所有授权出口均未通过测速，未启用代理")
			}
		}
		selected = func(ctx context.Context, proto, target string) (net.Conn, error) {
			return selector.dial(ctx, a, proto, target)
		}
	} else {
		// Fixed exit is also the remote-DNS/dial path for this connection mode.
		selected = func(ctx context.Context, proto, target string) (net.Conn, error) {
			current, ok := a.lookup(x.ID)
			if !ok {
				return nil, errors.New("固定出口离线或授权已撤销，未转直连")
			}
			return current.Dial(ctx, a.node.Tunnel, proto, target)
		}
	}
	engine, e := proxy.RunSelected(a.ctx, a.node.Tunnel, policy, a.lookup, proxy.Egress(q.Interface, nil), selected)
	if e != nil {
		return e
	}
	servers := proxy.LocalDNS(dev.Index)
	// Check the catalog before publishing. Legacy neighbors cannot pin
	// their sockets to an underlay when another network takes over routing.
	if guard, ok := a.membership.(interface{ CheckCapturePeers() error }); ok {
		if e = guard.CheckCapturePeers(); e != nil {
			engine.Close()
			return e
		}
	}
	a.capture, e = resourceguard.AcquireCapture(dev)
	if e != nil {
		engine.Close()
		return e
	}
	a.provider.SetCapture(q.Interface, servers)
	a.engine = engine
	a.routes, e = proxy.InstallRoutes(a.dir, q.Interface, a.node.Tunnel.Name, exclude, capture)
	if e != nil {
		return errors.Join(e, a.stopProxy())
	}
	// Direct names use the original resolvers. Proxied names resolve at the exit.
	if dns.IsValid() {
		engine.SetDNS(dns, servers, proxy.LocalDial(q.Interface))
		a.dnsRestore, e = proxy.ConfigureDNS(a.dir, a.node.Tunnel.Name, dns.String())
		if e != nil {
			return errors.Join(e, a.stopProxy())
		}
	}
	a.syncBypass(a.node.Status())
	if q.PauseSystemProxy {
		a.restoreProxy, e = proxy.PauseManualProxy(a.dir)
		if e != nil {
			return errors.Join(e, a.stopProxy())
		}
	}
	a.rules = text
	a.ruleBindings = bindings
	a.mode = q.Mode
	a.family = family
	a.exitID = x.ID
	a.physicalInterface = q.Interface
	if auto {
		ctx, cancel := context.WithCancel(a.ctx)
		selector.cancel = cancel
		a.selection = selector
		go selector.run(ctx, a)
	}
	return nil
}
func (a *Runtime) Do(ctx context.Context, q Request) (Reply, error) {
	var out Reply
	if a.ctx.Err() != nil {
		return out, errors.New("节点正在停止")
	}
	switch q.Action {
	case "measure":
		test := newSelector()
		test.refresh(ctx, a)
		s := a.state()
		test.describe(a, &s)
		return Reply{State: &s}, nil
	case "leave":
		if err := a.leave(ctx); err != nil {
			return out, err
		}
		out.Message = "已收到签名退网确认。重新加入需要新的签名邀请。"
		return out, nil
	case "state":
		s := a.state()
		out.State = &s
		return out, nil
	case "send":
		m, ok := a.memberByName(q.Peer)
		if !ok {
			return out, errors.New("请选择其他成员")
		}
		id, e := a.files.Send(m, q.Paths)
		out.Message = id
		return out, e
	case "accept", "reject", "pause", "resume", "cancel":
		return out, a.files.Action(q.ID, q.Action, q.Folder)
	case "export":
		if (q.Label == "") == (q.Peer == "") {
			return out, errors.New("请指定一个网内出口或公网订阅标签")
		}
		if q.Label != "" {
			data, err := a.provider.ExportSubscription(q.Label)
			if err != nil {
				return out, err
			}
			out.Message = string(data)
			return out, nil
		}
		x, ok := a.lookup(q.Peer)
		if !ok {
			return out, errors.New("出口不可用")
		}
		out.Message = string(proxy.Subscription(x.Name, x.Address.Addr().String(), x.Address.Port(), x.Grant, false))
		return out, nil
	case "issue":
		url, e := a.provider.Issue(ctx, q.Label)
		out.Message = url
		return out, e
	case "reissue":
		url, e := a.provider.Reissue(ctx, q.Label)
		out.Message = url
		return out, e
	case "revoke":
		return out, a.provider.Revoke(q.Label)
	case "tls-status", "tls-issue", "tls-renew":
		if q.Action == "tls-issue" {
			if q.TLS == nil || !q.TLS.AgreeTOS {
				return out, errors.New("请先阅读并接受证书颁发机构的服务条款")
			}
			if err := a.provider.IssueTLS(ctx, *q.TLS); err != nil {
				return out, err
			}
			out.Message = "已提交证书申请，可在证书状态中查看结果"
		} else if q.Action == "tls-renew" {
			if err := a.provider.RenewTLS(ctx); err != nil {
				return out, err
			}
			out.Message = "已提交续签任务，可在证书状态中查看结果"
		}
		status := a.provider.TLSStatus()
		out.TLS = &status
		return out, nil
	}
	a.change.Lock()
	defer a.change.Unlock()
	if a.ctx.Err() != nil {
		return out, errors.New("节点正在停止")
	}
	switch q.Action {
	case "app-start", "app-stop", "app-credentials", "app-status", "app-startup", "app-revoke":
		return a.appCommand(q)
	case "startup-proxy":
		if q.Name != "on" && q.Name != "off" {
			return out, errors.New("启动选项无效")
		}
		p, fields, err := readPreference(a.dir)
		if err != nil {
			return out, err
		}
		if p.Mode == "" || p.validate() != nil {
			return out, errors.New("请先成功启用一次代理，保存出口和分流方式")
		}
		value := json.RawMessage("false")
		if q.Name == "on" {
			value = json.RawMessage("true")
		}
		fields["Enabled"], fields["OnAvailable"] = value, value
		if err = a.writePreference(fields); err != nil {
			return out, err
		}
		if q.Name == "off" {
			a.cancelStartup()
		}
		out.Message = "已保存代理启动选项，下次启动生效"
		return out, nil
	case "startup-provider":
		if q.Name != "on" && q.Name != "off" {
			return out, errors.New("启动选项无效")
		}
		return out, a.provider.SetStartup(q.Name == "on")
	case "resume-provider":
		return out, a.provider.Resume()
	case "provide":
		if q.Port == 0 {
			q.Port = 1080
		}
		var ids []string
		if len(q.Allow) == 1 && q.Allow[0] == "*" {
			return out, a.provider.Configure(q.Port, q.Name, q.Interface, q.Allow, q.Public)
		}
		for _, v := range q.Allow {
			m, ok := a.memberByName(v)
			if !ok {
				return out, fmt.Errorf("未知成员 %q", v)
			}
			if !slices.Contains(ids, m.ID()) {
				ids = append(ids, m.ID())
			}
		}
		return out, a.provider.Configure(q.Port, q.Name, q.Interface, ids, q.Public)
	case "withdraw":
		return out, a.provider.Configure(0, "", "", nil, proxy.Public{})
	case "restore-upgrade":
		return out, a.restoreUpgrade(q)
	case "use":
		a.cancelStartup()
		if err := ValidateProxyPreference(a.dir); err != nil {
			return out, err
		}
		if err := a.use(q, nil); err != nil {
			return out, err
		}
		q.Mode = a.mode
		if a.selection == nil {
			// Pin a fixed exit by its device ID so a new member cannot
			// inherit the saved target solely by reusing a name or IP.
			q.Peer = a.exitID
		}
		if err := a.savePreference(q); err != nil {
			a.preferenceError = err.Error()
			return out, errors.Join(err, a.stopProxy())
		}
		a.preferenceError = ""
		return out, nil
	case "rules":
		if a.mode != "enhanced" || a.engine == nil {
			return out, errors.New("仅增强自动分流支持在线更新优先规则")
		}
		p, err := proxy.Enhanced(q.Rules, a.exitID)
		if err != nil {
			return out, err
		}
		if err := a.saveRules(q.Rules); err != nil {
			a.preferenceError = err.Error()
			return out, err
		}
		a.preferenceError = ""
		a.engine.UpdatePolicy(p)
		a.rules = q.Rules
		return out, nil
	case "stop":
		a.cancelStartup()
		err := a.stopProxy()
		if saveErr := a.clearPreference(); saveErr != nil {
			a.preferenceError = saveErr.Error()
			return out, errors.Join(err, saveErr)
		}
		a.preferenceError = ""
		return out, err
	default:
		return out, errors.New("未知操作")
	}
}
