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
	"norain.local/norain/internal/proxy"
	"norain.local/norain/internal/transfer"
)

type Request struct {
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
	FirewallError                                                       string
	SelectedExit, SelectionReason, PhysicalInterface                    string
	AutomaticExit                                                       bool
	BypassError                                                         string
	WholeNetwork                                                        bool
	TunName                                                             string
	SystemProxyPaused                                                   bool
	Device, IP, Owner, Mode, Rules, ProxyStats, ExitName, ExitInterface string
	Family                                                              string
	Version                                                             uint64
	System                                                              bool
	Peers                                                               []network.Status
	Exits                                                               []ExitView
	Port                                                                uint16
	Allow, Interfaces, Labels                                           []string
	Jobs                                                                []transfer.Job
	Public                                                              proxy.Public
}
type Reply struct {
	Message, Error string
	State          *Snapshot
}
type record struct {
	exit  proxy.Exit
	at    time.Time
	state string
}
type Runtime struct {
	selection         *selector
	physicalInterface string
	bypassError       string
	exitID            string
	family            string
	dnsRestore        func() error
	membership        Membership
	ctx               context.Context
	cancel            context.CancelFunc
	node              *network.Node
	r                 identity.Roster
	me                identity.Member
	clients           map[string]*http.Client
	api               *http.Server
	files             *transfer.Manager
	provider          *proxy.Provider
	mu                sync.RWMutex
	exits             map[string]record
	busy              map[string]bool
	change            sync.Mutex
	engine            *proxy.Engine
	routes            *proxy.RouteSet
	restoreProxy      func() error
	rules, mode       string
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
	// Clear stale policy entries left by a crashed instance.
	if n.Tunnel.Net == nil {
		proxy.CleanDNS(n.Tunnel.Name)
	}
	ctx, cancel := context.WithCancel(ctx)
	me, _ := r.ByIP(n.Tunnel.IP)
	a := &Runtime{ctx: ctx, cancel: cancel, node: n, r: r, me: me, clients: map[string]*http.Client{}, exits: map[string]record{}, busy: map[string]bool{}}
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
	go a.discover()
	ok = true
	return a, nil
}
func (a *Runtime) Close() error {
	a.cancel()
	a.change.Lock()
	defer a.change.Unlock()
	e := a.stopProxy()
	if a.provider != nil {
		a.provider.Close()
	}
	if a.api != nil {
		a.api.Close()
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
	if r.URL.Path == "/membership/self" && r.Method == http.MethodDelete && a.me.ID() == a.r.Owner() && a.membership != nil {
		// The authenticated source is the only member this call can remove.
		next, e := a.membership.RemoveSelf(m)
		if e != nil {
			http.Error(w, "membership changed", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(next)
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
func (a *Runtime) leave(ctx context.Context) error {
	owner := a.r.Owner()
	if a.me.ID() == owner {
		return errors.New("建网者请关闭本机进程，或先移除其他成员")
	}
	if a.membership == nil {
		return errors.New("当前节点无法保存成员表")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, "https://norain.invalid/membership/self", nil)
	res, e := a.clients[owner].Do(req)
	if e != nil {
		return errors.New("未收到建网者的退网确认，请检查连接和成员表。可先按 Ctrl+C 停止本机")
	}
	defer res.Body.Close()
	var next identity.Roster
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&next) != nil || next.Version <= a.r.Version || next.Verify(owner) != nil {
		return errors.New("未取得有效的退网确认，请检查建网者成员表")
	}
	if _, ok := next.Find(a.me.ID()); ok {
		return errors.New("成员资格仍有效")
	}
	return a.membership.RecordLeave(next)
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
	s.SystemProxyPaused = a.restoreProxy != nil
	s.FirewallError = a.provider.FirewallError()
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
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 && !strings.EqualFold(i.Name, a.node.Tunnel.Name) {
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
			return errors.Join(restoreErr, err)
		}
		a.dnsRestore = nil
	}
	if a.routes != nil {
		if e := a.routes.Close(); e != nil {
			return errors.Join(e, restoreErr)
		}
		a.routes = nil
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
	a.family = ""
	return restoreErr
}
func (a *Runtime) use(q Request) error {
	if a.node.Tunnel.Net != nil {
		return errors.New("使用代理需要系统 TUN，请先以 up -tun 启动")
	}
	if a.engine != nil {
		return errors.New("请先停止当前代理策略")
	}
	if a.restoreProxy != nil {
		return errors.New("请先重试停止代理，恢复上次的系统代理设置")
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
			return errors.New("所选出口未授权或离线")
		}
	}
	text := strings.TrimSpace(q.Rules)
	switch q.Mode {
	case "auto", "enhanced":
	case "global":
		text = "MATCH," + x.ID
	case "include", "exclude":
		if text == "" {
			return errors.New("请填写分流规则")
		}
		if q.Mode == "include" {
			text += "\nMATCH,DIRECT"
		} else {
			text += "\nMATCH," + x.ID
		}
	case "custom":
	default:
		return errors.New("无效的代理模式")
	}
	valid := func(s string) bool {
		if s == "PROXY" || auto && s == fastest {
			return true
		}
		_, ok := a.lookup(s)
		return ok
	}
	var policy proxy.Policy
	var e error
	if q.Mode == "enhanced" {
		policy, e = proxy.Enhanced(text, x.ID)
	} else if q.Mode == "auto" {
		policy, e = proxy.Automatic(text, x.ID, valid)
	} else {
		policy, e = proxy.Parse(text, valid)
	}
	if e != nil {
		return e
	}
	// Resolve names once. A newly enrolled device cannot inherit a rule by
	// reusing an older device's name or virtual IP.
	for i, r := range policy.Rules {
		if r.Action == "PROXY" {
			policy.Rules[i].Action = x.ID
			continue
		}
		if r.Action != proxy.Direct && r.Action != proxy.Reject && r.Action != fastest {
			m, _ := a.memberByName(r.Action)
			policy.Rules[i].Action = m.ID()
		}
	}
	var capture []netip.Prefix
	for _, v := range q.Capture {
		p, e := netip.ParsePrefix(v)
		if e != nil {
			return e
		}
		capture = append(capture, p)
	}
	if q.Family != "" && q.Family != "auto" && q.Family != "both" && q.Family != "4" && q.Family != "6" {
		return errors.New("地址族可选 auto / both / 4 / 6")
	}
	if q.Family != "" && len(capture) > 0 {
		return errors.New("不能同时指定 -family 和 -capture")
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
		ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
		selector.refresh(ctx, a)
		cancel()
		if len(selector.rank(a.available())) == 0 {
			return errors.New("所有授权出口均未通过测速，未启用代理")
		}
		selected = func(ctx context.Context, proto, target string) (net.Conn, error) {
			return selector.dial(ctx, a, proto, target)
		}
	} else {
		// Fixed exit is also the remote-DNS/dial path for this connection mode.
		selected = func(ctx context.Context, proto, target string) (net.Conn, error) {
			return x.Dial(ctx, a.node.Tunnel, proto, target)
		}
	}
	engine, e := proxy.RunSelected(a.ctx, a.node.Tunnel, policy, a.lookup, proxy.Egress(q.Interface, nil), selected)
	if e != nil {
		return e
	}
	servers := proxy.LocalDNS(dev.Index)
	a.provider.SetCapture(q.Interface, servers)
	routes, e := proxy.InstallRoutes(q.Interface, a.node.Tunnel.Name, exclude, capture)
	if e != nil {
		a.provider.SetCapture("", nil)
		engine.Close()
		return e
	}
	a.engine = engine
	a.routes = routes
	// DNS goes through TUN: point the interface resolver at a virtual address
	// and rank it ahead of the physical adapter. Direct names are resolved by
	// the host's own resolvers, proxied names at the exit.
	if dns.IsValid() {
		engine.SetDNS(dns, servers, proxy.LocalDial(q.Interface))
		a.dnsRestore, e = proxy.ConfigureDNS(a.node.Tunnel.Name, dns.String())
		if e != nil {
			return errors.Join(e, a.stopProxy())
		}
	}
	a.syncBypass(a.node.Status())
	if q.PauseSystemProxy {
		a.restoreProxy, e = proxy.PauseManualProxy()
		if e != nil {
			return errors.Join(e, a.stopProxy())
		}
	}
	a.rules = text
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
		out.Message = "建网者已确认退网。重新加入需要新的签名邀请。"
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
	case "revoke":
		return out, a.provider.Revoke(q.Label)
	}
	a.change.Lock()
	defer a.change.Unlock()
	if a.ctx.Err() != nil {
		return out, errors.New("节点正在停止")
	}
	switch q.Action {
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
	case "use":
		return out, a.use(q)
	case "rules":
		if a.mode != "enhanced" || a.engine == nil {
			return out, errors.New("仅增强自动分流支持在线更新优先规则")
		}
		p, err := proxy.Enhanced(q.Rules, a.exitID)
		if err != nil {
			return out, err
		}
		a.engine.UpdatePolicy(p)
		a.rules = q.Rules
		return out, nil
	case "stop":
		return out, a.stopProxy()
	default:
		return out, errors.New("未知操作")
	}
}
