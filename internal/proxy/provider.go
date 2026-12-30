package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/physical"
	"norain.local/norain/internal/network/tunnel"
	"norain.local/norain/internal/resourceguard"
)

type Public struct {
	Host, Bind, Cert, Key string
	Port, HTTPS           uint16
}
type Ticket struct {
	Label, Token string
	Grant        Grant
}
type Config struct {
	WholeNetwork    bool
	Version         uint64
	Port            uint16
	Interface, Name string
	Members         map[string]Grant
	Public          Public
	Tickets         map[string]Ticket
	AccessHistory   []AccessDecision `json:",omitempty"`
}
type Provider struct {
	ctx           context.Context
	t             *tunnel.Tunnel
	me            identity.Member
	roster        identity.Roster
	file          string
	mu            sync.RWMutex
	cfg           Config
	startupError  string
	stop          context.CancelFunc
	listeners     []net.Listener
	virtual       *virtualListener
	testDial      DialFunc
	testTLSRoots  *x509.CertPool // nil uses system roots; tests use an isolated local CA
	certs         certificateManager
	capture       string
	captureDNS    []netip.Addr
	forward       *net.Resolver
	unbound       userForwarder
	firewall      meshFirewall
	firewallError string
}

// ValidateProvider checks saved grants against an already verified roster.
// Unlike startup, it never prunes, creates credentials or opens listeners.
func ValidateProvider(dir string, r identity.Roster) error {
	c, err := readProvider(filepath.Join(dir, "provider.key"), r)
	if err != nil || !c.Public.managed() {
		return err
	}
	record, err := readTLS(dir)
	if err != nil || len(record.Chain) == 0 || record.Options.public() != c.Public {
		return errors.New("缺少与托管公网入口匹配的 acme.key，请恢复原证书和私钥")
	}
	return nil
}

func readProvider(path string, r identity.Roster) (Config, error) {
	info, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return Config{}, nil
	}
	if e != nil || !info.Mode().IsRegular() {
		return Config{}, errors.New("无法安全读取 provider.key，请检查文件和权限")
	}
	raw, e := identity.ReadFile(path)
	if e != nil {
		return Config{}, errors.New("无法读取 provider.key")
	}
	// 3.0.0 and 3.0.1 write every field, including empty values. A lossy
	// round trip could silently drop a newer restriction on the next prune.
	// Ignore whitespace, key order and escapes, but keep exact uint64 values.
	var cfg Config
	reorder := jsontext.ReorderRawObjects(true)
	input := jsontext.Value(raw)
	if input.Format(reorder) != nil || json.Unmarshal(input, &cfg) != nil {
		return Config{}, errors.New("provider.key 内容损坏或存在重复字段")
	}
	out, e := json.Marshal(cfg)
	encoded := jsontext.Value(out)
	if e != nil || encoded.Format(reorder) != nil || !bytes.Equal(input, encoded) {
		return Config{}, errors.New("provider.key 字段不完整或此版本无法无损读取")
	}
	if e = cfg.validate(r); e != nil {
		return Config{}, e
	}
	return cfg, nil
}

func (c Config) validate(r identity.Roster) error {
	if len(c.AccessHistory) > 32 || (c.Port == 0 && len(c.AccessHistory) != 0) {
		return errors.New("出口审批记录与注册状态不符")
	}
	if c.Version > r.Version {
		return errors.New("provider.key 授权版本高于本地成员表，请先恢复最新的签名成员表")
	}
	if c.Port == 0 {
		if c.Version != 0 || c.WholeNetwork || len(c.Members)+len(c.Tickets) != 0 || c.Public != (Public{}) || c.Interface != "" || c.Name != "" {
			return errors.New("provider.key 已停用但仍含出口设置")
		}
		return nil
	}
	if c.Port == 40663 {
		return errors.New("端口已用于成员服务")
	}
	if physical.IsSharedInterface(c.Interface) {
		return errors.New("共享虚拟网卡不能用作物理出口")
	}
	if c.Version == 0 || c.Name == "" || len(c.Name) > 80 || strings.ContainsAny(c.Name, ",\r\n") {
		return errors.New("provider.key 出口版本或名称无效")
	}
	if !c.WholeNetwork && len(c.Members) == 0 && c.Public.Host == "" {
		return errors.New("请授权至少一名成员")
	}
	validGrant := func(g Grant) bool {
		return len(g.User) > 0 && len(g.User) <= 255 && len(g.Password) > 0 && len(g.Password) <= 255
	}
	for id, g := range c.Members {
		// Removed members are expected until startup prunes their grants.
		if len(id) != 64 || id != strings.ToLower(id) || !validGrant(g) {
			return errors.New("provider.key 成员授权无效")
		}
		if _, err := hex.DecodeString(id); err != nil {
			return errors.New("provider.key 成员授权无效")
		}
	}
	if c.Public.Host == "" {
		if c.Public != (Public{}) || len(c.Tickets) != 0 {
			return errors.New("provider.key 公网入口设置不完整")
		}
		return nil
	}
	if _, err := c.Public.bindIP(); err != nil {
		return err
	}
	tokens, users := map[string]bool{}, map[string]bool{}
	for label, t := range c.Tickets {
		if label == "" || label != t.Label || t.Token == "" || tokens[t.Token] || users[t.Grant.User] || !validGrant(t.Grant) {
			return errors.New("provider.key 订阅授权无效或重复")
		}
		tokens[t.Token], users[t.Grant.User] = true, true
	}
	return nil
}

func NewProvider(ctx context.Context, t *tunnel.Tunnel, r identity.Roster, dir string) (*Provider, error) {
	me, _ := r.ByIP(t.IP)
	p := &Provider{ctx: ctx, t: t, me: me, roster: r, file: filepath.Join(dir, "provider.key")}
	p.certs.record, p.certs.loadError = readTLS(dir)
	cfg, e := readProvider(p.file, r)
	if e != nil {
		return nil, e
	}
	if cfg.Tickets == nil && cfg.Public.Host != "" {
		cfg.Tickets = map[string]Ticket{}
	}
	if cfg.Port != 0 && cfg.prune(me, r) {
		if e = identity.Write(p.file, cfg); e != nil {
			return nil, e
		}
	}
	if cfg.Port != 0 && p.autoStart() {
		if e = p.start(cfg); e != nil {
			p.close()
			p.startupError = "本机出口启动失败，请检查网卡、端口及公网配置后重试：" + e.Error()
		}
	}
	p.syncFirewall(false)
	if cfg.Public.managed() && p.autoStart() {
		p.mu.Lock()
		p.scheduleRenewalLocked()
		p.mu.Unlock()
	}
	return p, nil
}

// An individual grant never follows a rejoin. Whole-network sharing creates
// a fresh credential for each newly signed membership, never the old one.
func (c *Config) prune(me identity.Member, r identity.Roster) bool {
	changed := false
	for id := range c.Members {
		if m, ok := r.Find(id); !ok || m.Joined > c.Version {
			delete(c.Members, id)
			changed = true
		}
	}
	if me.Joined > c.Version || (!c.WholeNetwork && len(c.Members) == 0 && c.Public.Host == "") {
		*c = Config{}
		return true
	}
	if c.WholeNetwork {
		if c.Members == nil {
			c.Members = map[string]Grant{}
		}
		for _, m := range r.Members {
			if m.IP == me.IP {
				continue
			}
			if _, ok := c.Members[m.ID()]; !ok {
				c.Members[m.ID()] = Grant{rand.Text(), rand.Text()}
				changed = true
			}
		}
		if c.Version != r.Version {
			c.Version = r.Version
			changed = true
		}
	}
	return changed
}
func (p *Provider) Config() Config {
	p.mu.RLock()
	defer p.mu.RUnlock()
	c := p.cfg
	c.AccessHistory = slices.Clone(c.AccessHistory)
	c.Members = map[string]Grant{}
	c.Tickets = map[string]Ticket{}
	for id, g := range p.cfg.Members {
		c.Members[id] = g
	}
	for id, g := range p.cfg.Tickets {
		c.Tickets[id] = g
	}
	return c
}
func (p *Provider) Close() {
	p.mu.Lock()
	p.certs.closed = true
	p.cancelOrderLocked()
	p.close()
	p.releaseVirtual()
	p.syncFirewall(true)
	p.mu.Unlock()
	p.certs.work.Wait()
}
func (p *Provider) close() {
	if p.stop != nil {
		p.stop()
		p.stop = nil
	}
	for _, l := range p.listeners {
		l.Close()
	}
	p.listeners = nil
	p.certs.live = nil
	p.pauseVirtual()
	p.cfg = Config{}
}
func (p *Provider) authorize(ip netip.Addr, user string, public bool) (Grant, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if public {
		for _, t := range p.cfg.Tickets {
			if t.Grant.User == user {
				return t.Grant, true
			}
		}
		return Grant{}, false
	}
	m, ok := p.roster.ByIP(ip)
	if !ok {
		return Grant{}, false
	}
	g, ok := p.cfg.Members[m.ID()]
	if !ok {
		return Grant{}, false
	}
	cert, _ := x509.ParseCertificate(m.Cert)
	return g, time.Now().Before(cert.NotAfter)
}
func (p *Provider) Advertise(id string) (Exit, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	g, ok := p.cfg.Members[id]
	return Exit{p.cfg.Name, p.me.ID(), netip.AddrPortFrom(p.t.IP, p.cfg.Port), g}, ok && p.stop != nil
}
func (p *Provider) Configure(port uint16, name, iface string, ids []string, pub Public) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	old := p.cfg
	next := Config{}
	if port != 0 {
		if iface != "" {
			if _, e := net.InterfaceByName(iface); e != nil || strings.EqualFold(iface, p.t.Name) {
				return errors.New("无效的出口网卡")
			}
		}
		if name == "" {
			name = p.me.Name
		}
		next = Config{Version: p.roster.Version, Port: port, Interface: iface, Name: name, Members: map[string]Grant{}, Tickets: map[string]Ticket{}, Public: pub}
		next.AccessHistory = old.AccessHistory
		if pub.Host != "" && pub == old.Public {
			next.Tickets = old.Tickets
		}
		if len(ids) == 1 && ids[0] == "*" {
			next.WholeNetwork = true
			ids = nil
			for _, m := range p.roster.Members {
				if m.IP != p.me.IP {
					ids = append(ids, m.ID())
				}
			}
		}
		for _, id := range ids {
			m, ok := p.roster.Find(id)
			if !ok || m.IP == p.me.IP {
				return errors.New("请选择其他网络成员")
			}
			g, ok := old.Members[id]
			if !ok {
				g = Grant{rand.Text(), rand.Text()}
			}
			next.Members[id] = g
		}
	}
	if err := p.replaceConfigLocked(next, old); err != nil {
		return err
	}
	// A late CA reply must never bring back a withdrawn public entrance.
	p.cancelOrderLocked()
	if next.Public.managed() {
		p.scheduleRenewalLocked()
	}
	return nil
}

// The caller holds p.mu. Apply the same rollback and listener restart rules to
// local configuration changes and owner-approved member authorization changes.
func (p *Provider) replaceConfigLocked(next, old Config) error {
	if err := next.validate(p.roster); err != nil {
		return err
	}
	p.close()
	var e error
	if next.Port != 0 {
		e = p.start(next)
	}
	if e == nil {
		e = identity.Write(p.file, next)
		if e == nil {
			p.startupError = ""
			p.syncFirewall(false)
		}
	}
	if e != nil {
		p.close()
		if old.Port != 0 {
			if restore := p.start(old); restore != nil {
				return errors.Join(e, restore)
			}
		}
	}
	return e
}

// Pin before installing TUN routes. Wait for unbound connects to finish.
func (p *Provider) SetCapture(iface string, dns []netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if iface != "" && p.capture == "" {
		p.unbound.closeAll()
	}
	p.capture, p.captureDNS = iface, slices.Clone(dns)
	p.forward = p.forwardResolver(p.cfg.Interface)
}

func (p *Provider) localFlow(iface string, c net.Conn, err error) (net.Conn, error) {
	if err != nil || iface != "" {
		return c, err
	}
	return p.unbound.remember(linkID{}, c), nil
}

func (p *Provider) forwardResolver(iface string) *net.Resolver {
	if p.capture == "" {
		return net.DefaultResolver
	}
	servers := p.captureDNS
	if iface == "" {
		iface = p.capture
	} else if iface != p.capture {
		servers = nil
		if dev, err := net.InterfaceByName(iface); err == nil {
			servers = LocalDNS(dev.Index)
		}
	}
	return physicalResolver(iface, servers)
}

// Forward through this machine even when it uses the same peer as an exit.
func (p *Provider) forwardDial(iface string, excluded []netip.Addr) DialFunc {
	return func(ctx context.Context, proto, target string) (net.Conn, error) {
		p.mu.RLock()
		if p.capture == "" {
			defer p.mu.RUnlock()
			c, err := Egress(iface, excluded)(ctx, proto, target)
			return p.localFlow(iface, c, err)
		}
		dev, resolver := p.capture, p.forward
		p.mu.RUnlock()
		if iface != "" {
			dev = iface
		}
		return egressWithResolver(dev, excluded, resolver)(ctx, proto, target)
	}
}

func (p *Provider) start(c Config) error {
	var l net.Listener
	var e error
	if p.t.Net == nil {
		l, e = p.t.ListenTCP(c.Port)
		if e != nil {
			return e
		}
		p.listeners = []net.Listener{l}
	}
	ctx, cancel := context.WithCancel(p.ctx)
	p.stop = cancel
	p.cfg = c
	p.forward = p.forwardResolver(c.Interface)
	var shared *userForwarder
	if p.t.Net != nil {
		shared = &userForwarder{
			capture: resourceguard.CaptureInterface, device: forwardingDevice,
			dns: interfaceDNS, configured: c.Interface,
		}
	}
	excluded := []netip.Addr{}
	for _, m := range p.roster.Members {
		if a, e := netip.ParseAddrPort(m.Address); e == nil {
			excluded = append(excluded, a.Addr())
		}
	}
	if c.Public.Host != "" {
		var ips []netip.Addr
		if shared != nil {
			ips, e = shared.lookup(ctx, c.Public.Host)
		} else {
			ips, e = p.forward.LookupNetIP(ctx, "ip", c.Public.Host)
		}
		if e != nil {
			p.close()
			return e
		}
		if slices.ContainsFunc(ips, identity.IsVirtualIP) {
			p.close()
			return errors.New("公网地址不能指向本机虚拟网络")
		}
		excluded = append(excluded, ips...)
	}
	dial := p.forwardDial(c.Interface, excluded)
	if shared != nil {
		dial = shared.dial(excluded)
	}
	if p.testDial != nil {
		dial = p.testDial
	}
	srv := NewServer(p.t, dial, p.authorize)
	if c.Public.Host != "" {
		if e = p.startPublic(ctx, c.Public, srv); e != nil {
			p.close()
			return e
		}
	}
	if p.t.Net != nil {
		if e = p.serveVirtual(ctx, c.Port, srv); e != nil {
			p.close()
			return e
		}
	} else {
		go srv.Serve(ctx, l, false)
	}
	return nil
}
func (c Public) bindIP() (netip.Addr, error) {
	if c.Port == 0 || c.HTTPS == 0 || c.HTTPS == c.Port {
		return netip.Addr{}, errors.New("需要两个不同的 TLS 端口")
	}
	ip, e := netip.ParseAddr(c.Bind)
	if e != nil || !ip.IsGlobalUnicast() || identity.IsVirtualIP(ip) {
		return netip.Addr{}, errors.New("请指定物理网卡的监听地址")
	}
	if host, err := netip.ParseAddr(c.Host); err == nil && identity.IsVirtualIP(host) {
		return netip.Addr{}, errors.New("请指定外部可达的公网地址")
	}
	if c.Cert == "" || c.Key == "" {
		return netip.Addr{}, errors.New("请指定公网入口的 TLS 证书和密钥")
	}
	return ip, nil
}

func (p *Provider) startPublic(ctx context.Context, c Public, srv *Server) error {
	ip, e := c.bindIP()
	if e != nil {
		return e
	}
	cfg, e := p.publicTLSConfig(c)
	if e != nil {
		return e
	}
	listen := func(port uint16) (net.Listener, error) {
		return tls.Listen("tcp", netip.AddrPortFrom(ip, port).String(), cfg)
	}
	service, e := listen(c.Port)
	if e != nil {
		return e
	}
	p.listeners = append(p.listeners, service)
	sub, e := listen(c.HTTPS)
	if e != nil {
		return e
	}
	p.listeners = append(p.listeners, sub)
	web := &http.Server{Handler: http.HandlerFunc(p.subscription), ReadHeaderTimeout: 6 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	go func() { <-ctx.Done(); web.Close() }()
	go web.Serve(sub)
	go srv.Serve(ctx, service, true)
	return nil
}
func (p *Provider) subscription(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/ready" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	p.mu.RLock()
	for _, t := range p.cfg.Tickets {
		if r.URL.Path != "/s/"+t.Token {
			continue
		}
		name, pub := p.cfg.Name, p.cfg.Public
		p.mu.RUnlock() // Never hold the provider lock while sending a large response.
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(Subscription(name, pub.Host, pub.Port, t.Grant, true))
		return
	}
	p.mu.RUnlock()
	http.NotFound(w, r)
}
func (p *Provider) ExportSubscription(label string) ([]byte, error) {
	p.mu.RLock()
	t, ok := p.cfg.Tickets[label]
	name, pub := p.cfg.Name, p.cfg.Public
	p.mu.RUnlock()
	if !ok || pub.Host == "" {
		return nil, errors.New("未找到有效的公网订阅授权")
	}
	return Subscription(name, pub.Host, pub.Port, t.Grant, true), nil
}

func (p *Provider) Issue(ctx context.Context, label string) (string, error) {
	return p.issueTicket(ctx, label, false)
}

func (p *Provider) Reissue(ctx context.Context, label string) (string, error) {
	return p.issueTicket(ctx, label, true)
}

func (p *Provider) issueTicket(ctx context.Context, label string, replace bool) (string, error) {
	p.mu.RLock()
	pub := p.cfg.Public
	old, exists := p.cfg.Tickets[label]
	p.mu.RUnlock()
	if pub.Host == "" || strings.TrimSpace(label) == "" || strings.ContainsAny(label, "\r\n") {
		return "", errors.New("请先设置受信任的 TLS 公网入口并指定授权名称")
	}
	if exists && !replace {
		return "", errors.New("授权名称已存在，请用 reissue 重签")
	}
	if !exists && replace {
		return "", errors.New("授权不存在，无法重签")
	}
	base := "https://" + net.JoinHostPort(pub.Host, strconv.Itoa(int(pub.HTTPS)))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", base+"/ready", nil)
	if e != nil {
		return "", e
	}
	verifiedTLS := &tls.Config{RootCAs: p.testTLSRoots, ServerName: pub.Host, MinVersion: tls.VersionTLS12}
	h := http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: verifiedTLS}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := h.Do(req)
	if e != nil {
		return "", e
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		return "", errors.New("订阅入口不可用")
	}
	d := tls.Dialer{Config: verifiedTLS}
	c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(pub.Host, strconv.Itoa(int(pub.Port))))
	if e != nil {
		return "", e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, e = c.Write([]byte{5, 1, 2}); e != nil {
		return "", e
	}
	var b [2]byte
	if _, e = io.ReadFull(c, b[:]); e != nil || b != [2]byte{5, 2} {
		return "", errors.New("公网 SOCKS5 验证失败")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if pub != p.cfg.Public {
		return "", errors.New("入口已变更")
	}
	if current, ok := p.cfg.Tickets[label]; ok != exists || current != old {
		return "", errors.New("核对公网入口时授权已变更，请重新确认")
	}
	t := Ticket{label, rand.Text(), Grant{rand.Text(), rand.Text()}}
	if p.cfg.Tickets == nil {
		p.cfg.Tickets = make(map[string]Ticket)
	}
	p.cfg.Tickets[label] = t
	if e = identity.Write(p.file, p.cfg); e != nil {
		if exists {
			p.cfg.Tickets[label] = old
		} else {
			delete(p.cfg.Tickets, label)
		}
		return "", e
	}
	return base + "/s/" + t.Token, nil
}
func (p *Provider) Revoke(label string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.cfg.Tickets[label]
	if !ok {
		return fmt.Errorf("授权不存在 %q", label)
	}
	delete(p.cfg.Tickets, label)
	if e := identity.Write(p.file, p.cfg); e != nil {
		p.cfg.Tickets[label] = t
		return e
	}
	return nil
}
func (p *Provider) Labels() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var names []string
	for k := range p.cfg.Tickets {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}
