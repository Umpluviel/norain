package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
	"norain.local/norain/internal/network/tunnel"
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
}
type Provider struct {
	ctx           context.Context
	t             *tunnel.Tunnel
	me            identity.Member
	roster        identity.Roster
	file          string
	mu            sync.RWMutex
	cfg           Config
	stop          context.CancelFunc
	listeners     []net.Listener
	testDial      DialFunc
	capture       string
	captureDNS    []netip.Addr
	forward       *net.Resolver
	firewall      meshFirewall
	firewallError string
}

func NewProvider(ctx context.Context, t *tunnel.Tunnel, r identity.Roster, dir string) (*Provider, error) {
	me, _ := r.ByIP(t.IP)
	p := &Provider{ctx: ctx, t: t, me: me, roster: r, file: filepath.Join(dir, "provider.key")}
	cfg, e := identity.Read[Config](p.file)
	if os.IsNotExist(e) {
		p.syncFirewall(false)
		return p, nil
	}
	if e != nil {
		return nil, e
	}
	if cfg.Port != 0 && cfg.prune(me, r) {
		if e = identity.Write(p.file, cfg); e != nil {
			return nil, e
		}
	}
	if cfg.Port != 0 {
		if e = p.start(cfg); e != nil {
			return nil, e
		}
	}
	p.syncFirewall(false)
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
func (p *Provider) Close() { p.mu.Lock(); defer p.mu.Unlock(); p.close(); p.syncFirewall(true) }
func (p *Provider) close() {
	if p.stop != nil {
		p.stop()
		p.stop = nil
	}
	for _, l := range p.listeners {
		l.Close()
	}
	p.listeners = nil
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
		if port == 40663 {
			return errors.New("端口已用于成员服务")
		}
		if iface != "" {
			if _, e := net.InterfaceByName(iface); e != nil || strings.EqualFold(iface, p.t.Name) {
				return errors.New("无效的出口网卡")
			}
		}
		if name == "" {
			name = p.me.Name
		}
		if len(name) > 80 || strings.ContainsAny(name, ",\r\n") {
			return errors.New("invalid name")
		}
		next = Config{Version: p.roster.Version, Port: port, Interface: iface, Name: name, Members: map[string]Grant{}, Tickets: map[string]Ticket{}, Public: pub}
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
		if !next.WholeNetwork && len(ids) == 0 && pub.Host == "" {
			return errors.New("请授权至少一名成员")
		}
	}
	p.close()
	var e error
	if port != 0 {
		e = p.start(next)
	}
	if e == nil {
		e = identity.Write(p.file, next)
		if e == nil {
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
	p.capture, p.captureDNS = iface, slices.Clone(dns)
	p.forward = p.forwardResolver(p.cfg.Interface)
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
			return Egress(iface, excluded)(ctx, proto, target)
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
	l, e := p.t.ListenTCP(c.Port)
	if e != nil {
		return e
	}
	p.listeners = []net.Listener{l}
	ctx, cancel := context.WithCancel(p.ctx)
	p.stop = cancel
	p.cfg = c
	p.forward = p.forwardResolver(c.Interface)
	excluded := []netip.Addr{}
	for _, m := range p.roster.Members {
		if a, e := netip.ParseAddrPort(m.Address); e == nil {
			excluded = append(excluded, a.Addr())
		}
	}
	if c.Public.Host != "" {
		ips, e := p.forward.LookupNetIP(ctx, "ip", c.Public.Host)
		if e != nil {
			p.close()
			return e
		}
		excluded = append(excluded, ips...)
	}
	dial := p.forwardDial(c.Interface, excluded)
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
	go srv.Serve(ctx, l, false)
	return nil
}
func (p *Provider) startPublic(ctx context.Context, c Public, srv *Server) error {
	if c.Port == 0 || c.HTTPS == 0 || c.HTTPS == c.Port {
		return errors.New("需要两个不同的 TLS 端口")
	}
	ip, e := netip.ParseAddr(c.Bind)
	if e != nil || !ip.IsGlobalUnicast() || identity.Subnet.Contains(ip) {
		return errors.New("请指定物理网卡的监听地址")
	}
	cert, e := tls.LoadX509KeyPair(c.Cert, c.Key)
	if e != nil {
		return e
	}
	chain := x509.NewCertPool()
	for _, b := range cert.Certificate[1:] {
		ca, e := x509.ParseCertificate(b)
		if e != nil {
			return e
		}
		chain.AddCert(ca)
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return e
	}
	if _, e = leaf.Verify(x509.VerifyOptions{DNSName: c.Host, Intermediates: chain}); e != nil {
		return e
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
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
	defer p.mu.RUnlock()
	for _, t := range p.cfg.Tickets {
		if r.URL.Path != "/s/"+t.Token {
			continue
		}
		w.Header().Set("Content-Type", "application/yaml")
		w.Write(Subscription(p.cfg.Name, p.cfg.Public.Host, p.cfg.Public.Port, t.Grant, true))
		return
	}
	http.NotFound(w, r)
}
func Subscription(name, host string, port uint16, g Grant, public bool) []byte {
	// JSON is also valid YAML and preserves user-supplied labels as data.
	node := map[string]any{"name": name, "type": "socks5", "server": host, "port": port, "username": g.User, "password": g.Password, "udp": !public}
	if public {
		node["tls"] = true
		node["sni"] = host
		node["skip-cert-verify"] = false
	}
	v, _ := json.MarshalIndent(map[string]any{"proxies": []any{node}, "rules": []string{"MATCH," + name}}, "", "  ")
	return v
}
func (p *Provider) Issue(ctx context.Context, label string) (string, error) {
	cfg := p.Config()
	pub := cfg.Public
	if pub.Host == "" || label == "" {
		return "", errors.New("请先设置受信任的 TLS 公网入口并指定授权名称")
	}
	base := "https://" + net.JoinHostPort(pub.Host, strconv.Itoa(int(pub.HTTPS)))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", base+"/ready", nil)
	if e != nil {
		return "", e
	}
	h := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := h.Do(req)
	if e != nil {
		return "", e
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		return "", errors.New("订阅入口不可用")
	}
	d := tls.Dialer{Config: &tls.Config{ServerName: pub.Host, MinVersion: tls.VersionTLS12}}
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
	if _, ok := p.cfg.Tickets[label]; ok {
		return "", errors.New("授权名称已存在")
	}
	t := Ticket{label, rand.Text(), Grant{rand.Text(), rand.Text()}}
	p.cfg.Tickets[label] = t
	if e = identity.Write(p.file, p.cfg); e != nil {
		delete(p.cfg.Tickets, label)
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
