package network

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"golang.org/x/net/websocket"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/physical"
	"norain.local/norain/internal/resourceguard"
)

type hello struct {
	Observed  string `json:",omitempty"`
	Peers     []netip.Addr
	STUN      []string
	TURN      grant
	Offer     json.RawMessage `json:",omitempty"`
	Endpoints json.RawMessage `json:",omitempty"`
}

type message struct {
	Roster *identity.Roster `json:",omitempty"`
	Hello  *hello           `json:",omitempty"`
	Signal *signal          `json:",omitempty"`
}

type link struct {
	remote      netip.Addr
	peer        netip.Addr
	ws          *websocket.Conn
	out         chan message
	stop        chan struct{}
	hello       hello
	health      map[string]*health
	source      string
	agreed      agreement
	nextHints   time.Time
	nextAccept  time.Time
	advertised  *endpointHint
	cacheSaved  bool
	observation *endpointHint
}

func (l *link) send(m message) {
	select {
	case l.out <- m:
	default:
		l.ws.SetDeadline(time.Now())
	}
}

func (n *Node) tlsConfig(peer *identity.Member) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{n.keys.Device.Cert}, PrivateKey: n.keys.Signer()}}, SessionTicketsDisabled: true}
	pool := x509.NewCertPool()
	if peer != nil {
		cert, _ := x509.ParseCertificate(peer.Cert)
		pool.AddCert(cert)
		cfg.RootCAs = pool
		cfg.ServerName = "norain.invalid"
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if !bytes.Equal(cs.PeerCertificates[0].Raw, peer.Cert) {
				return errUnexpectedPeer
			}
			return nil
		}
	} else {
		for _, m := range n.roster.Members {
			if m.IP != n.me.IP {
				cert, _ := x509.ParseCertificate(m.Cert)
				pool.AddCert(cert)
			}
		}
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	}
	return cfg
}

func (n *Node) serve(ln net.Listener) {
	ws := websocket.Server{Handler: func(c *websocket.Conn) {
		leaf := c.Request().TLS.PeerCertificates[0]
		for _, m := range n.roster.Members {
			if bytes.Equal(m.Cert, leaf.Raw) && m.IP != n.me.IP {
				n.communicate(m.IP, c, "inbound", netip.Addr{})
				return
			}
		}
	}}
	mux := http.NewServeMux()
	mux.Handle("/mesh", ws)
	s := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	defer s.Close()
	go func() { <-n.ctx.Done(); s.Close() }()
	if e := s.Serve(tls.NewListener(ln, n.tlsConfig(nil))); e != nil && !errors.Is(e, http.ErrServerClosed) {
		n.fail(e)
	}
}

func (n *Node) SetPhysical(dev *net.Interface) {
	old := n.physical.Swap(dev)
	if (old == nil) != (dev == nil) || old != nil && (old.Index != dev.Index || old.Name != dev.Name) {
		n.routeChanged.Store(true)
	}
}
func (n *Node) dialer(addr string) (*net.Dialer, error) {
	return n.boundDialer(addr, physical.Route, resourceguard.CaptureInterface)
}

// Decide once per control connection or STUN probe. Do not cache another
// process's lease or route across redials, sleep or interface changes.
func (n *Node) boundDialer(addr string, route func(netip.AddrPort, string) (*net.Interface, bool, error), capture func() (*net.Interface, error)) (*net.Dialer, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !identity.ValidAddress(addr) {
		return nil, errors.New("无效的物理控制地址")
	}
	d := new(net.Dialer)
	if ap.Addr().IsLoopback() {
		return d, nil
	}
	if !n.allowed(ap.Addr()) {
		return nil, errors.New("禁止向网内或测试范围外地址发送控制流量")
	}
	dev := n.physical.Load()
	if dev == nil {
		// Resolve before checking the lease. The route may already point to
		// the other node's TUN; physical.Route rejects that source. A later
		// capture cannot reroute a socket pinned to the original device.
		selected, onLink, routeErr := route(ap, n.opt.TunName)
		owner, err := capture()
		if err != nil {
			return nil, err
		}
		dev, err = chooseInterface(selected, onLink, routeErr, owner)
		if err != nil {
			return nil, err
		}
	}
	if dev == nil || dev.Index <= 0 || dev.Name == "" || dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagLoopback != 0 {
		return nil, errors.New("无法确认控制流量的物理网卡")
	}
	physical.Bind(d, dev, ap.Addr().Is4())
	return d, nil
}

// Preserve a direct LAN route on a second NIC. For everything else prefer
// the physical device published by the capturing process.
func chooseInterface(selected *net.Interface, onLink bool, routeErr error, owner *net.Interface) (*net.Interface, error) {
	if owner != nil && (!onLink || routeErr != nil) {
		return owner, nil
	}
	return selected, routeErr
}

func (n *Node) dial(m identity.Member, target string) error {
	ctx, cancel := context.WithTimeout(n.ctx, 4*time.Second)
	defer cancel()
	cfg, e := websocket.NewConfig("wss://"+target+"/mesh", "https://norain.invalid/")
	if e != nil {
		return e
	}
	cfg.TlsConfig = n.tlsConfig(&m)
	cfg.Dialer, e = n.dialer(target)
	if e != nil {
		return e
	}
	c, e := cfg.DialContext(ctx)
	if e != nil {
		return e
	}
	defer c.Close()
	source := "registered"
	if target != m.Address {
		source = "discovered"
	}
	n.communicate(m.IP, c, source, netip.MustParseAddrPort(target).Addr())
	return nil
}

func (n *Node) communicate(peer netip.Addr, c *websocket.Conn, source string, remote netip.Addr) {
	c.MaxPayloadBytes = 512 << 10
	l := &link{peer: peer, ws: c, out: make(chan message, 128), stop: make(chan struct{}), health: map[string]*health{}}
	l.remote, l.source, l.agreed.state = remote, source, "pending"
	if req := c.Request(); req != nil {
		if ep, e := netip.ParseAddrPort(req.RemoteAddr); e == nil {
			l.remote = ep.Addr().Unmap()
		}
	}
	if !n.post(func() {
		if old := n.links[peer]; old != nil {
			// Resolve simultaneous dials identically on both ends.
			preferClient := n.me.IP.Less(peer)
			if old.ws.IsClientConn() == preferClient || c.IsClientConn() != preferClient {
				c.SetDeadline(time.Now())
				close(l.stop)
				return
			}
			old.ws.SetDeadline(time.Now())
			close(old.stop)
		}
		if l.source == "discovered" {
			p := n.control[peer]
			for _, c := range p.cache {
				if c.Target == p.lastTarget {
					l.source = "cached"
					break
				}
			}
		}
		n.links[peer] = l
		n.control[peer].connected(time.Now())
		delete(n.diagnostics, peer)
		l.send(message{Roster: &n.roster})
		n.announce()
	}) {
		return
	}
	defer n.post(func() {
		if n.links[peer] == l {
			delete(n.links, peer)
			plan := n.control[peer]
			plan.disconnected(time.Now(), n.opt.ControlRetry != nil)
			if l.agreed.state == "incompatible" {
				plan.blocked, plan.incompatible = true, true
				plan.next = time.Time{}
				plan.reason = "双方没有共同的控制协议版本，已暂停自动重试"
			}
			n.scheduleControl(plan)
			close(l.stop)
			n.announce()
		}
	})
	go func() {
		defer c.Close()
		for {
			select {
			case <-n.ctx.Done():
				return
			case <-l.stop:
				return
			case m := <-l.out:
				c.SetWriteDeadline(time.Now().Add(3 * time.Second))
				if websocket.JSON.Send(c, m) != nil {
					return
				}
			}
		}
	}()
	for {
		c.SetReadDeadline(time.Now().Add(8 * time.Second))
		var msg message
		if websocket.JSON.Receive(c, &msg) != nil {
			return
		}
		if !n.post(func() {
			if n.links[peer] == l {
				n.handle(l, msg)
			}
		}) {
			return
		}
	}
}

func (n *Node) announce() {
	peers := make([]netip.Addr, 0, len(n.links))
	for ip := range n.links {
		peers = append(peers, ip)
	}
	now := time.Now()
	for ip, l := range n.links {
		h := &hello{Peers: peers, STUN: n.opt.STUN, TURN: n.grants[ip], Offer: n.offer}
		if l.agreed.endpoints() && !now.Before(l.nextHints) {
			h.Endpoints = n.endpointSnapshot(l.peer, now)
			if l.remote.IsValid() && l.ws != nil && !l.ws.IsClientConn() {
				h.Observed = l.remote.String()
			}
			l.nextHints = now.Add(5 * time.Second)
		}
		l.send(message{Hello: h})
	}
}

func (n *Node) handle(l *link, msg message) {
	if l.agreed.state == "incompatible" {
		return
	}
	switch {
	case msg.Roster != nil:
		r := msg.Roster
		if r.Version > n.roster.Version && r.Verify(n.roster.Owner()) == nil && n.opt.Update != nil {
			if err := n.opt.Update(*r); err != nil {
				n.fail(err)
			} else {
				n.fail(ErrUpdated)
			}
		}
	case msg.Hello != nil:
		h := msg.Hello
		if len(h.Peers) > 254 || len(h.STUN) > 4 {
			return
		}
		for _, s := range h.STUN {
			if !identity.ValidAddress(s) {
				return
			}
		}
		if h.TURN.Address != "" && !identity.ValidAddress(h.TURN.Address) {
			return
		}
		if l.agreed.state == "pending" {
			l.agreed = negotiate(h.Offer)
			if l.agreed.state == "incompatible" {
				l.ws.SetDeadline(time.Now())
				// A concurrent read may reset its deadline. Close the socket
				// explicitly without blocking the event loop on a close frame.
				go l.ws.Close()
				return
			}
		}
		now := time.Now()
		if l.agreed.state == "negotiated" {
			n.remember(l, now)
		}
		if l.agreed.endpoints() && h.Observed != "" && l.ws != nil && l.ws.IsClientConn() {
			n.observePublic(l, h.Observed, now)
		}
		if l.agreed.endpoints() && len(h.Endpoints) != 0 {
			n.acceptHints(l, h, now)
		}
		h.Offer, h.Endpoints = nil, nil
		l.hello = *h
		n.probeSTUN(l, now)
	case msg.Signal != nil:
		n.handleSignal(l, *msg.Signal)
	}
}
