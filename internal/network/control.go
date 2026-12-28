package network

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"golang.org/x/net/websocket"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/physical"
)

type hello struct {
	Peers []netip.Addr
	STUN  []string
	TURN  grant
}

type message struct {
	Roster *identity.Roster `json:",omitempty"`
	Hello  *hello           `json:",omitempty"`
	Signal *signal          `json:",omitempty"`
}

type link struct {
	remote netip.Addr
	peer   netip.Addr
	ws     *websocket.Conn
	out    chan message
	stop   chan struct{}
	hello  hello
	health map[string]*health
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
				return errors.New("unexpected peer certificate")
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
				n.communicate(m.IP, c)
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

func (n *Node) SetPhysical(dev *net.Interface) { n.physical.Store(dev) }
func (n *Node) dialer(addr string) *net.Dialer {
	d := new(net.Dialer)
	if dev := n.physical.Load(); dev != nil {
		if ap, e := netip.ParseAddrPort(addr); e == nil {
			physical.Bind(d, dev, ap.Addr().Is4())
		}
	}
	return d
}
func (n *Node) dial(m identity.Member) {
	ctx, cancel := context.WithTimeout(n.ctx, 4*time.Second)
	defer cancel()
	cfg, e := websocket.NewConfig("wss://"+m.Address+"/mesh", "https://norain.invalid/")
	if e != nil {
		return
	}
	cfg.TlsConfig = n.tlsConfig(&m)
	cfg.Dialer = n.dialer(m.Address)
	c, e := cfg.DialContext(ctx)
	if e != nil {
		n.post(func() {
			if n.links[m.IP] == nil {
				n.diagnostics[m.IP] = e.Error()
			}
		})
		return
	}
	defer c.Close()
	n.communicate(m.IP, c)
}

func (n *Node) communicate(peer netip.Addr, c *websocket.Conn) {
	c.MaxPayloadBytes = 512 << 10
	l := &link{peer: peer, ws: c, out: make(chan message, 128), stop: make(chan struct{}), health: map[string]*health{}}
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
		n.links[peer] = l
		delete(n.diagnostics, peer)
		l.send(message{Roster: &n.roster})
		n.announce()
	}) {
		return
	}
	defer n.post(func() {
		if n.links[peer] == l {
			delete(n.links, peer)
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
	for ip, l := range n.links {
		l.send(message{Hello: &hello{Peers: peers, STUN: n.opt.STUN, TURN: n.grants[ip]}})
	}
}

func (n *Node) handle(l *link, msg message) {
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
		l.hello = *h
		n.probeSTUN(l, time.Now())
	case msg.Signal != nil:
		n.handleSignal(l, *msg.Signal)
	}
}
