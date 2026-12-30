// Package proxy implements a single member-scoped SOCKS5 exit. TCP and UDP
// share destination resolution, address checks and physical egress selection.
package proxy

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	s "github.com/things-go/go-socks5/statute"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/physical"
	"norain.local/norain/internal/network/tunnel"
)

type Grant struct{ User, Password string }
type Exit struct {
	Name, ID string
	Address  netip.AddrPort
	Grant    Grant
}
type DialFunc func(context.Context, string, string) (net.Conn, error)

// Internet destinations are resolved once, then dialed by numeric IP. Reject
// local interfaces, internal ranges, link-local metadata and the mesh itself.
func Internet(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.Zone() != "" {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2001:db8::/32", "2002::/16"} {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}
func Egress(iface string, excluded []netip.Addr) DialFunc {
	return egressWithResolver(iface, excluded, net.DefaultResolver)
}

func egressWithResolver(iface string, excluded []netip.Addr, resolver *net.Resolver) DialFunc {
	return checkedEgress(iface, excluded, resolver, nil)
}

func checkedEgress(iface string, excluded []netip.Addr, resolver *net.Resolver, check func() error) DialFunc {
	return func(ctx context.Context, proto, target string) (net.Conn, error) {
		if physical.IsSharedInterface(iface) {
			return nil, errForwardChanged
		}
		ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		host, port, e := net.SplitHostPort(target)
		if e != nil || host == "" || port == "0" {
			return nil, errors.New("invalid destination")
		}
		ips, e := resolver.LookupNetIP(ctx, "ip", host)
		if e != nil {
			return nil, e
		}
		// Prefer AAAA and fall back to A: when the exit has no usable IPv6
		// address or the IPv6 dial fails, IPv4 is tried next.
		slices.SortStableFunc(ips, func(a, b netip.Addr) int {
			return cmp.Compare(v4Rank(a), v4Rank(b))
		})
		local, e := net.InterfaceAddrs()
		if e != nil {
			return nil, e
		}
		denied := slices.Clone(excluded)
		for _, a := range local {
			if p, e := netip.ParsePrefix(a.String()); e == nil {
				denied = append(denied, p.Addr().Unmap())
			}
		}
		var device *net.Interface
		if iface != "" {
			device, e = net.InterfaceByName(iface)
			if e != nil {
				return nil, e
			}
		}
		var candidates []netip.Addr
		for _, ip := range ips {
			ip = ip.Unmap()
			if !Internet(ip) || slices.Contains(denied, ip) {
				continue
			}
			candidates = append(candidates, ip)
		}
		// Don't wait for all AAAA records to time out before trying IPv4.
		if len(candidates) > 2 && candidates[0].Is6() {
			if i := slices.IndexFunc(candidates, netip.Addr.Is4); i > 1 {
				candidates[1], candidates[i] = candidates[i], candidates[1]
			}
		}
		var last error = errors.New("destination not permitted")
		for i, ip := range candidates {
			d := net.Dialer{}
			if device != nil {
				addrs, e := device.Addrs()
				if e != nil {
					return nil, e
				}
				for _, a := range addrs {
					p, e := netip.ParsePrefix(a.String())
					if e != nil || p.Addr().Is4() != ip.Is4() || !physical.Underlay(p.Addr()) {
						continue
					}
					if proto == "tcp" {
						d.LocalAddr = &net.TCPAddr{IP: p.Addr().AsSlice()}
					} else {
						d.LocalAddr = &net.UDPAddr{IP: p.Addr().AsSlice()}
					}
					break
				}
				if d.LocalAddr == nil {
					// No address of this family on the exit interface, try the next.
					continue
				}
				physical.Bind(&d, device, ip.Is4())
			}
			// DNS lookup and previous connection attempts may take seconds.
			if check != nil {
				if err := check(); err != nil {
					return nil, err
				}
			}
			dctx := ctx
			var stop context.CancelFunc
			if i < len(candidates)-1 {
				wait := 4 * time.Second
				if i == 0 && ip.Is6() && candidates[1].Is4() {
					wait = 1200 * time.Millisecond
				}
				dctx, stop = context.WithTimeout(ctx, wait)
			}
			c, e := d.DialContext(dctx, proto, net.JoinHostPort(ip.String(), port))
			if stop != nil {
				stop()
			}
			if e == nil {
				return c, nil
			}
			last = e
		}
		return nil, last
	}
}

// v4Rank orders IPv6 addresses before IPv4 ones (AAAA before A).
func v4Rank(ip netip.Addr) int {
	if ip.Unmap().Is4() {
		return 1
	}
	return 0
}

type Server struct {
	Tunnel    *tunnel.Tunnel
	Dial      DialFunc
	Authorize func(netip.Addr, string, bool) (Grant, bool)
	slots     chan struct{}
}

func NewServer(t *tunnel.Tunnel, dial DialFunc, auth func(netip.Addr, string, bool) (Grant, bool)) *Server {
	return &Server{t, dial, auth, make(chan struct{}, 192)}
}
func (srv *Server) Serve(ctx context.Context, l net.Listener, public bool) {
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		srv.dispatch(ctx, c, public)
	}
}
func (srv *Server) dispatch(ctx context.Context, c net.Conn, public bool) {
	select {
	case srv.slots <- struct{}{}:
		go func() { defer func() { <-srv.slots }(); srv.handle(ctx, c, public) }()
	default:
		c.Close()
	}
}
func reply(c net.Conn, code byte, addr string) error {
	target, e := s.ParseAddrSpec(addr)
	if e != nil {
		return e
	}
	_, e = c.Write((s.Reply{Version: 5, Response: code, BndAddr: target}).Bytes())
	return e
}
func (srv *Server) handle(ctx context.Context, c net.Conn, public bool) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	source, e := netip.ParseAddrPort(c.RemoteAddr().String())
	if e != nil {
		return
	}
	method, e := s.ParseMethodRequest(c)
	if e != nil || method.Ver != 5 || !slices.Contains(method.Methods, byte(2)) {
		c.Write([]byte{5, 255})
		return
	}
	if _, e = c.Write([]byte{5, 2}); e != nil {
		return
	}
	auth, e := s.ParseUserPassRequest(c)
	if e != nil || auth.Ver != 1 {
		return
	}
	ip := source.Addr().Unmap()
	grant, ok := srv.Authorize(ip, string(auth.User), public)
	if !ok || grant.User != string(auth.User) || subtle.ConstantTimeCompare([]byte(grant.Password), auth.Pass) != 1 {
		c.Write([]byte{1, 1})
		return
	}
	if _, e = c.Write([]byte{1, 0}); e != nil {
		return
	}
	req, e := s.ParseRequest(c)
	if e != nil || req.Reserved != 0 {
		return
	}
	const none = "0.0.0.0:0"
	switch req.Command {
	case s.CommandConnect:
		remote, e := srv.Dial(ctx, "tcp", req.DstAddr.String())
		if e != nil {
			log.Printf("proxy dial %s: %v", req.DstAddr.String(), e)
			reply(c, s.RepRuleFailure, none)
			return
		}
		defer remote.Close()
		if reply(c, 0, none) != nil {
			return
		}
		c.SetDeadline(time.Time{})
		bridge(ctx, c, remote)
	case s.CommandAssociate:
		if public {
			reply(c, s.RepCommandNotSupported, none)
			return
		}
		srv.associate(ctx, c, ip)
	default:
		reply(c, s.RepCommandNotSupported, none)
	}
}
func bridge(ctx context.Context, a, b net.Conn) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	copyOne := func(dst, src net.Conn) {
		_, e := io.Copy(dst, src)
		if v, ok := dst.(interface{ CloseWrite() error }); ok && e == nil {
			v.CloseWrite()
		} else {
			stop()
		}
	}
	done := make(chan struct{}, 2)
	go func() { copyOne(a, b); done <- struct{}{} }()
	go func() { copyOne(b, a); done <- struct{}{} }()
	select {
	case <-ctx.Done():
	case <-done:
		select {
		case <-done:
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
		}
	}
	a.Close()
	b.Close()
}
func (srv *Server) associate(ctx context.Context, c net.Conn, ip netip.Addr) {
	relay, e := srv.Tunnel.ListenUDP(0)
	if e != nil {
		reply(c, 1, "0.0.0.0:0")
		return
	}
	defer relay.Close()
	addr, err := netip.ParseAddrPort(relay.LocalAddr().String())
	if err != nil {
		reply(c, 1, "0.0.0.0:0")
		return
	}
	remove, err := allowRelay(srv.Tunnel, ip, addr.Port())
	if err != nil {
		log.Printf("UDP firewall: %v", err)
		reply(c, 1, "0.0.0.0:0")
		return
	}
	defer remove()
	if reply(c, 0, relay.LocalAddr().String()) != nil {
		return
	}
	c.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _, _ = io.Copy(io.Discard, c); cancel(); relay.Close() }()
	var flows sync.Map
	defer flows.Range(func(_, v any) bool { v.(net.Conn).Close(); return true })
	var client net.Addr
	buf := make([]byte, 65535)
	slots := make(chan struct{}, 32)
	for ctx.Err() == nil {
		relay.SetReadDeadline(time.Now().Add(2 * time.Minute))
		n, a, e := relay.ReadFrom(buf)
		if e != nil {
			return
		}
		src, e := netip.ParseAddrPort(a.String())
		if e != nil || src.Addr().Unmap() != ip || (client != nil && client.String() != a.String()) {
			continue
		}
		d, e := s.ParseDatagram(buf[:n])
		if e != nil || d.Frag != 0 || buf[0] != 0 || buf[1] != 0 {
			continue
		}
		if client == nil {
			client = a
		}
		target := d.DstAddr.String()
		v, ok := flows.Load(target)
		if !ok {
			select {
			case slots <- struct{}{}:
			default:
				continue
			}
			out, e := srv.Dial(ctx, "udp", target)
			if e != nil {
				<-slots
				continue
			}
			flows.Store(target, out)
			v = out
			go func() {
				defer func() { flows.Delete(target); out.Close(); <-slots }()
				b := make([]byte, 65535)
				for {
					out.SetReadDeadline(time.Now().Add(90 * time.Second))
					n, e := out.Read(b)
					if e != nil {
						return
					}
					packet, e := s.NewDatagram(out.RemoteAddr().String(), b[:n])
					if e != nil {
						return
					}
					if _, e = relay.WriteTo(packet.Bytes(), a); e != nil {
						return
					}
				}
			}()
		}
		_, _ = v.(net.Conn).Write(d.Data)
	}
}
func (x Exit) Dial(ctx context.Context, t *tunnel.Tunnel, proto, target string) (net.Conn, error) {
	if !identity.Subnet.Contains(x.Address.Addr()) || x.Address.Addr() == t.IP || x.Address.Port() == 0 {
		return nil, errors.New("not a remote member")
	}
	c, e := t.Dial(ctx, "tcp", x.Address)
	if e != nil {
		return nil, e
	}
	return x.handshake(ctx, t, c, proto, target)
}
func (x Exit) handshake(ctx context.Context, t *tunnel.Tunnel, c net.Conn, proto, target string) (net.Conn, error) {
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	if _, e := c.Write(s.NewMethodRequest(5, []byte{2}).Bytes()); e != nil {
		return nil, e
	}
	method, e := s.ParseMethodReply(c)
	if e != nil || method.Ver != 5 || method.Method != 2 {
		return nil, errors.New("SOCKS5 authentication unavailable")
	}
	if _, e = c.Write(s.NewUserPassRequest(1, []byte(x.Grant.User), []byte(x.Grant.Password)).Bytes()); e != nil {
		return nil, e
	}
	auth, e := s.ParseUserPassReply(c)
	if e != nil || auth.Ver != 1 || auth.Status != 0 {
		return nil, errors.New("SOCKS5 grant rejected")
	}
	cmd := s.CommandConnect
	dest := target
	if proto == "udp" {
		cmd = s.CommandAssociate
		dest = "0.0.0.0:0"
	}
	a, e := s.ParseAddrSpec(dest)
	if e != nil || len(a.FQDN) > 255 || a.Port < 0 || a.Port > 65535 {
		return nil, errors.New("invalid SOCKS5 destination")
	}
	if _, e = c.Write((s.Request{Version: 5, Command: cmd, DstAddr: a}).Bytes()); e != nil {
		return nil, e
	}
	r, e := s.ParseReply(c)
	if e != nil {
		return nil, e
	}
	if r.Response != 0 {
		return nil, fmt.Errorf("SOCKS5 denied, code %d", r.Response)
	}
	c.SetDeadline(time.Time{})
	if proto == "tcp" {
		ok = true
		return c, nil
	}
	bind, e := netip.ParseAddrPort(r.BndAddr.String())
	if e != nil || bind.Addr() != x.Address.Addr() || bind.Port() == 0 {
		return nil, errors.New("invalid UDP relay endpoint")
	}
	u, e := t.Dial(ctx, "udp", bind)
	if e != nil {
		return nil, e
	}
	ok = true
	wrapped := &udpClient{u, c, target}
	go func() { io.Copy(io.Discard, c); u.Close() }()
	return wrapped, nil
}

type udpClient struct {
	net.Conn
	control net.Conn
	target  string
}

func (u *udpClient) Close() error { u.control.Close(); return u.Conn.Close() }
func (u *udpClient) Write(b []byte) (int, error) {
	p, e := s.NewDatagram(u.target, b)
	if e != nil {
		return 0, e
	}
	if _, e = u.Conn.Write(p.Bytes()); e != nil {
		return 0, e
	}
	return len(b), nil
}
func (u *udpClient) Read(b []byte) (int, error) {
	buf := make([]byte, 65535)
	n, e := u.Conn.Read(buf)
	if e != nil {
		return 0, e
	}
	d, e := s.ParseDatagram(buf[:n])
	if e != nil || d.Frag != 0 {
		return 0, errors.New("invalid UDP relay response")
	}
	return copy(b, d.Data), nil
}
