package proxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/physical"
)

// Remote DNS requests must stay on the authorized exit even during fallback.
var remoteDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}

// SetDNS configures the virtual DNS endpoint on the TUN interface. Queries to
// it are split by policy: direct names use the host's original resolvers,
// proxied names are resolved through the exit.
func (e *Engine) SetDNS(addr netip.Addr, upstream []netip.Addr, local DialFunc) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dnsAddr = addr
	e.dnsUpstream = slices.Clone(upstream)
	e.dnsLocal = local
}

func (e *Engine) isDNS(dst netip.AddrPort) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dnsAddr.IsValid() && dst.Addr().Unmap() == e.dnsAddr && dst.Port() == 53
}

func (e *Engine) dnsServeUDP(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 65535)
	slots := make(chan struct{}, 64)
	for {
		_ = c.SetReadDeadline(time.Now().Add(45 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		select {
		case slots <- struct{}{}:
		default:
			continue
		}
		go func() {
			defer func() { <-slots }()
			if reply := e.dnsResolve(e.ctx, q); reply != nil {
				_, _ = c.Write(reply)
			}
		}()
	}
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint16(size[:])
	if n < 12 {
		return nil, io.ErrUnexpectedEOF
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
func writeDNSFrame(w io.Writer, b []byte) error {
	if len(b) > 65535 || len(b) < 12 {
		return io.ErrShortBuffer
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(b)))
	frame = append(frame, b...)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

func (e *Engine) dnsServeTCP(c net.Conn) {
	for {
		c.SetDeadline(time.Now().Add(30 * time.Second))
		q, err := readDNSFrame(c)
		if err != nil {
			return
		}
		if err = writeDNSFrame(c, e.dnsResolve(e.ctx, q)); err != nil {
			return
		}
	}
}

// Return whether to retry the same resolver over TCP.
func exchangeDNS(ctx context.Context, dial DialFunc, proto, address string, query []byte, req *dnsmessage.Message) ([]byte, bool) {
	c, err := dial(ctx, proto, address)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		c.SetDeadline(d)
	}
	var b []byte
	if proto == "tcp" {
		if writeDNSFrame(c, query) != nil {
			return nil, false
		}
		b, err = readDNSFrame(c)
	} else {
		if _, err = c.Write(query); err != nil {
			return nil, false
		}
		b = make([]byte, 65535)
		var n int
		n, err = c.Read(b)
		b = b[:n]
	}
	if err != nil || len(b) < 12 {
		return nil, false
	}
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || !h.Response || h.ID != req.ID || h.OpCode != req.OpCode {
		return nil, false
	}
	q, err := p.Question()
	want := req.Questions[0]
	if err != nil || q.Type != want.Type || q.Class != want.Class || !strings.EqualFold(q.Name.String(), want.Name.String()) {
		return nil, false
	}
	if h.Truncated {
		return nil, proto == "udp"
	}
	if h.RCode == dnsmessage.RCodeServerFailure || h.RCode == dnsmessage.RCodeRefused {
		return nil, false
	}
	return b, false
}

func (e *Engine) dnsResolve(parent context.Context, query []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(query) != nil || m.Response || len(m.Questions) != 1 {
		return nil
	}
	name := strings.TrimSuffix(strings.ToLower(m.Questions[0].Name.String()), ".")
	e.mu.Lock()
	policy, upstream, dial := e.policy, e.dnsUpstream, e.dnsLocal
	e.mu.Unlock()
	action, _ := policy.Decision(netip.Addr{}, name)
	switch action {
	case Reject:
		return dnsError(m, dnsmessage.RCodeNameError)
	case Direct:
	default:
		upstream = remoteDNS
		dial = e.selectDial
		if action != AutoExit {
			if x, ok := e.lookup(action); ok {
				dial = func(ctx context.Context, proto, target string) (net.Conn, error) {
					return x.Dial(ctx, e.t, proto, target)
				}
			} else {
				dial = nil
			}
		}
	}
	if dial == nil {
		return dnsError(m, dnsmessage.RCodeServerFailure)
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	// Switch resolvers on timeout, retry truncated answers immediately over TCP.
	for _, proto := range []string{"udp", "tcp"} {
		for _, ip := range upstream[:min(2, len(upstream))] {
			if ctx.Err() != nil {
				break
			}
			address := net.JoinHostPort(ip.String(), "53")
			transport := proto
			for {
				sub, stop := context.WithTimeout(ctx, 2500*time.Millisecond)
				reply, truncated := exchangeDNS(sub, dial, transport, address, query, &m)
				stop()
				if truncated {
					transport = "tcp"
					continue
				}
				var response dnsmessage.Message
				if reply != nil && response.Unpack(reply) == nil && len(response.Questions) == 1 {
					if response.RCode == dnsmessage.RCodeSuccess {
						e.learn(name, response.Answers)
					}
					return reply
				}
				break
			}
		}
	}
	return dnsError(m, dnsmessage.RCodeServerFailure)
}

func dnsError(q dnsmessage.Message, rcode dnsmessage.RCode) []byte {
	resp := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RCode: rcode},
		Questions: q.Questions,
	}
	out, err := resp.Pack()
	if err != nil {
		return nil
	}
	return out
}

// Bind DNS for guest traffic to the physical interface as well as its data.
func physicalResolver(iface string, servers []netip.Addr) *net.Resolver {
	dial := LocalDial(iface)
	var next atomic.Uint32
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if len(servers) == 0 {
			return nil, net.ErrClosed
		}
		start := int((next.Add(1) - 1) % uint32(len(servers)))
		var last error
		for i := range servers {
			ip := servers[(i+start)%len(servers)]
			c, err := dial(ctx, network, netip.AddrPortFrom(ip, 53).String())
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}}
}

// LocalDial dials directly through the physical interface, allowing private
// and local destinations such as the host's own resolver.
func LocalDial(iface string) DialFunc {
	return func(ctx context.Context, proto, target string) (net.Conn, error) {
		dev, err := net.InterfaceByName(iface)
		if err != nil {
			return nil, err
		}
		addr, err := netip.ParseAddrPort(target)
		if err != nil {
			return nil, err
		}
		if physical.IsSharedInterface(dev.Name) || identity.IsVirtualIP(addr.Addr()) {
			return nil, errForwardChanged
		}
		d := net.Dialer{}
		physical.Bind(&d, dev, addr.Addr().Is4())
		return d.DialContext(ctx, proto, target)
	}
}
