package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"norain.local/norain/internal/network/tunnel"
)

type mapping struct {
	name  string
	until time.Time
}
type Engine struct {
	selectDial                 DialFunc
	dnsAddr                    netip.Addr
	dnsUpstream                []netip.Addr
	dnsLocal                   DialFunc
	ctx                        context.Context
	cancel                     context.CancelFunc
	stack                      *stack.Stack
	ep                         *channel.Endpoint
	t                          *tunnel.Tunnel
	policy                     Policy
	bypass                     map[netip.Addr]bool
	lookup                     func(string) (Exit, bool)
	direct                     DialFunc
	mu                         sync.Mutex
	cache                      map[netip.Addr]mapping
	last                       string
	decision                   string
	directCount, exitCount     atomic.Uint64
	slots                      chan struct{}
	tcp, udp, rejected, failed atomic.Uint64
	done                       chan struct{}
}

func Run(ctx context.Context, t *tunnel.Tunnel, p Policy, lookup func(string) (Exit, bool), direct DialFunc) (*Engine, error) {
	return RunSelected(ctx, t, p, lookup, direct, nil)
}

const AutoExit = "@fastest"

func RunSelected(ctx context.Context, t *tunnel.Tunnel, p Policy, lookup func(string) (Exit, bool), direct, selected DialFunc) (*Engine, error) {
	ctx, cancel := context.WithCancel(ctx)
	e := &Engine{ctx: ctx, cancel: cancel, ep: channel.New(512, tunnel.MTU, ""), t: t, policy: p, lookup: lookup, direct: direct, cache: map[netip.Addr]mapping{}, slots: make(chan struct{}, 512), done: make(chan struct{})}
	var err error
	e.selectDial = selected
	e.stack, err = core.CreateStack(&core.Config{LinkEndpoint: e.ep, TransportHandler: e, ICMPHandler: e})
	if err != nil {
		cancel()
		e.ep.Close()
		return nil, err
	}
	t.SetHandler(e.inject)
	go func() {
		defer close(e.done)
		for {
			p := e.ep.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			err := t.Deliver(v.AsSlice())
			v.Release()
			if err != nil {
				return
			}
		}
	}()
	return e, nil
}

// Proxy mode has no ICMP transport. Never fake a successful Internet ping.
func (e *Engine) HandlePacket(adapter.Packet) bool { return true }
func (e *Engine) Close() {
	e.t.SetHandler(nil)
	e.cancel()
	<-e.done
	e.stack.Close()
	e.ep.Close()
}
func (e *Engine) inject(data []byte) {
	proto := ipv4.ProtocolNumber
	if data[0]>>4 == 6 {
		proto = ipv6.ProtocolNumber
	} else if data[0]>>4 != 4 {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), data...))})
	e.ep.InjectInbound(proto, pkt)
	pkt.DecRef()
}
func (e *Engine) HandleTCP(c adapter.TCPConn) { e.tcp.Add(1); e.flow("tcp", c) }
func (e *Engine) HandleUDP(c adapter.UDPConn) { e.udp.Add(1); e.flow("udp", c) }
func (e *Engine) UpdatePolicy(p Policy) {
	e.mu.Lock()
	e.policy = p
	e.mu.Unlock()
}
func (e *Engine) Stats() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return fmt.Sprintf("TCP %d · UDP %d · 直连 %d · 出口 %d · 拒绝 %d · 失败 %d  %s  %s", e.tcp.Load(), e.udp.Load(), e.directCount.Load(), e.exitCount.Load(), e.rejected.Load(), e.failed.Load(), e.decision, e.last)
}
func (e *Engine) record(err error) { e.failed.Add(1); e.mu.Lock(); e.last = err.Error(); e.mu.Unlock() }

// exitTarget prefers the learned domain name so the exit resolves the name
// itself. An empty name falls back to the numeric destination.
func exitTarget(dst netip.AddrPort, name string) string {
	if name == "" {
		return dst.String()
	}
	return net.JoinHostPort(name, strconv.Itoa(int(dst.Port())))
}
func (e *Engine) flow(proto string, c net.Conn) {
	select {
	case e.slots <- struct{}{}:
	default:
		c.Close()
		return
	}
	go func() {
		defer func() { <-e.slots; c.Close() }()
		dst, err := netip.ParseAddrPort(c.LocalAddr().String())
		if err != nil {
			e.record(err)
			return
		}
		if e.isDNS(dst) {
			if proto == "udp" {
				e.dnsServeUDP(c)
			} else {
				e.dnsServeTCP(c)
			}
			return
		}
		e.mu.Lock()
		v := e.cache[dst.Addr()]
		policy := e.policy
		bypass := e.bypass[dst.Addr().Unmap()]
		e.mu.Unlock()
		name := ""
		if time.Now().Before(v.until) {
			name = v.name
		}
		// Identify the host before applying the ordered rules. The original
		// bytes are forwarded once, whichever path the policy chooses.
		var first []byte
		literal := false
		if proto == "tcp" && !bypass {
			first = e.peek(c, dst.Port())
			if host := sniffHost(first); net.ParseIP(host) != nil {
				// A numeric Host is not a domain. Keep the DNS hint for routing
				// but never redirect a literal request to another destination.
				literal = true
			} else if host != "" {
				name = host
			}
		}
		action, reason := Direct, "组网路径"
		if !bypass {
			action, reason = policy.Decision(dst.Addr(), name)
		}
		label := "出口"
		switch action {
		case Direct:
			label = "直连"
			e.directCount.Add(1)
		case Reject:
			label = "拒绝"
		default:
			e.exitCount.Add(1)
		}
		e.mu.Lock()
		e.decision = "最近判定 " + label + " · " + reason
		e.mu.Unlock()
		ctx, cancel := context.WithTimeout(e.ctx, 12*time.Second)
		var out net.Conn
		// Exit-bound flows carry the domain name learned from DNS so the exit
		// resolves it with its own resolver instead of the local, possibly
		// poisoned answer. Direct flows keep dialing the locally resolved IP.
		target := exitTarget(dst, name)
		if literal || proto == "udp" {
			target = dst.String()
		}
		switch action {
		case Reject:
			e.rejected.Add(1)
			cancel()
			return
		case Direct:
			out, err = e.direct(ctx, proto, dst.String())
		case AutoExit:
			if e.selectDial == nil {
				err = errors.New("自动出口不可用")
			} else {
				out, err = e.selectDial(ctx, proto, target)
			}
		default:
			if x, ok := e.lookup(action); ok {
				out, err = x.Dial(ctx, e.t, proto, target)
			} else {
				err = errors.New("代理出口不可用，已停止该流量")
			}
		}
		cancel()
		if err != nil {
			e.record(err)
			return
		}
		defer out.Close()
		if proto == "tcp" {
			if len(first) > 0 {
				if _, err := out.Write(first); err != nil {
					e.record(err)
					return
				}
			}
			bridge(e.ctx, c, out)
			return
		}
		e.relayUDP(c, out, dst.Port() == 53)
	}()
}
func (e *Engine) relayUDP(c, out net.Conn, dns bool) {
	stop := context.AfterFunc(e.ctx, func() { c.Close(); out.Close() })
	defer stop()
	var queryMu sync.Mutex
	queries := map[uint16]string{}
	copyOne := func(dst, src net.Conn, reply bool) {
		defer dst.Close()
		defer src.Close()
		b := make([]byte, 65535)
		for {
			src.SetReadDeadline(time.Now().Add(90 * time.Second))
			n, err := src.Read(b)
			if err != nil {
				return
			}
			if dns {
				var m dnsmessage.Message
				if m.Unpack(b[:n]) == nil && len(m.Questions) == 1 {
					name := strings.TrimSuffix(strings.ToLower(m.Questions[0].Name.String()), ".")
					queryMu.Lock()
					if !reply && !m.Header.Response && len(queries) < 128 {
						queries[m.ID] = name
					}
					if reply && m.Header.Response && queries[m.ID] == name {
						delete(queries, m.ID)
						e.learn(name, m.Answers)
					}
					queryMu.Unlock()
				}
			}
			if _, err = dst.Write(b[:n]); err != nil {
				return
			}
		}
	}
	go copyOne(c, out, true)
	copyOne(out, c, false)
}

// Only cache answers matching a query on this UDP association. A shared IP
// with conflicting names falls back to IP rules until the shorter TTL expires.
func (e *Engine) learn(name string, answers []dnsmessage.Resource) {
	e.mu.Lock()
	defer e.mu.Unlock()
	allowed := map[string]bool{name: true}
	now := time.Now()
	for _, r := range answers {
		if !allowed[strings.TrimSuffix(strings.ToLower(r.Header.Name.String()), ".")] {
			continue
		}
		var ip netip.Addr
		switch v := r.Body.(type) {
		case *dnsmessage.CNAMEResource:
			allowed[strings.TrimSuffix(strings.ToLower(v.CNAME.String()), ".")] = true
			continue
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(v.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(v.AAAA)
		default:
			continue
		}
		m := mapping{name, now.Add(time.Duration(min(r.Header.TTL, 300)) * time.Second)}
		if old, ok := e.cache[ip]; ok && old.name != name && now.Before(old.until) {
			m.name = ""
			if old.until.Before(m.until) {
				m.until = old.until
			}
		}
		if len(e.cache) >= 4096 {
			for k, v := range e.cache {
				if !v.until.After(now) {
					delete(e.cache, k)
				}
			}
		}
		if len(e.cache) < 4096 {
			e.cache[ip] = m
		}
	}
}
