// Package tunnel presents stable virtual endpoints to WireGuard. Each ICE
// connection transports whole WireGuard datagrams without an extra header.
package tunnel

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/conn"
)

type endpoint struct{ ip netip.Addr }

func (e endpoint) ClearSrc() {}

func (e endpoint) SrcToString() string { return "" }

func (e endpoint) DstToString() string { return e.ip.String() }

func (e endpoint) DstToBytes() []byte { return e.ip.AsSlice() }

func (e endpoint) DstIP() netip.Addr { return e.ip }

func (e endpoint) SrcIP() netip.Addr { return netip.Addr{} }

type packet struct {
	ip   netip.Addr
	data []byte
}

type Bind struct {
	mu      sync.RWMutex
	done    chan struct{}
	inbox   chan packet
	routes  map[netip.Addr]route
	traffic sync.Map
}

type route struct {
	conn  net.Conn
	bytes *atomic.Uint64
}
type traffic struct{ direct, relay atomic.Uint64 }

func (b *Bind) counter(ip netip.Addr, relay bool) *atomic.Uint64 {
	v, _ := b.traffic.LoadOrStore(ip, new(traffic))
	if relay {
		return &v.(*traffic).relay
	}
	return &v.(*traffic).direct
}

// Traffic counts encrypted datagrams on both directions, excluding ICE probes.
func (b *Bind) Traffic(ip netip.Addr) (uint64, uint64) {
	v, ok := b.traffic.Load(ip)
	if !ok {
		return 0, 0
	}
	t := v.(*traffic)
	return t.direct.Load(), t.relay.Load()
}

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	done := make(chan struct{})
	in := make(chan packet, 512)
	b.done = done
	b.inbox = in
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		case p := <-in:
			sizes[0] = copy(bufs[0], p.data)
			eps[0] = endpoint{p.ip}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func (b *Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		close(b.done)
		b.done = nil
		b.inbox = nil
	}
	return nil
}

func (b *Bind) SetMark(uint32) error { return nil }

func (b *Bind) BatchSize() int { return 1 }

func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ip, e := netip.ParseAddr(s)
	return endpoint{ip}, e
}

func (b *Bind) Route(ip netip.Addr, c net.Conn, relay bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.routes == nil {
		b.routes = make(map[netip.Addr]route)
	}
	if c == nil {
		delete(b.routes, ip)
	} else {
		b.routes[ip] = route{c, b.counter(ip, relay)}
	}
}

func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.RLock()
	c := b.routes[ep.DstIP()]
	b.mu.RUnlock()
	if c.conn == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		n, e := c.conn.Write(buf)
		c.bytes.Add(uint64(n))
		if e != nil {
			return e
		}
	}
	return nil
}

// Read both paths so the two sides need not switch at the exact same time.
func (b *Bind) Receive(ip netip.Addr, c net.Conn, relay bool) {
	count := b.counter(ip, relay)
	buf := make([]byte, 4096)
	for {
		n, e := c.Read(buf)
		if e != nil {
			return
		}
		count.Add(uint64(n))
		b.mu.RLock()
		in := b.inbox
		b.mu.RUnlock()
		select {
		case in <- packet{ip, append([]byte(nil), buf[:n]...)}:
		default:
		}
	}
}
