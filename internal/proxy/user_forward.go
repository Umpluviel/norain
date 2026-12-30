package proxy

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/physical"
)

// A userspace provider can outlive another profile's system proxy. Do not
// cache absence of capture, and do not consult the system resolver while the
// system proxy owns DNS. The caller supplies the cross-process lease reader.
type userForwarder struct {
	capture    func() (*net.Interface, error)
	device     func(string) (*net.Interface, error)
	dns        func(int) []netip.Addr
	configured string

	dnsMu    sync.Mutex
	cached   linkID
	resolver *net.Resolver
	until    time.Time

	mu       sync.Mutex
	live     map[*forwardConn]linkID
	watching bool
}

type linkID struct {
	name     string
	index    int
	hardware string
}

var errForwardChanged = errors.New("物理出口已变更，请重新连接")

func (f *userForwarder) current() (linkID, error) {
	dev, err := f.capture()
	if err != nil || dev == nil {
		return linkID{}, err
	}
	if dev.Index <= 0 || dev.Name == "" || physical.IsSharedInterface(dev.Name) || dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagLoopback != 0 {
		return linkID{}, errForwardChanged
	}
	return linkID{dev.Name, dev.Index, string(dev.HardwareAddr)}, nil
}

// A separately configured egress must not name the other profile's TUN.
func forwardingDevice(name string) (*net.Interface, error) {
	d, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := d.Addrs()
	if err != nil {
		return nil, err
	}
	if d.Flags&net.FlagUp == 0 || d.Flags&net.FlagLoopback != 0 || len(addrs) == 0 || physical.IsSharedInterface(d.Name) {
		return nil, errForwardChanged
	}
	for _, addr := range addrs {
		if p, e := netip.ParsePrefix(addr.String()); e == nil && (identity.IsVirtualIP(p.Addr()) || p.Addr() == netip.MustParsePrefix(proxyV6).Addr()) {
			return nil, errForwardChanged
		}
	}
	return d, nil
}

func (f *userForwarder) path(lease linkID, host string) (string, *net.Resolver, error) {
	if physical.IsSharedInterface(f.configured) {
		return "", nil, errForwardChanged
	}
	if lease == (linkID{}) {
		return f.configured, net.DefaultResolver, nil
	}
	dev := lease
	if f.configured != "" && f.configured != lease.name {
		d, err := f.device(f.configured)
		if err != nil {
			return "", nil, err
		}
		dev = linkID{d.Name, d.Index, string(d.HardwareAddr)}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		// Numeric SOCKS targets do not require a configured DNS server.
		return dev.name, physicalResolver(dev.name, nil), nil
	}
	f.dnsMu.Lock()
	defer f.dnsMu.Unlock()
	if f.cached != dev || time.Now().After(f.until) {
		var upstream []netip.Addr
		for _, addr := range f.dns(dev.index) {
			ip := addr.Unmap()
			if physical.Underlay(ip) && ip != netip.MustParseAddr("198.18.0.53") && ip != netip.MustParseAddr("fd66:6e6f:7261:696e::53") {
				upstream = append(upstream, ip)
			}
		}
		if len(upstream) == 0 {
			return "", nil, errors.New("无法确认物理出口的 DNS 服务器")
		}
		f.cached, f.resolver, f.until = dev, physicalResolver(dev.name, upstream), time.Now().Add(30*time.Second)
	}
	return dev.name, f.resolver, nil
}

func (f *userForwarder) unchanged(lease linkID) error {
	next, err := f.current()
	if err != nil {
		return err
	}
	if next != lease {
		return errForwardChanged
	}
	return nil
}

func (f *userForwarder) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	lease, err := f.current()
	if err != nil {
		return nil, err
	}
	_, resolver, err := f.path(lease, host)
	if err != nil {
		return nil, err
	}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err == nil {
		err = f.unchanged(lease)
	}
	return ips, err
}

func (f *userForwarder) dial(excluded []netip.Addr) DialFunc {
	return func(ctx context.Context, proto, target string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			return nil, err
		}
		lease, err := f.current()
		if err != nil {
			return nil, err
		}
		iface, resolver, err := f.path(lease, host)
		if err != nil {
			return nil, err
		}
		check := func() error { return f.unchanged(lease) }
		c, err := checkedEgress(iface, excluded, resolver, check)(ctx, proto, target)
		if err != nil {
			return nil, err
		}
		return f.track(lease, c)
	}
}

// Existing TCP and UDP connections cannot switch binding. Close them when
// ownership changes, sharing a single watcher only while there are live flows.
type forwardConn struct {
	net.Conn
	owner *userForwarder
}

func (c *forwardConn) CloseWrite() error {
	if tcp, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return tcp.CloseWrite()
	}
	return c.Close()
}

func (c *forwardConn) Close() error {
	c.owner.mu.Lock()
	delete(c.owner.live, c)
	c.owner.mu.Unlock()
	return c.Conn.Close()
}

func (f *userForwarder) track(lease linkID, c net.Conn) (net.Conn, error) {
	if err := f.unchanged(lease); err != nil {
		c.Close()
		return nil, err
	}
	// Already bound by checkedEgress. A change in another profile's
	// selected interface cannot redirect this established socket.
	if f.configured != "" {
		return c, nil
	}
	return f.remember(lease, c), nil
}

// System-mode providers synchronously retire unbound flows before route
// installation, so only a userspace provider needs a cross-process watcher.
func (f *userForwarder) remember(lease linkID, c net.Conn) net.Conn {
	conn := &forwardConn{c, f}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.live == nil {
		f.live = make(map[*forwardConn]linkID)
	}
	f.live[conn] = lease
	if f.capture != nil && !f.watching {
		f.watching = true
		go f.watch()
	}
	return conn
}

func (f *userForwarder) closeAll() {
	f.mu.Lock()
	snapshot := f.live
	f.live = nil
	f.mu.Unlock()
	for conn := range snapshot {
		conn.Close()
	}
}

func (f *userForwarder) watch() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		f.mu.Lock()
		if len(f.live) == 0 {
			f.watching = false
			f.mu.Unlock()
			return
		}
		snapshot := maps.Clone(f.live)
		f.mu.Unlock()
		next, err := f.current()
		for conn, lease := range snapshot {
			if err != nil || lease != next {
				conn.Close()
			}
		}
	}
}
