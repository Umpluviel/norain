package network

import (
	"net/netip"
	"slices"
	"time"

	"github.com/pion/stun/v4"
)

// The probe only checks reachability. ICE must discover its own mapping on
// its own socket. No mapping from this probe is used as a peer address.
func (n *Node) bindingOK(addr string) bool {
	d, e := n.dialer(addr)
	if e != nil {
		return false
	}
	d.Timeout = time.Second
	c, e := d.DialContext(n.ctx, "udp", addr)
	if e != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(1200 * time.Millisecond))
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	if _, e = c.Write(req.Raw); e != nil {
		return false
	}
	buf := make([]byte, 1500)
	size, e := c.Read(buf)
	if e != nil {
		return false
	}
	m := &stun.Message{Raw: buf[:size]}
	var a stun.XORMappedAddress
	return m.Decode() == nil && m.Type == stun.BindingSuccess && m.TransactionID == req.TransactionID && a.GetFrom(m) == nil && a.Port > 0 && (a.IP.To4() != nil) == netip.MustParseAddrPort(addr).Addr().Is4()
}

type health struct {
	checked, ok bool
	next        time.Time
}

func (n *Node) probeSTUN(l *link, now time.Time) {
	for addr := range l.health {
		if !slices.Contains(l.hello.STUN, addr) {
			delete(l.health, addr)
		}
	}
	for _, addr := range l.hello.STUN {
		ip := netip.MustParseAddrPort(addr).Addr()
		if !n.allowed(ip) || (n.opt.Family == "4" && ip.Is6()) || (n.opt.Family == "6" && ip.Is4()) {
			continue
		}
		h := l.health[addr]
		if h != nil && now.Before(h.next) {
			continue
		}
		if h == nil {
			h = &health{}
			l.health[addr] = h
		}
		h.next = now.Add(5 * time.Second)
		go func() {
			ok := n.bindingOK(addr)
			n.post(func() { h.checked = true; h.ok = ok })
		}()
	}
}

func (l *link) stunAddresses(includePending bool) []string {
	var result []string
	for addr, h := range l.health {
		if h.ok || (!h.checked && includePending) {
			result = append(result, addr)
		}
	}
	slices.Sort(result)
	return result
}
