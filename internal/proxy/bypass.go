package proxy

import (
	"errors"
	"net/netip"
	"norain.local/norain/internal/identity"
	"runtime"
	"strconv"
)

// SyncBypass is serialized with installation/removal by Runtime.change.
// Keep static enrollment addresses for the proxy lifetime. Hot routes are
// individually owned and can be retired without removing the capture rules.
func (r *RouteSet) SyncBypass(e *Engine, addresses []netip.Addr) error {
	want := map[netip.Addr]bool{}
	for ip := range r.static {
		want[ip] = true
	}
	for _, addr := range addresses {
		ip := addr.Unmap()
		if !ip.IsGlobalUnicast() || ip.Zone() != "" || identity.Subnet.Contains(ip) {
			continue
		}
		for _, prefix := range r.capture {
			if prefix.Contains(ip) {
				want[ip] = true
				break
			}
		}
	}
	e.mu.Lock()
	e.bypass = want
	e.mu.Unlock()
	return r.reconcile(want, func(ip netip.Addr) (*RouteSet, error) {
		sub := &RouteSet{gateway: r.gateway}
		family := 6
		if ip.Is4() {
			family = 4
		}
		host := netip.PrefixFrom(ip, ip.BitLen()).String()
		if runtime.GOOS == "windows" {
			return sub, sub.windows(family, r.dev, nil, []string{host})
		}
		return sub, sub.add("ip", "-"+strconv.Itoa(family), "rule", "add", "pref", "17998", "to", host, "lookup", "main")
	})
}
func (r *RouteSet) reconcile(want map[netip.Addr]bool, add func(netip.Addr) (*RouteSet, error)) error {
	var errs []error
	for ip := range want {
		if r.static[ip] || r.hot[ip] != nil {
			continue
		}
		sub, err := add(ip)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		r.hot[ip] = sub
	}
	for ip, sub := range r.hot {
		if want[ip] {
			continue
		}
		if err := sub.Close(); err != nil {
			errs = append(errs, err)
		} else {
			delete(r.hot, ip)
		}
	}
	return errors.Join(errs...)
}
