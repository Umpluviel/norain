package proxy

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"runtime"

	"norain.local/norain/internal/network/physical"
)

// SyncBypass is serialized with installation/removal by Runtime.change.
// Keep static enrollment addresses for the proxy lifetime. Hot routes are
// individually owned and can be retired without removing the capture rules.
func (r *RouteSet) SyncBypass(e *Engine, addresses []netip.Addr) error {
	want := map[netip.Addr]bool{}
	for ip := range r.static {
		if physical.Underlay(ip) && ip.Zone() == "" {
			want[ip] = true
		}
	}
	for _, addr := range addresses {
		ip := addr.Unmap()
		if !physical.Underlay(ip) || ip.Zone() != "" {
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
		sub := &RouteSet{gateway: r.gateway, journal: r.journal}
		family := 6
		if ip.Is4() {
			family = 4
		}
		host := netip.PrefixFrom(ip, ip.BitLen()).String()
		if runtime.GOOS == "windows" {
			return sub, sub.windows(family, r.dev, nil, []string{host})
		}
		return sub, sub.persistRoute(routeClaim{Family: family, Pref: 17998, Selector: "to", Host: ip, Protocol: 200 + rand.IntN(50)})
	})
}
func (r *RouteSet) reconcile(want map[netip.Addr]bool, add func(netip.Addr) (*RouteSet, error)) error {
	var errs []error
	for ip := range want {
		if r.static[ip] {
			continue
		}
		if previous := r.hot[ip]; previous != nil {
			if !previous.pendingCleanup {
				continue
			}
			if err := previous.Close(); err != nil {
				errs = append(errs, err)
				continue
			}
			delete(r.hot, ip)
		}
		sub, err := add(ip)
		if err != nil {
			if sub != nil {
				if cleanup := sub.Close(); cleanup != nil {
					err = errors.Join(err, cleanup)
					sub.pendingCleanup = true
					r.hot[ip] = sub
				}
			}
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
			sub.pendingCleanup = true
		} else {
			delete(r.hot, ip)
		}
	}
	return errors.Join(errs...)
}
