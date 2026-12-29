package resourceguard

import (
	"errors"
	"net"
	"net/netip"
	"slices"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/tunnel"
)

var errLegacy = errors.New("无法唯一确认代理接管的网卡与路由范围，请检查代理设置")

// LegacyCapture recovers only the effective destinations of an active 3.0.x
// proxy. The caller must independently verify the running node and its profile.
// Empty results are never success: replaying an empty list means global capture.
func LegacyCapture(name string, ip netip.Addr) ([]netip.Prefix, error) {
	return readCapture(name, ip, false)
}

// ConfirmedCapture checks the version-specific route markers of an upgraded
// node. The caller must compare the returned ranges with the intended set.
func ConfirmedCapture(name string, ip netip.Addr) ([]netip.Prefix, error) {
	return readCapture(name, ip, true)
}

func readCapture(name string, ip netip.Addr, tagged bool) ([]netip.Prefix, error) {
	if err := tunnel.ValidateName(name); err != nil || !identity.Subnet.Contains(ip) ||
		ip == identity.Subnet.Addr() || !identity.Subnet.Contains(ip.Next()) {
		return nil, errLegacy
	}
	before, err := readAdapter(name, ip)
	if err != nil {
		return nil, err
	}
	ranges, err := captureRoutes(before, tagged)
	if err != nil {
		return nil, errors.Join(errLegacy, err)
	}
	after, err := readAdapter(name, ip)
	if err != nil || before.index != after.index || before.id != after.id || before.v6 != after.v6 {
		return nil, errLegacy
	}
	return validateCapture(before.v6, ranges)
}

type legacyAdapter struct {
	index     int
	id        adapterID
	v6        bool
	addresses []netip.Prefix
}

func readAdapter(name string, ip netip.Addr) (legacyAdapter, error) {
	dev, err := net.InterfaceByName(name)
	if err != nil || !usable(dev) || dev.Name != name {
		return legacyAdapter{}, errLegacy
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return legacyAdapter{}, errors.Join(errLegacy, err)
	}
	return adapterSnapshot(dev, ip, addrs)
}

func adapterSnapshot(dev *net.Interface, ip netip.Addr, addrs []net.Addr) (legacyAdapter, error) {
	snap := legacyAdapter{index: dev.Index, id: identify(dev)}
	found := false
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return legacyAdapter{}, errLegacy
		}
		switch {
		case p.Addr() == ip && p.Bits() == identity.Subnet.Bits() && !found:
			found = true
		case p.Addr() == proxyIP && p.Bits() == 128 && !snap.v6:
			snap.v6 = true
		case p.Addr().Is6() && p.Addr().IsLinkLocalUnicast():
		default:
			return legacyAdapter{}, errLegacy
		}
		snap.addresses = append(snap.addresses, p)
	}
	if !found {
		return legacyAdapter{}, errLegacy
	}
	return snap, nil
}

func validateCapture(v6 bool, ranges []netip.Prefix) ([]netip.Prefix, error) {
	ipv6 := false
	seen := make(map[netip.Prefix]bool, len(ranges))
	for _, p := range ranges {
		if !p.IsValid() || p.Bits() < 1 || p.Addr().Is4In6() || p != p.Masked() || seen[p] ||
			p.Bits() >= identity.Subnet.Bits() && identity.Subnet.Contains(p.Addr()) {
			return nil, errLegacy
		}
		seen[p] = true
		ipv6 = ipv6 || p.Addr().Is6()
	}
	if len(ranges) == 0 || ipv6 != v6 {
		return nil, errLegacy
	}
	slices.SortFunc(ranges, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return ranges, nil
}
