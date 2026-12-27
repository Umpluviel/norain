package routing

import (
	"context"
	"net"
	"net/netip"
	"strings"
)

// Public is an explicit, exclusive NRP scope. Never interpret an empty list
// as this scope. Both endpoints must still enforce their own policy.
const Public = "public"

// Conservatively exclude entire special-purpose blocks, including exceptions.
// Sources: IANA IPv4 and IPv6 Special-Purpose Address Registries.
var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalV6 = netip.MustParsePrefix("2000::/3")

func PublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is6() && !globalV6.Contains(ip) {
		return false
	}
	for _, prefix := range special {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// PublicTarget is a pre-DNS check. Names require a second check at the dialer.
func PublicTarget(target string) bool {
	canonical, err := Normalize(target)
	if err != nil || target != canonical {
		return false
	}
	if ap, err := netip.ParseAddrPort(target); err == nil {
		return PublicIP(ap.Addr())
	}
	host, _, _ := net.SplitHostPort(target)
	return strings.Contains(host, ".") && !strings.HasSuffix(host, ".local") && !strings.HasSuffix(host, ".localhost")
}

// ResolvePublic pins numeric destinations after checking every DNS answer.
// Optional routing rules must also approve the name and all addresses.
func ResolvePublic(ctx context.Context, target, exit string, p *Policy, lookup Lookup) ([]netip.AddrPort, error) {
	if !PublicTarget(target) {
		return nil, ErrBlocked
	}
	if p != nil {
		return p.resolve(ctx, target, exit, lookup, true)
	}
	return resolveTarget(ctx, Decision{Target: target}, lookup, PublicIP)
}
