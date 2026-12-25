package netplane

import (
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"sync"
)

// AddressPool assigns one address per family to an authenticated device in
// this process. The caller owns registration, authorization and persistence.
type AddressPool struct {
	mu       sync.Mutex
	networks []netip.Prefix
	next     []netip.Addr
	released [][]netip.Prefix
	leases   map[string][]netip.Prefix
}

var poolDevice = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}$")
var poolRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// NewAddressPool accepts one private IPv4 and/or one IPv6 ULA subnet.
// Allocation is lazy, including for /64 pools. A network with one host bit
// is a point-to-point pair; larger pools reserve the subnet base and IPv4 broadcast.
func NewAddressPool(prefixes ...netip.Prefix) (*AddressPool, error) {
	if len(prefixes) == 0 || len(prefixes) > 2 {
		return nil, errors.New("invalid pool count")
	}
	p := &AddressPool{networks: slices.Clone(prefixes), leases: make(map[string][]netip.Prefix)}
	for i, subnet := range prefixes {
		ip := subnet.Addr()
		if !subnet.IsValid() || subnet != subnet.Masked() || ip.Is4In6() ||
			(i > 0 && ip.Is4() == prefixes[0].Addr().Is4()) ||
			!slices.ContainsFunc(poolRanges, func(r netip.Prefix) bool { return r.Bits() <= subnet.Bits() && r.Contains(ip) }) {
			return nil, errors.New("expected distinct, aligned private address families")
		}
		if ip.BitLen()-subnet.Bits() > 1 {
			ip = ip.Next()
		}
		p.next = append(p.next, ip)
	}
	return p, nil
}

func (p *AddressPool) Acquire(device string) ([]netip.Prefix, error) {
	if !poolDevice.MatchString(device) {
		return nil, errors.New("invalid device identifier")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if lease, ok := p.leases[device]; ok {
		return slices.Clone(lease), nil
	}
	var lease []netip.Prefix
	if n := len(p.released); n > 0 {
		lease = p.released[n-1]
		p.released[n-1] = nil
		p.released = p.released[:n-1]
	} else {
		for i, subnet := range p.networks {
			ip := p.next[i]
			if !subnet.Contains(ip) || (ip.Is4() && subnet.Bits() < 31 && !subnet.Contains(ip.Next())) {
				return nil, errors.New("address pool exhausted")
			}
			lease = append(lease, netip.PrefixFrom(ip, subnet.Bits()))
		}
		// Advance only when every family has an available address.
		for i, ip := range p.next {
			p.next[i] = ip.Next()
		}
	}
	p.leases[device] = lease
	return slices.Clone(lease), nil
}

func (p *AddressPool) Release(device string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if lease, ok := p.leases[device]; ok {
		delete(p.leases, device)
		p.released = append(p.released, lease)
		return true
	}
	return false
}
