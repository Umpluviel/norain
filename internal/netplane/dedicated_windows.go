package netplane

import (
	"errors"
	"golang.org/x/sys/windows"
	"net"
	"net/netip"
	"strings"
	"unsafe"
)

// Dedicated interfaces may only add non-overlapping private subnets.
// The default route is never a permitted live target.
func ValidateDedicatedTUN(c TUNConfig, names []string, existing []netip.Prefix) error {
	if err := ValidateWindowsTUN(c); err != nil {
		return err
	}
	if !strings.HasPrefix(c.Name, "norain-") || len(c.Name) <= 7 || c.Mode == "global" {
		return errors.New("dedicated adapter and private LAN or split mode required")
	}
	for _, name := range names {
		if strings.EqualFold(name, c.Name) {
			return errors.New("adapter name already in use")
		}
	}
	routes, err := c.EffectiveRoutes()
	if err != nil {
		return err
	}
	for _, route := range routes {
		if _, err := NewAddressPool(route); err != nil {
			return errors.New("dedicated routes must be private")
		}
		for _, prior := range existing {
			if !prior.IsValid() {
				return errors.New("invalid route snapshot")
			}
			if prior.Bits() > 0 && prior.Overlaps(route) {
				return errors.New("dedicated route overlaps an existing network")
			}
		}
	}
	return nil
}

func checkDedicatedWindows(c TUNConfig) error {
	if err := ValidateDedicatedTUN(c, nil, nil); err != nil {
		return err
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	var names []string
	var existing []netip.Prefix
	for _, iface := range ifaces {
		names = append(names, iface.Name)
		addrs, err := iface.Addrs()
		if err != nil {
			return err
		}
		for _, addr := range addrs {
			p, e := netip.ParsePrefix(addr.String())
			if e != nil {
				return e
			}
			existing = append(existing, p.Masked())
		}
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return err
	}
	if table == nil {
		return errors.New("missing route snapshot")
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	for _, row := range table.Rows() {
		p := row.DestinationPrefix
		raw := unsafe.Pointer(&p.Prefix)
		var ip netip.Addr
		switch p.Prefix.Family {
		case windows.AF_INET:
			ip = netip.AddrFrom4((*windows.RawSockaddrInet4)(raw).Addr)
		case windows.AF_INET6:
			ip = netip.AddrFrom16((*windows.RawSockaddrInet6)(raw).Addr)
		default:
			return errors.New("unknown route family")
		}
		existing = append(existing, netip.PrefixFrom(ip, int(p.PrefixLength)))
	}
	return ValidateDedicatedTUN(c, names, existing)
}
