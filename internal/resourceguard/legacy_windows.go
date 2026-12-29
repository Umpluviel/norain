package resourceguard

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

func captureRoutes(dev legacyAdapter, tagged bool) ([]netip.Prefix, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	return windowsCapture(dev, table.Rows(), tagged)
}

func windowsIP(v windows.RawSockaddrInet) netip.Addr {
	switch v.Family {
	case windows.AF_INET:
		return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&v)).Addr)
	case windows.AF_INET6:
		return netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(&v)).Addr)
	}
	return netip.Addr{}
}

func windowsCapture(dev legacyAdapter, rows []windows.MibIpForwardRow2, tagged bool) ([]netip.Prefix, error) {
	local := map[netip.Prefix]bool{
		netip.MustParsePrefix("224.0.0.0/4"):        true,
		netip.MustParsePrefix("255.255.255.255/32"): true,
		netip.MustParsePrefix("ff00::/8"):           true,
	}
	for _, p := range dev.addresses {
		local[p.Masked()] = true
		local[netip.PrefixFrom(p.Addr(), p.Addr().BitLen())] = true
		if p.Addr().Is4() && p.Bits() == 24 {
			ip := p.Addr().As4()
			ip[3] = 255
			local[netip.PrefixFrom(netip.AddrFrom4(ip), 32)] = true
		}
	}
	var ranges []netip.Prefix
	for _, r := range rows {
		if int(r.InterfaceIndex) != dev.index {
			continue
		}
		dst := r.DestinationPrefix
		ip := windowsIP(dst.Prefix)
		p := netip.PrefixFrom(ip, int(dst.PrefixLength))
		if !p.IsValid() {
			return nil, errLegacy
		}
		if local[p] && r.Protocol == windows.MIB_IPPROTO_LOCAL {
			continue
		}
		// The old netsh commands install on-link manual, non-published
		// routes. Physical gateway exceptions are on a different adapter.
		next := windowsIP(r.NextHop)
		if tagged != (r.Metric >= 2048 && r.Metric < 8192) {
			return nil, errLegacy
		}
		if local[p] || !next.IsUnspecified() || next.Is4() != ip.Is4() || r.Protocol != windows.MIB_IPPROTO_NETMGMT ||
			r.Origin != windows.NlroManual || r.Publish != 0 || r.Loopback != 0 || r.AutoconfigureAddress != 0 {
			return nil, errLegacy
		}
		ranges = append(ranges, p)
	}
	return ranges, nil
}
