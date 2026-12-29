package proxy

import (
	"net/netip"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

func (c routeClaim) valid() bool {
	return (c.Family == 4 || c.Family == 6) && c.Pref == 0 && c.Selector == "" && c.OIF == "" && c.Protocol == 0 &&
		c.Index > 0 && c.Index <= 2147483647 && c.Metric >= 2048 && c.Metric < 8192 && c.hostValid() &&
		c.Gateway.IsValid() && !c.Gateway.Is4In6() && c.Gateway.Zone() == "" &&
		c.Gateway.Is4() == c.Host.Is4() && !c.Gateway.IsLoopback() && !c.Gateway.IsMulticast()
}

func (c routeClaim) args(add bool) []string {
	op := "delete"
	if add {
		op = "add"
	}
	args := []string{"netsh.exe", "interface", "ipv" + strconv.Itoa(c.Family), op, "route",
		c.destination().String(), strconv.Itoa(c.Index), c.Gateway.String()}
	if add {
		args = append(args, "metric="+strconv.Itoa(c.Metric))
	}
	return append(args, "store=active")
}

func (c routeClaim) destination() netip.Prefix {
	if c.capture.IsValid() {
		return c.capture
	}
	return netip.PrefixFrom(c.Host, c.Host.BitLen())
}

func routeAddr(v windows.RawSockaddrInet) netip.Addr {
	switch v.Family {
	case windows.AF_INET:
		return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(&v)).Addr)
	case windows.AF_INET6:
		return netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(&v)).Addr)
	}
	return netip.Addr{}
}

func probeRoute(c routeClaim) (bool, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return false, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	return matchWindowsRoute(c, table.Rows())
}

func matchWindowsRoute(c routeClaim, rows []windows.MibIpForwardRow2) (bool, error) {
	found := false
	prefix := c.destination()
	for _, row := range rows {
		dst := row.DestinationPrefix
		if int(row.InterfaceIndex) != c.Index || int(dst.PrefixLength) != prefix.Bits() || routeAddr(dst.Prefix) != prefix.Addr() {
			continue
		}
		// The route must still be the exact manual route added by this
		// transaction. In particular don't replace a VPN/DHCP host route.
		if found || routeAddr(row.NextHop) != c.Gateway || int(row.Metric) != c.Metric ||
			row.Origin != windows.NlroManual || row.Protocol != windows.MIB_IPPROTO_NETMGMT || row.Publish != 0 {
			return false, errRouteOwnership
		}
		found = true
	}
	return found, nil
}
