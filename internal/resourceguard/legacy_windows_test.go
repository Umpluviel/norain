package resourceguard

import (
	"net/netip"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestLegacyWindowsCapture(t *testing.T) {
	p := netip.MustParsePrefix
	dev := legacyAdapter{index: 7, v6: true, addresses: []netip.Prefix{p("10.66.0.17/24"), p("fe80::1/64"), p("fd66:6e6f:7261:696e::1/128")}}
	route := func(cidr string, proto uint32) windows.MibIpForwardRow2 {
		r := windows.MibIpForwardRow2{InterfaceIndex: 7, Origin: windows.NlroManual, Protocol: proto}
		prefix := p(cidr)
		dst := &r.DestinationPrefix.Prefix
		r.DestinationPrefix.PrefixLength = uint8(prefix.Bits())
		if prefix.Addr().Is4() {
			dst.Family = windows.AF_INET
			(*windows.RawSockaddrInet4)(unsafe.Pointer(dst)).Addr = prefix.Addr().As4()
		} else {
			dst.Family = windows.AF_INET6
			(*windows.RawSockaddrInet6)(unsafe.Pointer(dst)).Addr = prefix.Addr().As16()
		}
		r.NextHop.Family = dst.Family
		return r
	}
	const manual = windows.MIB_IPPROTO_NETMGMT
	unrelated := route("0.0.0.0/0", manual)
	unrelated.InterfaceIndex = 13
	v4, v6 := route("198.51.100.23/32", manual), route("2001:db8::/48", manual)
	rows := []windows.MibIpForwardRow2{v4, unrelated, v6}
	for _, s := range []string{"10.66.0.0/24", "10.66.0.17/32", "10.66.0.255/32", "224.0.0.0/4", "255.255.255.255/32", "ff00::/8", "fe80::/64", "fe80::1/128", "fd66:6e6f:7261:696e::1/128"} {
		rows = append(rows, route(s, windows.MIB_IPPROTO_LOCAL))
	}
	got, err := windowsCapture(dev, rows, false)
	if err != nil || !slices.Equal(got, []netip.Prefix{p("198.51.100.23/32"), p("2001:db8::/48")}) {
		t.Fatal(got, err)
	}
	for _, change := range []func(*windows.MibIpForwardRow2){
		func(r *windows.MibIpForwardRow2) { r.NextHop.Data[0] = 123 },
		func(r *windows.MibIpForwardRow2) { r.Origin = windows.NlroDHCP },
		func(r *windows.MibIpForwardRow2) { r.Protocol = windows.MIB_IPPROTO_LOCAL },
		func(r *windows.MibIpForwardRow2) { r.Publish = 1 },
	} {
		altered := slices.Clone(rows)
		change(&altered[0])
		if _, err := windowsCapture(dev, altered, false); err == nil {
			t.Fatal("accepted unexpected TUN route")
		}
	}
	if _, err := windowsCapture(dev, rows, true); err == nil {
		t.Fatal("legacy routes passed upgraded checks")
	}
	rows[0].Metric, rows[2].Metric = 2048, 8191
	if _, err := windowsCapture(dev, rows, false); err == nil {
		t.Fatal("tagged routes passed legacy checks")
	}
	if _, err := windowsCapture(dev, rows, true); err != nil {
		t.Fatal(err)
	}
	rows[0].Metric = 8192
	if _, err := windowsCapture(dev, rows, true); err == nil {
		t.Fatal("unverified metric accepted")
	}
}
