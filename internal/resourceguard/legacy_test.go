package resourceguard

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func legacyIP(s string) net.Addr {
	p := netip.MustParsePrefix(s)
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func TestLegacyIdentityAndScope(t *testing.T) {
	dev := fakeInterface()
	ip := netip.MustParseAddr("10.66.0.17")
	assigned := legacyIP("10.66.0.17/24")
	addresses := []net.Addr{assigned, legacyIP("fe80::1/64"), legacyIP("fd66:6e6f:7261:696e::1/128")}
	snap, err := adapterSnapshot(&dev, ip, addresses)
	if err != nil || !snap.v6 || snap.index != 7 {
		t.Fatal(snap, err)
	}
	for _, bad := range [][]net.Addr{
		nil, {legacyIP("10.66.0.18/24")}, {legacyIP("10.66.0.17/16")}, {assigned, assigned}, {assigned, legacyIP("192.0.2.1/24")}, {assigned, legacyIP("2001:db8::1/64")},
	} {
		if _, err := adapterSnapshot(&dev, ip, bad); !errors.Is(err, errLegacy) {
			t.Errorf("unrelated adapter %v", bad)
		}
	}
	p := netip.MustParsePrefix
	want := []netip.Prefix{p("0.0.0.0/1"), p("128.0.0.0/1"), p("::/1"), p("8000::/1")}
	in := slices.Clone(want)
	slices.Reverse(in)
	if got, err := validateCapture(true, in); err != nil || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
	for _, bad := range [][]netip.Prefix{
		nil, {p("0.0.0.0/0")}, {p("10.66.0.2/32")}, {p("192.0.2.1/24")}, {p("::/1")}, {p("192.0.2.1/32"), p("192.0.2.1/32")},
	} {
		if _, err := validateCapture(false, bad); !errors.Is(err, errLegacy) {
			t.Errorf("unsafe range %v", bad)
		}
	}
	if _, err := validateCapture(true, want[:2]); !errors.Is(err, errLegacy) {
		t.Error("missing IPv6 routes accepted")
	}
}
