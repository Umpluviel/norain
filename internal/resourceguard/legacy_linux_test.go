package resourceguard

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

type testMsg = syscall.NetlinkMessage

func withAttr(m testMsg, kind uint16, value []byte) testMsg {
	n := 4 + len(value)
	a := make([]byte, (n+3)&^3)
	binary.NativeEndian.PutUint16(a, uint16(n))
	binary.NativeEndian.PutUint16(a[2:], kind)
	copy(a[4:], value)
	m.Data = append(m.Data, a...)
	return m
}

func number(n uint32) []byte {
	return binary.NativeEndian.AppendUint32(nil, n)
}

func testRoute(cidr string, table, dev uint32, protocol byte) testMsg {
	p := netip.MustParsePrefix(cidr)
	m := testMsg{Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE}, Data: make([]byte, unix.SizeofRtMsg)}
	h := m.Data
	h[0], h[1], h[5], h[7] = unix.AF_INET6, byte(p.Bits()), protocol, unix.RTN_UNICAST
	if p.Addr().Is4() {
		h[0], h[6] = unix.AF_INET, unix.RT_SCOPE_LINK
	}
	m = withAttr(m, unix.RTA_TABLE, number(table))
	m = withAttr(m, unix.RTA_OIF, number(dev))
	return withAttr(m, unix.RTA_DST, p.Addr().AsSlice())
}

func testRules(family, tag byte, physical string) []testMsg {
	var rules []testMsg
	for _, pref := range []uint32{17400, 17401, 17999} {
		m := testMsg{Header: syscall.NlMsghdr{Type: unix.RTM_NEWRULE}, Data: make([]byte, unix.SizeofRtMsg)}
		m.Data[0], m.Data[7] = family, unix.FR_ACT_TO_TBL
		table, suppress := uint32(unix.RT_TABLE_MAIN), uint32(0xffffffff)
		switch pref {
		case 17400:
			suppress = 0
		case 17401:
			m = withAttr(m, unix.FRA_OIFNAME, []byte(physical+"\x00"))
		case 17999:
			table = legacyTable
			m = withAttr(m, unix.FRA_IIFNAME, []byte("lo\x00"))
		}
		m = withAttr(m, unix.FRA_TABLE, number(table))
		m = withAttr(m, unix.FRA_PRIORITY, number(pref))
		m = withAttr(m, unix.FRA_SUPPRESS_PREFIXLEN, number(suppress))
		if tag != 0 {
			m = withAttr(m, unix.FRA_PROTOCOL, []byte{tag})
		}
		rules = append(rules, m)
	}
	return rules
}

func TestLegacyLinuxCapture(t *testing.T) {
	const v4, v6 = "198.51.100.0/24", "2001:db8::/48"
	want := []netip.Prefix{netip.MustParsePrefix(v4), netip.MustParsePrefix(v6)}
	for _, tagged := range []bool{false, true} {
		route4, route6, rule4, rule6 := byte(unix.RTPROT_BOOT), byte(unix.RTPROT_BOOT), byte(0), byte(unix.RTPROT_BOOT)
		if tagged {
			route4, route6, rule4, rule6 = 200, 249, 225, 234
		}
		rules4, rules6 := testRules(unix.AF_INET, rule4, "eth0"), testRules(unix.AF_INET6, rule6, "eth0")
		rules := slices.Concat(rules4, rules6)
		a, b := testRoute(v4, legacyTable, 7, route4), testRoute(v6, legacyTable, 7, route6)
		routes := []testMsg{a, b, testRoute("10.66.0.0/24", unix.RT_TABLE_MAIN, 7, unix.RTPROT_KERNEL), testRoute("10.66.0.255/32", unix.RT_TABLE_LOCAL, 7, unix.RTPROT_KERNEL)}
		if got, err := linuxCapture(7, routes, rules, tagged); err != nil || !slices.Equal(got, want) {
			t.Fatal(got, err)
		}
		if _, err := linuxCapture(7, routes, rules, !tagged); err == nil {
			t.Error("accepted different version")
		}
		if _, err := linuxCapture(7, routes, rules[:5], tagged); err == nil {
			t.Error("missing IPv6 rule")
		}
		if _, err := linuxCapture(7, routes, slices.Concat(rules4, testRules(unix.AF_INET6, rule6, "eth1")), tagged); err == nil {
			t.Error("mixed physical adapters")
		}
		for _, bad := range [][]testMsg{
			nil, rules4[1:], rules4[:2], {rules4[0], rules4[2]}, append(slices.Clone(rules4), rules4[2]),
			testRules(unix.AF_INET, 199, "eth0"), testRules(unix.AF_INET, 250, "eth0"),
			{rules4[0], rules4[1], withAttr(rules4[2], unix.FRA_FWMARK, number(5))},
		} {
			if _, err := linuxCapture(7, []testMsg{a}, bad, tagged); err == nil {
				t.Fatal("accepted unsafe rule")
			}
		}
		if tagged {
			if _, err := linuxCapture(7, []testMsg{a}, testRules(unix.AF_INET, 0, "eth0"), true); err == nil {
				t.Fatal("accepted missing protocol")
			}
		}
		for _, bad := range []testMsg{
			testRoute(v4, legacyTable, 1, route4), testRoute(v4, legacyTable, 7, 0),
			testRoute(v4, legacyTable, 7, 199), testRoute(v4, legacyTable, 7, 250),
			withAttr(a, unix.RTA_GATEWAY, []byte{192, 0, 2, 1}),
			{Header: syscall.NlMsghdr{Type: unix.RTM_NEWROUTE}},
			{Header: syscall.NlMsghdr{Flags: unix.NLM_F_DUMP_INTR}},
		} {
			if _, err := linuxCapture(7, []testMsg{a, bad}, rules4, tagged); err == nil {
				t.Fatal("accepted unsafe route")
			}
		}
	}
}
