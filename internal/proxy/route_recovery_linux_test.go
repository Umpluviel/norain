package proxy

import (
	"encoding/binary"
	"errors"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxRuleOwnership(t *testing.T) {
	c := exampleClaim()
	attr := func(tag uint16, b []byte) syscall.NetlinkRouteAttr {
		return syscall.NetlinkRouteAttr{Attr: syscall.RtAttr{Type: tag}, Value: b}
	}
	n := func(i uint32) []byte { return binary.NativeEndian.AppendUint32(nil, i) }
	h := []byte{unix.AF_INET, 32, 0, 0, unix.RT_TABLE_MAIN, 0, 0, unix.FR_ACT_TO_TBL, 0, 0, 0, 0}
	attrs := []syscall.NetlinkRouteAttr{
		attr(unix.FRA_PRIORITY, n(uint32(c.Pref))),
		attr(unix.FRA_DST, c.Host.AsSlice()),
		attr(unix.FRA_SUPPRESS_PREFIXLEN, n(0xffffffff)),
		attr(unix.FRA_TABLE, n(unix.RT_TABLE_MAIN)),
		attr(unix.FRA_PROTOCOL, []byte{byte(c.Protocol)}),
	}
	if ok, e := matchesRule(c, h, attrs); !ok || e != nil {
		t.Fatal(e)
	}
	if ok, e := matchesRule(c, h, append(attrs, attr(unix.FRA_FWMARK, n(7)))); ok || !errors.Is(e, errRouteOwnership) {
		t.Fatal("foreign selector accepted", e)
	}
	c.Protocol++
	if ok, e := matchesRule(c, h, attrs); ok || !errors.Is(e, errRouteOwnership) {
		t.Fatal("foreign protocol accepted", e)
	}
}
