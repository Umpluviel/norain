package proxy

import (
	"errors"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsRouteOwnership(t *testing.T) {
	c := exampleClaim()
	row := windows.MibIpForwardRow2{InterfaceIndex: uint32(c.Index), Metric: uint32(c.Metric), Protocol: windows.MIB_IPPROTO_NETMGMT}
	row.DestinationPrefix.PrefixLength = 32
	row.DestinationPrefix.Prefix.Family = windows.AF_INET
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.DestinationPrefix.Prefix)).Addr = c.Host.As4()
	row.NextHop.Family = windows.AF_INET
	(*windows.RawSockaddrInet4)(unsafe.Pointer(&row.NextHop)).Addr = c.Gateway.As4()
	if ok, e := matchWindowsRoute(c, []windows.MibIpForwardRow2{row}); e != nil || !ok {
		t.Fatal(e)
	}
	other := row
	other.InterfaceIndex++
	if ok, e := matchWindowsRoute(c, []windows.MibIpForwardRow2{other}); e != nil || ok {
		t.Fatal(e)
	}
	for _, change := range []func(*windows.MibIpForwardRow2){
		func(r *windows.MibIpForwardRow2) { r.Metric++ },
		func(r *windows.MibIpForwardRow2) { r.NextHop.Data[0]++ },
		func(r *windows.MibIpForwardRow2) { r.Protocol = windows.MIB_IPPROTO_DHCP },
		func(r *windows.MibIpForwardRow2) { r.Publish = 1 },
	} {
		other = row
		change(&other)
		if ok, e := matchWindowsRoute(c, []windows.MibIpForwardRow2{other}); ok || !errors.Is(e, errRouteOwnership) {
			t.Fatal("claimed foreign host route", e)
		}
	}
}

func TestWindowsCaptureReplacement(t *testing.T) {
	var current routeClaim
	changed := false
	writes := 0
	j := newRouteJournal(t.TempDir(), "Test")
	j.probe = func(c routeClaim) (bool, error) {
		if changed {
			return false, errRouteOwnership
		}
		current = c
		return writes == 1, nil
	}
	j.run = func(a ...string) (string, error) { writes++; return "", nil }
	r := &RouteSet{journal: j, tunIndex: 13}
	if err := r.addWindowsCapture(4, netip.MustParsePrefix("128.0.0.0/1")); err != nil {
		t.Fatal(err)
	}
	if current.destination().String() != "128.0.0.0/1" || current.valid() {
		t.Fatal("accepted ephemeral capture in recovery journal")
	}
	changed = true
	if err := r.Close(); !errors.Is(err, errRouteOwnership) || writes != 1 {
		t.Fatal("foreign capture removed", err)
	}
	changed = false
	if err := r.Close(); err != nil || writes != 2 {
		t.Fatal("failed retry", err)
	}
}
