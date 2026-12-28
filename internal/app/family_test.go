package app

import (
	"context"
	"syscall"
	"testing"
)

func TestCaptureFamilies(t *testing.T) {
	for _, tc := range []struct {
		requested string
		available bool
		want      string
		routes    int
	}{{"", false, "4", 2}, {"auto", true, "both", 4}, {"auto", false, "4", 2}, {"both", false, "both", 4}, {"6", false, "6", 2}, {"4", true, "4", 2}} {
		probed := false
		family, routes, dns := chooseCapture(tc.requested, func() bool { probed = true; return tc.available })
		found := false
		for _, r := range routes {
			found = found || r.Contains(dns)
		}
		if !found || family != tc.want || len(routes) != tc.routes || dns.Is6() != (family == "6") || probed != (tc.requested == "" || tc.requested == "auto") {
			t.Fatalf("%+v: %s %v dns=%s probed=%t", tc, family, routes, dns, probed)
		}
	}
}
func TestIPv6RouteUncertaintyDoesNotDisableCapture(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{{nil, true}, {context.DeadlineExceeded, true}, {syscall.EHOSTUNREACH, false}, {syscall.ENETUNREACH, false}} {
		if hasIPv6Route(func(string) error { return tc.err }) != tc.want {
			t.Fatalf("unexpected decision for %v", tc.err)
		}
	}
	calls := 0
	if !hasIPv6Route(func(string) error {
		calls++
		if calls == 1 {
			return syscall.ENETUNREACH
		}
		return nil
	}) || calls != 2 {
		t.Fatal("second route not considered")
	}
}
