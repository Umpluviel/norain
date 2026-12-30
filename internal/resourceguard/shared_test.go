package resourceguard

import (
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestSharedAdapterConflicts(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("198.19.1.2"), netip.MustParseAddr("198.19.8.2")}
	p := netip.MustParsePrefix
	normal := []netip.Prefix{p("0.0.0.0/0"), p("::/0"), p("198.19.3.0/24"), p("10.66.0.0/24")}
	if err := checkShared(ips, nil, normal); err != nil {
		t.Fatal(err)
	}
	if err := checkShared(ips, []net.Interface{{Name: "Norain-Multi"}}, nil); !errors.Is(err, ErrBusy) {
		t.Fatal("missed adapter name collision")
	}
	for _, route := range []string{"198.19.1.100/32", "198.19.8.0/24", "198.19.8.128/25", "198.18.0.0/15", "128.0.0.0/1"} {
		if err := checkShared(ips, nil, []netip.Prefix{p(route)}); !errors.Is(err, ErrBusy) {
			t.Fatalf("missed existing route %s: %v", route, err)
		}
	}
}
