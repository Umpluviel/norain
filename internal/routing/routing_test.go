package routing

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func policy(t *testing.T, lines ...string) Policy {
	t.Helper()
	p, err := Parse(lines)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRouteNormalization(t *testing.T) {
	for input, want := range map[string]string{
		"API.Test.:443":           "api.test:443",
		"[::ffff:127.0.0.1]:443":  "127.0.0.1:443",
		"[0:0:0:0:0:0:0:1]:65535": "[::1]:65535",
	} {
		if got, err := Normalize(input); err != nil || got != want {
			t.Errorf("%q = %q, %v", input, got, err)
		}
	}
	for _, s := range []string{"", "api.test", "https://api.test:443", "127.1:80", "api..test:80", "-api.test:80", "[api.test]:80", "api.test:0", "api.test:65536", "api.test:080", "a:b:80", "[::1%eth0]:80", "[::]:80", "0.0.0.0:80", "224.0.0.1:80", "[::ffff:224.0.0.1]:80", "api.test..:80", strings.Repeat("a", 64) + ".test:80"} {
		if _, err := Normalize(s); !errors.Is(err, ErrTarget) {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestInvalidRouteRejectsWholePolicy(t *testing.T) {
	for _, s := range []string{"", "1 direct * 80", "-1 direct demo.test 80", "65536 direct demo.test 80", "1 proxy: demo.test 80", "1 proxy:S/1 demo.test 80", "1 unknown demo.test 80", "1 direct demo.test 0", "1 block demo.test 65536", "1 block 127.0.0.1/8 80", "1 direct ::ffff:127.0.0.1/128 80", "1 direct 127.0.0.1 80 extra", "1 direct demo.test\n80"} {
		p, err := Parse([]string{"1 direct demo.test 80", s})
		if err == nil {
			t.Errorf("accepted %q", s)
		}
		if _, err := p.Decide("demo.test:80"); !errors.Is(err, ErrBlocked) {
			t.Errorf("partial policy survived %q", s)
		}
	}
}

func TestRoutePrecedence(t *testing.T) {
	p := policy(t,
		"30 direct demo.test 443", "10 proxy:S1 Demo.Test. 443", "10 proxy:S2 demo.test 443",
		"0 direct 127.0.0.0/8 443", "65535 block 127.0.0.1 443",
		"0 direct demo.test 80", "65535 block demo.test 80",
	)
	d, err := p.Decide("DEMO.test.:443")
	if err != nil || d != (Decision{Action: "proxy", Exit: "S1", Target: "demo.test:443"}) {
		t.Fatalf("priority or stable ordering: %+v %v", d, err)
	}
	for _, target := range []string{"sub.demo.test:443", "demo.test:8443", "demo.test:80", "[::ffff:127.0.0.1]:443", "[::1]:443"} {
		if d, err := p.Decide(target); !errors.Is(err, ErrBlocked) || d.Action != "block" || d.Exit != "" {
			t.Errorf("accepted %s: %+v %v", target, d, err)
		}
	}
	if d, err := p.Decide("127.0.0.2:443"); err != nil || d.Action != "direct" || d.Exit != "" {
		t.Fatalf("CIDR: %+v %v", d, err)
	}
}

func TestResolveOnlyAtSelectedExit(t *testing.T) {
	p := policy(t, "1 proxy:S1 demo.test 443", "1 proxy:S1 127.0.0.1 443", "1 proxy:S1 ::1 443", "1 direct local.test 443")
	calls := 0
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		calls++
		if network != "ip" || host != "demo.test." {
			t.Fatalf("unexpected query %s %s", network, host)
		}
		return []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}, nil
	}
	for _, tc := range []struct{ target, exit string }{
		{"demo.test:443", ""}, {"demo.test:443", "S2"}, {"demo.test:443", "s1"}, {"demo.test:80", "S1"}, {"local.test:443", "S1"}, {"missing.test:443", "S1"},
	} {
		if got, err := p.Resolve(t.Context(), tc.target, tc.exit, lookup); !errors.Is(err, ErrBlocked) || got != nil {
			t.Errorf("unexpected resolution %v %v", got, err)
		}
	}
	if a, err := p.Resolve(t.Context(), "[::1]:443", "S1", lookup); err != nil || len(a) != 1 || a[0].String() != "[::1]:443" {
		t.Fatalf("literal %v %v", a, err)
	}
	if calls != 0 {
		t.Fatalf("unexpected DNS calls %d", calls)
	}
	got, err := p.Resolve(t.Context(), "Demo.Test.:443", "S1", lookup)
	want := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:443"), netip.MustParseAddrPort("[::1]:443")}
	if err != nil || calls != 1 || !slices.Equal(got, want) {
		t.Fatalf("pinned addresses %v err=%v calls=%d", got, err, calls)
	}
}

func TestResolveNoFallback(t *testing.T) {
	p := policy(t, "1 proxy:S1 demo.test 443", "1 proxy:S1 127.0.0.1 443", "1 proxy:S2 127.0.0.2 443", "1 direct 127.0.0.3 443", "1 block 127.0.0.4 443", "1 proxy:S1 127.0.0.5 80")
	good := netip.MustParseAddr("127.0.0.1")
	for _, tc := range []struct {
		name          string
		ips           []netip.Addr
		failure, want error
	}{
		{"empty", nil, nil, ErrDNS},
		{"lookup failure", nil, errors.New("NXDOMAIN"), ErrDNS},
		{"partial answer", []netip.Addr{good}, context.DeadlineExceeded, ErrDNS},
		{"different exit", []netip.Addr{good, netip.MustParseAddr("127.0.0.2")}, nil, ErrBlocked},
		{"direct", []netip.Addr{netip.MustParseAddr("127.0.0.3")}, nil, ErrBlocked},
		{"blocked", []netip.Addr{good, netip.MustParseAddr("127.0.0.4")}, nil, ErrBlocked},
		{"wrong port", []netip.Addr{netip.MustParseAddr("127.0.0.5")}, nil, ErrBlocked},
		{"missing rule", []netip.Addr{netip.IPv6Loopback()}, nil, ErrBlocked},
		{"invalid", []netip.Addr{{}}, nil, ErrBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got, err := p.Resolve(t.Context(), "demo.test:443", "S1", func(context.Context, string, string) ([]netip.Addr, error) {
				calls++
				return tc.ips, tc.failure
			})
			if got != nil || !errors.Is(err, tc.want) || calls != 1 {
				t.Fatalf("got %v err=%v calls=%d", got, err, calls)
			}
		})
	}
	if got, err := p.Resolve(t.Context(), "demo.test:443", "S1", nil); got != nil || !errors.Is(err, ErrDNS) {
		t.Fatalf("nil resolver %v %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	lookup := func(context.Context, string, string) ([]netip.Addr, error) { cancel(); return []netip.Addr{good}, nil }
	if got, err := p.Resolve(ctx, "demo.test:443", "S1", lookup); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled %v %v", got, err)
	}
	if _, err := p.Resolve(ctx, "127.0.0.1:443", "S1", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled literal: %v", err)
	}
}
