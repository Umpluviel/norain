package nrp

import (
	"context"
	"net/netip"
	"testing"
)

func TestPublicExitScope(t *testing.T) {
	p := TCPPolicy{Allow: map[string][]string{"desk": {"public"}, "limited": {"127.0.0.1:9000"}}}
	e, err := p.compile()
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("8.8.8.8")
	answers := []netip.Addr{ip}
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != "example.org." {
			t.Fatalf("unexpected lookup %q", host)
		}
		return answers, nil
	}
	for _, dest := range []string{"example.org:443", "8.8.8.8:443", "[2606:4700:4700::1111]:443"} {
		if _, err = e.resolve(t.Context(), "desk", dest, "node", lookup); err != nil {
			t.Fatal(dest, err)
		}
		for _, actor := range []string{"unknown", "limited"} {
			if _, err = e.resolve(t.Context(), actor, dest, "node", lookup); err == nil {
				t.Fatal(actor, dest)
			}
		}
	}
	for _, raw := range []string{"127.0.0.1", "100.64.0.2", "192.168.3.4", "10.0.0.2", "172.16.0.1", "169.254.169.254", "192.0.2.1", "198.18.1.1", "0.0.0.1", "240.1.2.3", "::ffff:127.0.0.1", "::1", "fc00::1", "fe80::1", "64:ff9b::a00:1", "2001:db8::1", "2002:a00:1::1", "3fff::2"} {
		bad := netip.MustParseAddr(raw)
		answers = []netip.Addr{ip, bad}
		for _, dest := range []string{"example.org:443", netip.AddrPortFrom(bad, 443).String()} {
			if _, err = e.resolve(t.Context(), "desk", dest, "node", lookup); err == nil {
				t.Fatal("allowed", raw, dest)
			}
		}
	}
	p.Allow["desk"] = []string{"public", "127.0.0.1:9000"}
	if _, err = p.compile(); err == nil {
		t.Fatal("mixed scopes")
	}
}
