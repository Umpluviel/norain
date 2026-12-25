package routing

import (
	"context"
	"net/netip"
	"testing"
)

func TestDatasetRouting(t *testing.T) {
	data := []string{"geoip:lab 127.0.0.0/8", "geoip:lab ::1/128", "geosite:lab internal.test"}
	lines := []string{"90 direct suffix:test 443", "5 proxy:S1 geosite:lab 443 app:chat", "5 proxy:S1 geoip:lab 443 app:chat", "65535 block bad.internal.test 443", "5 proxy:S2 geosite:lab 443 app:web"}
	p, err := Compile(lines, data, "chat")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"internal.test:443": "S1", "a.internal.test:443": "S1", "outsideinternal.test:443": "", "127.0.0.1:443": "S1", "[::1]:443": "S1"} {
		d, err := p.Decide(name)
		if err != nil || d.Exit != want {
			t.Fatalf("%s -> %+v %v", name, d, err)
		}
	}
	if _, err = p.Decide("bad.internal.test:443"); err == nil {
		t.Fatal("block override")
	}
	web, err := Compile(lines, data, "web")
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := web.Decide("internal.test:443"); d.Exit != "S2" {
		t.Fatal("profile")
	}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("2001:db8::1")}, nil
	}
	if _, err := p.Resolve(t.Context(), "internal.test:443", "S1", lookup); err == nil {
		t.Fatal("mixed routes")
	}
	for _, bad := range [][]string{nil, {"geoip:lab 127.0.0.1/8"}, {"geosite:lab *.test"}, {"geoip:lab ::1/128"}} {
		if _, err := Compile(lines, bad, "chat"); err == nil {
			t.Fatal("bad data accepted")
		}
	}
}
