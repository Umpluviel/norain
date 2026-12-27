package routing

import (
	"context"
	"net/netip"
	"testing"
)

func TestRoutingPresets(t *testing.T) {
	sets := []string{"geosite:cn domestic.test", "geoip:cn 1.2.3.0/24"}
	for _, tc := range []struct{ mode, target, action, source string }{
		{"auto", "steamcommunity.com:443", "proxy", "steam-community"},
		{"auto", "store.steampowered.com:443", "direct", "steam-download"},
		{"auto", "domestic.test:443", "direct", "geosite:cn"},
		{"split", "domestic.test:443", "direct", "geosite:cn"},
		{"split", "1.2.3.4:443", "direct", "geoip:cn"},
		{"split", "www.example.cn:443", "direct", "suffix:cn"},
		{"split", "overseas.test:443", "proxy", "split"},
		{"global", "domestic.test:443", "proxy", "global"},
		{"direct", "overseas.test:443", "direct", "direct"},
	} {
		t.Run(tc.mode+"/"+tc.target, func(t *testing.T) {
			p, err := Compile(nil, sets, "browser")
			if err != nil {
				t.Fatal(err)
			}
			p, err = p.WithPreset(tc.mode, "S1")
			if err != nil {
				t.Fatal(err)
			}
			d, m, err := p.Explain(tc.target)
			if err != nil || d.Action != tc.action || m.Source != tc.source || m.Application != "browser" {
				t.Fatalf("%+v %+v %v", d, m, err)
			}
		})
	}
	// A direct preset may follow DNS outside Geo data, but explicit IP blocks
	// and explicit domain overrides still constrain the entire answer set.
	p, _ := Compile([]string{"0 block 127.0.0.2 443", "1 proxy:S2 forced.test 443"}, nil, "")
	p, _ = p.WithPreset("direct", "S1")
	for target, blocked := range map[string]bool{"normal.test:443": false, "blocked.test:443": true, "forced.test:443": true} {
		lookup := func(context.Context, string, string) ([]netip.Addr, error) {
			if target == "blocked.test:443" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		_, err := p.Resolve(t.Context(), target, "", lookup)
		if (err != nil) != blocked {
			t.Fatalf("%s: %v", target, err)
		}
	}
}
