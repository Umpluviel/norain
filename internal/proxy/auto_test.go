package proxy

import (
	"net/netip"
	"strings"
	"testing"
)

func TestAutomatic(t *testing.T) {
	valid := func(s string) bool { return s == "A" || s == "B" }
	p, e := Automatic("DOMAIN,store.steampowered.com,PROXY\nDOMAIN,example.cn,REJECT\nIP-CIDR,11.22.33.44/32,B", "A", valid)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct{ ip, host, want string }{
		{"8.8.8.8", "www.baidu.com", Direct},
		{"8.8.8.8", "badbaidu.com.example", "A"},
		{"8.8.8.8", "forum.Example.CN.", Direct},
		{"8.8.8.8", "steamcontent.com", Direct},
		{"8.8.8.8", "steamcontent.com.example", "A"},
		{"8.8.8.8", "store.steampowered.com", "A"},
		{"119.29.29.29", "steamcommunity.com", "A"},
		{"119.29.29.29", "community.akamai.steamstatic.com", "A"},
		{"119.29.29.29", "example.cn", Reject},
		{"11.22.33.44", "example.cn", Reject},
		{"11.22.33.44", "another.cn", "B"},
		{"119.29.29.29", "", Direct},
		{"2400:3200::1", "", Direct},
		{"2606:4700:4700::1111", "", "A"},
		{"8.8.8.8", "", "A"},
	} {
		if got := p.Decide(netip.MustParseAddr(tc.ip), tc.host); got != tc.want {
			t.Errorf("%+v got %s", tc, got)
		}
	}
	for _, bad := range []string{"MATCH,DIRECT", "DOMAIN,baidu.com,unknown", "IP-CIDR,invalid,REJECT"} {
		if _, e := Automatic(bad, "A", valid); e == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, e := Automatic("", "unauthorized", valid); e == nil {
		t.Fatal("unapproved default")
	}
}

func TestOfflineExplain(t *testing.T) {
	for _, target := range []string{"", "https://example.com", "a..cn", "*.cn", "localhost:80", "baidu.com/"} {
		if _, e := Explain(target, "", ""); e == nil {
			t.Errorf("accepted %s", target)
		}
	}
	if s, e := Explain("www.qq.com", "", ""); e != nil || !strings.Contains(s, "国内域名表") {
		t.Fatal(s, e)
	}
	if s, e := Explain("a.example", "119.29.29.29", ""); e != nil || !strings.Contains(s, "国内 IP 表") {
		t.Fatal(s, e)
	}
	if s, e := Explain("www.qq.com", "", "DOMAIN-SUFFIX,qq.com,PROXY"); e != nil || !strings.HasPrefix(s, "所选出口") {
		t.Fatal(s, e)
	}
}

func TestEnhanced(t *testing.T) {
	p, e := Enhanced("DOMAIN,www.baidu.com,PROXY\nDOMAIN-SUFFIX,baidu.com,DIRECT\nIP-CIDR,1.1.1.1/32,DIRECT", "Vega")
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct{ ip, host, want string }{
		{"223.5.5.5", "www.baidu.com", "Vega"}, {"8.8.8.8", "m.baidu.com", Direct},
		{"1.1.1.1", "", Direct}, {"8.8.8.8", "", "Vega"}, {"223.5.5.5", "", Direct},
	} {
		if p.Decide(netip.MustParseAddr(tc.ip), tc.host) != tc.want {
			t.Fatal(tc)
		}
	}
	for _, bad := range []string{"MATCH,DIRECT", "DOMAIN,example.org,REJECT", "DOMAIN,example.org,Atlas"} {
		if _, err := Enhanced(bad, "Vega"); err == nil {
			t.Fatal(bad)
		}
	}
}
