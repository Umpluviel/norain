package proxy

import (
	"net"
	"net/netip"
	"testing"
)

func TestSharedAdapterCannotBePhysicalEgress(t *testing.T) {
	u := &userForwarder{
		capture: func() (*net.Interface, error) {
			return &net.Interface{Name: "NORAIN-multi", Index: 4, Flags: net.FlagUp}, nil
		},
		dns: func(int) []netip.Addr { return []netip.Addr{netip.MustParseAddr("198.19.42.53")} },
	}
	if _, err := u.current(); err == nil {
		t.Error("accepted a shared adapter as physical egress")
	}
	if _, _, err := u.path(linkID{name: "eth0", index: 1}, "example.invalid"); err == nil {
		t.Error("accepted DNS inside a shared network")
	}
	u.configured = "norain-multi"
	if _, _, err := u.path(linkID{}, "example.invalid"); err == nil {
		t.Error("accepted an explicit shared adapter without a capture lease")
	}
}

func TestSharedAddressesCannotLeaveThroughProxy(t *testing.T) {
	policy, err := Parse("MATCH,DIRECT", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"198.19.42.9", "::ffff:198.19.1.1"} {
		ip := netip.MustParseAddr(host)
		if Internet(ip) {
			t.Error("allowed SOCKS forwarding to", ip)
		}
		if policy.Decide(ip, "example.invalid") != Reject {
			t.Error("allowed proxy routing to", ip)
		}
		pub := Public{Host: "example.invalid", Bind: host, Port: 1443, HTTPS: 8443, Cert: "cert", Key: "key"}
		if _, err := pub.bindIP(); err == nil {
			t.Error("allowed public service on", ip)
		}
		for _, o := range []TLSOptions{
			{AgreeTOS: true, Bind: host, Host: "example.invalid"},
			{AgreeTOS: true, Bind: "192.168.1.1", Host: host},
			{AgreeTOS: true, Bind: "192.168.1.1", PublicIP: host},
		} {
			if _, err := normalizeTLSOptions(o); err == nil {
				t.Error("accepted certificate options", o)
			}
		}
	}
	if policy.Decide(netip.MustParseAddr("10.66.0.1"), "") != Direct {
		t.Error("original WireGuard route changed")
	}
}

func TestSharedAliasesNeverBecomeProxyBypasses(t *testing.T) {
	alias := netip.MustParseAddr("198.19.42.5")
	public := netip.MustParseAddr("192.0.2.5")
	r := &RouteSet{static: map[netip.Addr]bool{alias: true, public: true}}
	e := new(Engine)
	// Both are already static. No calls to platform route commands.
	if err := r.SyncBypass(e, nil); err != nil {
		t.Fatal(err)
	}
	if e.bypass[alias] || !e.bypass[public] {
		t.Fatalf("incorrect bypass list %v", e.bypass)
	}
}
