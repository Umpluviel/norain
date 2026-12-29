package proxy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
)

func TestFirewallScope(t *testing.T) {
	a, _ := identity.Generate("Owner", "")
	b, _ := identity.Generate("Allowed", "")
	c, _ := identity.Generate("Other", "")
	roster, _ := identity.Create(a)
	roster, _ = roster.Invite(a, b.Request())
	roster, _ = roster.Invite(a, c.Request())
	cfg := Config{Port: 9090, Members: map[string]Grant{b.Device.ID(): {}}}
	f := accessFor("mesh", roster.Members[0].IP, roster, cfg)
	if !slices.Equal(f.peers, []string{"10.66.0.2", "10.66.0.3"}) || !slices.Equal(f.guests, []string{"10.66.0.2"}) || f.portText() != "9090" {
		t.Fatalf("%+v", f)
	}
	cfg.Port = 0
	if len(accessFor("mesh", f.local, roster, cfg).guests) != 0 {
		t.Fatal("withdrawn exit remains open")
	}
	roster, _ = roster.Remove(a, "Allowed")
	cfg.Port = 9090
	after := accessFor("mesh", f.local, roster, cfg)
	if len(after.guests) != 0 || len(after.peers) != 1 {
		t.Fatal("removed member retained")
	}
}

func TestStaleFirewallScope(t *testing.T) {
	const line = `-A INPUT -s 10.66.0.2/32 -d 10.66.0.1/32 -i mesh -p tcp -m tcp --dport 40663 -m comment --comment "norain3:mesh" -j ACCEPT`
	lines := []string{line}
	for _, replace := range [][2]string{
		{"norain3:mesh", "norain3:other"}, {"-i mesh", "-i wan"}, {".0.2/32", ".0.0/24"},
		{"10.66.0.2", "10.0.1.2"}, {"10.66.0.1", "10.66.0.4"}, {"--dport 40663", "--dport 1:65535"},
		{"-j ACCEPT", "-j DROP"}, {"-A INPUT", "-A FORWARD"}, {"-m tcp", "-m udp"},
	} {
		lines = append(lines, strings.ReplaceAll(line, replace[0], replace[1]))
	}
	got := staleMeshRules(strings.Join(lines, "\n"), "mesh", netip.MustParseAddr("10.66.0.1"))
	if len(got) != 1 || got[0].proto != "tcp" || got[0].port != 40663 || got[0].src.String() != "10.66.0.2" {
		t.Fatalf("unsafe stale firewall rule match %v", got)
	}
}
