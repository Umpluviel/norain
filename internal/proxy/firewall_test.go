package proxy

import (
	"slices"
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
