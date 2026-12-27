package nrp

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// A NAT client can use an explicit exit without a reverse callback. Location
// metadata must not confer server identity, server role or an exit grant.
func TestStaticExitWithoutReverseRegistration(t *testing.T) {
	l := newTCPLab(t, TCPPolicy{Allow: map[string][]string{"C3": {"public"}}, MaxSessions: 2})
	n, err := Load(filepath.Join(filepath.Dir(l.nodes["C1"].Home), "C3"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan Address, 1)
	done := make(chan error, 1)
	go func() {
		done <- ServeHostWithOptions(ctx, n, Host, 0, func(a Address) { ready <- a }, ServiceOptions{})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("shutdown timeout")
		}
	})
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("startup timeout")
	}
	if _, err = ResolveTCPExit(n, "S1"); err == nil {
		t.Fatal("unconfigured exit accepted")
	}
	for _, id := range []string{"S1", "S2", "C1"} {
		source := id
		if id == "S2" {
			source = "S1"
		}
		if _, err = n.AddStaticPeer(fmt.Sprintf("%s@127.0.0.1:%d", id, l.addrs[source].Port)); err != nil {
			t.Fatal(err)
		}
		a, err := ResolveTCPExit(n, id)
		if err != nil || a.Device != id || a.Port != l.addrs[source].Port {
			t.Fatalf("static lookup %s: %+v %v", id, a, err)
		}
		x, err := NewExitClient(n, id, "tcp")
		if err != nil {
			t.Fatal(err)
		}
		c, err := x.DialTCP(ctx, "1.1.1.1:443")
		x.Close()
		if c != nil {
			c.Close()
		}
		want := "IDENTITY_MISMATCH"
		if id == "S1" {
			want = "GRANT_REQUIRED"
		}
		if err == nil || err.Error() != want {
			t.Fatalf("static %s boundary: want %s, got %v", id, want, err)
		}
	}
	s := &Service{node: n, locators: map[string]Address{}, settings: Settings{Blocked: []string{"S1"}}}
	req := Object{"network": n.Network, "version": float64(1), "action": "tcp_exit_lookup", "target": "S1"}
	if _, err = s.process(n.Device, Host, "client", req); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("static blocked bypass: %v", err)
	}
	s.settings.Blocked = nil
	s.isolated.Store(true)
	if _, err = s.process(n.Device, Host, "client", req); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("static isolated bypass: %v", err)
	}
}
