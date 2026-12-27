package control

import (
	"testing"
	"time"
)

func TestRenewalPreservesScopeAndRevocation(t *testing.T) {
	s := NewStore("test", "owner", t.TempDir())
	g, err := s.SubmitRequest("test", "C1", "S1", "ip_tunnel", 1, "request")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RenewApproved(g.ID, "S1", 60, "pending"); err == nil {
		t.Fatal("pending auto-approved")
	}
	g, err = s.Approve(g.ID, "S1", "approve")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.RenewApproved(g.ID, "C1", 60, "actor"); err == nil {
		t.Fatal("actor renewed its own grant")
	}
	r, err := s.RenewApproved(g.ID, "S1", 60, "renew")
	if err != nil || r.Generation != g.Generation || r.Actor != g.Actor || r.Action != g.Action || !r.ExpiresAt.After(g.ExpiresAt) {
		t.Fatalf("renew: %+v %v", r, err)
	}
	if _, err = s.Revoke(g.ID, "S1", "manual-stop", "revoke"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RenewApproved(g.ID, "S1", 60, "revoked"); err == nil {
		t.Fatal("revocation undone")
	}
	g, err = s.SubmitRequest("test", "C1", "S1", "tcp_connect", 1, "short")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Approve(g.ID, "S1", "approve-short"); err != nil {
		t.Fatal(err)
	}
	s.SweepExpired(time.Now().Add(2 * time.Second))
	if _, err = s.RenewApproved(g.ID, "S1", 60, "expired"); err == nil {
		t.Fatal("expired grant auto-approved")
	}
}
