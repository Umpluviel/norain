package control

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDelegationRecovery(t *testing.T) {
	for _, scope := range []string{"manage_tcp", "manage_udp", "manage_tunnel", "manage_speedtest"} {
		t.Run(scope, func(t *testing.T) {
			dir := t.TempDir()
			fp := strings.Repeat("b", 64)
			s := NewStore("network", "", dir)
			s.SetDeviceRole("hub", "server")
			parent, e := s.SubmitBoundRequest("network", "manager", "hub", scope, 500, "p", fp)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.Approve(parent.ID, "hub", "approve"); e != nil {
				t.Fatal(e)
			}
			child, e := s.SubmitRequest("network", "desk", "hub", ManagedService(scope), 600, "c")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.DecideService("manager", strings.Repeat("a", 64), "hub", scope, child.ID, "approve", "wrong", false); e == nil {
				t.Fatal("certificate changed")
			}
			g, e := s.DecideService("manager", fp, "hub", scope, child.ID, "approve", "right", false)
			if e != nil || g.DelegationID != parent.ID || g.DecidedBy != "manager" {
				t.Fatal("bad approver", e)
			}
			s = NewStore("network", "", dir)
			if !s.CanManage("manager", fp, "hub", scope) {
				t.Fatal("management lost on restart")
			}
			if _, e = s.CheckGrant("network", "desk", "hub", child.Action, time.Now()); e != nil {
				t.Fatal(e)
			}
			if _, e = s.CheckGrant("network", "manager", "hub", child.Action, time.Now()); e == nil {
				t.Fatal("inherited service")
			}
			// Simulate a crash after parent revocation was journaled, before children were saved.
			if e = s.recordAudit("hub", "manager", "revoke:"+scope, parent.ID, "revoked", "recover", "test"); e != nil {
				t.Fatal(e)
			}
			s = NewStore("network", "", dir)
			if s.CanManage("manager", fp, "hub", scope) {
				t.Fatal("revoked manager recovered")
			}
			if _, e = s.CheckGrant("network", "desk", "hub", child.Action, time.Now()); e == nil {
				t.Fatal("orphaned child recovered")
			}
			if e = s.LastPersistError(); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestDelegationRevokeRace(t *testing.T) {
	for range 24 {
		s := NewStore("network", "", "")
		fp := strings.Repeat("a", 64)
		p, e := s.SubmitBoundRequest("network", "C1", "S1", "manage_tcp", 60, "p", fp)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.Approve(p.ID, "S1", "approve"); e != nil {
			t.Fatal(e)
		}
		child, e := s.SubmitRequest("network", "C2", "S1", "tcp_connect", 60, "c")
		if e != nil {
			t.Fatal(e)
		}
		var wg sync.WaitGroup
		wg.Go(func() { s.DecideService("C1", fp, "S1", "manage_tcp", child.ID, "approve", "accept", false) })
		wg.Go(func() {
			if _, err := s.Revoke(p.ID, "S1", "stop", "revoke"); err != nil {
				t.Error(err)
			}
		})
		wg.Wait()
		if _, e = s.CheckGrant("network", "C2", "S1", "tcp_connect", time.Now()); e == nil {
			t.Fatal("delegated access survived revocation")
		}
	}
}
