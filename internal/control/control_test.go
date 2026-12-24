package control

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGrantsAndPermissionIsolation(t *testing.T) {
	st := NewStore("net-1", "owner-secret", t.TempDir())

	// Cross-network request rejected
	if _, err := st.SubmitRequest("net-other", "C1", "C2", "screen_view", 60, "op-x"); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected cross-network POLICY_DENIED, got %v", err)
	}

	// C1 requests screen_view on C2
	g, err := st.SubmitRequest("net-1", "C1", "C2", "screen_view", 60, "op-1")
	if err != nil || g.Status != "pending" {
		t.Fatalf("submit failed: %+v err=%v", g, err)
	}
	// Unapproved grant must fail CheckGrant
	if _, err := st.CheckGrant("net-1", "C1", "C2", "screen_view", time.Now().UTC()); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected GRANT_REQUIRED before approval, got %v", err)
	}
	// C1 cannot approve its own request
	if _, err := st.Approve(g.ID, "C1", "op-self"); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected self-approve POLICY_DENIED, got %v", err)
	}
	// C2 approves screen_view
	if _, err := st.Approve(g.ID, "C2", "op-2"); err != nil {
		t.Fatalf("approve failed: %v", err)
	}
	// screen_view is allowed, but desktop_control and file_read are NOT granted!
	if _, err := st.CheckGrant("net-1", "C1", "C2", "screen_view", time.Now().UTC()); err != nil {
		t.Fatalf("expected screen_view allowed, got %v", err)
	}
	for _, forbidden := range []string{"desktop_control", "file_read", "file_write", "terminal"} {
		if _, err := st.CheckGrant("net-1", "C1", "C2", forbidden, time.Now().UTC()); err == nil {
			t.Fatalf("screen_view must NOT grant %s", forbidden)
		}
	}
	// Expired grant rejected
	if _, err := st.CheckGrant("net-1", "C1", "C2", "screen_view", time.Now().UTC().Add(2*time.Minute)); err == nil {
		t.Fatal("expired grant unexpectedly succeeded")
	}
	// Revoke stops access immediately
	if _, err := st.Revoke(g.ID, "C2", "user stopped", "op-3"); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	if _, err := st.CheckGrant("net-1", "C1", "C2", "screen_view", time.Now().UTC()); err == nil {
		t.Fatal("revoked grant unexpectedly succeeded")
	}
}

// G08: 100 rounds of concurrent R claims, concurrent S writes, partition freeze, and R handover.
func TestG08ConcurrencyUniqueRAndLeases100Rounds(t *testing.T) {
	for round := 0; round < 100; round++ {
		st := NewStore("net-g08", "owner-token-123", "")

		// 1. Two C devices concurrently claim R: at most ONE succeeds!
		var wins atomic.Int32
		var winner string
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, actor := range []string{"C1", "C2"} {
			a := actor
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, err := st.ClaimR(a, "owner-token-123", fmt.Sprintf("claim-%d-%s", round, a))
				if err == nil {
					wins.Add(1)
					mu.Lock()
					winner = res.CurrentR
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("round %d: expected exactly 1 R winner, got %d", round, wins.Load())
		}
		other := "C2"
		if winner == "C2" {
			other = "C1"
		}

		// Ordinary C without owner token cannot self-promote or handover
		if _, err := st.HandoverR(other, other, "", "rogue", fmt.Sprintf("rogue-%d", round)); err == nil {
			t.Fatalf("round %d: unauthorized handover succeeded", round)
		}

		// 2. Two S servers concurrently compete for write lease on same resource: at most ONE holds it!
		var leaseWins atomic.Int32
		var holderLease Lease
		for _, srv := range []string{"S1", "S2"} {
			s := srv
			wg.Add(1)
			go func() {
				defer wg.Done()
				l, err := st.AcquireLease("C3:proxy", s, 30*time.Second, fmt.Sprintf("lease-%d-%s", round, s))
				if err == nil {
					leaseWins.Add(1)
					mu.Lock()
					holderLease = l
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if leaseWins.Load() != 1 {
			t.Fatalf("round %d: expected exactly 1 lease winner, got %d", round, leaseWins.Load())
		}

		// Valid write + duplicate opID replay
		replayed, err := st.WriteResource("C3:proxy", holderLease.Holder, holderLease.Generation, fmt.Sprintf("w-%d", round), "v1")
		if err != nil || replayed {
			t.Fatalf("round %d: valid write failed: replayed=%v err=%v", round, replayed, err)
		}
		replayed, err = st.WriteResource("C3:proxy", holderLease.Holder, holderLease.Generation, fmt.Sprintf("w-%d", round), "v1-dup")
		if err != nil || !replayed || st.ReadResource("C3:proxy") != "v1" {
			t.Fatalf("round %d: duplicate opID not idempotent", round)
		}

		// 3. R takes over lease; old S stale generation MUST be rejected
		rAdmin := st.Admin()
		rLease, err := st.TakeoverLease("C3:proxy", winner, rAdmin.Generation, "incident", 30*time.Second, fmt.Sprintf("to-%d", round))
		if err != nil || rLease.Generation <= holderLease.Generation {
			t.Fatalf("round %d: R takeover failed: %+v err=%v", round, rLease, err)
		}
		if _, err := st.WriteResource("C3:proxy", holderLease.Holder, holderLease.Generation, fmt.Sprintf("stale-%d", round), "stale"); err == nil {
			t.Fatalf("round %d: stale S write unexpectedly succeeded", round)
		}

		// 4. Partition freezes handover and new leases
		st.SetQuorum(false)
		if _, err := st.HandoverR(winner, other, "", "during-partition", fmt.Sprintf("ho-fail-%d", round)); err == nil {
			t.Fatalf("round %d: handover allowed during partition", round)
		}
		if _, err := st.AcquireLease("C3:other", "S1", 30*time.Second, fmt.Sprintf("lease-fail-%d", round)); err == nil {
			t.Fatalf("round %d: lease allowed during partition", round)
		}

		// 5. Quorum restored -> R hands over to other -> old R generation rejected
		st.SetQuorum(true)
		newAdmin, err := st.HandoverR(winner, other, "", "shift-handover", fmt.Sprintf("ho-%d", round))
		if err != nil || newAdmin.CurrentR != other || newAdmin.Generation <= rAdmin.Generation {
			t.Fatalf("round %d: handover failed: %+v err=%v", round, newAdmin, err)
		}
		if _, err := st.TakeoverLease("C3:proxy", winner, rAdmin.Generation, "old-r", 30*time.Second, fmt.Sprintf("oldr-%d", round)); err == nil {
			t.Fatalf("round %d: old R succeeded after handover", round)
		}
		if len(st.AuditLog()) == 0 {
			t.Fatalf("round %d: audit log empty", round)
		}
	}
}

func TestG04PolicyPrecedenceAndIsolation(t *testing.T) {
	rules := []Rule{
		{ID: "r-proxy", Priority: 1, Domain: "example.com", Port: 443, Protocol: "tcp", Action: "proxy"},
		{ID: "r-block", Priority: 100, Domain: "example.com", Port: 443, Protocol: "tcp", Action: "block"},
		{ID: "r-direct", Priority: 5, CIDR: "10.0.0.0/8", Action: "direct"},
	}
	eng := NewPolicyEngine("direct", rules)

	// Conflicting rules: block (priority 100) MUST beat proxy (priority 1)
	d := eng.Explain(Flow{Domain: "api.example.com", Port: 443, Protocol: "tcp"})
	if d.Action != "block" || d.MatchedRule != "r-block" {
		t.Fatalf("expected explicit block precedence, got %+v", d)
	}

	// Direct match works normally
	d2 := eng.Explain(Flow{IP: "10.1.2.3", Port: 80, Protocol: "tcp"})
	if d2.Action != "direct" || d2.MatchedRule != "r-direct" {
		t.Fatalf("expected direct rule, got %+v", d2)
	}

	// Isolation blocks everything
	eng.SetIsolation(true)
	dIso := eng.Explain(Flow{IP: "10.1.2.3", Port: 80, Protocol: "tcp"})
	if dIso.Action != "block" || !dIso.Isolated {
		t.Fatalf("expected isolation block, got %+v", dIso)
	}

	// Disabling isolation restores original rules intact
	eng.SetIsolation(false)
	dAfter := eng.Explain(Flow{IP: "10.1.2.3", Port: 80, Protocol: "tcp"})
	if dAfter.Action != "direct" || dAfter.MatchedRule != "r-direct" {
		t.Fatalf("rules not preserved after isolation off: %+v", dAfter)
	}
}

func TestG06MultiSSchedulerAndPathSwitching(t *testing.T) {
	now := time.Now().UTC()
	sched := NewScheduler(2)
	sched.UpsertServer(ServerEntry{Device: "S1", Address: "127.0.0.1:39101", Priority: 1, LatencyMS: 10, Load: 0.2, Healthy: true, RelayAllowed: true, ExpiresAt: now.Add(time.Minute)})
	sched.UpsertServer(ServerEntry{Device: "S2", Address: "127.0.0.1:39102", Priority: 2, LatencyMS: 15, Load: 0.1, Healthy: true, RelayAllowed: true, ExpiresAt: now.Add(time.Minute)})

	// Direct preferred
	p, err := sched.SelectPath("C2", true, "auto", now)
	if err != nil || p.Path != "direct" || p.Coordinator != "S1" {
		t.Fatalf("expected direct via S1, got %+v err=%v", p, err)
	}
	// Direct fails + relay=never -> POLICY_DENIED (zero relay)
	if _, err := sched.SelectPath("C2", false, "never", now); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED when relay=never, got %v", err)
	}
	// Direct fails + relay=auto -> falls back to S1 relay
	p, err = sched.SelectPath("C2", false, "auto", now)
	if err != nil || p.Path != "relay" || p.Relay != "S1" {
		t.Fatalf("expected relay via S1, got %+v err=%v", p, err)
	}
	// S1 goes offline -> immediately fails over to S2
	sched.MarkOffline("S1")
	p, err = sched.SelectPath("C2", false, "auto", now)
	if err != nil || p.Path != "relay" || p.Relay != "S2" {
		t.Fatalf("expected relay failover to S2, got %+v err=%v", p, err)
	}
	// Direct recovers -> waits 1st probe (stableWindow=2), then switches back on 2nd
	p1, err := sched.SelectPath("C2", true, "auto", now)
	if err != nil || p1.Path != "relay" || p1.Reason != "WAITING_STABLE_WINDOW" {
		t.Fatalf("expected waiting stable window on 1st probe, got %+v err=%v", p1, err)
	}
	p2, err := sched.SelectPath("C2", true, "auto", now)
	if err != nil || p2.Path != "direct" {
		t.Fatalf("expected switchback to direct on 2nd probe, got %+v err=%v", p2, err)
	}
}

func TestB06SchedulerRelayNeverOverridesStableWindow(t *testing.T) {
	now := time.Now().UTC()
	sched := NewScheduler(3)
	sched.UpsertServer(ServerEntry{
		Device:       "S1",
		Address:      "127.0.0.1:39101",
		Priority:     1,
		LatencyMS:    10,
		Load:         0.2,
		Healthy:      true,
		RelayAllowed: true,
		ExpiresAt:    now.Add(time.Minute),
	})

	// Put target on relay first (direct unreachable, policy=auto)
	p, err := sched.SelectPath("C2", false, "auto", now)
	if err != nil || p.Path != "relay" || p.Relay != "S1" {
		t.Fatalf("expected initial relay fallback, got %+v err=%v", p, err)
	}

	// Switch policy to "never" while direct is reachable:
	// MUST NOT select relay or enter WAITING_STABLE_WINDOW.
	pNever, err := sched.SelectPath("C2", true, "never", now)
	if err != nil {
		t.Fatalf("expected direct path under relay=never, got err=%v", err)
	}
	if pNever.Path != "direct" || pNever.Relay != "" || pNever.Reason == "WAITING_STABLE_WINDOW" {
		t.Fatalf("relay=never violated by stable window: got %+v", pNever)
	}

	// Put target back on relay, then direct fails + policy=never -> POLICY_DENIED
	if _, err := sched.SelectPath("C2", false, "auto", now); err != nil {
		t.Fatalf("expected relay fallback, got err=%v", err)
	}
	if _, err := sched.SelectPath("C2", false, "never", now); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED when direct fails under relay=never, got %v", err)
	}

	// Hard policy relay=force must select relay even when direct is reachable
	pForce, err := sched.SelectPath("C2", true, "force", now)
	if err != nil || pForce.Path != "relay" || pForce.Reason != "POLICY_ALWAYS_RELAY" {
		t.Fatalf("expected relay under relay=force, got %+v err=%v", pForce, err)
	}
}

func TestB07GrantRoleBoundaryAndRevocationHooks(t *testing.T) {
	st := NewStore("net-b07", "owner-secret", t.TempDir())

	// Role boundary: server role S1 cannot request client view/control actions on C2
	for _, act := range []string{"screen_view", "desktop_control", "terminal", "file_write"} {
		if _, err := st.SubmitRequest("net-b07", "S1", "C2", act, 60, "op-s-"+act); err == nil || err.Error() != "POLICY_DENIED" {
			t.Fatalf("expected POLICY_DENIED for S1->C2 %s, got %v", act, err)
		}
	}

	// Action privilege matrix: screen_view is "view" and never implies desktop_control
	if ActionPrivilege("screen_view") != "view" || ActionPrivilege("desktop_control") != "control" {
		t.Fatalf("unexpected privilege classes: view=%q control=%q", ActionPrivilege("screen_view"), ActionPrivilege("desktop_control"))
	}
	if ActionImplies("screen_view", "desktop_control") || !ActionImplies("screen_view", "screen_view") {
		t.Fatal("ActionImplies violated screen_view/desktop_control boundary")
	}

	// C1 requests and C2 approves screen_view
	g, err := st.SubmitRequest("net-b07", "C1", "C2", "screen_view", 60, "op-req")
	if err != nil || g.Privilege != "view" {
		t.Fatalf("submit screen_view failed: %+v err=%v", g, err)
	}
	g, err = st.Approve(g.ID, "C2", "op-app")
	if err != nil {
		t.Fatalf("approve screen_view failed: %v", err)
	}
	if _, err := st.CheckGrant("net-b07", "C1", "C2", "desktop_control", time.Now().UTC()); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("screen_view must NOT authorize desktop_control, got err=%v", err)
	}

	// Register revocation hooks by grant ID, peer ID, and global; plus unrelated filter
	var grantEvents, peerEvents, allEvents, unrelatedEvents []RevocationEvent
	unsubGrant := st.OnGrantRevoked(g.ID, func(ev RevocationEvent) {
		grantEvents = append(grantEvents, ev)
		// Verify hook runs without holding store lock (re-entrant read must not deadlock)
		if _, err := st.CheckGrant("net-b07", "C1", "C2", "screen_view", time.Now().UTC()); err == nil {
			t.Errorf("grant still active inside revocation hook")
		}
	})
	unsubPeer := st.OnPeerRevoked("C1", func(ev RevocationEvent) {
		peerEvents = append(peerEvents, ev)
	})
	unsubAll := st.OnRevocation(func(ev RevocationEvent) {
		allEvents = append(allEvents, ev)
	})
	unsubOther := st.OnPeerRevoked("C9", func(ev RevocationEvent) {
		unrelatedEvents = append(unrelatedEvents, ev)
	})
	defer unsubOther()

	// Revoke must fire hooks immediately and synchronously
	if _, err := st.Revoke(g.ID, "C2", "operator revoked", "op-rev"); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	if len(grantEvents) != 1 || grantEvents[0].Kind != "revoked" || grantEvents[0].GrantID != g.ID || grantEvents[0].Reason != "operator revoked" {
		t.Fatalf("unexpected grant revocation events: %+v", grantEvents)
	}
	if len(peerEvents) != 1 || peerEvents[0].Actor != "C1" {
		t.Fatalf("unexpected peer revocation events: %+v", peerEvents)
	}
	if len(allEvents) != 1 {
		t.Fatalf("unexpected global revocation events: %+v", allEvents)
	}
	if len(unrelatedEvents) != 0 {
		t.Fatalf("unrelated peer hook should not have fired: %+v", unrelatedEvents)
	}

	// Unsubscribe stops further delivery; isolation still notifies remaining subscribers
	unsubGrant()
	st.NotifyIsolation("C1", "emergency-isolate")
	if len(grantEvents) != 1 {
		t.Fatalf("unsubscribed grant hook still fired: %+v", grantEvents)
	}
	if len(peerEvents) != 2 || peerEvents[1].Kind != "isolated" {
		t.Fatalf("expected isolation event on peer hook, got %+v", peerEvents)
	}
	unsubPeer()
	unsubAll()

	// Expiry sweep notifies hooks with Kind="expired"
	g2, err := st.SubmitRequest("net-b07", "C1", "C2", "file_read", 10, "op-req2")
	if err != nil {
		t.Fatalf("submit g2 failed: %v", err)
	}
	g2, err = st.Approve(g2.ID, "C2", "op-app2")
	if err != nil {
		t.Fatalf("approve g2 failed: %v", err)
	}
	var expiredEvents []RevocationEvent
	st.OnGrantRevoked(g2.ID, func(ev RevocationEvent) {
		expiredEvents = append(expiredEvents, ev)
	})
	swept := st.SweepExpired(g2.ExpiresAt.Add(time.Second))
	if len(swept) != 1 || swept[0].ID != g2.ID || len(expiredEvents) != 1 || expiredEvents[0].Kind != "expired" {
		t.Fatalf("expected expiry sweep notification, swept=%+v events=%+v", swept, expiredEvents)
	}
}

func TestE06StorePersistenceRecoveryAndAuditErrors(t *testing.T) {
	dir := t.TempDir()
	st1 := NewStore("net-e06", "owner-tok", dir)

	if _, err := st1.ClaimR("C1", "owner-tok", "op-claim"); err != nil {
		t.Fatalf("ClaimR failed: %v", err)
	}
	g, err := st1.SubmitRequest("net-e06", "C1", "C2", "screen_view", 300, "op-req")
	if err != nil {
		t.Fatalf("SubmitRequest failed: %v", err)
	}
	if _, err := st1.Approve(g.ID, "C2", "op-app"); err != nil {
		t.Fatalf("Approve failed: %v", err)
	}
	l, err := st1.AcquireLease("C2:cfg", "S1", time.Minute, "op-lease")
	if err != nil {
		t.Fatalf("AcquireLease failed: %v", err)
	}
	if replayed, err := st1.WriteResource("C2:cfg", l.Holder, l.Generation, "op-w1", "val-1"); err != nil || replayed {
		t.Fatalf("WriteResource failed: replayed=%v err=%v", replayed, err)
	}
	if st1.LastPersistError() != nil || st1.LastAuditError() != nil {
		t.Fatalf("unexpected persistence/audit errors: persist=%v audit=%v", st1.LastPersistError(), st1.LastAuditError())
	}

	// Reload into a brand-new Store instance from the same homeDir
	st2 := NewStore("net-e06", "", dir)
	if st2.LastPersistError() != nil {
		t.Fatalf("reload failed: %v", st2.LastPersistError())
	}
	if adm := st2.Admin(); adm.CurrentR != "C1" || adm.Generation != 1 {
		t.Fatalf("admin state not recovered: %+v", adm)
	}
	gotG, err := st2.CheckGrant("net-e06", "C1", "C2", "screen_view", time.Now().UTC())
	if err != nil || gotG.ID != g.ID {
		t.Fatalf("approved grant not recovered: %+v err=%v", gotG, err)
	}
	if val := st2.ReadResource("C2:cfg"); val != "val-1" {
		t.Fatalf("resource data not recovered: got %q", val)
	}
	if replayed, err := st2.WriteResource("C2:cfg", l.Holder, l.Generation, "op-w1", "val-dup"); err != nil || !replayed {
		t.Fatalf("appliedOps not recovered across reload: replayed=%v err=%v", replayed, err)
	}
	if len(st2.AuditLog()) < 5 {
		t.Fatalf("audit log not recovered: got %d entries", len(st2.AuditLog()))
	}

	// Revoke on st2 and verify persistence into st3
	if _, err := st2.Revoke(g.ID, "C2", "done", "op-rev"); err != nil {
		t.Fatalf("revoke on st2 failed: %v", err)
	}
	st3 := NewStore("net-e06", "", dir)
	if _, err := st3.CheckGrant("net-e06", "C1", "C2", "screen_view", time.Now().UTC()); err == nil {
		t.Fatal("revoked grant unexpectedly active after reload")
	}

	// Audit write failure must be tracked/surfaced rather than silently swallowed
	errDir := t.TempDir()
	// Create a directory at audit.jsonl so OpenFile for append fails deterministically on all OSes
	if err := os.MkdirAll(filepath.Join(errDir, "audit.jsonl"), 0700); err != nil {
		t.Fatalf("mkdir audit.jsonl failed: %v", err)
	}
	stErr := NewStore("net-err", "tok", errDir)
	if _, err := stErr.SubmitRequest("net-err", "C1", "C2", "screen_view", 60, "op-audit-fail"); err != nil {
		t.Fatalf("SubmitRequest failed: %v", err)
	}
	if stErr.LastAuditError() == nil || stErr.AuditErrorCount() == 0 {
		t.Fatalf("expected audit write failure to be tracked, got err=%v count=%d", stErr.LastAuditError(), stErr.AuditErrorCount())
	}
}
