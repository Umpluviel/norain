package control

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestM03ProductionDeviceRolesMatchLabRoles(t *testing.T) {
	st := NewStore("net-m03", "owner-tok", t.TempDir())
	// Bind both prefix-named production IDs and non-prefix explicit roles.
	st.SetDeviceRole("srv-tokyo-01", "server")
	st.SetDeviceRole("node-alpha", "server")
	st.SetDeviceRole("laptop-alice", "client")
	st.SetDeviceRole("workstation-bob", "client")
	st.SetDeviceRole("node-beta", "client")

	// Server-bound devices (prefix and non-prefix) cannot request client view/control/file actions, matching S1.
	for _, srv := range []string{"S1", "srv-tokyo-01", "node-alpha"} {
		for _, act := range []string{"screen_view", "desktop_control", "terminal", "file_write"} {
			if _, err := st.SubmitRequest("net-m03", srv, "workstation-bob", act, 60, "op-"+srv+"-"+act); err == nil || err.Error() != "POLICY_DENIED" {
				t.Fatalf("expected POLICY_DENIED for %s -> workstation-bob (%s), got %v", srv, act, err)
			}
		}
		if _, err := st.ClaimR(srv, "owner-tok", "claim-"+srv); err == nil || err.Error() != "POLICY_DENIED" {
			t.Fatalf("expected POLICY_DENIED for server %s ClaimR, got %v", srv, err)
		}
	}

	// Client-bound production devices (including non-prefix node-beta) behave identically to C1/C2.
	g, err := st.SubmitRequest("net-m03", "laptop-alice", "node-beta", "file_write", 60, "op-c-req")
	if err != nil || g.Status != "pending" {
		t.Fatalf("client SubmitRequest failed: %+v err=%v", g, err)
	}
	if _, err := st.Approve(g.ID, "node-beta", "op-c-app"); err != nil {
		t.Fatalf("client Approve failed: %v", err)
	}
	if _, err := st.CheckGrant("net-m03", "laptop-alice", "node-beta", "file_write", time.Now().UTC()); err != nil {
		t.Fatalf("client CheckGrant failed: %v", err)
	}

	adm, err := st.ClaimR("laptop-alice", "owner-tok", "claim-alice")
	if err != nil || adm.CurrentR != "laptop-alice" {
		t.Fatalf("ClaimR failed for laptop-alice: %+v err=%v", adm, err)
	}
	// Handover to server-bound node-alpha must be rejected; handover to client-bound node-beta succeeds.
	if _, err := st.HandoverR("laptop-alice", "node-alpha", "", "bad-role", "ho-srv"); err == nil || err.Error() != "INVALID_ARGUMENT" {
		t.Fatalf("expected INVALID_ARGUMENT handing over to server node-alpha, got %v", err)
	}
	adm2, err := st.HandoverR("laptop-alice", "node-beta", "", "shift", "ho-beta")
	if err != nil || adm2.CurrentR != "node-beta" || adm2.Generation != 2 {
		t.Fatalf("HandoverR to node-beta failed: %+v err=%v", adm2, err)
	}
}

func TestM03QuorumFreezeOnPartitionAndTakeover(t *testing.T) {
	st := NewStore("net-m03-q", "owner-tok", t.TempDir())
	st.SetDeviceRole("laptop-alice", "client")
	st.SetDeviceRole("workstation-bob", "client")
	st.SetDeviceRole("srv-tokyo-01", "server")

	adm, err := st.ClaimR("laptop-alice", "owner-tok", "op-claim")
	if err != nil {
		t.Fatal(err)
	}
	l, err := st.AcquireLease("workstation-bob:cfg", "srv-tokyo-01", 30*time.Second, "op-lease")
	if err != nil {
		t.Fatal(err)
	}
	if replayed, err := st.WriteResource("workstation-bob:cfg", l.Holder, l.Generation, "op-w1", "v1"); err != nil || replayed {
		t.Fatalf("WriteResource failed: replayed=%v err=%v", replayed, err)
	}

	// Simulate partition / quorum loss: all new claims, handovers, leases, takeovers, and new writes freeze.
	st.SetQuorum(false)
	if _, err := st.HandoverR("laptop-alice", "workstation-bob", "", "partition", "op-ho-fail"); err == nil || err.Error() != "QUORUM_UNAVAILABLE" {
		t.Fatalf("expected QUORUM_UNAVAILABLE on HandoverR, got %v", err)
	}
	if _, err := st.AcquireLease("workstation-bob:other", "srv-tokyo-01", 30*time.Second, "op-lease-fail"); err == nil || err.Error() != "QUORUM_UNAVAILABLE" {
		t.Fatalf("expected QUORUM_UNAVAILABLE on AcquireLease, got %v", err)
	}
	if _, err := st.TakeoverLease("workstation-bob:cfg", "laptop-alice", adm.Generation, "partition", 30*time.Second, "op-to-fail"); err == nil || err.Error() != "QUORUM_UNAVAILABLE" {
		t.Fatalf("expected QUORUM_UNAVAILABLE on TakeoverLease, got %v", err)
	}
	if _, err := st.WriteResource("workstation-bob:cfg", l.Holder, l.Generation, "op-w2-new", "v2"); err == nil || err.Error() != "QUORUM_UNAVAILABLE" {
		t.Fatalf("expected QUORUM_UNAVAILABLE on new WriteResource during partition, got %v", err)
	}
	if got := st.ReadResource("workstation-bob:cfg"); got != "v1" {
		t.Fatalf("resource modified during partition: got %q want v1", got)
	}

	// Idempotent replay of already-applied opID remains safe.
	if replayed, err := st.WriteResource("workstation-bob:cfg", l.Holder, l.Generation, "op-w1", "v1"); err != nil || !replayed {
		t.Fatalf("expected idempotent replay of op-w1, got replayed=%v err=%v", replayed, err)
	}

	// Restoring quorum resumes operations cleanly.
	st.SetQuorum(true)
	l2, err := st.TakeoverLease("workstation-bob:cfg", "laptop-alice", adm.Generation, "recovered", 30*time.Second, "op-to-ok")
	if err != nil {
		t.Fatalf("TakeoverLease after quorum restored failed: %v", err)
	}
	if _, err := st.WriteResource("workstation-bob:cfg", l2.Holder, l2.Generation, "op-w2-ok", "v2"); err != nil {
		t.Fatalf("WriteResource after quorum restored failed: %v", err)
	}
}

func TestM03PersistAndAuditFailurePropagationAndNoResurrection(t *testing.T) {
	// Case A: control-state.json save failure rolls back mutators, fails Revoke with PERSIST_FAILED
	// while keeping grant revoked in memory, and audit reconciliation prevents resurrection on reload.
	dir := t.TempDir()
	st := NewStore("net-m03-p", "owner-tok", dir)
	st.SetDeviceRole("laptop-alice", "client")
	st.SetDeviceRole("workstation-bob", "client")

	gActive, err := st.SubmitRequest("net-m03-p", "laptop-alice", "workstation-bob", "file_write", 300, "op-req-1")
	if err != nil {
		t.Fatal(err)
	}
	gActive, err = st.Approve(gActive.ID, "workstation-bob", "op-app-1")
	if err != nil {
		t.Fatal(err)
	}
	gPending, err := st.SubmitRequest("net-m03-p", "laptop-alice", "workstation-bob", "file_read", 300, "op-req-2")
	if err != nil {
		t.Fatal(err)
	}
	l, err := st.AcquireLease("workstation-bob:res", "S1", 60*time.Second, "op-lease-1")
	if err != nil {
		t.Fatal(err)
	}

	// Keep a copy of pre-revocation control-state.json (where gActive is still "approved").
	staleApprovedState, err := os.ReadFile(filepath.Join(dir, "control-state.json"))
	if err != nil {
		t.Fatal(err)
	}

	// Block saving control-state.json by replacing it with a directory.
	statePath := filepath.Join(dir, "control-state.json")
	if err := os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(statePath, 0700); err != nil {
		t.Fatal(err)
	}

	// Mutators must fail with PERSIST_FAILED and roll back in-memory mutations.
	if _, err := st.Approve(gPending.ID, "workstation-bob", "op-app-fail"); err == nil || !strings.HasPrefix(err.Error(), "PERSIST_FAILED") {
		t.Fatalf("expected PERSIST_FAILED on Approve, got %v", err)
	}
	if _, err := st.CheckGrant("net-m03-p", "laptop-alice", "workstation-bob", "file_read", time.Now().UTC()); err == nil {
		t.Fatal("failed Approve left grant active in memory")
	}
	if _, err := st.ClaimR("laptop-alice", "owner-tok", "op-claim-fail"); err == nil || !strings.HasPrefix(err.Error(), "PERSIST_FAILED") {
		t.Fatalf("expected PERSIST_FAILED on ClaimR, got %v", err)
	}
	if adm := st.Admin(); adm.CurrentR != "" {
		t.Fatalf("failed ClaimR mutated CurrentR to %q", adm.CurrentR)
	}
	if _, err := st.WriteResource("workstation-bob:res", l.Holder, l.Generation, "op-w-fail", "bad"); err == nil || !strings.HasPrefix(err.Error(), "PERSIST_FAILED") {
		t.Fatalf("expected PERSIST_FAILED on WriteResource, got %v", err)
	}
	if got := st.ReadResource("workstation-bob:res"); got != "" {
		t.Fatalf("failed WriteResource left value %q in memory", got)
	}

	// Revoke must return PERSIST_FAILED, fire revocation hook, AND still revoke in memory!
	var hookFired bool
	unsub := st.OnGrantRevoked(gActive.ID, func(RevocationEvent) { hookFired = true })
	defer unsub()
	if _, err := st.Revoke(gActive.ID, "workstation-bob", "disk-full-revoke", "op-rev-fail"); err == nil || !strings.HasPrefix(err.Error(), "PERSIST_FAILED") {
		t.Fatalf("expected PERSIST_FAILED on Revoke when save fails, got %v", err)
	}
	if !hookFired {
		t.Fatal("Revoke failed to dispatch hook when save failed")
	}
	if _, err := st.CheckGrant("net-m03-p", "laptop-alice", "workstation-bob", "file_write", time.Now().UTC()); err == nil {
		t.Fatal("revoked grant remained active in memory after save failure")
	}
	if w := st.Warnings(); w.PersistError == "" || w.PersistErrorCount == 0 {
		t.Fatalf("expected non-empty persist warning, got %+v", w)
	}

	// Simulate restart with stale control-state.json ("approved") alongside audit.jsonl ("revoke:...").
	if err := os.RemoveAll(statePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, staleApprovedState, 0600); err != nil {
		t.Fatal(err)
	}
	stReload1 := NewStore("net-m03-p", "owner-tok", dir)
	if stReload1.LastPersistError() != nil {
		t.Fatalf("unexpected persist error on reload heal: %v", stReload1.LastPersistError())
	}
	if _, err := stReload1.CheckGrant("net-m03-p", "laptop-alice", "workstation-bob", "file_write", time.Now().UTC()); err == nil {
		t.Fatal("revoked grant resurrected after reload despite audit.jsonl revoke entry")
	}
	// A subsequent reload confirms the healed state was persisted cleanly.
	stReload2 := NewStore("net-m03-p", "owner-tok", dir)
	if _, err := stReload2.CheckGrant("net-m03-p", "laptop-alice", "workstation-bob", "file_write", time.Now().UTC()); err == nil {
		t.Fatal("revoked grant resurrected on second reload")
	}

	// Case B: audit.jsonl write failure on Revoke must also return PERSIST_FAILED and surface audit warning.
	dirAuditFail := t.TempDir()
	stAudit := NewStore("net-m03-a", "owner-tok", dirAuditFail)
	gA, _ := stAudit.SubmitRequest("net-m03-a", "C1", "C2", "file_write", 300, "op-ar")
	gA, _ = stAudit.Approve(gA.ID, "C2", "op-aa")
	_ = os.Remove(filepath.Join(dirAuditFail, "audit.jsonl"))
	if err := os.MkdirAll(filepath.Join(dirAuditFail, "audit.jsonl"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := stAudit.Revoke(gA.ID, "C2", "audit-blocked", "op-arev"); err == nil || !strings.HasPrefix(err.Error(), "PERSIST_FAILED") {
		t.Fatalf("expected PERSIST_FAILED when audit write fails on Revoke, got %v", err)
	}
	if w := stAudit.Warnings(); w.AuditError == "" || w.AuditErrorCount == 0 {
		t.Fatalf("expected audit warning after failed audit write, got %+v", w)
	}
	if _, err := stAudit.CheckGrant("net-m03-a", "C1", "C2", "file_write", time.Now().UTC()); err == nil {
		t.Fatal("revoked grant remained active in memory after audit failure")
	}
}
