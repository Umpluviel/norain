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

func TestM02CheckToSubscribeWindowVerification(t *testing.T) {
	newApproved := func(t *testing.T, ttl int) (*Store, Grant, IsoSnapshot) {
		t.Helper()
		st := NewStore("net-m02", "owner-secret", t.TempDir())
		g, err := st.SubmitRequest("net-m02", "C1", "C2", "file_write", ttl, "op-req")
		if err != nil {
			t.Fatal(err)
		}
		g, err = st.Approve(g.ID, "C2", "op-app")
		if err != nil {
			t.Fatal(err)
		}
		checked, snap, err := st.CheckGrantWithEpoch("net-m02", "C1", "C2", "file_write", time.Now().UTC())
		if err != nil || checked.ID != g.ID {
			t.Fatalf("CheckGrantWithEpoch failed: g=%+v err=%v", checked, err)
		}
		return st, checked, snap
	}

	t.Run("revoked-in-window", func(t *testing.T) {
		st, g, snap := newApproved(t, 60)
		// Even if a second grant is approved, VerifyGrant binds to exact g.ID.
		g2, err := st.SubmitRequest("net-m02", "C1", "C2", "file_write", 60, "op-req2")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Approve(g2.ID, "C2", "op-app2"); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Revoke(g.ID, "C2", "revoked-in-window", "op-rev"); err != nil {
			t.Fatal(err)
		}
		if _, err := st.VerifyGrant(g.ID, "net-m02", "C1", "C2", "file_write", snap, time.Now().UTC()); err == nil || err.Error() != "GRANT_REQUIRED" {
			t.Fatalf("expected GRANT_REQUIRED after window revoke, got %v", err)
		}
	})

	t.Run("peer-isolated-in-window", func(t *testing.T) {
		st, g, snap := newApproved(t, 60)
		st.NotifyIsolation("C1", "quarantine-c1")
		if _, err := st.VerifyGrant(g.ID, "net-m02", "C1", "C2", "file_write", snap, time.Now().UTC()); err == nil || err.Error() != "POLICY_DENIED" {
			t.Fatalf("expected POLICY_DENIED after peer isolation in window, got %v", err)
		}
	})

	t.Run("global-isolated-in-window", func(t *testing.T) {
		st, g, snap := newApproved(t, 60)
		st.NotifyIsolation("", "node-isolated")
		if _, err := st.VerifyGrant(g.ID, "net-m02", "C1", "C2", "file_write", snap, time.Now().UTC()); err == nil || err.Error() != "POLICY_DENIED" {
			t.Fatalf("expected POLICY_DENIED after global isolation in window, got %v", err)
		}
	})

	t.Run("unrelated-peer-isolated-in-window-allowed", func(t *testing.T) {
		st, g, snap := newApproved(t, 60)
		st.NotifyIsolation("C9", "unrelated-peer")
		vg, err := st.VerifyGrant(g.ID, "net-m02", "C1", "C2", "file_write", snap, time.Now().UTC())
		if err != nil || vg.ID != g.ID || vg.Generation != g.Generation {
			t.Fatalf("unrelated peer isolation should not block C1->C2 grant: vg=%+v err=%v", vg, err)
		}
	})

	t.Run("expired-in-window", func(t *testing.T) {
		st, g, snap := newApproved(t, 10)
		if _, err := st.VerifyGrant(g.ID, "net-m02", "C1", "C2", "file_write", snap, g.ExpiresAt.Add(time.Second)); err == nil || err.Error() != "GRANT_REQUIRED" {
			t.Fatalf("expected GRANT_REQUIRED after expiry in window, got %v", err)
		}
	})
}

func TestM02AuthorizeCommitSerializationAndGenerationFence(t *testing.T) {
	// 1. Deterministic pre-commit revocation prevents commitFn from creating any file.
	st := NewStore("net-m02", "owner-secret", t.TempDir())
	g, err := st.SubmitRequest("net-m02", "C1", "C2", "file_write", 120, "op-req")
	if err != nil {
		t.Fatal(err)
	}
	g, err = st.Approve(g.ID, "C2", "op-app")
	if err != nil {
		t.Fatal(err)
	}
	checked, snap, err := st.CheckGrantWithEpoch("net-m02", "C1", "C2", "file_write", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	// Simulate revocation happening during digest hashing before AuthorizeCommit.
	if _, err := st.Revoke(checked.ID, "C2", "mid-digest-revoke", "op-rev"); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(t.TempDir(), "should-not-exist.bin")
	commitCalled := false
	err = st.AuthorizeCommit(checked.ID, "net-m02", "C1", "C2", "file_write", checked.Generation, snap, time.Now().UTC(), func() error {
		commitCalled = true
		return os.WriteFile(outFile, []byte("committed"), 0600)
	})
	if err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected GRANT_REQUIRED from AuthorizeCommit after revoke, got %v", err)
	}
	if commitCalled {
		t.Fatal("commitFn was invoked despite revoked grant")
	}
	if _, statErr := os.Stat(outFile); !os.IsNotExist(statErr) {
		t.Fatal("final file created after revoked grant")
	}

	// 2. Stale generation or isolation snapshot mismatch is rejected.
	g2, _ := st.SubmitRequest("net-m02", "C1", "C2", "file_write", 120, "op-req2")
	g2, _ = st.Approve(g2.ID, "C2", "op-app2")
	c2, snap2, err := st.CheckGrantWithEpoch("net-m02", "C1", "C2", "file_write", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AuthorizeCommit(c2.ID, "net-m02", "C1", "C2", "file_write", c2.Generation+1, snap2, time.Now().UTC(), func() error {
		return nil
	}); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected GRANT_REQUIRED on generation mismatch, got %v", err)
	}

	// 3. Concurrent race between AuthorizeCommit and Revoke across 50 rounds:
	// Once Revoke finishes, any subsequent AuthorizeCommit sees GRANT_REQUIRED;
	// at most one side wins the critical section before revocation takes effect.
	for round := 0; round < 50; round++ {
		rst := NewStore("net-race", "tok", "")
		rg, _ := rst.SubmitRequest("net-race", "C1", "C2", "file_write", 120, fmt.Sprintf("r-%d", round))
		rg, _ = rst.Approve(rg.ID, "C2", fmt.Sprintf("a-%d", round))
		rc, rsnap, err := rst.CheckGrantWithEpoch("net-race", "C1", "C2", "file_write", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}

		dst := filepath.Join(t.TempDir(), "committed.bin")
		var committed atomic.Bool
		var revokeDone atomic.Bool
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			if _, err := rst.Revoke(rc.ID, "C2", "race-revoke", fmt.Sprintf("rev-%d", round)); err != nil {
				t.Errorf("revoke failed: %v", err)
			}
			revokeDone.Store(true)
		}()
		var commitErr error
		go func() {
			defer wg.Done()
			<-start
			commitErr = rst.AuthorizeCommit(rc.ID, "net-race", "C1", "C2", "file_write", rc.Generation, rsnap, time.Now().UTC(), func() error {
				if revokeDone.Load() {
					return fmt.Errorf("REVOKED_BEFORE_COMMIT")
				}
				committed.Store(true)
				return os.WriteFile(dst, []byte("ok"), 0600)
			})
		}()
		close(start)
		wg.Wait()

		if commitErr != nil {
			if commitErr.Error() != "GRANT_REQUIRED" {
				t.Fatalf("round %d: unexpected commit error: %v", round, commitErr)
			}
			if committed.Load() {
				t.Fatalf("round %d: committed flag set despite GRANT_REQUIRED", round)
			}
			if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
				t.Fatalf("round %d: file exists despite GRANT_REQUIRED", round)
			}
		} else if !committed.Load() {
			t.Fatalf("round %d: AuthorizeCommit returned nil without running commitFn", round)
		}
	}
}

func TestM02PerGrantIsolationAndPeerQuarantine(t *testing.T) {
	st := NewStore("net-m02-iso", "owner-secret", t.TempDir())

	// Approve C1->C2 file_write, C1->C2 screen_view, and C3->C2 file_write.
	reqApprove := func(actor, action, op string) (Grant, IsoSnapshot) {
		g, err := st.SubmitRequest("net-m02-iso", actor, "C2", action, 120, op+"-req")
		if err != nil {
			t.Fatal(err)
		}
		g, err = st.Approve(g.ID, "C2", op+"-app")
		if err != nil {
			t.Fatal(err)
		}
		cg, snap, err := st.CheckGrantWithEpoch("net-m02-iso", actor, "C2", action, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return cg, snap
	}

	gWrite1, snapWrite1 := reqApprove("C1", "file_write", "w1")
	gView1, _ := reqApprove("C1", "screen_view", "v1")
	gWrite3, snapWrite3 := reqApprove("C3", "file_write", "w3")

	var write1Aborted, view1Aborted, write3Aborted atomic.Bool
	unsubW1G := st.OnGrantRevoked(gWrite1.ID, func(RevocationEvent) { write1Aborted.Store(true) })
	unsubW1P := st.OnPeerIsolated("C1", func(RevocationEvent) { write1Aborted.Store(true) })
	defer unsubW1G()
	defer unsubW1P()

	unsubV1G := st.OnGrantRevoked(gView1.ID, func(RevocationEvent) { view1Aborted.Store(true) })
	defer unsubV1G()

	unsubW3G := st.OnGrantRevoked(gWrite3.ID, func(RevocationEvent) { write3Aborted.Store(true) })
	unsubW3P := st.OnPeerIsolated("C3", func(RevocationEvent) { write3Aborted.Store(true) })
	defer unsubW3G()
	defer unsubW3P()

	// 1. Revoking C1's screen_view must NOT abort C1's or C3's file_write.
	if _, err := st.Revoke(gView1.ID, "C2", "stop-screen-view", "rev-v1"); err != nil {
		t.Fatal(err)
	}
	if !view1Aborted.Load() {
		t.Fatal("screen_view hook did not fire on revoke")
	}
	if write1Aborted.Load() || write3Aborted.Load() {
		t.Fatalf("revoking screen_view aborted unrelated file_write: w1=%v w3=%v", write1Aborted.Load(), write3Aborted.Load())
	}

	// 2. Isolating unrelated peer C9 must NOT abort C1 or C3.
	st.NotifyIsolation("C9", "quarantine-c9")
	if write1Aborted.Load() || write3Aborted.Load() {
		t.Fatalf("isolating C9 aborted C1/C3: w1=%v w3=%v", write1Aborted.Load(), write3Aborted.Load())
	}
	if err := st.AuthorizeCommit(gWrite1.ID, "net-m02-iso", "C1", "C2", "file_write", gWrite1.Generation, snapWrite1, time.Now().UTC(), func() error {
		return nil
	}); err != nil {
		t.Fatalf("C1 file_write commit failed after screen_view revoke + C9 isolation: %v", err)
	}

	// 3. Isolating C1 aborts C1's session without affecting C3's file_write.
	st.NotifyIsolation("C1", "quarantine-c1")
	if !write1Aborted.Load() {
		t.Fatal("C1 isolation hook did not fire")
	}
	if write3Aborted.Load() {
		t.Fatal("C1 isolation falsely aborted C3")
	}
	if err := st.AuthorizeCommit(gWrite1.ID, "net-m02-iso", "C1", "C2", "file_write", gWrite1.Generation, snapWrite1, time.Now().UTC(), func() error {
		return nil
	}); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED for isolated C1, got %v", err)
	}
	if err := st.AuthorizeCommit(gWrite3.ID, "net-m02-iso", "C3", "C2", "file_write", gWrite3.Generation, snapWrite3, time.Now().UTC(), func() error {
		return nil
	}); err != nil {
		t.Fatalf("C3 file_write unexpectedly blocked by C1 isolation: %v", err)
	}

	// 4. Global node isolation aborts C3 as well.
	st.NotifyIsolation("", "node-quarantine")
	if !write3Aborted.Load() {
		t.Fatal("global isolation did not fire C3's OnPeerIsolated hook")
	}
	if err := st.AuthorizeCommit(gWrite3.ID, "net-m02-iso", "C3", "C2", "file_write", gWrite3.Generation, snapWrite3, time.Now().UTC(), func() error {
		return nil
	}); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED for C3 after global isolation, got %v", err)
	}
}
