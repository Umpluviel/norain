package remote

import (
	"testing"

	"norain.local/norain/internal/control"
)

func TestG09RemotePermissionsAndTermination(t *testing.T) {
	rep := Check("C2", true)
	if rep.PublicFallback || rep.AutoOpenPorts {
		t.Fatalf("unsafe remote check defaults: %+v", rep)
	}

	st := control.NewStore("net-1", "tok", "")
	mgr := NewManager("net-1", st)

	// Tunnel disconnected -> must fail, NEVER fallback to public
	if _, err := mgr.StartSession("C1", "C2", "screen_view", false); err == nil || err.Error() != "TUNNEL_REQUIRED" {
		t.Fatalf("expected TUNNEL_REQUIRED, got %v", err)
	}

	// Approve ONLY screen_view
	g, err := st.SubmitRequest("net-1", "C1", "C2", "screen_view", 60, "op-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Approve(g.ID, "C2", "op-2"); err != nil {
		t.Fatal(err)
	}

	// screen_view succeeds, desktop_control and terminal MUST fail
	sess, err := mgr.StartSession("C1", "C2", "screen_view", true)
	if err != nil || !sess.Active {
		t.Fatalf("screen_view failed: %+v err=%v", sess, err)
	}
	if _, err := mgr.StartSession("C1", "C2", "desktop_control", true); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("screen_view must not grant desktop_control, got %v", err)
	}
	if _, err := mgr.StartSession("C1", "C2", "terminal", true); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("screen_view must not grant terminal, got %v", err)
	}

	// Target sees active session and terminates it immediately
	if len(mgr.ActiveSessions("C2")) != 1 {
		t.Fatal("target cannot see active session")
	}
	if err := mgr.Terminate(sess.ID, "C2"); err != nil {
		t.Fatalf("target terminate failed: %v", err)
	}
	if len(mgr.ActiveSessions("C2")) != 0 {
		t.Fatal("session still active after terminate")
	}
}
