package identity_test

import (
	"encoding/json"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

func TestSharedManagementFromCreation(t *testing.T) {
	a, b, c, d := device(t, "A"), device(t, "B"), device(t, "C"), device(t, "D")
	root := a.Device.ID()
	normal, err := identity.Create(a)
	if err != nil || normal.Shared() || normal.Authority != nil {
		t.Fatal("default mode changed", err)
	}
	first, err := identity.CreateShared(a)
	if err != nil || !first.Shared() || first.Version != 1 || first.Authority == nil {
		t.Fatal("shared creation failed", err)
	}
	if err := first.VerifyCheckpoint(root, first.Version, first.Signature, true); err != nil {
		t.Fatal(err)
	}
	if _, err = first.Remove(a, "A"); err == nil {
		t.Fatal("sole member must dissolve")
	}
	second, err := first.Invite(a, b.Request())
	if err != nil {
		t.Fatal(err)
	}
	if second.VerifySuccessor(normal) == nil {
		t.Fatal("normal network silently converted to shared")
	}
	if _, err := second.Transfer(a, b.Device.ID()); err == nil {
		t.Fatal("could transfer shared network")
	}
	if _, err := second.Grant(a, b.Device.ID(), []string{"invite"}, time.Time{}, false); err == nil {
		t.Fatal("could delegate shared network")
	}
	if _, err := second.Revoke(a, b.Device.ID()); err == nil {
		t.Fatal("could revoke individual rights")
	}
	third, err := second.Invite(b, c.Request())
	if err != nil {
		t.Fatal(err)
	}
	departed, err := third.Remove(c, "A")
	if err != nil {
		t.Fatal(err)
	}
	if departed.Owner() != root || departed.RootOwner() != root || departed.VerifySuccessor(first) != nil {
		t.Fatal("anchor lost after initial member removed")
	}
	if _, ok := departed.Find(root); ok {
		t.Fatal("creator still a member")
	}
	for _, scope := range []string{"invite", "remove", "leave", "exit"} {
		if departed.Allows(root, scope) || !departed.Allows(b.Device.ID(), scope) || !departed.Allows(c.Device.ID(), scope) {
			t.Fatalf("invalid shared rights for %s", scope)
		}
	}
	if _, err := departed.Invite(a, d.Request()); err == nil {
		t.Fatal("removed creator could issue an invitation")
	}
	if _, err := departed.Dissolve(a); err == nil {
		t.Fatal("removed creator could dissolve")
	}
	fourth, err := departed.Invite(b, d.Request())
	if err != nil || fourth.VerifyInvitation(root) != nil {
		t.Fatal("cannot invite after creator removed", err)
	}
	if _, err = fourth.Invite(a, d.Request()); err == nil {
		t.Fatal("stale creator could invite")
	}
	last, err := fourth.Dissolve(d)
	if err != nil || !last.Dissolved() || !last.Shared() || last.Owner() != root || last.VerifySuccessor(first) != nil {
		t.Fatal("cannot dissolve via newly added member", err)
	}
	if last.Allows(d.Device.ID(), "exit") {
		t.Fatal("dissolved members kept authority")
	}
}

func TestSharedFounderDepartureAndLegacyRejection(t *testing.T) {
	a, b := device(t, "A"), device(t, "B")
	first, err := identity.CreateShared(a)
	if err != nil {
		t.Fatal(err)
	}
	r, err := first.Invite(a, b.Request())
	if err != nil {
		t.Fatal(err)
	}
	m, _ := r.Find(a.Device.ID())
	left, err := r.ConfirmLeave(b, m, a.Leave(r))
	if err != nil || left.VerifySuccessor(r) != nil || left.Owner() != a.Device.ID() {
		t.Fatal("founder cannot leave", err)
	}
	if _, err := left.Remove(b, "B"); err == nil {
		t.Fatal("last member removed self")
	}
	for _, snapshot := range []identity.Roster{first, r, left} {
		legacy := snapshot
		legacy.Authority = nil
		if legacy.Verify(legacy.Owner()) == nil {
			t.Fatal("old client could accept shared snapshot")
		}
		data, _ := json.Marshal(snapshot)
		var decoded identity.Roster
		if err := json.Unmarshal(data, &decoded); err != nil || decoded.Verify(snapshot.Owner()) != nil {
			t.Fatal("invalid round trip", err)
		}
		decoded.Authority.Shared = false
		if decoded.Verify(decoded.Owner()) == nil {
			t.Fatal("unsigned change of management mode")
		}
	}
	if _, err := left.Dissolve(b); err != nil {
		t.Fatal(err)
	}
}
