package identity_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"norain.local/norain/internal/identity"
)

func TestTransferFollowsOneSignedHistory(t *testing.T) {
	base, owner, next, admin := group(t)
	prev, err := base.Grant(owner, admin.Device.ID(), []string{"invite"}, time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	moved, err := prev.Transfer(owner, next.Device.ID())
	if err != nil {
		t.Fatal(err)
	}
	if moved.Owner() != next.Device.ID() || moved.RootOwner() != owner.Device.ID() {
		t.Fatal("transfer did not distinguish current and original owner")
	}
	if _, ok := moved.Find(owner.Device.ID()); !ok {
		t.Fatal("previous owner should remain a member")
	}
	if err = moved.VerifySuccessor(prev); err != nil {
		t.Fatal(err)
	}
	if moved.Allows(admin.Device.ID(), "invite") {
		t.Fatal("previous owner's grants survived a transfer")
	}
	q := device(t, "NewMember").Request()
	if _, err := moved.Invite(owner, q); err == nil {
		t.Fatal("former owner could still sign an invitation")
	}
	latest, err := moved.Invite(next, q)
	if err != nil {
		t.Fatal(err)
	}
	if err := latest.VerifyCheckpoint(prev.Owner(), prev.Version, prev.Signature); err != nil {
		t.Fatal("could not follow the signed transfer after an offline interval", err)
	}
	fork, err := prev.Transfer(owner, admin.Device.ID())
	if err != nil {
		t.Fatal(err)
	}
	if fork.VerifySuccessor(moved) == nil || latest.VerifySuccessor(fork) == nil {
		t.Fatal("version comparison silently accepted a conflicting ownership history")
	}
	if latest.VerifyCheckpoint(fork.Owner(), fork.Version, fork.Signature) == nil {
		t.Fatal("an unrelated checkpoint was accepted")
	}
	// A device still running the old release can sign a higher-numbered
	// legacy roster with the old key. It must not reset the new lineage.
	legacy := base
	for legacy.Version <= latest.Version {
		legacy, err = legacy.Invite(owner, device(t, fmt.Sprintf("Legacy%d", legacy.Version)).Request())
		if err != nil {
			t.Fatal(err)
		}
	}
	if legacy.VerifySuccessor(prev) == nil || legacy.VerifySuccessor(latest) == nil {
		t.Fatal("a legacy roster replaced an established authority history")
	}
	if _, err := latest.Dissolve(owner); err == nil {
		t.Fatal("former owner could dissolve the network")
	}
	done, err := latest.Dissolve(next)
	if err != nil {
		t.Fatal(err)
	}
	if !done.Dissolved() || len(done.Members) != 0 || done.VerifySuccessor(latest) != nil {
		t.Fatal("invalid final roster")
	}
	if _, err := done.Invite(next, device(t, "Return").Request()); err == nil {
		t.Fatal("dissolved network was reactivated")
	}
}

func TestRevokeDelegationTree(t *testing.T) {
	base, owner, admin, child := group(t)
	until := time.Now().Add(time.Hour)
	parent, err := base.Grant(owner, admin.Device.ID(), []string{"invite", "remove"}, until, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parent.Grant(admin, child.Device.ID(), []string{"leave"}, until, false); err == nil {
		t.Fatal("granted a permission outside the parent's scope")
	}
	if _, err := parent.Grant(admin, child.Device.ID(), []string{"invite"}, until.Add(time.Hour), false); err == nil {
		t.Fatal("delegated a permission beyond the parent's lifetime")
	}
	if _, err := parent.Remove(admin, owner.Device.Name); err == nil {
		t.Fatal("a delegated administrator could remove the owner")
	}
	tree, err := parent.Grant(admin, child.Device.ID(), []string{"invite"}, until.Add(-time.Minute), false)
	if err != nil || !tree.Allows(child.Device.ID(), "invite") {
		t.Fatal("valid delegation failed", err)
	}
	revoked, err := tree.Revoke(owner, admin.Device.ID())
	if err != nil {
		t.Fatal(err)
	}
	if revoked.Allows(child.Device.ID(), "invite") || revoked.Allows(admin.Device.ID(), "invite") {
		t.Fatal("revocation did not include descendant privileges")
	}
	if _, err := revoked.Invite(child, device(t, "D").Request()); err == nil {
		t.Fatal("child still signed after revocation")
	}
}

func TestExpiryDoesNotInvalidateOlderMembership(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, owner, admin, _ := group(t)
		r, err := base.Grant(owner, admin.Device.ID(), []string{"invite"}, time.Now().Add(time.Hour), false)
		if err != nil {
			t.Fatal(err)
		}
		before, err := r.Invite(admin, device(t, "Before").Request())
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Hour)
		if before.Allows(admin.Device.ID(), "invite") {
			t.Fatal("expired grant remained active")
		}
		if _, err := before.Invite(admin, device(t, "After").Request()); err == nil {
			t.Fatal("expired grant signed a fresh invitation")
		}
		if err := before.Verify(owner.Device.ID()); err != nil {
			t.Fatal("expiry invalidated previously authorized members", err)
		}
	})
}

func TestSignedDepartureCannotRemoveAnotherOrRejoinedMember(t *testing.T) {
	base, owner, signer, guest := group(t)
	r, err := base.Grant(owner, signer.Device.ID(), []string{"leave"}, time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	member, _ := r.Find(guest.Device.ID())
	if _, err := r.ConfirmLeave(signer, member, signer.Leave(r)); err == nil {
		t.Fatal("accepted another device's request to leave")
	}
	request := guest.Leave(r)
	left, err := r.ConfirmLeave(signer, member, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := left.Find(guest.Device.ID()); ok || left.VerifySuccessor(r) != nil {
		t.Fatal("wrong roster after departure")
	}
	rejoined, err := left.Invite(owner, guest.Request())
	if err != nil {
		t.Fatal(err)
	}
	current, _ := rejoined.Find(guest.Device.ID())
	if _, err := rejoined.ConfirmLeave(signer, current, request); err == nil {
		t.Fatal("replayed an earlier enrollment's departure request")
	}
}

func TestGovernedRosterRejectsSubstitution(t *testing.T) {
	base, owner, admin, _ := group(t)
	r, err := base.Grant(owner, admin.Device.ID(), []string{"invite"}, time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*identity.Roster){
		"replace member":       func(r *identity.Roster) { r.Members[2].Device = device(t, "C").Device },
		"replace signature":    func(r *identity.Roster) { r.Signature = base.Signature },
		"remove audit history": func(r *identity.Roster) { r.Authority = nil },
	} {
		t.Run(name, func(t *testing.T) {
			var altered identity.Roster
			if err := json.Unmarshal(raw, &altered); err != nil {
				t.Fatal(err)
			}
			change(&altered)
			if altered.Verify(owner.Device.ID()) == nil || altered.VerifySuccessor(base) == nil {
				t.Fatal("accepted altered roster")
			}
		})
	}
}
