package identity_test

import (
	"encoding/json"
	"norain.local/norain/internal/identity"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestOnlyConfirmedOwnerCanSupplyFreshInvitation(t *testing.T) {
	first, old, next, _ := group(t)
	moved, err := first.Transfer(old, next.Device.ID())
	if err != nil {
		t.Fatal(err)
	}
	if moved.VerifyInvitation(next.Device.ID()) == nil {
		t.Fatal("accepted invitation naming an owner who has not signed anything")
	}
	if moved.VerifySuccessor(first) != nil {
		t.Fatal("existing member could not verify owner's handover")
	}
	confirmed, err := moved.Invite(next, device(t, "Guest").Request())
	if err != nil {
		t.Fatal(err)
	}
	if err = confirmed.VerifyInvitation(next.Device.ID()); err != nil {
		t.Fatal(err)
	}
	if confirmed.VerifyInvitation(old.Device.ID()) == nil {
		t.Fatal("old owner fingerprint was accepted for an invitation")
	}
}

func TestUnseenExpiredActionsNeedOwnerConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		base, owner, admin, _ := group(t)
		grant, err := base.Grant(owner, admin.Device.ID(), []string{"invite"}, time.Now().Add(time.Hour), false)
		if err != nil {
			t.Fatal(err)
		}
		invited, err := grant.Invite(admin, device(t, "New").Request())
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Hour)
		if invited.VerifyInvitation(owner.Device.ID()) == nil || invited.VerifySuccessor(grant) == nil {
			t.Fatal("an expired administrator could backdate a fresh invitation")
		}
		if invited.VerifyCheckpoint(grant.Owner(), grant.Version, grant.Signature, true) == nil {
			t.Fatal("expired unconfirmed update advanced persisted membership")
		}
		if err = invited.VerifyCheckpoint(invited.Owner(), invited.Version, invited.Signature, true); err != nil {
			t.Fatal("already accepted membership should remain usable", err)
		}
		confirmed, err := invited.Revoke(owner, admin.Device.ID())
		if err != nil {
			t.Fatal(err)
		}
		if err = confirmed.VerifySuccessor(grant); err != nil {
			t.Fatal(err)
		}
	})
}

func TestMalformedActionTimeIsRejected(t *testing.T) {
	base, owner, admin, _ := group(t)
	granted, err := base.Grant(owner, admin.Device.ID(), []string{"invite"}, time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(granted)
	if err != nil {
		t.Fatal(err)
	}
	var malformed identity.Roster
	data := strings.Replace(string(raw), "Z\"", "+24:00\"", 1)
	if err = json.Unmarshal([]byte(data), &malformed); err != nil {
		return
	}
	if malformed.Verify(owner.Device.ID()) == nil {
		t.Fatal("invalid time zone accepted")
	}
}
