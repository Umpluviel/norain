package identity_test

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

func device(t *testing.T, name string) identity.Keys {
	t.Helper()
	k, err := identity.Generate(name, "")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func group(t *testing.T) (identity.Roster, identity.Keys, identity.Keys, identity.Keys) {
	t.Helper()
	a, b, c := device(t, "A"), device(t, "B"), device(t, "C")
	r, err := identity.Create(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []identity.Keys{b, c} {
		r, err = r.Invite(a, k.Request())
		if err != nil {
			t.Fatal(err)
		}
	}
	return r, a, b, c
}

func TestDelegatedInvitation(t *testing.T) {
	base, a, b, c := group(t)
	until := time.Now().Add(time.Hour)
	granted, err := base.Grant(a, b.Device.ID(), []string{"invite"}, until, false)
	if err != nil {
		t.Fatal(err)
	}
	if !granted.Allows(b.Device.ID(), "invite") || granted.Allows(b.Device.ID(), "remove") {
		t.Fatal("wrong granted scope")
	}
	if _, err := granted.Remove(b, c.Device.Name); err == nil {
		t.Fatal("inviter could remove a peer")
	}
	if _, err := granted.Grant(b, c.Device.ID(), []string{"invite"}, until, false); err == nil {
		t.Fatal("inviter redelegated without permission")
	}
	d := device(t, "D")
	next, err := granted.Invite(b, d.Request())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(next)
	var got identity.Roster
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if err := got.VerifySuccessor(base); err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(a.Device.ID()); err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Find(d.Device.ID()); !ok {
		t.Fatal("new member missing")
	}
	if rows := got.Audit(); len(rows) != 2 || rows[0].Target != b.Device.ID() || rows[1].Actor != b.Device.ID() || rows[1].Target != d.Device.ID() {
		t.Fatal("missing audit history")
	}
	if !reflect.DeepEqual(got.Members[:3], base.Members) {
		t.Fatal("changed unrelated peers")
	}
	if err := got.VerifySuccessor(got); err == nil {
		t.Fatal("replayed update")
	}
	after, err := got.Revoke(a, b.Device.ID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = after.Invite(b, device(t, "E").Request()); err == nil {
		t.Fatal("recalled authority accepted")
	}
}
