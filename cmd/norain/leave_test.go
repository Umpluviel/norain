package main

import (
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

func TestRecordLeaveAfterConcurrentSync(t *testing.T) {
	guest := profile(t.TempDir())
	joined := departedProfile(t, guest)
	departed, err := guest.read()
	if err != nil {
		t.Fatal(err)
	}
	if err := guest.RecordLeave(departed); err != nil {
		t.Fatalf("matching roster already received from the control channel: %v", err)
	}
	if err := guest.RecordLeave(joined); err == nil {
		t.Fatal("earlier roster accepted as confirmation")
	}
	invalid := departed
	invalid.Members = nil
	if err := guest.RecordLeave(invalid); err == nil {
		t.Fatal("modified confirmation with same signature accepted")
	}
}

func TestSignedLeaveRequiresMatchingRequest(t *testing.T) {
	owner, k, first := testOwner(t)
	guest, err := identity.Generate("Guest", "")
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := first.Invite(k, guest.Request())
	if err != nil {
		t.Fatal(err)
	}
	delegated, err := enrolled.Grant(k, guest.Device.ID(), []string{"invite"}, time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.save(enrolled); err != nil {
		t.Fatal(err)
	}
	if err := owner.save(delegated); err != nil {
		t.Fatal(err)
	}
	m, _ := delegated.Find(guest.Device.ID())
	if _, err := owner.RemoveSelf(m); err == nil {
		t.Fatal("unsigned legacy leave accepted after delegation")
	}
	if _, err := owner.RemoveSignedSelf(m, k.Leave(delegated)); err == nil {
		t.Fatal("wrong signature accepted")
	}
	request := guest.Leave(delegated)
	left, err := owner.RemoveSignedSelf(m, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, present := left.Find(m.ID()); present {
		t.Fatal("member remains after signed leave")
	}
	if _, err := owner.RemoveSignedSelf(m, request); err == nil {
		t.Fatal("replayed leave accepted")
	}
}

func TestSharedLeaveDoesNotRequireCreatorApproval(t *testing.T) {
	makeProfile := func(name string) (profile, identity.Keys) {
		t.Helper()
		d := profile(t.TempDir())
		if err := run(t.Context(), []string{"-dir", string(d), "network", "request", "-name", name}); err != nil {
			t.Fatal(err)
		}
		k, err := d.keys()
		if err != nil {
			t.Fatal(err)
		}
		return d, k
	}
	first, a := makeProfile("First")
	second, b := makeProfile("Second")
	third, c := makeProfile("Third")
	r, err := identity.CreateShared(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []identity.Keys{b, c} {
		r, err = r.Invite(a, k.Request())
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []profile{first, second, third} {
		if err := d.save(r); err != nil {
			t.Fatal(err)
		}
	}
	aRecord, _ := r.Find(a.Device.ID())
	if _, err := second.RemoveSelf(aRecord); err == nil {
		t.Fatal("unsigned creator leave accepted")
	}
	left, err := second.RemoveSignedSelf(aRecord, a.Leave(r))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.RecordLeave(left); err != nil {
		t.Fatal(err)
	}
	if err := third.save(left); err != nil {
		t.Fatal(err)
	}
	bRecord, _ := left.Find(b.Device.ID())
	if _, err := first.RemoveSignedSelf(bRecord, b.Leave(left)); err == nil {
		t.Fatal("departed creator retained authority")
	}
	final, err := third.RemoveSignedSelf(bRecord, b.Leave(left))
	if err != nil {
		t.Fatal(err)
	}
	if len(final.Members) != 1 || final.Members[0].ID() != c.Device.ID() || final.Owner() != a.Device.ID() {
		t.Fatal("incorrect roster after creator and peer left")
	}
}
