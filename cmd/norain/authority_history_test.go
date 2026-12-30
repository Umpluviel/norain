package main

import (
	"os"
	"testing"

	"norain.local/norain/internal/identity"
)

func TestSignedOwnerChangeSurvivesRestart(t *testing.T) {
	d, original, first := testOwner(t)
	next, err := identity.Generate("Next", "")
	if err != nil {
		t.Fatal(err)
	}
	joined, err := first.Invite(original, next.Request())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.save(joined); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(d.path(membershipFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-dir", string(d), "network", "authority", "transfer", "-id", next.Device.ID(), "-version", "2", "-apply"}); err != nil {
		t.Fatalf("could not follow signed ownership change: %v", err)
	}
	if got := checkReport(t, d, true, "-offline"); got.State != "member" || got.OwnerID != next.Device.ID() || got.RosterVersion != 3 {
		t.Fatalf("wrong role after transfer: %+v", got)
	}
	// Interruption between committing the signed transfer and its checkpoint.
	if err := os.WriteFile(d.path(membershipFile), before, 0600); err != nil {
		t.Fatal(err)
	}
	if got := checkReport(t, d, true, "-offline"); got.OwnerID != next.Device.ID() {
		t.Fatalf("valid signed ownership change not recognized: %+v", got)
	}
}

func TestManagedHistoryRejectsHigherLegacyVersion(t *testing.T) {
	d, k, first := testOwner(t)
	key, err := identity.Generate("Deputy", "")
	if err != nil {
		t.Fatal(err)
	}
	joined, err := first.Invite(k, key.Request())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.save(joined); err != nil {
		t.Fatal(err)
	}
	managed, err := joined.Transfer(k, key.Device.ID())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.syncRoster(managed); err != nil {
		t.Fatal(err)
	}
	if err := d.syncRoster(managed); err != nil {
		t.Fatal("duplicate update failed", err)
	}
	if err := d.save(managed); err == nil {
		t.Fatal("replayed CLI import")
	}
	legacy, err := joined.Remove(k, key.Device.Name)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err = legacy.Invite(k, key.Request())
	if err != nil {
		t.Fatal(err)
	}
	if err := d.syncRoster(legacy); err == nil {
		t.Fatal("accepted legacy update after transfer")
	}
	if err := identity.Write(d.path("network.nri"), legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := d.read(); err == nil {
		t.Fatal("lost transfer history after restart")
	}
}
