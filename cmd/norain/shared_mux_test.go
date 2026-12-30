package main

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/tun"
	"norain.local/norain/internal/identity"
)

func TestSharedSessionRejectsReassignedPeer(t *testing.T) {
	_, k, base := testOwner(t)
	peer, e := identity.Generate("Original", "")
	if e != nil {
		t.Fatal(e)
	}
	other, e := identity.Generate("Replacement", "")
	if e != nil {
		t.Fatal(e)
	}
	initial, e := base.Invite(k, peer.Request())
	if e != nil {
		t.Fatal(e)
	}
	removed, e := initial.Remove(k, "Original")
	if e != nil {
		t.Fatal(e)
	}
	for _, next := range []identity.Keys{peer, other} {
		replacement, e := removed.Invite(k, next.Request())
		if e != nil {
			t.Fatal(e)
		}
		if replacement.Members[1].IP != initial.Members[1].IP {
			t.Fatal("expected same IP")
		}
		var pins sharedPeers
		for _, r := range []identity.Roster{initial, removed} {
			if err := pins.accept(r); err != nil {
				t.Fatal(err)
			}
		}
		if err := pins.accept(replacement); err == nil {
			t.Fatal("allowed a different enrollment at an old address")
		}
	}
	extended, e := initial.Invite(k, other.Request())
	if e != nil {
		t.Fatal(e)
	}
	var pins sharedPeers
	for _, r := range []identity.Roster{initial, extended, extended} {
		if err := pins.accept(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := pins.accept(initial); err == nil {
		t.Fatal("allowed roster rollback")
	}
}

func TestSharedPlanPinsIdentityAndSlot(t *testing.T) {
	d, k, _ := testOwner(t)
	catalogCall(t, d, true, "add", "实验")
	if err := run(t.Context(), []string{"-dir", string(d), "-network", "实验", "network", "create", "-name", "First", "-shared"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{nil, {"default=1", "实验=1"}, {"default=1", "default=2"}, {"=2"}, {"default=0"}, {"default=01"}, {"default=255"}, {"default=3@"}, {"unknown=2"}, {"实验=2@" + k.Device.ID()}} {
		if _, err := d.sharedPlan(bad); err == nil {
			t.Fatalf("invalid map %v", bad)
		}
	}
	maps := []string{"default=12@" + k.Device.ID(), "实验=18"}
	catalogCall(t, d, true, "tun", "-map", maps[0]+"@10.66.0.1")
	catalogCall(t, d, false, "tun", "-map", maps[0]+"@10.66.0.2")
	catalogCall(t, d, true, "tun", "-map", maps[0], "-map", maps[1])
	catalogCall(t, d, false, "tun", "-map", "default=1", "-map", "实验=1")
	catalogCall(t, d, false, "tun", "-map", "default=1", "-parent", "1")
	catalogCall(t, d, false, "tun", "-map", "default=1", "extra")
	plan, err := d.sharedPlan(maps)
	if err != nil || len(plan) != 2 || plan[0].local.String() != "198.19.12.1" || plan[1].local.String() != "198.19.18.1" {
		t.Fatalf("plan %v: %v", plan, err)
	}
	if err := d.runShared(t.Context(), plan, func([]netip.Addr) (tun.Device, error) { t.Fatal("offline profile opened device"); return nil, nil }, ""); err == nil {
		t.Fatal("accepted offline node")
	}
}
