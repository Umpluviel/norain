package control

import (
	"testing"
	"time"
)

func TestM03ReplicationRejectsUnconfirmedRevisions(t *testing.T) {
	primary := NewStore("net", "owner", "")
	replica := NewStore("net", "local", t.TempDir())
	old := primary.ExportSnapshot()
	if _, err := primary.ClaimR("C1", "owner", "claim"); err != nil {
		t.Fatal(err)
	}
	if _, err := primary.AcquireLease("cfg", "S1", time.Minute, "lease"); err != nil {
		t.Fatal(err)
	}
	snap := primary.ExportSnapshot()
	replica.SetQuorum(false)
	if ok, err := replica.ApplySnapshot(snap, false); !ok || err != nil {
		t.Fatalf("first apply = %v, %v", ok, err)
	}
	if got := replica.ExportSnapshot(); got.Admin.Quorum || got.Admin.OwnerTokenHash != HashToken("local") {
		t.Fatal("local quorum or owner credentials changed")
	}
	if ok, err := replica.ApplySnapshot(snap, false); ok || err != nil {
		t.Fatalf("exact replay = %v, %v", ok, err)
	}
	wrongOwner, wrongLease, wrongValue := primary.ExportSnapshot(), primary.ExportSnapshot(), primary.ExportSnapshot()
	wrongOwner.Admin.CurrentR = "C2"
	wrongLease.Leases["cfg"].Holder = "S2"
	wrongValue.ResourceData["cfg"] = "conflicting"
	for _, bad := range []ReplicationSnapshot{old, wrongOwner, wrongLease, wrongValue} {
		if ok, err := replica.ApplySnapshot(bad, false); ok || err == nil || err.Error() != "STALE_GENERATION" {
			t.Fatalf("conflict acknowledged: applied=%v error=%v", ok, err)
		}
	}
	if _, err := replica.SubmitRequest("net", "C1", "C2", "file_read", 30, "local"); err != nil {
		t.Fatal(err)
	}
	if !SameAuthority(replica.ExportSnapshot(), snap) {
		t.Fatal("local grant or rejected snapshot changed replicated authority")
	}
}
