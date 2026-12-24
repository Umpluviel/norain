package netplane

import (
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
)

func TestPlanRollbackAndDNSSnapshot(t *testing.T) {
	// Default plan (no prior static DNS snapshot)
	plan, err := Plan("inst1", "op-1", "10.200.0.0/24", "10.200.0.1")
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}
	if len(plan.ApplySteps) == 0 || len(plan.Rollback) == 0 {
		t.Fatalf("expected non-empty apply and rollback steps")
	}

	if runtime.GOOS == "windows" {
		if plan.DNSRollbackUnavailable != "MISSING_DNS_SNAPSHOT" {
			t.Fatalf("missing rollback limitation: %+v", plan)
		}
		for _, s := range plan.Rollback {
			if s.Kind == "dns" {
				t.Fatalf("unknown prior DNS must not produce a rollback step: %+v", s)
			}
		}

		// With static DNS snapshot, rollback restores prior static DNS servers
		snap := &DNSSnapshot{Mode: "static", Servers: []string{"1.1.1.1", "8.8.8.8"}}
		snapPlan, err := PlanWithDNSSnapshot("inst1", "op-2", "10.200.0.0/24", "10.200.0.1", snap)
		if err != nil {
			t.Fatalf("PlanWithDNSSnapshot failed: %v", err)
		}
		var dnsRollback [][]string
		for _, s := range snapPlan.Rollback {
			if s.Kind == "dns" {
				dnsRollback = append(dnsRollback, s.Command)
			}
		}
		if len(dnsRollback) != 2 {
			t.Fatalf("expected 2 static DNS rollback commands, got %+v", dnsRollback)
		}
		if !slices.Contains(dnsRollback[0], "static") || !slices.Contains(dnsRollback[0], "1.1.1.1") {
			t.Fatalf("unexpected primary static DNS rollback: %v", dnsRollback[0])
		}
		if !slices.Contains(dnsRollback[1], "8.8.8.8") || !slices.Contains(dnsRollback[1], "index=2") {
			t.Fatalf("unexpected secondary static DNS rollback: %v", dnsRollback[1])
		}

		// Snapshot persistence round-trip
		dir := t.TempDir()
		if err := SaveSnapshot(dir, snapPlan); err != nil {
			t.Fatalf("SaveSnapshot: %v", err)
		}
		loaded, err := LoadSnapshot(dir)
		if err != nil {
			t.Fatalf("LoadSnapshot: %v", err)
		}
		if loaded.DNSSnapshot == nil || loaded.DNSSnapshot.Mode != "static" || !slices.Equal(loaded.DNSSnapshot.Servers, snap.Servers) {
			t.Fatalf("loaded DNS snapshot mismatch: %+v", loaded.DNSSnapshot)
		}
	} else {
		// Linux rollback must include deleting the IP address added during apply
		foundAddrDel := false
		for _, s := range plan.Rollback {
			if s.Kind == "tun" && slices.Equal(s.Command, []string{"ip", "addr", "del", "10.200.0.0/24", "dev", "norain0"}) {
				foundAddrDel = true
			}
		}
		if !foundAddrDel {
			t.Fatalf("expected ip addr del in linux rollback, got %+v", plan.Rollback)
		}
	}
}

func TestVirtualNICConcurrentSendAndClose(t *testing.T) {
	vnic, err := NewVirtualNIC("mesh0", "10.201.0.1/24")
	if err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddr("10.201.0.2")
	ch, err := vnic.RegisterPeer(dst)
	if err != nil {
		t.Fatal(err)
	}

	// Build a minimal 20-byte IPv4 packet destined to 10.201.0.2
	pkt := make([]byte, 20)
	pkt[0] = 0x45 // IPv4, IHL=5
	copy(pkt[16:20], dst.AsSlice())

	// Drain peer channel in background until closed
	var drainWG sync.WaitGroup
	drainWG.Add(1)
	go func() {
		defer drainWG.Done()
		for range ch {
		}
	}()

	var sendWG sync.WaitGroup
	for range 16 {
		sendWG.Add(1)
		go func() {
			defer sendWG.Done()
			for range 200 {
				_ = vnic.InjectIPv4(pkt)
			}
		}()
	}

	// Concurrently close while senders are active; must not panic or race
	vnic.Close()
	sendWG.Wait()
	drainWG.Wait()

	// Subsequent sends after Close must return CLOSED
	if err := vnic.InjectIPv4(pkt); err == nil || err.Error() != "CLOSED" {
		t.Fatalf("expected CLOSED after Close(), got %v", err)
	}
}
