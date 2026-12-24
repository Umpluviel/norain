package nrp

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"
)

func TestE2ERelayAndRevocation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nodes := map[string]*Node{}
	addrs := map[string]Address{}
	for _, role := range []string{"S1", "C1", "C2"} {
		n, err := Load(filepath.Join(root, role))
		if err != nil {
			t.Fatal(err)
		}
		nodes[role] = n
		ready := make(chan Address, 1)
		go Serve(ctx, n, 0, func(a Address) { ready <- a })
		addrs[role] = <-ready
	}
	for _, c := range []string{"C1", "C2"} {
		if _, err := Call(nodes[c], addrs[c], Object{"action": "connect", "locator": "S1@" + strconv.Itoa(addrs["S1"].Port)}); err != nil {
			t.Fatalf("connect %s failed: %v", c, err)
		}
	}

	// Direct C1 -> C2 probe: S1 relay_bytes stays 0
	if _, err := Call(nodes["C1"], addrs["C1"], Object{"action": "probe", "target": "C2"}); err != nil {
		t.Fatalf("direct probe failed: %v", err)
	}
	sStatus, err := Call(nodes["S1"], addrs["S1"], Object{"action": "status"})
	if err != nil || sStatus["relay_bytes"].(float64) != 0 {
		t.Fatalf("expected 0 relay bytes on direct path, got %+v err=%v", sStatus, err)
	}

	// E2E Encrypted Relay C1 -> S1 -> C2
	reply, err := CallViaRelay(nodes["C1"], addrs["S1"], "C2", Object{"action": "status"})
	if err != nil || reply["device"] != "C2" || reply["tls"] != "TLS1.3" {
		t.Fatalf("E2E relay call failed: reply=%+v err=%v", reply, err)
	}
	sStatus2, err := Call(nodes["S1"], addrs["S1"], Object{"action": "status"})
	if err != nil || sStatus2["relay_bytes"].(float64) == 0 {
		t.Fatalf("expected >0 relay bytes after relay call, got %+v err=%v", sStatus2, err)
	}

	// Revoke C1 fingerprint on C2 -> both direct and relayed calls from C1 to C2 fail!
	if _, err := nodes["C2"].RevokeFingerprint(nodes["C1"].Fingerprint); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}
	if _, err := Call(nodes["C1"], addrs["C2"], Object{"action": "status"}); err == nil {
		t.Fatal("revoked C1 direct call to C2 unexpectedly succeeded")
	}
	if _, err := CallViaRelay(nodes["C1"], addrs["S1"], "C2", Object{"action": "status"}); err == nil {
		t.Fatal("revoked C1 relayed call to C2 unexpectedly succeeded")
	}
}
