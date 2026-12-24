package nrp

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"norain.local/norain/internal/config"
	"norain.local/norain/internal/control"
)

func TestM03TrustedRoleBindingAndTamperRejection(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatal(err)
	}

	srvHome := filepath.Join(tmp, "srv-tokyo-01")
	aliceHome := filepath.Join(tmp, "laptop-alice")
	alphaHome := filepath.Join(tmp, "node-alpha")
	betaHome := filepath.Join(tmp, "node-beta")

	if _, err := IssueDevice(caDir, srvHome, "srv-tokyo-01", []string{"127.0.0.1"}, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := IssueDevice(caDir, aliceHome, "laptop-alice", []string{"127.0.0.1"}, 30); err != nil {
		t.Fatal(err)
	}
	// Non-prefix production IDs with explicit role binding.
	if res, err := IssueDeviceWithRole(caDir, alphaHome, "node-alpha", "server", []string{"127.0.0.1"}, 30); err != nil || res["role"] != "server" {
		t.Fatalf("IssueDeviceWithRole server failed: res=%+v err=%v", res, err)
	}
	if res, err := IssueDeviceWithRole(caDir, betaHome, "node-beta", "client", []string{"127.0.0.1"}, 30); err != nil || res["role"] != "client" {
		t.Fatalf("IssueDeviceWithRole client failed: res=%+v err=%v", res, err)
	}

	// Verify ca.json Devices records, leaf cert OU, and identity.json Role.
	caRaw, err := os.ReadFile(filepath.Join(caDir, "ca.json"))
	if err != nil {
		t.Fatal(err)
	}
	var caSt CAState
	if err := json.Unmarshal(caRaw, &caSt); err != nil {
		t.Fatal(err)
	}
	wantRoles := map[string]string{
		"srv-tokyo-01": "server",
		"laptop-alice": "client",
		"node-alpha":   "server",
		"node-beta":    "client",
	}
	homes := map[string]string{
		"srv-tokyo-01": srvHome,
		"laptop-alice": aliceHome,
		"node-alpha":   alphaHome,
		"node-beta":    betaHome,
	}
	for dev, wantRole := range wantRoles {
		rec, ok := caSt.Devices[dev]
		if !ok || rec.Role != wantRole {
			t.Fatalf("ca.json Devices[%s]=%+v, want role=%s", dev, rec, wantRole)
		}
		n, err := Load(homes[dev])
		if err != nil {
			t.Fatalf("Load %s failed: %v", dev, err)
		}
		if n.RoleName() != wantRole || n.Identity.Role != wantRole {
			t.Fatalf("loaded role mismatch for %s: RoleName=%s Identity.Role=%s want=%s", dev, n.RoleName(), n.Identity.Role, wantRole)
		}
		leaf, err := x509.ParseCertificate(n.Config.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		certRole, err := CertRole(leaf)
		if err != nil || certRole != wantRole {
			t.Fatalf("cert OU role mismatch for %s: got=%q err=%v want=%s", dev, certRole, err, wantRole)
		}
	}

	// RotateKey preserves non-prefix server role for node-alpha.
	rot, err := RotateKey(caDir, alphaHome, []string{"127.0.0.1"}, 30, true)
	if err != nil || rot["role"] != "server" {
		t.Fatalf("RotateKey failed to preserve role: rot=%+v err=%v", rot, err)
	}
	nAlpha, err := Load(alphaHome)
	if err != nil || !nAlpha.IsServer() {
		t.Fatalf("node-alpha lost server role after RotateKey: n=%+v err=%v", nAlpha, err)
	}

	// Settings rules honor trusted server/client roles & production blocked_devices IDs.
	srvVals := config.Defaults()
	srvVals["network.directory_ttl"] = int64(180)
	srvVals["policy.blocked_devices"] = []string{"laptop-alice", "node-beta"}
	if res, err := nAlpha.Configure("apply", srvVals, "op-alpha-cfg", false); err != nil || res["applied"] != true {
		t.Fatalf("server node-alpha settings apply failed: res=%+v err=%v", res, err)
	}
	nBeta, err := Load(betaHome)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nBeta.Configure("apply", srvVals, "op-beta-ttl-bad", false); err == nil || err.Error() != "INVALID_SETTINGS" {
		t.Fatalf("expected INVALID_SETTINGS for client node-beta with ttl=180, got %v", err)
	}

	// Tampering identity.json Role so it disagrees with cert OU must fail Load with IDENTITY_MISMATCH.
	identPath := filepath.Join(alphaHome, "identity.json")
	origIdent, err := os.ReadFile(identPath)
	if err != nil {
		t.Fatal(err)
	}
	var id Identity
	if err := json.Unmarshal(origIdent, &id); err != nil {
		t.Fatal(err)
	}
	id.Role = "client"
	if err := Save(identPath, id); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(alphaHome); err == nil || err.Error() != "IDENTITY_MISMATCH" {
		t.Fatalf("expected IDENTITY_MISMATCH on tampered identity.json Role, got %v", err)
	}
}

func TestM03AuthoritativeAdminConcurrencyPartitionAndFailover(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatal(err)
	}

	srvNames := []string{"srv-tokyo-01", "srv-osaka-02", "srv-nagoya-03"}
	cliNames := []string{"laptop-alice", "workstation-bob", "node-isolated"}
	const ownerTok = "prod-cluster-owner-token"

	nodes := map[string]*Node{}
	for _, dev := range srvNames {
		home := filepath.Join(tmp, dev)
		if _, err := IssueDevice(caDir, home, dev, []string{"127.0.0.1"}, 30); err != nil {
			t.Fatal(err)
		}
		if err := SetOwnerToken(home, ownerTok); err != nil {
			t.Fatal(err)
		}
		n, err := Load(home)
		if err != nil {
			t.Fatal(err)
		}
		nodes[dev] = n
	}
	for _, dev := range cliNames {
		home := filepath.Join(tmp, dev)
		role := "client"
		if _, err := IssueDeviceWithRole(caDir, home, dev, role, []string{"127.0.0.1"}, 30); err != nil {
			t.Fatal(err)
		}
		if err := SetOwnerToken(home, ownerTok); err != nil {
			t.Fatal(err)
		}
		n, err := Load(home)
		if err != nil {
			t.Fatal(err)
		}
		nodes[dev] = n
	}

	ctxAll, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()

	srvCancels := map[string]context.CancelFunc{}
	srvDones := map[string]chan error{}
	addrs := map[string]Address{}
	for _, dev := range srvNames {
		cctx, ccancel := context.WithCancel(ctxAll)
		srvCancels[dev] = ccancel
		done := make(chan error, 1)
		srvDones[dev] = done
		ready := make(chan Address, 1)
		n := nodes[dev]
		go func() { done <- Serve(cctx, n, 0, func(a Address) { ready <- a }) }()
		addrs[dev] = <-ready
	}
	for _, dev := range cliNames {
		ready := make(chan Address, 1)
		n := nodes[dev]
		go Serve(ctxAll, n, 0, func(a Address) { ready <- a })
		addrs[dev] = <-ready
	}

	// Wire full-mesh server static peers so cluster quorum is 2 of 3.
	for _, s1 := range srvNames {
		for _, s2 := range srvNames {
			if s1 == s2 {
				continue
			}
			if _, err := nodes[s1].AddStaticPeer(fmt.Sprintf("%s@127.0.0.1:%d", s2, addrs[s2].Port)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Connect laptop-alice and workstation-bob to all 3 servers; leave node-isolated disconnected.
	for _, c := range []string{"laptop-alice", "workstation-bob"} {
		for _, s := range srvNames {
			loc := fmt.Sprintf("%s@%d", s, addrs[s].Port)
			if _, err := Call(nodes[c], addrs[c], Object{"action": "connect", "locator": loc}); err != nil {
				t.Fatalf("connect %s->%s failed: %v", c, s, err)
			}
		}
	}

	// 1. Disconnected client cannot split-brain claim or acquire leases locally.
	if _, err := Call(nodes["node-isolated"], addrs["node-isolated"], Object{
		"action":      "admin_claim",
		"owner_token": ownerTok,
		"op":          "isolated-claim",
	}); err == nil || err.Error() != "QUORUM_UNAVAILABLE" {
		t.Fatalf("expected QUORUM_UNAVAILABLE for disconnected client admin_claim, got %v", err)
	}
	if _, err := Call(nodes["node-isolated"], addrs["node-isolated"], Object{
		"action":   "admin_lease",
		"resource": "res-iso",
		"op":       "isolated-lease",
	}); err == nil || err.Error() != "QUORUM_UNAVAILABLE" {
		t.Fatalf("expected QUORUM_UNAVAILABLE for disconnected client admin_lease, got %v", err)
	}

	// 2. Two independent clients concurrently claim R -> at most ONE succeeds!
	var wins atomic.Int32
	var claimedErrs atomic.Int32
	var mu sync.Mutex
	var winner string
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, c := range []string{"laptop-alice", "workstation-bob"} {
		cli := c
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rep, err := Call(nodes[cli], addrs[cli], Object{
				"action":      "admin_claim",
				"owner_token": ownerTok,
				"op":          "claim-" + cli,
			})
			if err == nil {
				wins.Add(1)
				adm := rep["admin"].(map[string]any)
				mu.Lock()
				winner, _ = adm["current_r"].(string)
				mu.Unlock()
			} else if err.Error() == "ALREADY_CLAIMED" {
				claimedErrs.Add(1)
			} else {
				t.Errorf("unexpected concurrent claim error for %s: %v", cli, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || claimedErrs.Load() != 1 || winner == "" {
		t.Fatalf("expected 1 win and 1 ALREADY_CLAIMED, got wins=%d already=%d winner=%q", wins.Load(), claimedErrs.Load(), winner)
	}
	loser := "workstation-bob"
	if winner == "workstation-bob" {
		loser = "laptop-alice"
	}

	// Verify both clients and all servers agree on the authoritative CurrentR.
	for _, dev := range []string{"laptop-alice", "workstation-bob", "srv-tokyo-01", "srv-osaka-02", "srv-nagoya-03"} {
		stRep, err := Call(nodes[dev], addrs[dev], Object{"action": "admin_status"})
		if err != nil {
			t.Fatalf("admin_status on %s failed: %v", dev, err)
		}
		adm := stRep["admin"].(map[string]any)
		if adm["current_r"] != winner || adm["quorum"] != true {
			t.Fatalf("admin_status mismatch on %s: %+v (want current_r=%s)", dev, adm, winner)
		}
	}

	// 3. Stop the lexicographically first server (the primary): 2/3 majority survives.
	srvCancels["srv-nagoya-03"]()
	<-srvDones["srv-nagoya-03"]

	// Surviving majority preserves winner R and allows handover & lease writes.
	hoRep, err := Call(nodes[winner], addrs[winner], Object{
		"action": "admin_handover",
		"new_r":  loser,
		"reason": "primary-failover-shift",
		"op":     "ho-after-s1-stop",
	})
	if err != nil {
		t.Fatalf("handover on surviving 2/3 majority failed: %v", err)
	}
	if adm := hoRep["admin"].(map[string]any); adm["current_r"] != loser || int(adm["generation"].(float64)) != 2 {
		t.Fatalf("unexpected admin after handover: %+v", adm)
	}
	leaseRep, err := Call(nodes[loser], addrs[loser], Object{
		"action":      "admin_lease",
		"resource":    "prod:cfg",
		"ttl_seconds": 30,
		"op":          "lease-majority",
	})
	if err != nil {
		t.Fatalf("admin_lease on surviving majority failed: %v", err)
	}
	leaseGen := leaseRep["lease"].(map[string]any)["generation"].(float64)
	if _, err := Call(nodes[loser], addrs[loser], Object{
		"action":     "admin_write",
		"resource":   "prod:cfg",
		"generation": leaseGen,
		"value":      "v1",
		"op":         "write-majority",
	}); err != nil {
		t.Fatalf("admin_write on surviving majority failed: %v", err)
	}

	// 4. Stop 2nd server (srv-osaka-02): only 1/3 remains -> quorum lost, all new write authority frozen!
	srvCancels["srv-osaka-02"]()
	<-srvDones["srv-osaka-02"]

	for _, req := range []Object{
		{"action": "admin_handover", "new_r": winner, "reason": "partition", "op": "ho-part"},
		{"action": "admin_lease", "resource": "prod:other", "ttl_seconds": 30, "op": "lease-part"},
		{"action": "admin_takeover", "resource": "prod:cfg", "generation": 2, "reason": "partition", "op": "to-part"},
		{"action": "admin_write", "resource": "prod:cfg", "generation": leaseGen, "value": "v2", "op": "write-part"},
	} {
		if _, err := Call(nodes[loser], addrs[loser], req); err == nil || err.Error() != "QUORUM_UNAVAILABLE" {
			t.Fatalf("expected QUORUM_UNAVAILABLE for %v under partition, got %v", req["action"], err)
		}
		if _, err := Call(nodes["srv-tokyo-01"], addrs["srv-tokyo-01"], req); err == nil || err.Error() != "QUORUM_UNAVAILABLE" {
			t.Fatalf("expected QUORUM_UNAVAILABLE on minority server for %v, got %v", req["action"], err)
		}
	}
}

func TestM03ServeHostFailClosedOnPersistErrorAndNoRevokeResurrection(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatal(err)
	}
	sHome := filepath.Join(tmp, "srv-01")
	c1Home := filepath.Join(tmp, "laptop-alice")
	c2Home := filepath.Join(tmp, "workstation-bob")
	if _, err := IssueDevice(caDir, sHome, "srv-01", []string{"127.0.0.1"}, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := IssueDevice(caDir, c1Home, "laptop-alice", []string{"127.0.0.1"}, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := IssueDevice(caDir, c2Home, "workstation-bob", []string{"127.0.0.1"}, 30); err != nil {
		t.Fatal(err)
	}
	nS, _ := Load(sHome)
	n1, _ := Load(c1Home)
	n2, _ := Load(c2Home)

	// 1. Corrupt control-state.json on c2Home -> ServeHost must fail closed with PERSIST_FAILED.
	if err := os.WriteFile(filepath.Join(c2Home, "control-state.json"), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Serve(context.Background(), n2, 0, func(Address) {}); err == nil || !strings.HasPrefix(err.Error(), "PERSIST_FAILED") {
		t.Fatalf("expected Serve to fail closed with PERSIST_FAILED on corrupt control-state.json, got %v", err)
	}

	// 2. Simulate stale "approved" in control-state.json alongside "revoke:file_write" in audit.jsonl.
	_ = os.Remove(filepath.Join(c2Home, "control-state.json"))
	_ = os.Remove(filepath.Join(c2Home, "audit.jsonl"))
	st := control.NewStore(n2.Network, "tok", c2Home)
	g, err := st.SubmitRequest(n2.Network, "laptop-alice", "workstation-bob", "file_write", 300, "op-r")
	if err != nil {
		t.Fatal(err)
	}
	g, err = st.Approve(g.ID, "workstation-bob", "op-a")
	if err != nil {
		t.Fatal(err)
	}
	staleState, err := os.ReadFile(filepath.Join(c2Home, "control-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Revoke(g.ID, "workstation-bob", "revoked-before-crash", "op-rev"); err != nil {
		t.Fatal(err)
	}
	// Restore stale approved control-state.json while keeping audit.jsonl containing the revoke entry.
	if err := os.WriteFile(filepath.Join(c2Home, "control-state.json"), staleState, 0600); err != nil {
		t.Fatal(err)
	}

	// Start nodes; c2Home ServeHost must heal control-state.json from audit.jsonl and reject laptop-alice upload.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := func(n *Node) Address {
		ready := make(chan Address, 1)
		go Serve(ctx, n, 0, func(a Address) { ready <- a })
		return <-ready
	}
	aS := start(nS)
	a1 := start(n1)
	a2 := start(n2)
	for _, pair := range []struct {
		n *Node
		a Address
	}{{n1, a1}, {n2, a2}} {
		if _, err := Call(pair.n, pair.a, Object{"action": "connect", "locator": "srv-01@" + strconv.Itoa(aS.Port)}); err != nil {
			t.Fatal(err)
		}
	}
	src := filepath.Join(t.TempDir(), "should-deny.txt")
	if err := os.WriteFile(src, []byte("denied"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(n1, a1, Object{
		"action":     "transfer_send",
		"target":     "workstation-bob",
		"source":     src,
		"target_rel": "should-deny.txt",
		"path":       "direct",
	}); err == nil || !errors.Is(err, errors.New("GRANT_REQUIRED")) && err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected GRANT_REQUIRED after restart with audit revoke, got %v", err)
	}
}
