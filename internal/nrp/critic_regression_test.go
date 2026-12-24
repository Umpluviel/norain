package nrp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"norain.local/norain/internal/transfer"
)

// Regression test for Item 03: non-prefix server cluster split-brain when peer servers
// are unreachable at startup before initial status probing populates deviceRoles.
func TestCriticNonPrefixServerClusterPartitionSplitBrain(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatal(err)
	}

	srvNames := []string{"node-alpha", "node-beta", "node-gamma"}
	const ownerTok = "split-brain-owner-tok"

	nodes := map[string]*Node{}
	for _, dev := range srvNames {
		home := filepath.Join(tmp, dev)
		if _, err := IssueDeviceWithRole(caDir, home, dev, "server", []string{"127.0.0.1"}, 30); err != nil {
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
	aliceHome := filepath.Join(tmp, "laptop-alice")
	if _, err := IssueDeviceWithRole(caDir, aliceHome, "laptop-alice", "client", []string{"127.0.0.1"}, 30); err != nil {
		t.Fatal(err)
	}
	if err := SetOwnerToken(aliceHome, ownerTok); err != nil {
		t.Fatal(err)
	}
	nAlice, err := Load(aliceHome)
	if err != nil {
		t.Fatal(err)
	}
	nodes["laptop-alice"] = nAlice

	// Configure unreachable static peers for node-beta and node-gamma on node-alpha.
	if _, err := nodes["node-alpha"].AddStaticPeer("node-beta@127.0.0.1:65431"); err != nil {
		t.Fatal(err)
	}
	if _, err := nodes["node-alpha"].AddStaticPeer("node-gamma@127.0.0.1:65432"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyAlpha := make(chan Address, 1)
	go Serve(ctx, nodes["node-alpha"], 0, func(a Address) { readyAlpha <- a })
	addrAlpha := <-readyAlpha

	readyAlice := make(chan Address, 1)
	go Serve(ctx, nodes["laptop-alice"], 0, func(a Address) { readyAlice <- a })
	addrAlice := <-readyAlice

	if _, err := Call(nodes["laptop-alice"], addrAlice, Object{"action": "connect", "locator": fmt.Sprintf("node-alpha@%d", addrAlpha.Port)}); err != nil {
		t.Fatal(err)
	}

	// node-alpha is 1/3 servers (minority partition): admin_claim MUST fail with QUORUM_UNAVAILABLE.
	rep, err := Call(nodes["laptop-alice"], addrAlice, Object{
		"action":      "admin_claim",
		"owner_token": ownerTok,
		"op":          "minority-claim",
	})
	if err == nil {
		t.Fatalf("minority non-prefix server node-alpha granted admin_claim without quorum: rep=%+v", rep)
	}
	if err.Error() != "QUORUM_UNAVAILABLE" {
		t.Fatalf("expected QUORUM_UNAVAILABLE, got %v", err)
	}
}

func TestCriticServerFailoverAndRejoinNoSplitBrain(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatal(err)
	}
	const ownerTok = "rejoin-owner-tok"
	srvs := []string{"S1", "S2", "S3"}
	clis := []string{"C1", "C2"}
	nodes := map[string]*Node{}
	for _, d := range append(append([]string{}, srvs...), clis...) {
		h := filepath.Join(tmp, d)
		if _, err := IssueDevice(caDir, h, d, []string{"127.0.0.1"}, 30); err != nil {
			t.Fatal(err)
		}
		_ = SetOwnerToken(h, ownerTok)
		n, err := Load(h)
		if err != nil {
			t.Fatal(err)
		}
		nodes[d] = n
	}

	ctxAll, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()

	startFixed := func(parent context.Context, d string, port int) (Address, context.CancelFunc, chan error) {
		c, cc := context.WithCancel(parent)
		ready := make(chan Address, 1)
		done := make(chan error, 1)
		go func() { done <- Serve(c, nodes[d], port, func(a Address) { ready <- a }) }()
		return <-ready, cc, done
	}

	aS1, stopS1, doneS1 := startFixed(ctxAll, "S1", 0)
	aS2, _, _ := startFixed(ctxAll, "S2", 0)
	aS3, _, _ := startFixed(ctxAll, "S3", 0)
	aC1, _, _ := startFixed(ctxAll, "C1", 0)
	aC2, _, _ := startFixed(ctxAll, "C2", 0)

	addrs := map[string]Address{"S1": aS1, "S2": aS2, "S3": aS3, "C1": aC1, "C2": aC2}
	for _, s1 := range srvs {
		for _, s2 := range srvs {
			if s1 != s2 {
				if _, err := nodes[s1].AddStaticPeer(fmt.Sprintf("%s@127.0.0.1:%d", s2, addrs[s2].Port)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for _, c := range clis {
		for _, s := range srvs {
			if _, err := Call(nodes[c], addrs[c], Object{"action": "connect", "locator": fmt.Sprintf("%s@%d", s, addrs[s].Port)}); err != nil {
				t.Fatal(err)
			}
		}
	}

	if _, err := Call(nodes["C1"], aC1, Object{"action": "admin_claim", "owner_token": ownerTok, "op": "c1-claim"}); err != nil {
		t.Fatal(err)
	}

	stopS1()
	<-doneS1

	if _, err := Call(nodes["C1"], aC1, Object{"action": "admin_handover", "new_r": "C2", "reason": "s1-down", "op": "ho-c2"}); err != nil {
		t.Fatalf("handover while S1 down failed: %v", err)
	}

	aS1New, stopS1New, doneS1New := startFixed(ctxAll, "S1", aS1.Port)
	defer func() {
		stopS1New()
		<-doneS1New
	}()

	stS1, err := Call(nodes["S1"], aS1New, Object{"action": "admin_status"})
	if err != nil {
		t.Fatalf("admin_status on rejoined S1 failed: %v", err)
	}
	adm := stS1["admin"].(map[string]any)
	if adm["current_r"] != "C2" || int(adm["generation"].(float64)) != 2 {
		t.Fatalf("rejoined S1 has stale/split-brain admin state: %+v", adm)
	}
	if _, err := Call(nodes["C1"], aC1, Object{"action": "admin_takeover", "resource": "r1", "generation": 1, "reason": "stale", "op": "stale-to"}); err == nil || err.Error() != "STALE_GENERATION" {
		t.Fatalf("expected STALE_GENERATION for old R after S1 rejoin, got %v", err)
	}
}

func TestCriticLivePauseResumeRealBytesAndShutdownRecovery(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	ctxAll, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()

	start := func(parent context.Context, role string) (*Node, Address, context.CancelFunc, chan error) {
		n, err := Load(filepath.Join(root, role))
		if err != nil {
			t.Fatal(err)
		}
		c, cc := context.WithCancel(parent)
		ready := make(chan Address, 1)
		done := make(chan error, 1)
		go func() { done <- Serve(c, n, 0, func(a Address) { ready <- a }) }()
		return n, <-ready, cc, done
	}

	nS1, aS1, _, _ := start(ctxAll, "S1")
	nC1, aC1, stopC1, doneC1 := start(ctxAll, "C1")
	nC2, aC2, _, _ := start(ctxAll, "C2")

	for _, pair := range []struct {
		n *Node
		a Address
	}{{nC1, aC1}, {nC2, aC2}} {
		if _, err := Call(pair.n, pair.a, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS1.Port)}); err != nil {
			t.Fatal(err)
		}
	}
	grantAction(t, map[string]*Node{"S1": nS1, "C1": nC1, "C2": nC2}, map[string]Address{"S1": aS1, "C1": aC1, "C2": aC2}, "C1", "C2", "file_write")
	grantAction(t, map[string]*Node{"S1": nS1, "C1": nC1, "C2": nC2}, map[string]Address{"S1": aS1, "C1": aC1, "C2": aC2}, "C1", "C2", "file_read")

	// 1. Live upload pause -> resume
	payload := bytes.Repeat([]byte("M04-LIVE-PAUSE-RESUME-0123456789"), 1310720) // 40 MiB
	srcPath := filepath.Join(t.TempDir(), "live-pause.bin")
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(srcPath)
	if err != nil {
		t.Fatal(err)
	}

	taskID := "critic-live-pause"
	txErrCh := make(chan error, 1)
	go func() {
		_, e := Call(nC1, aC1, Object{
			"action":     "transfer_send",
			"target":     "C2",
			"source":     srcPath,
			"target_rel": "live-pause.bin",
			"path":       "relay",
			"task_id":    taskID,
		})
		txErrCh <- e
	}()

	var pausedAt int64
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		tk, ok, err := transfer.GetTask(nC1.Home, taskID)
		if err == nil && ok && tk.Status == "running" && tk.VerifiedBytes > 0 {
			rep, perr := Call(nC1, aC1, Object{"action": "transfer_pause", "task_id": taskID})
			if perr == nil {
				tm := rep["task"].(map[string]any)
				pausedAt = int64(tm["verified_bytes"].(float64))
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	txErr := <-txErrCh
	if pausedAt == 0 || pausedAt >= wantSize || txErr == nil || txErr.Error() != "PAUSED" {
		t.Fatalf("live pause failed: pausedAt=%d wantSize=%d txErr=%v", pausedAt, wantSize, txErr)
	}

	var resRep Object
	for attempt := 0; attempt < 20; attempt++ {
		resRep, err = Call(nC1, aC1, Object{"action": "transfer_resume", "task_id": taskID})
		if err == nil {
			break
		}
		if err.Error() != "BUSY" {
			t.Fatalf("transfer_resume after live pause failed: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("transfer_resume failed after retries: %v", err)
	}
	if rf := int64(resRep["resumed_from"].(float64)); rf <= 0 || rf >= wantSize {
		t.Fatalf("expected 0 < resumed_from < %d, got %d", wantSize, rf)
	}
	final := waitForTaskStatus(t, nC1, aC1, taskID, 30*time.Second)
	if final["status"] != "completed" || int64(final["verified_bytes"].(float64)) != wantSize {
		t.Fatalf("resumed upload did not complete: %+v", final)
	}
	if gotHash, gotLen, err := transfer.FileDigest(filepath.Join(nC2.Home, "files", "live-pause.bin")); err != nil || gotLen != wantSize || gotHash != wantHash {
		t.Fatalf("final file mismatch: len=%d/%d hash=%s/%s err=%v", gotLen, wantSize, gotHash, wantHash, err)
	}

	// 2. Live download pause -> resume
	dstDown := filepath.Join(t.TempDir(), "live-get-pause.bin")
	getID := "critic-live-get-pause"
	getErrCh := make(chan error, 1)
	go func() {
		_, e := Call(nC1, aC1, Object{
			"action":     "transfer_get",
			"target":     "C2",
			"source_rel": "live-pause.bin",
			"dest":       dstDown,
			"path":       "relay",
			"task_id":    getID,
		})
		getErrCh <- e
	}()
	var getPausedAt int64
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		tk, ok, err := transfer.GetTask(nC1.Home, getID)
		if err == nil && ok && tk.Status == "running" && tk.VerifiedBytes > 0 {
			rep, perr := Call(nC1, aC1, Object{"action": "transfer_pause", "task_id": getID})
			if perr == nil {
				tm := rep["task"].(map[string]any)
				getPausedAt = int64(tm["verified_bytes"].(float64))
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	getErr := <-getErrCh
	if getPausedAt == 0 || getPausedAt >= wantSize || getErr == nil || getErr.Error() != "PAUSED" {
		t.Fatalf("live get pause failed: pausedAt=%d wantSize=%d getErr=%v", getPausedAt, wantSize, getErr)
	}
	resGet, err := Call(nC1, aC1, Object{"action": "transfer_resume", "task_id": getID})
	if err != nil {
		t.Fatalf("transfer_resume get failed: %v", err)
	}
	if rf := int64(resGet["resumed_from"].(float64)); rf <= 0 || rf >= wantSize {
		t.Fatalf("expected 0 < get resumed_from < %d, got %d", wantSize, rf)
	}
	finalGet := waitForTaskStatus(t, nC1, aC1, getID, 30*time.Second)
	if finalGet["status"] != "completed" {
		t.Fatalf("resumed get did not complete: %+v", finalGet)
	}
	if gotHash, gotLen, err := transfer.FileDigest(dstDown); err != nil || gotLen != wantSize || gotHash != wantHash {
		t.Fatalf("resumed get file mismatch: len=%d/%d hash=%s/%s err=%v", gotLen, wantSize, gotHash, wantHash, err)
	}

	// 3. Graceful shutdown recovery -> resume
	shutdownTaskID := "critic-shutdown-resume"
	tx2ErrCh := make(chan error, 1)
	go func() {
		_, e := Call(nC1, aC1, Object{
			"action":     "transfer_send",
			"target":     "C2",
			"source":     srcPath,
			"target_rel": "shutdown-resume.bin",
			"path":       "relay",
			"task_id":    shutdownTaskID,
		})
		tx2ErrCh <- e
	}()
	deadline = time.Now().Add(10 * time.Second)
	progressed := false
	for time.Now().Before(deadline) {
		tk, ok, err := transfer.GetTask(nC1.Home, shutdownTaskID)
		if err == nil && ok && tk.Status == "running" && tk.VerifiedBytes > 0 {
			progressed = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !progressed {
		t.Fatal("shutdown transfer did not progress in time")
	}
	stopC1()
	<-doneC1
	<-tx2ErrCh

	if tkAfterStop, ok, err := transfer.GetTask(nC1.Home, shutdownTaskID); err != nil || !ok || tkAfterStop.Status != "paused" {
		t.Fatalf("expected paused after graceful shutdown, got %+v ok=%v err=%v", tkAfterStop, ok, err)
	}
	nC1, aC1, stopC1, doneC1 = start(ctxAll, "C1")
	defer func() {
		stopC1()
		<-doneC1
	}()
	if _, err := Call(nC1, aC1, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS1.Port)}); err != nil {
		t.Fatal(err)
	}
	var res2 Object
	for attempt := 0; attempt < 20; attempt++ {
		res2, err = Call(nC1, aC1, Object{"action": "transfer_resume", "task_id": shutdownTaskID})
		if err == nil {
			break
		}
		if err.Error() != "BUSY" {
			t.Fatalf("transfer_resume after restart failed: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || int64(res2["resumed_from"].(float64)) <= 0 {
		t.Fatalf("transfer_resume after restart failed: res=%+v err=%v", res2, err)
	}
	final2 := waitForTaskStatus(t, nC1, aC1, shutdownTaskID, 30*time.Second)
	if final2["status"] != "completed" {
		t.Fatalf("shutdown resumed transfer failed: %+v", final2)
	}
	if gotHash2, _, err := transfer.FileDigest(filepath.Join(nC2.Home, "files", "shutdown-resume.bin")); err != nil || gotHash2 != wantHash {
		t.Fatalf("shutdown resumed file mismatch: got=%s want=%s err=%v", gotHash2, wantHash, err)
	}
}

func TestCriticTTLExpiryMidTransferAndCommitRace(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	// 1. Mid-transfer TTL expiration aborts commit.
	req, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":       "request_send",
		"target":       "C2",
		"grant_action": "file_write",
		"ttl_seconds":  1,
	})
	if err != nil {
		t.Fatal(err)
	}
	gID := req["grant"].(map[string]any)["id"].(string)
	if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "grant_approve", "id": gID}); err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("TTL-EXPIRE-"), 1024)
	full := bytes.Repeat(chunk, 2)
	src := filepath.Join(t.TempDir(), "ttl.bin")
	_ = os.WriteFile(src, full, 0600)
	h, sz, _ := transfer.FileDigest(src)

	conn, err := nodes["C1"].DialHost("C2", addrs["C2"].Host, addrs["C2"].Port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = Send(conn, Object{
		"network":      nodes["C1"].Network,
		"version":      1,
		"operation_id": ID(),
		"action":       "file_put",
		"target_rel":   "ttl-expired.bin",
		"size":         sz,
		"sha256":       h,
	})
	if ready, err := Receive(conn); err != nil || ready["state"] != "ready" {
		t.Fatalf("expected ready, got %+v err=%v", ready, err)
	}
	_ = Send(conn, Object{"action": "file_put_resume", "resume": false, "offset": 0})
	_ = Write(conn, chunk, transfer.MaxChunkSize)
	time.Sleep(1200 * time.Millisecond)
	_ = Write(conn, chunk, transfer.MaxChunkSize)
	resp, rerr := Receive(conn)
	if rerr == nil && resp["state"] == "completed" {
		t.Fatalf("expired TTL upload unexpectedly completed: %+v", resp)
	}
	if _, statErr := os.Stat(filepath.Join(nodes["C2"].Home, "files", "ttl-expired.bin")); !os.IsNotExist(statErr) {
		t.Fatal("expired TTL upload committed final file")
	}

	// 2. Concurrent AuthorizeCommit vs Revoke across 15 rounds.
	raceChunk := bytes.Repeat([]byte("RACE-COMMIT-"), 4096)
	raceFull := bytes.Repeat(raceChunk, 12)
	raceSrc := filepath.Join(t.TempDir(), "race.bin")
	_ = os.WriteFile(raceSrc, raceFull, 0600)
	rh, rsz, _ := transfer.FileDigest(raceSrc)
	for round := 0; round < 15; round++ {
		rgID := grantAction(t, nodes, addrs, "C1", "C2", "file_write")
		rel := fmt.Sprintf("critic-live-race-%02d.bin", round)
		c, err := nodes["C1"].DialHost("C2", addrs["C2"].Host, addrs["C2"].Port)
		if err != nil {
			t.Fatal(err)
		}
		_ = Send(c, Object{
			"network":      nodes["C1"].Network,
			"version":      1,
			"operation_id": ID(),
			"action":       "file_put",
			"target_rel":   rel,
			"size":         rsz,
			"sha256":       rh,
		})
		if ready, err := Receive(c); err != nil || ready["state"] != "ready" {
			t.Fatalf("round %d ready: %+v %v", round, ready, err)
		}
		_ = Send(c, Object{"action": "file_put_resume", "resume": false, "offset": 0})
		for i := 0; i < 11; i++ {
			if err := Write(c, raceChunk, transfer.MaxChunkSize); err != nil {
				t.Fatalf("round %d chunk %d: %v", round, i, err)
			}
		}
		var wg sync.WaitGroup
		wg.Add(2)
		var rResp Object
		var recvErr error
		go func() {
			defer wg.Done()
			_ = Write(c, raceChunk, transfer.MaxChunkSize)
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			rResp, recvErr = Receive(c)
		}()
		go func() {
			defer wg.Done()
			_, _ = Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": rgID})
		}()
		wg.Wait()
		_ = c.Close()

		_, statErr := os.Stat(filepath.Join(nodes["C2"].Home, "files", rel))
		exists := statErr == nil
		completed := recvErr == nil && rResp["state"] == "completed"
		if !completed && exists {
			t.Fatalf("round %d: non-completed upload created final file (%v / %+v)", round, recvErr, rResp)
		}
		if completed && !exists {
			t.Fatalf("round %d: completed upload missing final file", round)
		}
		if strings.Contains(fmt.Sprintf("%v", rResp), "TARGET_EXISTS") {
			t.Fatalf("round %d unexpected TARGET_EXISTS", round)
		}
	}
}

func TestCriticCancelVsCompletionAndRevokePersistRestart(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	ctxAll, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()

	start := func(parent context.Context, role string) (*Node, Address, context.CancelFunc, chan error) {
		n, err := Load(filepath.Join(root, role))
		if err != nil {
			t.Fatal(err)
		}
		c, cc := context.WithCancel(parent)
		ready := make(chan Address, 1)
		done := make(chan error, 1)
		go func() { done <- Serve(c, n, 0, func(a Address) { ready <- a }) }()
		return n, <-ready, cc, done
	}

	nS1, aS1, _, _ := start(ctxAll, "S1")
	nC1, aC1, _, _ := start(ctxAll, "C1")
	nC2, aC2, stopC2, doneC2 := start(ctxAll, "C2")
	for _, pair := range []struct {
		n *Node
		a Address
	}{{nC1, aC1}, {nC2, aC2}} {
		if _, err := Call(pair.n, pair.a, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS1.Port)}); err != nil {
			t.Fatal(err)
		}
	}
	gID := grantAction(t, map[string]*Node{"S1": nS1, "C1": nC1, "C2": nC2}, map[string]Address{"S1": aS1, "C1": aC1, "C2": aC2}, "C1", "C2", "file_write")

	// 1. Cancel vs near-completion consistency
	nodes := map[string]*Node{"S1": nS1, "C1": nC1, "C2": nC2}
	addrs := map[string]Address{"S1": aS1, "C1": aC1, "C2": aC2}
	payload := bytes.Repeat([]byte("CANCEL-RACE-"), 8192)
	src := filepath.Join(t.TempDir(), "race.bin")
	_ = os.WriteFile(src, payload, 0600)
	for round := 0; round < 20; round++ {
		tid := fmt.Sprintf("critic-cancel-race-%02d", round)
		rel := fmt.Sprintf("critic-cancel-race-%02d.bin", round)
		var wg sync.WaitGroup
		wg.Add(2)
		var sendErr, cancelErr error
		go func() {
			defer wg.Done()
			_, sendErr = Call(nodes["C1"], addrs["C1"], Object{
				"action":     "transfer_send",
				"target":     "C2",
				"source":     src,
				"target_rel": rel,
				"path":       "direct",
				"task_id":    tid,
			})
		}()
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(round%5) * time.Millisecond)
			_, cancelErr = Call(nodes["C1"], addrs["C1"], Object{"action": "transfer_cancel", "task_id": tid})
		}()
		wg.Wait()

		tk, ok, err := transfer.GetTask(nodes["C1"].Home, tid)
		if err != nil {
			t.Fatal(err)
		}
		_, statErr := os.Stat(filepath.Join(nodes["C2"].Home, "files", rel))
		fileExists := statErr == nil
		if sendErr == nil {
			if !ok || tk.Status != "completed" || !fileExists || cancelErr == nil {
				t.Fatalf("round %d: send succeeded but task=%+v fileExists=%v cancelErr=%v", round, tk, fileExists, cancelErr)
			}
		} else if sendErr.Error() == "CANCELLED" {
			if !ok || tk.Status != "cancelled" || fileExists || cancelErr != nil {
				t.Fatalf("round %d: send cancelled but task=%+v fileExists=%v cancelErr=%v", round, tk, fileExists, cancelErr)
			}
		}
	}

	// 2. Live grant_revoke with control-state.json save failure + restart heal
	statePath := filepath.Join(nC2.Home, "control-state.json")
	staleApproved, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(statePath)
	if err := os.MkdirAll(statePath, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(nC2, aC2, Object{"action": "grant_revoke", "id": gID}); err == nil || err.Error() != "PERSIST_FAILED" {
		t.Fatalf("expected PERSIST_FAILED on live grant_revoke, got %v", err)
	}
	logsRep, err := Call(nC2, aC2, Object{"action": "logs"})
	if err != nil {
		t.Fatal(err)
	}
	if pe, _ := logsRep["persist_error"].(string); pe == "" {
		t.Fatalf("expected persist_error warning in logs, got %+v", logsRep)
	}
	blockedSrc := filepath.Join(t.TempDir(), "blocked.txt")
	_ = os.WriteFile(blockedSrc, []byte("no"), 0600)
	if _, err := Call(nC1, aC1, Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     blockedSrc,
		"target_rel": "blocked.txt",
		"path":       "direct",
	}); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected GRANT_REQUIRED immediately after failed-save revoke, got %v", err)
	}
	stopC2()
	<-doneC2
	_ = os.RemoveAll(statePath)
	if err := os.WriteFile(statePath, staleApproved, 0600); err != nil {
		t.Fatal(err)
	}
	nC2, aC2, _, _ = start(ctxAll, "C2")
	if _, err := Call(nC2, aC2, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS1.Port)}); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(nC1, aC1, Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     blockedSrc,
		"target_rel": "blocked2.txt",
		"path":       "direct",
	}); err == nil || !errors.Is(err, errors.New("GRANT_REQUIRED")) && err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected GRANT_REQUIRED after restart, got %v", err)
	}
}
