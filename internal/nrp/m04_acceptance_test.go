package nrp

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"norain.local/norain/internal/transfer"
)

func waitForTaskStatus(t *testing.T, node *Node, addr Address, taskID string, timeout time.Duration) map[string]any {
	t.Helper()
	start := time.Now()
	deadline := start.Add(timeout)
	var calls, failures int
	var lastErr error
	var lastStatus string
	var lastBytes float64
	var lastProgress time.Duration
	for time.Now().Before(deadline) {
		rep, err := Call(node, addr, Object{"action": "transfer_status", "task_id": taskID})
		calls++
		if err != nil {
			failures++
			lastErr = err
		} else {
			tm, _ := rep["task"].(map[string]any)
			st, _ := tm["status"].(string)
			lastStatus = st
			if n, ok := tm["verified_bytes"].(float64); ok && n > lastBytes {
				lastBytes, lastProgress = n, time.Since(start)
			}
			if st == "completed" || st == "cancelled" || st == "failed" || st == "unknown" {
				return tm
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	task, found, err := transfer.GetTask(node.Home, taskID)
	if task.Direction == "send" && task.Peer == "C2" {
		peer := filepath.Join(filepath.Dir(node.Home), "C2")
		rec, ok, readErr := transfer.GetReceipt(peer, taskID, task.OperationID)
		var partial, final int64 = -1, -1
		if info, present := findStagedPartByTarget(t, filepath.Join(peer, "staging", "put"), task.RemoteRel); present {
			partial = info.Size()
		}
		if path, e := transfer.SafePath(filepath.Join(peer, "files"), task.RemoteRel); e == nil {
			if info, e := os.Stat(path); e == nil {
				final = info.Size()
			}
		}
		t.Logf("C2 receipt found=%t read=%v status=%q error=%q bytes=%d partial=%d final=%d", ok, readErr, rec.Status, rec.Error, rec.VerifiedBytes, partial, final)
	}
	t.Fatalf("timed out waiting for terminal task %s after %s: calls=%d failures=%d lastErr=%v status=%q peakBytes=%.0f at=%s queue found=%t read=%v status=%q error=%q bytes=%d/%d path=%q updated=%s",
		taskID, time.Since(start), calls, failures, lastErr, lastStatus, lastBytes, lastProgress,
		found, err, task.Status, task.Error, task.VerifiedBytes, task.TotalBytes, task.Path, task.UpdatedAt)
	return nil
}

func TestM04RealResumeAfterPauseAndGracefulRestart(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	grantAction(t, nodes, addrs, "C1", "C2", "file_read")

	// 1. Real upload transfer_resume from verified checkpoint increases verified_bytes to completion.
	payload := bytes.Repeat([]byte("M04-RESUME-DATA-0123456789ABCDEF"), 49152) // 1.5 MiB
	srcPath := filepath.Join(t.TempDir(), "m04-src.bin")
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	splitAt := int64(1 << 20) // 1 MiB

	c2PutStaging := filepath.Join(nodes["C2"].Home, "staging", "put")
	preStagePartial(t, c2PutStaging, transfer.StagingAcquireOptions{
		TaskID:           "m04-real-up",
		Source:           "C1",
		NormalizedTarget: transfer.NormalizeTarget("m04-resumed-up.bin"),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, payload[:splitAt])

	if err := transfer.UpsertTask(nodes["C1"].Home, transfer.TaskState{
		ID:            "m04-real-up",
		Direction:     "send",
		Source:        srcPath,
		TargetRel:     "C2:m04-resumed-up.bin",
		Peer:          "C2",
		RemoteRel:     "m04-resumed-up.bin",
		LocalPath:     srcPath,
		TotalBytes:    wantSize,
		VerifiedBytes: splitAt,
		ExpectedHash:  wantHash,
		Status:        "paused",
		Path:          "direct",
	}); err != nil {
		t.Fatal(err)
	}

	resUp, err := Call(nodes["C1"], addrs["C1"], Object{"action": "transfer_resume", "task_id": "m04-real-up"})
	if err != nil {
		t.Fatalf("transfer_resume upload failed: %v", err)
	}
	if resUp["resumed"] != true || int64(resUp["resumed_from"].(float64)) != splitAt {
		t.Fatalf("unexpected transfer_resume response: %+v", resUp)
	}
	finalUp := waitForTaskStatus(t, nodes["C1"], addrs["C1"], "m04-real-up", 10*time.Second)
	if finalUp["status"] != "completed" || int64(finalUp["verified_bytes"].(float64)) != wantSize {
		t.Fatalf("resumed upload did not complete with full bytes: %+v", finalUp)
	}
	gotHash, gotLen, err := transfer.FileDigest(filepath.Join(nodes["C2"].Home, "files", "m04-resumed-up.bin"))
	if err != nil || gotLen != wantSize || gotHash != wantHash {
		t.Fatalf("resumed upload file mismatch: len=%d/%d hash=%s/%s err=%v", gotLen, wantSize, gotHash, wantHash, err)
	}

	// 2. Real download transfer_resume from verified checkpoint increases verified_bytes to completion.
	dstDown := filepath.Join(t.TempDir(), "m04-resumed-down.bin")
	absDst, err := filepath.Abs(dstDown)
	if err != nil {
		t.Fatal(err)
	}
	if realDst, rerr := filepath.EvalSymlinks(filepath.Dir(absDst)); rerr == nil {
		absDst = filepath.Join(realDst, filepath.Base(absDst))
	}
	c1GetStaging := filepath.Join(nodes["C1"].Home, "staging", "get")
	preStagePartial(t, c1GetStaging, transfer.StagingAcquireOptions{
		TaskID:           "m04-real-down",
		Source:           "C2:m04-resumed-up.bin",
		NormalizedTarget: transfer.NormalizeTarget(absDst),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, payload[:splitAt])
	if err := transfer.UpsertTask(nodes["C1"].Home, transfer.TaskState{
		ID:            "m04-real-down",
		Direction:     "get",
		Source:        "C2:m04-resumed-up.bin",
		TargetRel:     dstDown,
		Peer:          "C2",
		RemoteRel:     "m04-resumed-up.bin",
		LocalPath:     dstDown,
		TotalBytes:    wantSize,
		VerifiedBytes: splitAt,
		ExpectedHash:  wantHash,
		Status:        "paused",
		Path:          "direct",
	}); err != nil {
		t.Fatal(err)
	}

	resDown, err := Call(nodes["C1"], addrs["C1"], Object{"action": "transfer_resume", "task_id": "m04-real-down"})
	if err != nil {
		t.Fatalf("transfer_resume download failed: %v", err)
	}
	if resDown["resumed"] != true || int64(resDown["resumed_from"].(float64)) != splitAt {
		t.Fatalf("unexpected download transfer_resume response: %+v", resDown)
	}
	finalDown := waitForTaskStatus(t, nodes["C1"], addrs["C1"], "m04-real-down", 10*time.Second)
	if finalDown["status"] != "completed" || int64(finalDown["verified_bytes"].(float64)) != wantSize {
		t.Fatalf("resumed download did not complete: %+v", finalDown)
	}
	gotHash, gotLen, err = transfer.FileDigest(dstDown)
	if err != nil || gotLen != wantSize || gotHash != wantHash {
		t.Fatalf("resumed download file mismatch: len=%d/%d hash=%s/%s err=%v", gotLen, wantSize, gotHash, wantHash, err)
	}

	// 3. Terminal "completed" task rejects pause, resume, and cancel with INVALID_STATE.
	for _, act := range []string{"transfer_pause", "transfer_resume", "transfer_cancel"} {
		if _, err := Call(nodes["C1"], addrs["C1"], Object{"action": act, "task_id": "m04-real-up"}); err == nil || err.Error() != "INVALID_STATE" {
			t.Fatalf("%s on completed task expected INVALID_STATE, got %v", act, err)
		}
	}

	// 4. transfer_resume must NOT enter "running" when source digest mismatches or grant is revoked.
	if err := transfer.UpsertTask(nodes["C1"].Home, transfer.TaskState{
		ID:           "m04-bad-hash",
		Direction:    "send",
		Source:       srcPath,
		TargetRel:    "C2:m04-bad-hash.bin",
		Peer:         "C2",
		RemoteRel:    "m04-bad-hash.bin",
		LocalPath:    srcPath,
		TotalBytes:   wantSize,
		ExpectedHash: "0000000000000000000000000000000000000000000000000000000000000000",
		Status:       "paused",
		Path:         "direct",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(nodes["C1"], addrs["C1"], Object{"action": "transfer_resume", "task_id": "m04-bad-hash"}); err == nil || err.Error() != "INTEGRITY_MISMATCH" {
		t.Fatalf("expected INTEGRITY_MISMATCH on changed source, got %v", err)
	}
	if tk, ok, _ := transfer.GetTask(nodes["C1"].Home, "m04-bad-hash"); !ok || tk.Status != "paused" {
		t.Fatalf("task mutated to %+v after failed resume", tk)
	}
}

func TestM04GracefulRestartRecoveryAndGrantRejection(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	ctxAll, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()

	startWithCancel := func(parent context.Context, n *Node) (Address, context.CancelFunc, chan error) {
		ctx, c := context.WithCancel(parent)
		ready := make(chan Address, 1)
		done := make(chan error, 1)
		go func() { done <- Serve(ctx, n, 0, func(a Address) { ready <- a }) }()
		return <-ready, c, done
	}

	nS1, _ := Load(filepath.Join(root, "S1"))
	nC1, _ := Load(filepath.Join(root, "C1"))
	nC2, _ := Load(filepath.Join(root, "C2"))

	aS1, _, _ := startWithCancel(ctxAll, nS1)
	aC1, stopC1, doneC1 := startWithCancel(ctxAll, nC1)
	aC2, stopC2, doneC2 := startWithCancel(ctxAll, nC2)

	for _, pair := range []struct {
		n *Node
		a Address
	}{{nC1, aC1}, {nC2, aC2}} {
		if _, err := Call(pair.n, pair.a, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS1.Port)}); err != nil {
			t.Fatal(err)
		}
	}

	nodes := map[string]*Node{"S1": nS1, "C1": nC1, "C2": nC2}
	addrs := map[string]Address{"S1": aS1, "C1": aC1, "C2": aC2}
	writeGrant := grantAction(t, nodes, addrs, "C1", "C2", "file_write")

	payload := bytes.Repeat([]byte("M04-RESTART-RECOVERY-"), 32768) // ~672 KiB
	srcPath := filepath.Join(t.TempDir(), "restart.bin")
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	splitAt := int64(256 << 10)
	preStagePartial(t, filepath.Join(nC2.Home, "staging", "put"), transfer.StagingAcquireOptions{
		TaskID:           "m04-orphan-run",
		Source:           "C1",
		NormalizedTarget: transfer.NormalizeTarget("m04-orphan.bin"),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, payload[:splitAt])

	// Seed an orphaned "running" task + a "cancelled" task before graceful restart.
	if err := transfer.UpsertTask(nC1.Home, transfer.TaskState{
		ID:            "m04-orphan-run",
		Direction:     "send",
		Source:        srcPath,
		TargetRel:     "C2:m04-orphan.bin",
		Peer:          "C2",
		RemoteRel:     "m04-orphan.bin",
		LocalPath:     srcPath,
		TotalBytes:    wantSize,
		VerifiedBytes: splitAt,
		ExpectedHash:  wantHash,
		Status:        "running",
		Path:          "direct",
	}); err != nil {
		t.Fatal(err)
	}
	if err := transfer.UpsertTask(nC1.Home, transfer.TaskState{
		ID:         "m04-stay-cancelled",
		Direction:  "send",
		Source:     srcPath,
		TargetRel:  "C2:m04-never.bin",
		Peer:       "C2",
		RemoteRel:  "m04-never.bin",
		LocalPath:  srcPath,
		TotalBytes: wantSize,
		Status:     "cancelled",
		Error:      "CANCELLED",
		Path:       "direct",
	}); err != nil {
		t.Fatal(err)
	}

	// Restart C1; startup RecoverInterruptedTasks converts "running" -> "paused" and leaves "cancelled" untouched.
	stopC1()
	<-doneC1
	aC1, stopC1, doneC1 = startWithCancel(ctxAll, nC1)
	defer func() {
		stopC1()
		<-doneC1
	}()
	if _, err := Call(nC1, aC1, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS1.Port)}); err != nil {
		t.Fatal(err)
	}

	stOrphan, ok, _ := transfer.GetTask(nC1.Home, "m04-orphan-run")
	if !ok || stOrphan.Status != "paused" {
		t.Fatalf("expected recovered orphan task status=paused, got %+v", stOrphan)
	}
	stCancel, ok, _ := transfer.GetTask(nC1.Home, "m04-stay-cancelled")
	if !ok || stCancel.Status != "cancelled" {
		t.Fatalf("cancelled task altered on restart: %+v", stCancel)
	}
	if _, err := Call(nC1, aC1, Object{"action": "transfer_resume", "task_id": "m04-stay-cancelled"}); err == nil || err.Error() != "INVALID_STATE" {
		t.Fatalf("expected INVALID_STATE resuming cancelled task, got %v", err)
	}

	// Stop C2 -> transfer_resume fails with TARGET_UNAVAILABLE and does NOT enter "running".
	stopC2()
	<-doneC2
	if _, err := Call(nC1, aC1, Object{"action": "transfer_resume", "task_id": "m04-orphan-run"}); err == nil {
		t.Fatal("expected resume failure while C2 offline")
	}
	stAfterOffline, _, _ := transfer.GetTask(nC1.Home, "m04-orphan-run")
	if stAfterOffline.Status != "paused" {
		t.Fatalf("task entered %q despite offline peer", stAfterOffline.Status)
	}

	// Restart C2, revoke grant -> transfer_resume fails with GRANT_REQUIRED and remains "paused".
	aC2, _, _ = startWithCancel(ctxAll, nC2)
	if _, err := Call(nC2, aC2, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS1.Port)}); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(nC2, aC2, Object{"action": "grant_revoke", "id": writeGrant}); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(nC1, aC1, Object{"action": "transfer_resume", "task_id": "m04-orphan-run"}); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected GRANT_REQUIRED on revoked resume, got %v", err)
	}
	stAfterRevoke, _, _ := transfer.GetTask(nC1.Home, "m04-orphan-run")
	if stAfterRevoke.Status != "paused" {
		t.Fatalf("task entered %q despite revoked grant", stAfterRevoke.Status)
	}

	// Re-grant file_write -> transfer_resume succeeds from splitAt and completes!
	grantAction(t, nodes, map[string]Address{"S1": aS1, "C1": aC1, "C2": aC2}, "C1", "C2", "file_write")
	res, err := Call(nC1, aC1, Object{"action": "transfer_resume", "task_id": "m04-orphan-run"})
	if err != nil || int64(res["resumed_from"].(float64)) != splitAt {
		t.Fatalf("transfer_resume after re-grant failed: res=%+v err=%v", res, err)
	}
	done := waitForTaskStatus(t, nC1, aC1, "m04-orphan-run", 10*time.Second)
	if done["status"] != "completed" {
		t.Fatalf("expected completed after resume, got %+v", done)
	}
	gotHash, _, err := transfer.FileDigest(filepath.Join(nC2.Home, "files", "m04-orphan.bin"))
	if err != nil || gotHash != wantHash {
		t.Fatalf("final resumed file corrupted: got=%s want=%s err=%v", gotHash, wantHash, err)
	}
}

func TestM04CancelConsistencyAcrossRestart(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	ctxAll, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()

	startWithCancel := func(parent context.Context, n *Node) (Address, context.CancelFunc, chan error) {
		ctx, c := context.WithCancel(parent)
		ready := make(chan Address, 1)
		done := make(chan error, 1)
		go func() { done <- Serve(ctx, n, 0, func(a Address) { ready <- a }) }()
		return <-ready, c, done
	}

	nS1, _ := Load(filepath.Join(root, "S1"))
	nC1, _ := Load(filepath.Join(root, "C1"))
	nC2, _ := Load(filepath.Join(root, "C2"))
	aS1, _, _ := startWithCancel(ctxAll, nS1)
	aC1, stopC1, doneC1 := startWithCancel(ctxAll, nC1)
	aC2, _, _ := startWithCancel(ctxAll, nC2)

	for _, pair := range []struct {
		n *Node
		a Address
	}{{nC1, aC1}, {nC2, aC2}} {
		if _, err := Call(pair.n, pair.a, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS1.Port)}); err != nil {
			t.Fatal(err)
		}
	}
	grantAction(t, map[string]*Node{"S1": nS1, "C1": nC1, "C2": nC2}, map[string]Address{"S1": aS1, "C1": aC1, "C2": aC2}, "C1", "C2", "file_write")

	payload := bytes.Repeat([]byte("M04-CANCEL-RESTART-"), 16384)
	srcPath := filepath.Join(t.TempDir(), "cancel.bin")
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(srcPath)
	if err != nil {
		t.Fatal(err)
	}

	// Seed a paused task with partial staged data, cancel it via transfer_cancel,
	// and verify no final file exists and restart preserves "cancelled".
	preStagePartial(t, filepath.Join(nC2.Home, "staging", "put"), transfer.StagingAcquireOptions{
		TaskID:           "m04-cancel-restart",
		Source:           "C1",
		NormalizedTarget: transfer.NormalizeTarget("m04-cancelled.bin"),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, payload[:65536])
	if err := transfer.UpsertTask(nC1.Home, transfer.TaskState{
		ID:            "m04-cancel-restart",
		Direction:     "send",
		Source:        srcPath,
		TargetRel:     "C2:m04-cancelled.bin",
		Peer:          "C2",
		RemoteRel:     "m04-cancelled.bin",
		LocalPath:     srcPath,
		TotalBytes:    wantSize,
		VerifiedBytes: 65536,
		ExpectedHash:  wantHash,
		Status:        "paused",
		Path:          "direct",
	}); err != nil {
		t.Fatal(err)
	}

	rep, err := Call(nC1, aC1, Object{"action": "transfer_cancel", "task_id": "m04-cancel-restart"})
	if err != nil {
		t.Fatalf("transfer_cancel failed: %v", err)
	}
	if tk := rep["task"].(map[string]any); tk["status"] != "cancelled" {
		t.Fatalf("expected status=cancelled, got %+v", tk)
	}
	if _, err := os.Stat(filepath.Join(nC2.Home, "files", "m04-cancelled.bin")); !os.IsNotExist(err) {
		t.Fatal("cancelled transfer created final file on C2")
	}

	// Restart C1 -> cancelled state must persist and reject resume/pause.
	stopC1()
	<-doneC1
	aC1, stopC1, doneC1 = startWithCancel(ctxAll, nC1)
	defer func() {
		stopC1()
		<-doneC1
	}()
	tkAfter, ok, err := transfer.GetTask(nC1.Home, "m04-cancel-restart")
	if err != nil || !ok || tkAfter.Status != "cancelled" {
		t.Fatalf("cancelled task did not persist across restart: %+v ok=%v err=%v", tkAfter, ok, err)
	}
	for _, act := range []string{"transfer_resume", "transfer_pause"} {
		if _, err := Call(nC1, aC1, Object{"action": act, "task_id": "m04-cancel-restart"}); err == nil || err.Error() != "INVALID_STATE" {
			t.Fatalf("%s after restart on cancelled task expected INVALID_STATE, got %v", act, err)
		}
	}
}

func TestM04UnknownTerminalStateAndQueryReconciliation(t *testing.T) {
	// Part A: Real sendFileLive post-send confirmation loss records "unknown" with task_id & operation_id.
	rootA := filepath.Join(t.TempDir(), "labA")
	if _, err := Init(rootA); err != nil {
		t.Fatal(err)
	}
	nC1, _ := Load(filepath.Join(rootA, "C1"))
	nC2, _ := Load(filepath.Join(rootA, "C2"))

	// Mock C2 TLS listener that accepts file_put, reads all payload bytes, then drops connection before sending done!
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	mockDone := make(chan struct{})
	go func() {
		defer close(mockDone)
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		conn := tls.Server(raw, nC2.Config)
		if conn.Handshake() != nil {
			return
		}
		req, err := Receive(conn)
		if err != nil || req["action"] != "file_put" {
			return
		}
		_ = Send(conn, Object{"state": "ready", "offset": 0, "device": "C2", "version": 1})
		_, _ = Receive(conn) // file_put_resume
		size := int64(req["size"].(float64))
		var got int64
		for got < size {
			chunk, err := Read(conn, transfer.MaxChunkSize)
			if err != nil {
				return
			}
			got += int64(len(chunk))
		}
		// Close without sending completion confirmation!
		_ = conn.Close()
	}()

	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	readyC1 := make(chan Address, 1)
	go Serve(ctxA, nC1, 0, func(a Address) { readyC1 <- a })
	aC1 := <-readyC1
	mockPort := ln.Addr().(*net.TCPAddr).Port
	if _, err := nC1.AddStaticPeer(fmt.Sprintf("C2@127.0.0.1:%d", mockPort)); err != nil {
		t.Fatal(err)
	}

	srcLost := filepath.Join(t.TempDir(), "lost-ack.bin")
	if err := os.WriteFile(srcLost, bytes.Repeat([]byte("LOST-ACK-"), 2048), 0600); err != nil {
		t.Fatal(err)
	}
	_, lostSize, _ := transfer.FileDigest(srcLost)

	if _, err := Call(nC1, aC1, Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcLost,
		"target_rel": "lost-ack.bin",
		"path":       "direct",
		"task_id":    "tx-lost-ack",
	}); err == nil || err.Error() != "RESULT_UNKNOWN" {
		t.Fatalf("expected RESULT_UNKNOWN on dropped post-send confirmation, got %v", err)
	}
	<-mockDone

	lostTask, ok, err := transfer.GetTask(nC1.Home, "tx-lost-ack")
	if err != nil || !ok || lostTask.Status != "unknown" || lostTask.OperationID == "" || lostTask.VerifiedBytes != lostSize {
		t.Fatalf("unexpected persisted unknown task: %+v ok=%v err=%v", lostTask, ok, err)
	}

	// Part B: End-to-end transfer_query <-> transfer_receipt reconciliation (completed & failed & unreachable).
	rootB := filepath.Join(t.TempDir(), "labB")
	if _, err := Init(rootB); err != nil {
		t.Fatal(err)
	}
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	startNode := func(parent context.Context, role string) (*Node, Address, context.CancelFunc, chan error) {
		n, err := Load(filepath.Join(rootB, role))
		if err != nil {
			t.Fatal(err)
		}
		ctx, c := context.WithCancel(parent)
		ready := make(chan Address, 1)
		done := make(chan error, 1)
		go func() { done <- Serve(ctx, n, 0, func(a Address) { ready <- a }) }()
		return n, <-ready, c, done
	}
	nS, aS, _, _ := startNode(ctxB, "S1")
	n1, a1, _, _ := startNode(ctxB, "C1")
	n2, a2, stop2, done2 := startNode(ctxB, "C2")
	for _, pair := range []struct {
		n *Node
		a Address
	}{{n1, a1}, {n2, a2}} {
		if _, err := Call(pair.n, pair.a, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS.Port)}); err != nil {
			t.Fatal(err)
		}
	}
	grantAction(t, map[string]*Node{"S1": nS, "C1": n1, "C2": n2}, map[string]Address{"S1": aS, "C1": a1, "C2": a2}, "C1", "C2", "file_write")

	srcQ := filepath.Join(t.TempDir(), "query-ok.bin")
	if err := os.WriteFile(srcQ, []byte("reconcile-me-payload"), 0600); err != nil {
		t.Fatal(err)
	}
	qHash, qSize, _ := transfer.FileDigest(srcQ)

	// Upload completes on C2 and records receipt; also attempt duplicate upload so C2 records a failed receipt.
	if _, err := Call(n1, a1, Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcQ,
		"target_rel": "query-ok.bin",
		"path":       "direct",
		"task_id":    "tx-q-ok",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(n1, a1, Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcQ,
		"target_rel": "query-ok.bin",
		"path":       "direct",
		"task_id":    "tx-q-fail",
	}); err == nil || err.Error() != "TARGET_EXISTS" {
		t.Fatalf("expected TARGET_EXISTS on duplicate upload, got %v", err)
	}

	// Seed unknown tasks on C1 referencing C2's receipts (simulating lost post-commit confirmations).
	if err := transfer.UpsertTask(n1.Home, transfer.TaskState{
		ID:           "tx-q-ok-lost",
		Direction:    "send",
		Source:       srcQ,
		TargetRel:    "C2:query-ok.bin",
		Peer:         "C2",
		RemoteRel:    "query-ok.bin",
		LocalPath:    srcQ,
		TotalBytes:   qSize,
		ExpectedHash: qHash,
		Status:       "unknown",
		Error:        "RESULT_UNKNOWN",
		Path:         "direct",
	}); err != nil {
		t.Fatal(err)
	}
	// Tie tx-q-ok-lost to tx-q-ok's receipt via OperationID.
	recCompleted, ok, err := transfer.GetReceipt(n2.Home, "tx-q-ok", "")
	if err != nil || !ok || recCompleted.Status != "completed" {
		t.Fatalf("expected completed receipt on C2, got %+v ok=%v err=%v", recCompleted, ok, err)
	}
	if err := transfer.UpsertTask(n1.Home, transfer.TaskState{
		ID:           "tx-q-ok-lost",
		Direction:    "send",
		Source:       srcQ,
		TargetRel:    "C2:query-ok.bin",
		Peer:         "C2",
		RemoteRel:    "query-ok.bin",
		LocalPath:    srcQ,
		OperationID:  recCompleted.OperationID,
		TotalBytes:   qSize,
		ExpectedHash: qHash,
		Status:       "unknown",
		Error:        "RESULT_UNKNOWN",
		Path:         "direct",
	}); err != nil {
		t.Fatal(err)
	}

	recFailed, ok, err := transfer.GetReceipt(n2.Home, "tx-q-fail", "")
	if err != nil || !ok || recFailed.Status != "failed" {
		t.Fatalf("expected failed receipt on C2, got %+v ok=%v err=%v", recFailed, ok, err)
	}
	if err := transfer.UpsertTask(n1.Home, transfer.TaskState{
		ID:           "tx-q-fail-lost",
		Direction:    "send",
		Source:       srcQ,
		TargetRel:    "C2:query-ok.bin",
		Peer:         "C2",
		RemoteRel:    "query-ok.bin",
		LocalPath:    srcQ,
		OperationID:  recFailed.OperationID,
		TotalBytes:   qSize,
		ExpectedHash: qHash,
		Status:       "unknown",
		Error:        "RESULT_UNKNOWN",
		Path:         "direct",
	}); err != nil {
		t.Fatal(err)
	}

	// Stop C2 -> transfer_query preserves "unknown" and reports receiver_reachable=false; resume returns RESULT_UNKNOWN.
	stop2()
	<-done2
	qOffline, err := Call(n1, a1, Object{"action": "transfer_query", "task_id": "tx-q-ok-lost"})
	if err != nil || qOffline["reconciled"] != false || qOffline["receiver_reachable"] != false {
		t.Fatalf("unexpected offline transfer_query result: %+v err=%v", qOffline, err)
	}
	if _, err := Call(n1, a1, Object{"action": "transfer_resume", "task_id": "tx-q-ok-lost"}); err == nil || err.Error() != "RESULT_UNKNOWN" {
		t.Fatalf("expected RESULT_UNKNOWN resuming unknown task with offline receiver, got %v", err)
	}

	// Restart C2 -> transfer_query reconciles completed & failed outcomes!
	n2, a2, _, _ = startNode(ctxB, "C2")
	if _, err := Call(n2, a2, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(aS.Port)}); err != nil {
		t.Fatal(err)
	}
	qOk, err := Call(n1, a1, Object{"action": "transfer_query", "task_id": "tx-q-ok-lost"})
	if err != nil || qOk["reconciled"] != true || qOk["receiver_status"] != "completed" {
		t.Fatalf("transfer_query failed to reconcile completed task: %+v err=%v", qOk, err)
	}
	reconciledTask, _, _ := transfer.GetTask(n1.Home, "tx-q-ok-lost")
	if reconciledTask.Status != "completed" || reconciledTask.VerifiedBytes != qSize {
		t.Fatalf("reconciled completed task mismatch: %+v", reconciledTask)
	}
	if _, err := Call(n1, a1, Object{"action": "transfer_resume", "task_id": "tx-q-ok-lost"}); err == nil || err.Error() != "INVALID_STATE" {
		t.Fatalf("expected INVALID_STATE resuming reconciled completed task, got %v", err)
	}

	qFail, err := Call(n1, a1, Object{"action": "transfer_query", "task_id": "tx-q-fail-lost"})
	if err != nil || qFail["reconciled"] != true || qFail["receiver_status"] != "failed" {
		t.Fatalf("transfer_query failed to reconcile failed task: %+v err=%v", qFail, err)
	}
	reconciledFail, _, _ := transfer.GetTask(n1.Home, "tx-q-fail-lost")
	if reconciledFail.Status != "failed" || reconciledFail.Error != "TARGET_EXISTS" {
		t.Fatalf("reconciled failed task mismatch: %+v", reconciledFail)
	}
}
