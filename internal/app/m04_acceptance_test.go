package app

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/transfer"
)

func TestM04TransferCLIStrictnessAndQuery(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")

	c1Home := filepath.Join(root, "C1")
	c2Home := filepath.Join(root, "C2")
	srcPath := filepath.Join(t.TempDir(), "cli-m04.txt")
	if err := os.WriteFile(srcPath, []byte("cli-m04-payload"), 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(srcPath)
	if err != nil {
		t.Fatal(err)
	}

	// Seed a paused task and a completed task in C1's queue while C1 is offline.
	if err := transfer.UpsertTask(c1Home, transfer.TaskState{
		ID:            "tx-cli-paused",
		Direction:     "send",
		Source:        srcPath,
		TargetRel:     "C2:cli-m04.txt",
		Peer:          "C2",
		RemoteRel:     "cli-m04.txt",
		LocalPath:     srcPath,
		TotalBytes:    wantSize,
		VerifiedBytes: 4,
		ExpectedHash:  wantHash,
		Status:        "paused",
		Path:          "direct",
	}); err != nil {
		t.Fatal(err)
	}
	if err := transfer.UpsertTask(c1Home, transfer.TaskState{
		ID:            "tx-cli-done",
		Direction:     "send",
		Source:        srcPath,
		TargetRel:     "C2:done.txt",
		Peer:          "C2",
		RemoteRel:     "done.txt",
		LocalPath:     srcPath,
		TotalBytes:    wantSize,
		VerifiedBytes: wantSize,
		ExpectedHash:  wantHash,
		Status:        "completed",
		Path:          "direct",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Offline CLI pause/resume/cancel/query MUST fail with NOT_RUNNING (exit 4),
	// never report applied=true, and never mutate tasks.json.
	for _, verb := range []string{"pause", "resume", "cancel"} {
		out := run(t, "C1", 4, "transfer", verb, "tx-cli-paused", "--home", c1Home)
		if out["error"] != "NOT_RUNNING" || out["applied"] == true {
			t.Fatalf("offline transfer %s unexpectedly reported %+v", verb, out)
		}
		tk, ok, err := transfer.GetTask(c1Home, "tx-cli-paused")
		if err != nil || !ok || tk.Status != "paused" {
			t.Fatalf("offline transfer %s mutated task state to %+v (err=%v)", verb, tk, err)
		}
	}
	qOffline := run(t, "C1", 4, "transfer", "query", "tx-cli-paused", "--home", c1Home)
	if qOffline["error"] != "NOT_RUNNING" {
		t.Fatalf("offline transfer query expected NOT_RUNNING, got %+v", qOffline)
	}

	// Start S1, C1, C2 and connect clients to S1.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nodes := map[string]*nrp.Node{}
	addrs := map[string]nrp.Address{}
	for _, role := range []string{"S1", "C1", "C2"} {
		n, err := nrp.Load(filepath.Join(root, role))
		if err != nil {
			t.Fatal(err)
		}
		nodes[role] = n
		ready := make(chan nrp.Address, 1)
		go nrp.Serve(ctx, n, 0, func(a nrp.Address) { ready <- a })
		addrs[role] = <-ready
	}
	for _, c := range []string{"C1", "C2"} {
		run(t, c, 0, "connect", "S1@"+strconv.Itoa(addrs["S1"].Port), "--home", filepath.Join(root, c))
	}

	// 2. Rejected pause/resume/cancel on a completed task MUST return INVALID_STATE (exit 3) and never applied=true.
	for _, verb := range []string{"pause", "resume", "cancel"} {
		out := run(t, "C1", 3, "transfer", verb, "tx-cli-done", "--home", c1Home)
		if out["error"] != "INVALID_STATE" || out["applied"] == true {
			t.Fatalf("completed task transfer %s expected INVALID_STATE without applied=true, got %+v", verb, out)
		}
		tk, ok, _ := transfer.GetTask(c1Home, "tx-cli-done")
		if !ok || tk.Status != "completed" {
			t.Fatalf("completed task mutated to %+v", tk)
		}
	}

	// 3. CLI transfer query reconciles an "unknown" task using receiver's persisted receipt.
	reqRes := run(t, "C1", 0, "client", "C2", "request", "file_write", "--ttl", "120", "--home", c1Home)
	grantID := reqRes["grant"].(map[string]any)["id"].(string)
	run(t, "C2", 0, "client", "approve", grantID, "--home", c2Home)

	txOk := run(t, "C1", 0, "transfer", "send", "C2", srcPath, "cli-query-target.txt", "--path", "direct", "--op", "tx-cli-real", "--home", c1Home)
	if txOk["status"] != "completed" {
		t.Fatalf("seed upload failed: %+v", txOk)
	}
	rec, ok, err := transfer.GetReceipt(c2Home, "tx-cli-real", "")
	if err != nil || !ok || rec.Status != "completed" {
		t.Fatalf("missing receiver receipt on C2: rec=%+v ok=%v err=%v", rec, ok, err)
	}
	if err := transfer.UpsertTask(c1Home, transfer.TaskState{
		ID:           "tx-cli-unknown",
		Direction:    "send",
		Source:       srcPath,
		TargetRel:    "C2:cli-query-target.txt",
		Peer:         "C2",
		RemoteRel:    "cli-query-target.txt",
		LocalPath:    srcPath,
		OperationID:  rec.OperationID,
		TotalBytes:   wantSize,
		ExpectedHash: wantHash,
		Status:       "unknown",
		Error:        "RESULT_UNKNOWN",
		Path:         "direct",
	}); err != nil {
		t.Fatal(err)
	}

	qRes := run(t, "C1", 0, "transfer", "query", "tx-cli-unknown", "--home", c1Home)
	if qRes["reconciled"] != true || qRes["receiver_status"] != "completed" {
		t.Fatalf("CLI transfer query failed to reconcile unknown task: %+v", qRes)
	}
	tkAfter, ok, err := transfer.GetTask(c1Home, "tx-cli-unknown")
	if err != nil || !ok || tkAfter.Status != "completed" || tkAfter.VerifiedBytes != wantSize {
		t.Fatalf("reconciled task state mismatch: %+v ok=%v err=%v", tkAfter, ok, err)
	}
}
