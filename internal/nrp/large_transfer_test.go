package nrp

import (
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/transfer"
)

// TestLargeTransfer1GiB exercises the normal NRP control and data paths.
// It needs roughly 2 GiB of free space in the Go test temporary directory.
func TestLargeTransfer1GiB(t *testing.T) {
	if os.Getenv("NORAIN_TEST_LARGE") != "1" {
		t.Skip("set NORAIN_TEST_LARGE=1 for the 1 GiB loopback transfer")
	}
	checkLargeTransfer(t, 1)
}

// Run separately with -timeout=15m and at least 35 GiB free on the temp volume.
func TestLargeTransfer10GiB(t *testing.T) {
	if os.Getenv("NORAIN_TEST_LARGE_10G") != "1" {
		t.Skip("set NORAIN_TEST_LARGE_10G=1 for the 10 GiB loopback transfer")
	}
	checkLargeTransfer(t, 10)
}

func checkLargeTransfer(t *testing.T, gib int64) {
	t.Helper()
	size := gib << 30
	taskID := fmt.Sprintf("g10-%dgib", gib)
	const rel = "中文目录/大文件.bin"
	// Cleanup callbacks run in reverse order. Check removal after the nodes
	// have stopped and testing has removed the source, destination and lab.
	var tmp string
	t.Cleanup(func() {
		if _, err := os.Stat(tmp); !os.IsNotExist(err) {
			t.Errorf("temporary lab was not removed: %v", err)
		} else {
			t.Log("cleanup: temporary lab and payloads removed")
		}
	})
	tmp = t.TempDir()
	src := filepath.Join(tmp, "source.bin")
	f, err := os.OpenFile(src, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	// Reproducible, non-sparse input without keeping a GiB in memory.
	_, err = io.CopyN(f, rand.NewChaCha8([32]byte{1, 2, 3}), size)
	closeErr := transfer.SyncAndClose(f)
	if err != nil || closeErr != nil {
		t.Fatalf("generate input: copy=%v close=%v", err, closeErr)
	}
	want, n, err := transfer.FileDigest(src)
	if err != nil || n != size {
		t.Fatalf("source: bytes=%d err=%v", n, err)
	}
	t.Logf("G10 %s/%s %s source_bytes=%d source_sha256=%s", runtime.GOOS, runtime.GOARCH, runtime.Version(), n, want)

	root := filepath.Join(tmp, "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	nodes := map[string]*Node{}
	addrs := map[string]Address{}
	for _, role := range []string{"S1", "C1", "C2"} {
		nodes[role], addrs[role] = startNode(t, root, role)
		if addrs[role].Host != "127.0.0.1" {
			t.Fatalf("expected loopback for %s", role)
		}
	}
	for _, role := range []string{"C1", "C2"} {
		if _, err := Call(nodes[role], addrs[role], Object{
			"action": "connect", "locator": fmt.Sprintf("S1@%d", addrs["S1"].Port),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Use a real, time-limited grant that covers the entire large test.
	req, err := Call(nodes["C1"], addrs["C1"], Object{
		"action": "request_send", "target": "C2", "grant_action": "file_write", "ttl_seconds": 900,
	})
	grant, _ := req["grant"].(Object)
	id, _ := grant["id"].(string)
	if err != nil || id == "" {
		t.Fatalf("request file_write: missing grant or error: %v", err)
	}
	if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "grant_approve", "id": id}); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	res, err := Call(nodes["C1"], addrs["C1"], Object{
		"action": "transfer_send", "target": "C2", "source": src,
		"target_rel": rel, "path": "direct", "task_id": taskID,
	})
	elapsed := time.Since(started)
	if err != nil || res["task_id"] != taskID || res["path"] != "direct" || res["status"] != "completed" ||
		res["verified_bytes"] != float64(size) || res["sha256"] != want || res["resumed_from"] != float64(0) {
		logLargeTransferFailure(t, nodes["C1"], nodes["C2"], taskID, rel)
		t.Fatalf("transfer reply after %v: %+v err=%v", elapsed, res, err)
	}
	t.Logf("S1 locator, C1 -> C2 direct loopback, task=%s transfer_rpc=%s", taskID, elapsed)
	task, ok, err := transfer.GetTask(nodes["C1"].Home, taskID)
	if err != nil || !ok || task.Status != "completed" || task.Error != "" || task.OperationID == "" ||
		task.TotalBytes != size || task.VerifiedBytes != size || task.ExpectedHash != want {
		t.Fatalf("sender state: status=%q bytes=%d err=%v", task.Status, task.VerifiedBytes, err)
	}
	receipt, ok, err := transfer.GetReceipt(nodes["C2"].Home, taskID, task.OperationID)
	if err != nil || !ok || receipt.Status != "completed" || receipt.TaskID != taskID || receipt.Actor != "C1" ||
		receipt.TargetRel != rel || receipt.VerifiedBytes != size || receipt.SHA256 != want {
		t.Fatalf("receiver receipt: %+v err=%v", receipt, err)
	}
	got, n, err := transfer.FileDigest(filepath.Join(nodes["C2"].Home, "files", rel))
	if err != nil || n != size || got != want {
		t.Fatalf("destination: bytes=%d sha256=%s err=%v", n, got, err)
	}
	parts, err := os.ReadDir(filepath.Join(nodes["C2"].Home, "staging", "put"))
	if err != nil || len(parts) != 0 {
		t.Fatalf("staging entries=%d err=%v", len(parts), err)
	}
	t.Logf("sender=%s receipt=%s destination_bytes=%d destination_sha256=%s staging_empty=true", task.Status, receipt.Status, n, got)
}

// Inspect only after a failed RPC. Do not log local paths or operation IDs.
func logLargeTransferFailure(t *testing.T, sender, receiver *Node, taskID, rel string) {
	t.Helper()
	errorCode := func(msg string) string {
		code, _, _ := strings.Cut(msg, ":")
		if strings.ContainsAny(code, " /\\") {
			return "unclassified"
		}
		return code
	}
	task, found, err := transfer.GetTask(sender.Home, taskID)
	t.Logf("sender_found=%t state=%q bytes=%d error=%q read_error=%T", found, task.Status, task.VerifiedBytes, errorCode(task.Error), err)
	rec, found, err := transfer.GetReceipt(receiver.Home, taskID, task.OperationID)
	t.Logf("receipt_found=%t state=%q bytes=%d error=%q read_error=%T", found, rec.Status, rec.VerifiedBytes, errorCode(rec.Error), err)
	entries, err := os.ReadDir(filepath.Join(receiver.Home, "staging", "put"))
	var staged int64
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".part") {
			info, statErr := entry.Info()
			if statErr != nil {
				t.Logf("staging_stat_error=%T", statErr)
				continue
			}
			staged += info.Size()
		}
	}
	t.Logf("staged_bytes=%d read_error=%T", staged, err)
	// A late receipt can explain a timeout but can never turn this RPC into
	// a passing result. Only check after the failure; do not re-send data.
	if task.Status == "unknown" && !found {
		start := time.Now()
		until := start.Add(time.Minute)
		if deadline, ok := t.Deadline(); ok {
			if latest := deadline.Add(-20 * time.Second); latest.Before(until) {
				until = latest
			}
		}
		for time.Now().Before(until) {
			time.Sleep(time.Second)
			rec, found, err = transfer.GetReceipt(receiver.Home, taskID, task.OperationID)
			if found || err != nil {
				break
			}
		}
		t.Logf("late_receipt_after=%s found=%t state=%q bytes=%d error=%q read_error=%T",
			time.Since(start), found, rec.Status, rec.VerifiedBytes, errorCode(rec.Error), err)
	}
	if info, err := os.Stat(filepath.Join(receiver.Home, "files", rel)); err == nil {
		t.Logf("destination_bytes=%d", info.Size())
	} else {
		t.Logf("destination_missing=%t stat_error=%T", os.IsNotExist(err), err)
	}
}
