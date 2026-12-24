package transfer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestM04QueueConcurrencyAtomicAndErrorPropagation(t *testing.T) {
	home := t.TempDir()
	const workers = 36

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			id := fmt.Sprintf("m04-task-%02d", idx)
			if err := UpsertTask(home, TaskState{
				ID:         id,
				Direction:  "send",
				Source:     fmt.Sprintf("/src/%02d.bin", idx),
				TargetRel:  fmt.Sprintf("C2:dst/%02d.bin", idx),
				Peer:       "C2",
				RemoteRel:  fmt.Sprintf("dst/%02d.bin", idx),
				LocalPath:  fmt.Sprintf("/src/%02d.bin", idx),
				TotalBytes: 1024,
				Status:     "running",
				Path:       "direct",
			}); err != nil {
				errs <- err
				return
			}
			if _, err := UpdateTaskStatus(home, id, "paused"); err != nil {
				errs <- err
				return
			}
			if _, err := UpdateTaskStatus(home, id, "running"); err != nil {
				errs <- err
				return
			}
			if err := UpsertTask(home, TaskState{
				ID:            id,
				Direction:     "send",
				Source:        fmt.Sprintf("/src/%02d.bin", idx),
				TargetRel:     fmt.Sprintf("C2:dst/%02d.bin", idx),
				Peer:          "C2",
				RemoteRel:     fmt.Sprintf("dst/%02d.bin", idx),
				LocalPath:     fmt.Sprintf("/src/%02d.bin", idx),
				TotalBytes:    1024,
				VerifiedBytes: 1024,
				Status:        "completed",
				Path:          "direct",
			}); err != nil {
				errs <- err
				return
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent queue operation failed: %v", err)
	}

	tasks, err := ListTasks(home)
	if err != nil {
		t.Fatalf("ListTasks failed: %v", err)
	}
	if len(tasks) != workers {
		t.Fatalf("expected %d tasks without lost records, got %d", workers, len(tasks))
	}
	for _, tk := range tasks {
		if tk.Status != "completed" || tk.VerifiedBytes != 1024 {
			t.Fatalf("unexpected task state after concurrent updates: %+v", tk)
		}
	}

	// Verify tasks.json is valid JSON and no temp files remain.
	raw, err := os.ReadFile(filepath.Join(home, "tasks.json"))
	if err != nil {
		t.Fatal(err)
	}
	var decoded []TaskState
	if err := json.Unmarshal(raw, &decoded); err != nil || len(decoded) != workers {
		t.Fatalf("tasks.json invalid or incomplete: len=%d err=%v", len(decoded), err)
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("orphan temp file left behind: %s", e.Name())
		}
	}

	// Write error propagation: block tasks.json with a directory.
	errHome := t.TempDir()
	if err := UpsertTask(errHome, TaskState{ID: "tx-err", Status: "paused"}); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(errHome, "tasks.json"))
	if err := os.MkdirAll(filepath.Join(errHome, "tasks.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := UpsertTask(errHome, TaskState{ID: "tx-err2", Status: "running"}); err == nil {
		t.Fatal("expected UpsertTask error when tasks.json is blocked")
	}
	if _, err := UpdateTaskStatus(errHome, "tx-err", "cancelled"); err == nil {
		t.Fatal("expected UpdateTaskStatus error when tasks.json is blocked")
	}
}

func TestM04TaskStateMachineAndRecoverInterrupted(t *testing.T) {
	home := t.TempDir()

	seed := []TaskState{
		{ID: "t-run", Status: "running", Error: "stale-err"},
		{ID: "t-pause", Status: "paused"},
		{ID: "t-done", Status: "completed", VerifiedBytes: 100, TotalBytes: 100},
		{ID: "t-cancel", Status: "cancelled", Error: "CANCELLED"},
		{ID: "t-fail", Status: "failed", Error: "CHANNEL_FAILED"},
		{ID: "t-unknown", Status: "unknown", Error: "RESULT_UNKNOWN"},
	}
	for _, s := range seed {
		if err := UpsertTask(home, s); err != nil {
			t.Fatalf("seed %s failed: %v", s.ID, err)
		}
	}

	// Terminal state immutability checks.
	for _, target := range []string{"paused", "running", "cancelled"} {
		if _, err := UpdateTaskStatus(home, "t-done", target); err == nil || err.Error() != "INVALID_STATE" {
			t.Fatalf("completed -> %s expected INVALID_STATE, got %v", target, err)
		}
	}
	if err := UpsertTask(home, TaskState{ID: "t-done", Status: "failed"}); err == nil || err.Error() != "INVALID_STATE" {
		t.Fatalf("UpsertTask completed -> failed expected INVALID_STATE, got %v", err)
	}
	for _, target := range []string{"paused", "running", "completed"} {
		if _, err := UpdateTaskStatus(home, "t-cancel", target); err == nil || err.Error() != "INVALID_STATE" {
			t.Fatalf("cancelled -> %s expected INVALID_STATE, got %v", target, err)
		}
	}
	for _, target := range []string{"paused", "cancelled"} {
		if _, err := UpdateTaskStatus(home, "t-fail", target); err == nil || err.Error() != "INVALID_STATE" {
			t.Fatalf("failed -> %s expected INVALID_STATE, got %v", target, err)
		}
	}
	if _, err := UpdateTaskStatus(home, "t-unknown", "paused"); err == nil || err.Error() != "INVALID_STATE" {
		t.Fatalf("unknown -> paused expected INVALID_STATE, got %v", err)
	}
	for _, target := range []string{"cancelled", "running"} {
		if _, err := UpdateTaskStatus(home, "t-unknown", target); err == nil || err.Error() != "RESULT_UNKNOWN" {
			t.Fatalf("unknown -> %s expected RESULT_UNKNOWN, got %v", target, err)
		}
		if err := UpsertTask(home, TaskState{ID: "t-unknown", Status: target}); err == nil || err.Error() != "RESULT_UNKNOWN" {
			t.Fatalf("upsert unknown -> %s expected RESULT_UNKNOWN, got %v", target, err)
		}
	}

	// RecoverInterruptedTasks transitions ONLY "running" -> "paused".
	recovered, err := RecoverInterruptedTasks(home)
	if err != nil {
		t.Fatalf("RecoverInterruptedTasks failed: %v", err)
	}
	if len(recovered) != 1 || recovered[0].ID != "t-run" || recovered[0].Status != "paused" {
		t.Fatalf("expected only t-run recovered to paused, got %+v", recovered)
	}
	wantStatuses := map[string]string{
		"t-run":     "paused",
		"t-pause":   "paused",
		"t-done":    "completed",
		"t-cancel":  "cancelled",
		"t-fail":    "failed",
		"t-unknown": "unknown",
	}
	for id, want := range wantStatuses {
		got, ok, err := GetTask(home, id)
		if err != nil || !ok || got.Status != want {
			t.Fatalf("task %s: got=%+v ok=%v err=%v wantStatus=%s", id, got, ok, err, want)
		}
	}
}

func TestM04ReceiptPersistenceAndLookup(t *testing.T) {
	home := t.TempDir()

	if err := RecordReceipt(home, TransferReceipt{
		TaskID:        "tx-rec-1",
		OperationID:   "op-rec-1",
		Actor:         "C1",
		TargetRel:     "report.bin",
		Status:        "completed",
		VerifiedBytes: 4096,
		SHA256:        strings.Repeat("a", 64),
	}); err != nil {
		t.Fatalf("RecordReceipt completed failed: %v", err)
	}
	// Completed receipt must not be overwritten by a subsequent failed receipt on same keys.
	if err := RecordReceipt(home, TransferReceipt{
		TaskID:      "tx-rec-1",
		OperationID: "op-rec-1",
		Actor:       "C1",
		TargetRel:   "report.bin",
		Status:      "failed",
		Error:       "LATE_ERR",
	}); err != nil {
		t.Fatalf("RecordReceipt failed: %v", err)
	}

	byOp, ok, err := GetReceipt(home, "", "op-rec-1")
	if err != nil || !ok || byOp.Status != "completed" || byOp.VerifiedBytes != 4096 {
		t.Fatalf("GetReceipt by operation_id failed: rec=%+v ok=%v err=%v", byOp, ok, err)
	}
	byTask, ok, err := GetReceipt(home, "tx-rec-1", "")
	if err != nil || !ok || byTask.Status != "completed" || byTask.OperationID != "op-rec-1" {
		t.Fatalf("GetReceipt by task_id failed: rec=%+v ok=%v err=%v", byTask, ok, err)
	}
	if stale, ok, err := GetReceipt(home, "tx-rec-1", "op-rec-2"); err != nil || ok {
		t.Fatalf("receipt from a different attempt returned: %+v ok=%v err=%v", stale, ok, err)
	}
}
