package nrp

import (
	"os"
	"path/filepath"
	"testing"

	"norain.local/norain/internal/transfer"
)

func TestM04CommittedUploadWithoutDurableReceipt(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()
	grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	sender, receiver := nodes["C1"], nodes["C2"]
	const taskID, rel, payload = "tx-receipt", "receipt.txt", "committed exactly once"
	src := filepath.Join(t.TempDir(), rel)
	if err := os.WriteFile(src, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}

	// A directory blocks receipt I/O without relying on OS-specific permissions.
	receipts := filepath.Join(receiver.Home, "receipts.json")
	if err := os.Mkdir(receipts, 0700); err != nil {
		t.Fatal(err)
	}
	_, err := Call(sender, addrs["C1"], Object{
		"action": "transfer_send", "source": src, "target": "C2",
		"target_rel": rel, "path": "direct", "task_id": taskID,
	})
	if err == nil || err.Error() != "RESULT_UNKNOWN" {
		t.Fatalf("missing receipt must not report upload success or failure: %v", err)
	}
	dst := filepath.Join(receiver.Home, "files", rel)
	if got, err := os.ReadFile(dst); err != nil || string(got) != payload {
		t.Fatalf("expected committed file, got %q, %v", got, err)
	}
	task, ok, err := transfer.GetTask(sender.Home, taskID)
	if err != nil || !ok || task.Status != "unknown" || task.Error != "PERSIST_FAILED" || task.OperationID == "" {
		t.Fatalf("expected persisted unknown with receipt failure: %+v, %v", task, err)
	}
	control := func(action string) (Object, error) {
		return Call(sender, addrs["C1"], Object{"action": action, "task_id": taskID})
	}
	if _, err := control("transfer_query"); err == nil || err.Error() != "PERSIST_FAILED" {
		t.Fatalf("receipt store read error was hidden: %v", err)
	}
	if err := os.Remove(receipts); err != nil {
		t.Fatal(err)
	}

	// An older attempt for this task is not evidence for the latest one.
	receipt := transfer.TransferReceipt{TaskID: taskID, OperationID: ID(), Actor: "C1", TargetRel: rel, Status: "failed"}
	if err := transfer.RecordReceipt(receiver.Home, receipt); err != nil {
		t.Fatal(err)
	}
	rep, err := control("transfer_query")
	if err != nil || rep["reconciled"] != false || rep["receiver_status"] != "not_found" {
		t.Fatalf("expected unresolved query, got %+v, %v", rep, err)
	}
	for _, action := range []string{"transfer_resume", "transfer_cancel"} {
		if _, err := control(action); err == nil || err.Error() != "RESULT_UNKNOWN" {
			t.Fatalf("%s must preserve the unresolved result: %v", action, err)
		}
	}
	receipt.Status = "completed"
	receipt.OperationID = task.OperationID
	receipt.VerifiedBytes = task.TotalBytes
	receipt.SHA256 = "wrong-digest"
	if err := transfer.RecordReceipt(receiver.Home, receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := control("transfer_query"); err == nil || err.Error() != "INTEGRITY_MISMATCH" {
		t.Fatalf("mismatched receipt accepted: %v", err)
	}
	if after, ok, err := transfer.GetTask(sender.Home, taskID); err != nil || !ok || after != task {
		t.Fatalf("unresolved task was modified: %+v, %v", after, err)
	}
}
