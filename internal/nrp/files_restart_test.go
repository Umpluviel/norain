package nrp

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"norain.local/norain/internal/transfer"
)

// Seed the durable "committing" boundary and restart the actual node. The
// upload receipt is issued by a real receiver, not inserted by the test.
func TestSprintFilesRestartCommitBoundary(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	s1, sa := startNode(t, root, "S1")
	c2, a2 := startNode(t, root, "C2")
	connect := func(t *testing.T, node *Node, addr Address) {
		t.Helper()
		if _, err := Call(node, addr, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(sa.Port)}); err != nil {
			t.Fatal(err)
		}
	}
	connect(t, c2, a2)
	const upload = "restart-upload"
	dir := t.TempDir()
	match := filepath.Join(dir, "match")
	conflict := filepath.Join(dir, "conflict")
	data := []byte("original")
	if err := os.WriteFile(match, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conflict, []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, size, err := transfer.FileDigest(match)
	if err != nil {
		t.Fatal(err)
	}
	op := ID()
	if !t.Run("before-shutdown", func(t *testing.T) {
		c1, a1 := startNode(t, root, "C1")
		connect(t, c1, a1)
		grantAction(t, map[string]*Node{"C1": c1, "C2": c2}, map[string]Address{"C1": a1, "C2": a2}, "C1", "C2", "file_write")
		for _, name := range []string{"match", "conflict", "missing"} {
			if err := transfer.UpsertTask(c1.Home, transfer.TaskState{
				ID: name, Direction: "get", Peer: "C2", RemoteRel: upload, LocalPath: filepath.Join(dir, name),
				Status: "committing", ExpectedHash: hash, TotalBytes: size, VerifiedBytes: size, PathMode: "direct",
			}); err != nil {
				t.Fatal(err)
			}
		}
		conn, err := c1.Dial("C2", a2.Port)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := Send(conn, Object{
			"network": c1.Network, "version": 1, "operation_id": op, "action": "file_put",
			"task_id": upload, "target_rel": upload, "size": size, "sha256": hash,
		}); err != nil {
			t.Fatal(err)
		}
		if ready, err := Receive(conn); err != nil || ready["state"] != "ready" {
			t.Fatalf("upload negotiation: %+v, %v", ready, err)
		}
		if err := Send(conn, Object{"action": "file_put_resume", "resume": false, "offset": 0}); err != nil {
			t.Fatal(err)
		}
		if err := transfer.UpsertTask(c1.Home, transfer.TaskState{
			ID: upload, Direction: "send", Peer: "C2", RemoteRel: upload, LocalPath: match, OperationID: op,
			Status: "committing", ExpectedHash: hash, TotalBytes: size, PathMode: "direct",
		}); err != nil {
			t.Fatal(err)
		}
		if err := Write(conn, data, transfer.MaxChunkSize); err != nil {
			t.Fatal(err)
		}
		// Observe C2's confirmation without updating the sender's queue.
		if done, err := Receive(conn); err != nil || done["state"] != "completed" || done["operation_id"] != op {
			t.Fatalf("missing completed upload: %+v, %v", done, err)
		}
	}) {
		return
	}

	c1, a1 := startNode(t, root, "C1")
	check := func(id, status, code string) transfer.TaskState {
		t.Helper()
		task, ok, err := transfer.GetTask(c1.Home, id)
		if err != nil || !ok || task.Status != status || task.Error != code {
			t.Fatalf("expected %s %s %s, got %+v, %v", id, status, code, task, err)
		}
		return task
	}
	check("match", "completed", "")
	check("conflict", "unknown", "RESULT_UNKNOWN")
	check("missing", "failed", "COMMIT_INTERRUPTED")
	before := check(upload, "unknown", "RESULT_UNKNOWN")
	for _, id := range []string{upload, "conflict"} {
		for _, action := range []string{"transfer_resume", "transfer_cancel"} {
			if _, err := Call(c1, a1, Object{"action": action, "task_id": id}); err == nil || err.Error() != "RESULT_UNKNOWN" {
				t.Fatalf("%s %s while unresolved: %v", action, id, err)
			}
		}
	}
	if after := check(upload, "unknown", "RESULT_UNKNOWN"); after != before {
		t.Fatal("offline retry changed the original upload")
	}
	if got, err := os.ReadFile(conflict); err != nil || string(got) != "modified" {
		t.Fatalf("conflicting local file changed: %q, %v", got, err)
	}
	connect(t, c1, a1)
	rep, err := Call(c1, a1, Object{"action": "transfer_query", "task_id": upload})
	if err != nil || rep["reconciled"] != true || rep["receiver_status"] != "completed" {
		t.Fatalf("reconcile: %+v, %v", rep, err)
	}
	if task := check(upload, "completed", ""); task.OperationID != op || task.VerifiedBytes != size {
		t.Fatalf("unexpected final task: %+v", task)
	}
	if got, err := os.ReadFile(filepath.Join(c2.Home, "files", upload)); err != nil || string(got) != string(data) {
		t.Fatalf("unexpected remote file: %q, %v", got, err)
	}
	if rep, err := Call(s1, sa, Object{"action": "status"}); err != nil || rep["relay_bytes"] != float64(0) {
		t.Fatalf("reconciliation did not preserve direct mode: %+v, %v", rep, err)
	}
}
