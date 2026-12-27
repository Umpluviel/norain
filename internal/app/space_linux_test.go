package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"norain.local/norain/internal/transfer"
)

// The caller supplies a fresh, private 12 MiB tmpfs. Keep the client outside
// the constrained filesystem so it can persist its own task after ENOSPC.
func TestThreeGoalsDiskFull(t *testing.T) {
	base := os.Getenv("NORAIN_TEST_PRIVATE_TMPFS")
	if base == "" {
		t.Skip("requires a dedicated 12 MiB tmpfs in a private mount namespace")
	}
	var fs unix.Statfs_t
	items, err := os.ReadDir(base)
	if err != nil || len(items) != 0 || unix.Statfs(base, &fs) != nil || fs.Type != unix.TMPFS_MAGIC || fs.Blocks*uint64(fs.Bsize) != 12<<20 {
		t.Fatal("expected empty, size-limited tmpfs")
	}
	root, err := os.MkdirTemp(base, "capacity-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	runThreeGoals(t, root, func(server, client, src string, payload []byte) {
		// Client state and input live outside the small volume (see runThreeGoals).
		if unix.Statfs(server, &fs) != nil || fs.Bavail*uint64(fs.Bsize) < 2<<20 {
			t.Fatal("unexpected free space")
		}
		filler := filepath.Join(root, "reserve")
		if e := os.WriteFile(filler, make([]byte, int(fs.Bavail)*int(fs.Bsize)-(1<<20)), 0600); e != nil {
			t.Fatal(e)
		}
		const id = "space-recovery"
		dest := filepath.Join(server, "files", "空间.bin")
		_, err := Execute("C1", []string{"transfer", "send", "hub", src, "空间.bin", "--home", client, "--op", id})
		if err == nil {
			t.Fatal("reported success on full volume")
		}
		if _, e := os.Stat(dest); !os.IsNotExist(e) {
			t.Fatal("published partial file")
		}
		st, ok, e := transfer.GetTask(client, id)
		if e != nil || !ok || st.Status == "completed" {
			t.Fatal("lost pending transfer", e)
		}
		fail, found, readErr := transfer.GetReceipt(server, id, st.OperationID)
		for end := time.Now().Add(time.Second); !found && time.Now().Before(end); {
			time.Sleep(20 * time.Millisecond)
			fail, found, readErr = transfer.GetReceipt(server, id, st.OperationID)
		}
		if readErr != nil || !found || fail.Status != "failed" || fail.OperationID != st.OperationID || fail.Error != "DISK_FULL" {
			t.Fatalf("missing durable failure receipt for current operation, response=%v, found=%v, readErr=%v", err, found, readErr)
		}
		if e := os.Remove(filler); e != nil {
			t.Fatal(e)
		}
		parts, _ := filepath.Glob(filepath.Join(server, "staging", "put", "*.part"))
		if len(parts) != 1 {
			t.Fatal("missing partial file")
		}
		partial, e := os.ReadFile(parts[0])
		if e != nil || int64(len(partial)) != fail.VerifiedBytes || len(partial) == 0 || len(partial) >= len(payload) || !bytes.HasPrefix(payload, partial) {
			t.Fatal("invalid staged prefix")
		}
		t.Logf("DISK_FULL receipt persisted, no published file, error=%v status=%s preserved prefix=%d", err, st.Status, len(partial))
		// Model loss of the error response even when the local TCP stack
		// happened to deliver it. Retain the real operation ID and receipt.
		if st.Status == "failed" {
			st.Status, st.Error = "running", ""
			if e = transfer.UpsertTask(client, st); e != nil {
				t.Fatal(e)
			}
			st.Status, st.Error = "unknown", "RESULT_UNKNOWN"
			if e = transfer.UpsertTask(client, st); e != nil {
				t.Fatal(e)
			}
		}
		if st.Status != "unknown" {
			t.Fatal("unexpected status", st.Status)
		}
		answer, e := Execute("C1", []string{"transfer", "query", id, "--home", client})
		if e != nil || answer["reconciled"] != true {
			t.Fatal("lost-ack query", answer, e)
		}
		st, ok, e = transfer.GetTask(client, id)
		if !ok || e != nil || st.Status != "failed" || st.Error != "DISK_FULL" {
			t.Fatal("missing failure after query", e)
		}
		t.Log("unknown result resolved from receiver receipt to DISK_FULL")
		_, e = Execute("C1", []string{"transfer", "resume", id, "--home", client})
		if e != nil {
			t.Fatal(e)
		}
		for until := time.Now().Add(6 * time.Second); ; {
			st, ok, e = transfer.GetTask(client, id)
			if e == nil && ok && st.Status == "completed" {
				break
			}
			if time.Now().After(until) {
				t.Fatal("resume did not complete", st.Status, e)
			}
			time.Sleep(30 * time.Millisecond)
		}
		got, e := os.ReadFile(dest)
		receipt, ok, e2 := transfer.GetReceipt(server, id, "")
		if e != nil || e2 != nil || !ok || receipt.Status != "completed" || !bytes.Equal(got, payload) {
			t.Fatal("recovery mismatch")
		}
		t.Logf("same task completed, payload verified, bytes=%d sha256=%s", len(got), receipt.SHA256)
	})
}
