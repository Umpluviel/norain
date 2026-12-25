package nrp

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"norain.local/norain/internal/transfer"
)

func TestSprintFilesInterruptedDownloadPinnedDirect(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	nodes := map[string]*Node{}
	addrs := map[string]Address{}
	// startNode waits for Serve to return in its own cleanup. Register the
	// runtime checks first so they run after all three services have exited.
	t.Cleanup(func() {
		for id, node := range nodes {
			if _, err := os.Lstat(filepath.Join(node.Home, "runtime.json")); !os.IsNotExist(err) {
				t.Errorf("%s retained runtime endpoint: %v", id, err)
			}
			lock, err := lockNode(filepath.Join(node.Home, "runtime.lock"))
			if err != nil {
				t.Errorf("%s did not release runtime lock: %v", id, err)
			} else {
				lock.Close()
			}
		}
	})
	for _, id := range []string{"S1", "C1", "C2"} {
		nodes[id], addrs[id] = startNode(t, root, id)
		if id != "S1" {
			if _, err := Call(nodes[id], addrs[id], Object{"action": "connect", "locator": "S1@" + strconv.Itoa(addrs["S1"].Port)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	c1, c2 := nodes["C1"], nodes["C2"]
	grantAction(t, nodes, addrs, "C1", "C2", "file_read")
	const taskID = "sprint-direct-download"
	src := filepath.Join(c2.Home, "files", taskID)
	if err := os.MkdirAll(filepath.Dir(src), 0700); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("0123456789abcdef"), 16384)
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "download")
	// Interrupt the real C2 -> C1 TLS stream between the first and second
	// full 64 KiB chunks. Neither endpoint sees a simulated NRP response.
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := c1.AddStaticPeer("C2@" + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			down, err := ln.AcceptTCP()
			if err != nil {
				return err
			}
			defer down.Close()
			up, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(addrs["C2"].Port), 5*time.Second)
			if err != nil {
				return err
			}
			defer up.Close()
			deadline := time.Now().Add(15 * time.Second)
			down.SetDeadline(deadline)
			up.SetDeadline(deadline)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				_, _ = io.Copy(up, down)
			}()
			_, err = io.CopyN(down, up, 96<<10)
			down.CloseWrite()
			<-finished
			return err
		}()
	}()
	_, err = Call(c1, addrs["C1"], Object{
		"action": "transfer_get", "target": "C2", "source_rel": taskID,
		"dest": dst, "task_id": taskID, "path": "direct",
	})
	ln.Close()
	if cutErr := <-done; cutErr != nil || err == nil || err.Error() != "CHANNEL_FAILED" {
		t.Fatalf("interrupt: %v, download: %v", cutErr, err)
	}
	before, ok, err := transfer.GetTask(c1.Home, taskID)
	if err != nil || !ok || before.Status != "failed" || before.PathMode != "direct" ||
		before.VerifiedBytes <= 0 || before.VerifiedBytes >= int64(len(payload)) {
		t.Fatalf("missing interrupted task: %+v, %v", before, err)
	}
	resume := func() (Object, error) {
		return Call(c1, addrs["C1"], Object{"action": "transfer_resume", "task_id": taskID})
	}
	// S1 can reach C2, but the pinned direct endpoint is still offline.
	if rep, err := resume(); err == nil || err.Error() != "TARGET_UNAVAILABLE" {
		t.Fatalf("direct retry unexpectedly switched path: %+v, %v", rep, err)
	}
	if task, ok, err := transfer.GetTask(c1.Home, taskID); err != nil || !ok || task != before {
		t.Fatalf("offline retry changed checkpoint: %+v, %v", task, err)
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Fatalf("incomplete destination: %v", err)
	}
	if _, err := c1.RemoveStaticPeer("C2"); err != nil {
		t.Fatal(err)
	}
	if rep, err := resume(); err != nil || rep["resumed_from"] != float64(before.VerifiedBytes) {
		t.Fatalf("resume from %d: %+v, %v", before.VerifiedBytes, rep, err)
	}
	task := waitForTaskStatus(t, c1, addrs["C1"], taskID, 10*time.Second)
	if task["status"] != "completed" || task["path"] != "direct" || task["verified_bytes"] != float64(len(payload)) {
		t.Fatalf("completion: %+v", task)
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded %d bytes, %v", len(got), err)
	}
	if rep, err := Call(nodes["S1"], addrs["S1"], Object{"action": "status"}); err != nil || rep["relay_bytes"] != float64(0) {
		t.Fatalf("direct mode must not relay: %+v, %v", rep, err)
	}
	t.Logf("resumed %d of %d bytes", before.VerifiedBytes, len(payload))
}

func TestSprintFilesGrantLifecycle(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()
	local := func(device string, request Object) (Object, error) {
		return Call(nodes[device], addrs[device], request)
	}
	src := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(src, nil, 0600); err != nil {
		t.Fatal(err)
	}
	req, err := local("C1", Object{
		"action": "request_send", "target": "C2", "grant_action": "file_write", "ttl_seconds": 300,
	})
	g, _ := req["grant"].(map[string]any)
	id, _ := g["id"].(string)
	if err != nil || id == "" {
		t.Fatalf("request: %+v, %v", req, err)
	}
	if _, err := local("C2", Object{"action": "grant_deny", "id": id, "reason": "test"}); err != nil {
		t.Fatal(err)
	}
	send := func(name, path string) (Object, error) {
		return local("C1", Object{
			"action": "transfer_send", "target": "C2", "source": src,
			"target_rel": name, "path": path, "task_id": "send-" + name,
		})
	}
	get := func(dst, path string) (Object, error) {
		return local("C1", Object{
			"action": "transfer_get", "target": "C2", "source_rel": "empty",
			"dest": dst, "path": path, "task_id": "get-" + filepath.Base(dst),
		})
	}
	expectDenied := func(dst string, err error) {
		t.Helper()
		if err == nil || err.Error() != "GRANT_REQUIRED" {
			t.Fatalf("expected grant rejection for %s, got %v", dst, err)
		}
		if _, err := os.Lstat(dst); !os.IsNotExist(err) {
			t.Fatalf("unexpected output at %s: %v", dst, err)
		}
	}
	remote := filepath.Join(nodes["C2"].Home, "files")
	_, err = send("denied", "relay")
	expectDenied(filepath.Join(remote, "denied"), err)

	write := grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	up, err := send("empty", "direct")
	if err != nil || up["status"] != "completed" || up["path"] != "direct" || up["verified_bytes"] != float64(0) {
		t.Fatalf("empty upload: %+v, %v", up, err)
	}
	// A write grant does not authorize a download, even of an empty file.
	dst := filepath.Join(t.TempDir(), "read-denied")
	_, err = get(dst, "relay")
	expectDenied(dst, err)
	if _, err := local("C1", Object{"action": "transfer_resume", "task_id": "get-read-denied"}); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected denied retry, got %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(nodes["C1"].Home, "staging", "get")); !os.IsNotExist(err) && (err != nil || len(entries) != 0) {
		t.Errorf("denied download left empty stages: %v, %v", entries, err)
	}
	read := grantAction(t, nodes, addrs, "C1", "C2", "file_read")
	if _, err := local("C2", Object{"action": "grant_revoke", "id": write}); err != nil {
		t.Fatal(err)
	}
	_, err = send("revoked", "direct")
	expectDenied(filepath.Join(remote, "revoked"), err)
	dst = filepath.Join(t.TempDir(), "allowed")
	down, err := get(dst, "relay")
	if err != nil || down["status"] != "completed" || down["relay"] != "S1" || down["path"] != "relay" {
		t.Fatalf("relay download: %+v, %v", down, err)
	}
	hash, size, err := transfer.FileDigest(dst)
	if err != nil || size != 0 || up["sha256"] != hash || down["sha256"] != hash {
		t.Fatalf("empty file mismatch: %s, %d, %v", hash, size, err)
	}
	if _, err := local("C2", Object{"action": "grant_revoke", "id": read}); err != nil {
		t.Fatal(err)
	}
	dst = filepath.Join(t.TempDir(), "read-revoked")
	_, err = get(dst, "direct")
	expectDenied(dst, err)
}

func TestSprintFilesChangedDownload(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()
	c1 := nodes["C1"]
	grant := grantAction(t, nodes, addrs, "C1", "C2", "file_read")
	remote := filepath.Join(nodes["C2"].Home, "files")
	if err := os.MkdirAll(remote, 0700); err != nil {
		t.Fatal(err)
	}
	const prefix = "shared prefix"
	old := filepath.Join(t.TempDir(), "old")
	if err := os.WriteFile(old, []byte(prefix+"old"), 0600); err != nil {
		t.Fatal(err)
	}
	hash, size, err := transfer.FileDigest(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, suffix string }{
		{"same-length", "new"}, {"longer", "extended"}, {"shorter", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), tc.name)
			src := filepath.Join(remote, tc.name)
			want := prefix + tc.suffix
			if err := os.WriteFile(src, []byte(want), 0600); err != nil {
				t.Fatal(err)
			}
			preStagePartial(t, filepath.Join(c1.Home, "staging", "get"), transfer.StagingAcquireOptions{
				TaskID: tc.name, Source: "C2:" + tc.name, NormalizedTarget: transfer.NormalizeTarget(dst),
				ExpectedDigest: hash, TotalSize: size,
			}, []byte(prefix))
			rep, err := Call(c1, addrs["C1"], Object{
				"action": "transfer_get", "target": "C2", "source_rel": tc.name,
				"dest": dst, "path": "direct", "task_id": tc.name,
			})
			if err != nil || rep["resumed_from"] != float64(0) {
				t.Fatalf("expected fresh download of changed file, got %+v, %v", rep, err)
			}
			if data, err := os.ReadFile(dst); err != nil || string(data) != want {
				t.Fatalf("fresh content = %q, %v", data, err)
			}
		})
	}

	t.Run("revoked", func(t *testing.T) {
		const taskID = "sprint-revoked"
		dst := filepath.Join(t.TempDir(), taskID)
		src := filepath.Join(remote, taskID)
		if err := os.WriteFile(src, []byte(prefix+"old"), 0600); err != nil {
			t.Fatal(err)
		}
		preStagePartial(t, filepath.Join(c1.Home, "staging", "get"), transfer.StagingAcquireOptions{
			TaskID: taskID, Source: "C2:" + taskID, NormalizedTarget: transfer.NormalizeTarget(dst),
			ExpectedDigest: hash, TotalSize: size,
		}, []byte(prefix))
		if err := transfer.UpsertTask(c1.Home, transfer.TaskState{
			ID: taskID, Peer: "C2", Direction: "get", RemoteRel: taskID, LocalPath: dst,
			PathMode: "relay", Status: "paused", TotalBytes: size, ExpectedHash: hash, VerifiedBytes: int64(len(prefix)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": grant}); err != nil {
			t.Fatal(err)
		}
		resume := func() (Object, error) {
			return Call(c1, addrs["C1"], Object{"action": "transfer_resume", "task_id": taskID})
		}
		if _, err := resume(); err == nil || err.Error() != "GRANT_REQUIRED" {
			t.Fatalf("expected revoked resume rejection: %v", err)
		}
		if _, err := os.Lstat(dst); !os.IsNotExist(err) {
			t.Fatalf("unexpected destination: %v", err)
		}
		grantAction(t, nodes, addrs, "C1", "C2", "file_read")
		if err := os.WriteFile(src, []byte(prefix+"new"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := resume(); err == nil || err.Error() != "INTEGRITY_MISMATCH" {
			t.Fatalf("resume should stay pinned to original digest: %v", err)
		}
		if err := os.WriteFile(src, []byte(prefix+"old"), 0600); err != nil {
			t.Fatal(err)
		}
		if rep, err := resume(); err != nil || rep["resumed_from"] != float64(len(prefix)) {
			t.Fatalf("original checkpoint lost: %+v, %v", rep, err)
		}
		task := waitForTaskStatus(t, c1, addrs["C1"], taskID, 5*time.Second)
		if task["status"] != "completed" || task["path"] != "relay" {
			t.Fatalf("resumed task: %+v", task)
		}
		if data, err := os.ReadFile(dst); err != nil || string(data) != prefix+"old" {
			t.Fatalf("resumed content = %q, %v", data, err)
		}
	})
}

func TestSprintFilesDirectDropRelayResume(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()
	c1, c2 := nodes["C1"], nodes["C2"]
	peers, err := Call(nodes["S1"], addrs["S1"], Object{"action": "peers"})
	clients, _ := peers["clients"].([]any)
	if err != nil || len(clients) != 2 {
		t.Fatalf("device directory: %+v, %v", peers, err)
	}
	for i, id := range []string{"C1", "C2"} {
		entry, _ := clients[i].(map[string]any)
		if entry["device"] != id || entry["port"] != float64(addrs[id].Port) {
			t.Fatalf("unexpected endpoint for %s: %+v", id, entry)
		}
	}
	relayBytes := func() float64 {
		t.Helper()
		rep, err := Call(nodes["S1"], addrs["S1"], Object{"action": "status"})
		n, ok := rep["relay_bytes"].(float64)
		if err != nil || !ok {
			t.Fatalf("relay accounting: %+v, %v", rep, err)
		}
		return n
	}
	grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	const taskID, rel, split = "tx-sprint-drop", "断点 恢复.bin", 16384
	payload := bytes.Repeat([]byte("reconnect-test!"), 8192)
	src := filepath.Join(t.TempDir(), rel)
	if err := os.WriteFile(src, payload, 0600); err != nil {
		t.Fatal(err)
	}
	hash, size, err := transfer.FileDigest(src)
	if err != nil {
		t.Fatal(err)
	}
	// Close a real direct stream after its first chunk. Let the receiver
	// checkpoint the prefix and write its own receipt before retrying.
	conn, err := c1.Dial("C2", addrs["C2"].Port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	op := ID()
	if err := Send(conn, Object{
		"action": "file_put", "network": c1.Network, "version": 1,
		"operation_id": op, "task_id": taskID, "target_rel": rel, "size": size, "sha256": hash,
	}); err != nil {
		t.Fatal(err)
	}
	if rep, err := Receive(conn); err != nil || rep["state"] != "ready" || rep["offset"] != float64(0) {
		t.Fatalf("start upload: %+v, %v", rep, err)
	}
	if err := Send(conn, Object{"action": "file_put_resume", "resume": false, "offset": 0}); err != nil {
		t.Fatal(err)
	}
	if err := Write(conn, payload[:split], transfer.MaxChunkSize); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rec, ok, err := transfer.GetReceipt(c2.Home, taskID, op)
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("missing interruption receipt: %+v, %v", rec, err)
		}
		if ok {
			if rec.Status != "failed" || rec.Error != "CHANNEL_FAILED" || rec.VerifiedBytes != split {
				t.Fatalf("interrupted upload: %+v", rec)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	dst := filepath.Join(c2.Home, "files", rel)
	if _, err := os.Lstat(dst); !os.IsNotExist(err) || relayBytes() != 0 {
		t.Fatalf("direct prefix published or relayed: %v", err)
	}
	rep, err := Call(c1, addrs["C1"], Object{
		"action": "transfer_send", "target": "C2", "source": src,
		"task_id": taskID, "target_rel": rel, "path": "relay",
	})
	if err != nil || rep["resumed_from"] != float64(split) || rep["status"] != "completed" ||
		rep["path"] != "relay" || rep["relay"] != "S1" || rep["tls"] != "TLS1.3" {
		t.Fatalf("relay resume: %+v, %v", rep, err)
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resumed payload mismatch: %d bytes, %v", len(got), err)
	}
	task, ok, err := transfer.GetTask(c1.Home, taskID)
	if err != nil || !ok || task.OperationID == op || task.OperationID == "" || task.Status != "completed" ||
		task.PathMode != "relay" || task.Path != "relay" || task.VerifiedBytes != size {
		t.Fatalf("persisted upload: %+v, %v", task, err)
	}
	rec, ok, err := transfer.GetReceipt(c2.Home, taskID, task.OperationID)
	if err != nil || !ok || rec.Status != "completed" || rec.VerifiedBytes != size || rec.SHA256 != hash ||
		rec.Actor != "C1" || rec.TargetRel != rel || rec.OperationID != task.OperationID {
		t.Fatalf("completion receipt: %+v, %v", rec, err)
	}
	if prior, ok, err := transfer.GetReceipt(c2.Home, taskID, op); err != nil || !ok || prior.Status != "failed" {
		t.Fatalf("first attempt lost: %+v, %v", prior, err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for relayBytes() < float64(size-split) {
		if time.Now().After(deadline) {
			t.Fatal("S1 did not account for the resumed stream")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
