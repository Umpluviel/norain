package nrp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"norain.local/norain/internal/control"
	"norain.local/norain/internal/transfer"
)

func setupM02LabWithC3(t *testing.T) (string, map[string]*Node, map[string]Address, context.CancelFunc) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	nodes := map[string]*Node{}
	addrs := map[string]Address{}
	for _, role := range []string{"S1", "C1", "C2", "C3"} {
		n, err := Load(filepath.Join(root, role))
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		nodes[role] = n
		ready := make(chan Address, 1)
		go Serve(ctx, n, 0, func(a Address) { ready <- a })
		addrs[role] = <-ready
	}
	for _, c := range []string{"C1", "C2", "C3"} {
		if _, err := Call(nodes[c], addrs[c], Object{"action": "connect", "locator": "S1@" + strconv.Itoa(addrs["S1"].Port)}); err != nil {
			cancel()
			t.Fatalf("connect %s failed: %v", c, err)
		}
	}
	return root, nodes, addrs, cancel
}

func TestM02CheckToSubscribeWindowAbortsSession(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	n, err := Load(filepath.Join(root, "C2"))
	if err != nil {
		t.Fatal(err)
	}

	newSvc := func(t *testing.T) (*Service, control.Grant, control.IsoSnapshot) {
		t.Helper()
		st := control.NewStore(n.Network, "owner-tok", "")
		g, err := st.SubmitRequest(n.Network, "C1", "C2", "file_write", 60, "op-req")
		if err != nil {
			t.Fatal(err)
		}
		g, err = st.Approve(g.ID, "C2", "op-app")
		if err != nil {
			t.Fatal(err)
		}
		cg, snap, err := st.CheckGrantWithEpoch(n.Network, "C1", "C2", "file_write", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		svc := &Service{
			ctx:             context.Background(),
			node:            n,
			store:           st,
			activeTransfers: map[string]*activeTransfer{},
		}
		return svc, cg, snap
	}

	t.Run("upload-cancellation-interrupts-only-input", func(t *testing.T) {
		svc, g, snap := newSvc(t)
		server, client := net.Pipe()
		defer server.Close()
		defer client.Close()
		deadline := time.Now().Add(3 * time.Second)
		_ = server.SetDeadline(deadline)
		_ = client.SetDeadline(deadline)
		_, cleanup, err := svc.bindGrantContext(context.Background(), g, snap, "C1", "file_write", server, false)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		if _, err := svc.store.Revoke(g.ID, "C2", "end-upload", "op-rev"); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := server.Read(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) || !time.Now().Before(deadline) {
			t.Fatalf("upload read was not interrupted by revocation: %v", err)
		}
		written := make(chan error, 1)
		go func() {
			err := Send(server, Object{"error": "GRANT_REQUIRED"})
			written <- err
			_ = server.Close()
		}()
		reply, readErr := Receive(client)
		if err := <-written; err != nil || readErr != nil || reply["error"] != "GRANT_REQUIRED" {
			t.Fatalf("terminal reply lost: write=%v read=%v reply=%v", err, readErr, reply)
		}
	})

	t.Run("revoked-before-bind", func(t *testing.T) {
		svc, g, snap := newSvc(t)
		if _, err := svc.store.Revoke(g.ID, "C2", "window-revoke", "op-rev"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := svc.bindGrantContext(context.Background(), g, snap, "C1", "file_write", nil, false); err == nil || err.Error() != "GRANT_REQUIRED" {
			t.Fatalf("expected GRANT_REQUIRED when revoked before bindGrantContext, got %v", err)
		}
	})

	t.Run("peer-isolated-before-bind", func(t *testing.T) {
		svc, g, snap := newSvc(t)
		svc.store.NotifyIsolation("C1", "window-isolate-c1")
		if _, _, err := svc.bindGrantContext(context.Background(), g, snap, "C1", "file_write", nil, false); err == nil || err.Error() != "POLICY_DENIED" {
			t.Fatalf("expected POLICY_DENIED when C1 isolated before bindGrantContext, got %v", err)
		}
	})

	t.Run("global-isolated-before-bind", func(t *testing.T) {
		svc, g, snap := newSvc(t)
		svc.store.NotifyIsolation("", "window-isolate-global")
		if _, _, err := svc.bindGrantContext(context.Background(), g, snap, "C1", "file_write", nil, false); err == nil || err.Error() != "POLICY_DENIED" {
			t.Fatalf("expected POLICY_DENIED when globally isolated before bindGrantContext, got %v", err)
		}
	})

	t.Run("unrelated-peer-isolated-before-bind-succeeds", func(t *testing.T) {
		svc, g, snap := newSvc(t)
		svc.store.NotifyIsolation("C9", "window-isolate-c9")
		gctx, cleanup, err := svc.bindGrantContext(context.Background(), g, snap, "C1", "file_write", nil, false)
		if err != nil {
			t.Fatalf("unrelated C9 isolation broke C1 bindGrantContext: %v", err)
		}
		defer cleanup()
		if gctx.Err() != nil {
			t.Fatalf("unexpected context cancellation: %v", gctx.Err())
		}
	})
}

func TestM02MidTransferAndPreCommitRevocationProducesNoOutput(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	// Trial 1: Deterministic pre-final-chunk revocation aborts and creates no final file.
	writeGrant := grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	chunk := bytes.Repeat([]byte("M02-PRECOMMIT-"), 1024) // 14 KiB
	full := bytes.Repeat(chunk, 4)
	tmpSrc := filepath.Join(t.TempDir(), "precommit.bin")
	if err := os.WriteFile(tmpSrc, full, 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(tmpSrc)
	if err != nil {
		t.Fatal(err)
	}

	conn, err := nodes["C1"].DialHost("C2", addrs["C2"].Host, addrs["C2"].Port)
	if err != nil {
		t.Fatal(err)
	}
	if err := Send(conn, Object{
		"network":      nodes["C1"].Network,
		"version":      1,
		"operation_id": ID(),
		"action":       "file_put",
		"task_id":      "m02-precommit-1",
		"target_rel":   "precommit-1.bin",
		"size":         wantSize,
		"sha256":       wantHash,
	}); err != nil {
		t.Fatal(err)
	}
	if ready, err := Receive(conn); err != nil || ready["state"] != "ready" {
		t.Fatalf("expected ready, got %+v err=%v", ready, err)
	}
	if err := Send(conn, Object{"action": "file_put_resume", "resume": false, "offset": 0}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := Write(conn, chunk, transfer.MaxChunkSize); err != nil {
			t.Fatalf("write chunk %d failed: %v", i, err)
		}
	}
	// Revoke before final chunk is sent (and before digest/commit).
	if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": writeGrant}); err != nil {
		t.Fatal(err)
	}
	_ = Write(conn, chunk, transfer.MaxChunkSize)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	resp, rerr := Receive(conn)
	_ = conn.Close()
	if rerr == nil && resp["state"] == "completed" {
		t.Fatalf("revoked upload unexpectedly completed: %+v", resp)
	}
	if _, statErr := os.Stat(filepath.Join(nodes["C2"].Home, "files", "precommit-1.bin")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("revoked upload created final file")
	}

	// Trial 2: Concurrent revocation racing with final digest / AuthorizeCommit over multiple rounds.
	// Invariant: if grant_revoke completed before commit, no final file exists;
	// and whenever server returns non-completed, no final file exists.
	bigChunk := bytes.Repeat([]byte("M02-RACE-DIGEST-"), 2048) // 32 KiB
	bigFull := bytes.Repeat(bigChunk, 16)                      // 512 KiB
	bigSrc := filepath.Join(t.TempDir(), "race-digest.bin")
	if err := os.WriteFile(bigSrc, bigFull, 0600); err != nil {
		t.Fatal(err)
	}
	bigHash, bigSize, err := transfer.FileDigest(bigSrc)
	if err != nil {
		t.Fatal(err)
	}

	for round := 0; round < 6; round++ {
		gID := grantAction(t, nodes, addrs, "C1", "C2", "file_write")
		targetRel := "race-digest-" + strconv.Itoa(round) + ".bin"
		c, err := nodes["C1"].DialHost("C2", addrs["C2"].Host, addrs["C2"].Port)
		if err != nil {
			t.Fatal(err)
		}
		if err := Send(c, Object{
			"network":      nodes["C1"].Network,
			"version":      1,
			"operation_id": ID(),
			"action":       "file_put",
			"task_id":      "m02-race-" + strconv.Itoa(round),
			"target_rel":   targetRel,
			"size":         bigSize,
			"sha256":       bigHash,
		}); err != nil {
			t.Fatal(err)
		}
		if ready, err := Receive(c); err != nil || ready["state"] != "ready" {
			t.Fatalf("round %d ready failed: %+v err=%v", round, ready, err)
		}
		if err := Send(c, Object{"action": "file_put_resume", "resume": false, "offset": 0}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 15; i++ {
			if err := Write(c, bigChunk, transfer.MaxChunkSize); err != nil {
				t.Fatalf("round %d chunk %d failed: %v", round, i, err)
			}
		}

		// Fire final chunk and grant_revoke simultaneously.
		var wg sync.WaitGroup
		wg.Add(2)
		var respObj Object
		var recvErr error
		go func() {
			defer wg.Done()
			_ = Write(c, bigChunk, transfer.MaxChunkSize)
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			respObj, recvErr = Receive(c)
		}()
		go func() {
			defer wg.Done()
			_, _ = Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": gID})
		}()
		wg.Wait()
		_ = c.Close()

		_, statErr := os.Stat(filepath.Join(nodes["C2"].Home, "files", targetRel))
		fileExists := statErr == nil
		completed := recvErr == nil && respObj["state"] == "completed"
		if !completed && fileExists {
			t.Fatalf("round %d: non-completed upload (%v / %+v) still committed %s", round, recvErr, respObj, targetRel)
		}
		if completed && !fileExists {
			t.Fatalf("round %d: completed upload missing final file %s", round, targetRel)
		}
	}
}

func TestM02PerGrantIsolationAndNodeQuarantineLive(t *testing.T) {
	_, nodes, addrs, cancel := setupM02LabWithC3(t)
	defer cancel()

	// Grant C1->C2 file_write and screen_view, and C3->C2 file_write.
	_ = grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	viewGrant := grantAction(t, nodes, addrs, "C1", "C2", "screen_view")
	_ = grantAction(t, nodes, addrs, "C3", "C2", "file_write")

	chunk := bytes.Repeat([]byte("M02-ISOLATION-CHUNK-"), 800) // 16 KiB
	full := bytes.Repeat(chunk, 4)
	srcC1 := filepath.Join(t.TempDir(), "c1.bin")
	srcC3 := filepath.Join(t.TempDir(), "c3.bin")
	if err := os.WriteFile(srcC1, full, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcC3, full, 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(srcC1)
	if err != nil {
		t.Fatal(err)
	}

	// Open active screen_view tunnel on C2 so revoking viewGrant hits an active tunnel too.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		up, err := ln.Accept()
		if err != nil {
			return
		}
		defer up.Close()
		buf := make([]byte, 64)
		for {
			if _, err := up.Read(buf); err != nil {
				return
			}
		}
	}()
	tconn, err := nodes["C1"].DialHost("C2", addrs["C2"].Host, addrs["C2"].Port)
	if err != nil {
		t.Fatal(err)
	}
	defer tconn.Close()
	if err := Send(tconn, Object{
		"network":      nodes["C1"].Network,
		"version":      1,
		"operation_id": ID(),
		"action":       "tunnel_open",
		"mode":         "screen_view",
		"local_port":   ln.Addr().(*net.TCPAddr).Port,
	}); err != nil {
		t.Fatal(err)
	}
	if okRep, err := Receive(tconn); err != nil || okRep["state"] != "tunnel_open" {
		t.Fatalf("expected tunnel_open, got %+v err=%v", okRep, err)
	}

	// Start paced file_put uploads from C1 and C3 simultaneously.
	startStream := func(from, targetRel, taskID string) (net.Conn, error) {
		c, err := nodes[from].DialHost("C2", addrs["C2"].Host, addrs["C2"].Port)
		if err != nil {
			return nil, err
		}
		if err := Send(c, Object{
			"network":      nodes[from].Network,
			"version":      1,
			"operation_id": ID(),
			"action":       "file_put",
			"task_id":      taskID,
			"target_rel":   targetRel,
			"size":         wantSize,
			"sha256":       wantHash,
		}); err != nil {
			c.Close()
			return nil, err
		}
		ready, err := Receive(c)
		if err != nil || ready["state"] != "ready" {
			c.Close()
			return nil, errors.New("not ready")
		}
		if err := Send(c, Object{"action": "file_put_resume", "resume": false, "offset": 0}); err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}

	c1Conn, err := startStream("C1", "c1-survives-view-revoke.bin", "m02-c1-write")
	if err != nil {
		t.Fatal(err)
	}
	defer c1Conn.Close()
	c3Conn, err := startStream("C3", "c3-survives-view-revoke.bin", "m02-c3-write")
	if err != nil {
		t.Fatal(err)
	}
	defer c3Conn.Close()

	// Send first 2 chunks on both connections.
	for i := 0; i < 2; i++ {
		if err := Write(c1Conn, chunk, transfer.MaxChunkSize); err != nil {
			t.Fatal(err)
		}
		if err := Write(c3Conn, chunk, transfer.MaxChunkSize); err != nil {
			t.Fatal(err)
		}
	}

	// Revoke C1's screen_view grant mid-transfer!
	if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": viewGrant}); err != nil {
		t.Fatal(err)
	}

	// Finish remaining 2 chunks on both file_write uploads: BOTH must succeed!
	for i := 2; i < 4; i++ {
		if err := Write(c1Conn, chunk, transfer.MaxChunkSize); err != nil {
			t.Fatalf("C1 file_write aborted after screen_view revoke at chunk %d: %v", i, err)
		}
		if err := Write(c3Conn, chunk, transfer.MaxChunkSize); err != nil {
			t.Fatalf("C3 file_write aborted after screen_view revoke at chunk %d: %v", i, err)
		}
	}
	done1, err := Receive(c1Conn)
	if err != nil || done1["state"] != "completed" {
		t.Fatalf("C1 file_write did not complete after screen_view revoke: done=%+v err=%v", done1, err)
	}
	done3, err := Receive(c3Conn)
	if err != nil || done3["state"] != "completed" {
		t.Fatalf("C3 file_write did not complete after screen_view revoke: done=%+v err=%v", done3, err)
	}
	for _, rel := range []string{"c1-survives-view-revoke.bin", "c3-survives-view-revoke.bin"} {
		gotHash, gotLen, err := transfer.FileDigest(filepath.Join(nodes["C2"].Home, "files", rel))
		if err != nil || gotLen != wantSize || gotHash != wantHash {
			t.Fatalf("%s mismatch: len=%d/%d hash=%s/%s err=%v", rel, gotLen, wantSize, gotHash, wantHash, err)
		}
	}

	// Now verify node-wide isolation (block_set) immediately aborts active transfers without committing.
	c1IsoConn, err := startStream("C1", "aborted-by-node-iso.bin", "m02-c1-iso")
	if err != nil {
		t.Fatal(err)
	}
	defer c1IsoConn.Close()
	if err := Write(c1IsoConn, chunk, transfer.MaxChunkSize); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "block_set", "isolated": true}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 4; i++ {
		_ = Write(c1IsoConn, chunk, transfer.MaxChunkSize)
	}
	_ = c1IsoConn.SetDeadline(time.Now().Add(2 * time.Second))
	isoResp, isoErr := Receive(c1IsoConn)
	if isoErr == nil && isoResp["state"] == "completed" {
		t.Fatalf("isolated node allowed upload to complete: %+v", isoResp)
	}
	if _, statErr := os.Stat(filepath.Join(nodes["C2"].Home, "files", "aborted-by-node-iso.bin")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("isolated upload committed final file")
	}
}
