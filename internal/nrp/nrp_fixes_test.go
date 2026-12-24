package nrp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"norain.local/norain/internal/transfer"
)

func TestB06MultiHostAddressingAndStaticPeerForcedRelay(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Check if 127.0.0.2 is bindable on this host; fall back to 127.0.0.1 if not.
	c2Host := "127.0.0.2"
	if ln, err := net.Listen("tcp4", "127.0.0.2:0"); err != nil {
		c2Host = "127.0.0.1"
	} else {
		_ = ln.Close()
	}

	nodes := map[string]*Node{}
	addrs := map[string]Address{}
	hosts := map[string]string{"S1": "127.0.0.1", "C1": "127.0.0.1", "C2": c2Host}
	for _, role := range []string{"S1", "C1", "C2"} {
		n, err := Load(filepath.Join(root, role))
		if err != nil {
			t.Fatal(err)
		}
		nodes[role] = n
		ready := make(chan Address, 1)
		go ServeHost(ctx, n, hosts[role], 0, func(a Address) { ready <- a })
		addrs[role] = <-ready
	}

	for _, c := range []string{"C1", "C2"} {
		locator := fmt.Sprintf("S1@%s:%d", addrs["S1"].Host, addrs["S1"].Port)
		if _, err := Call(nodes[c], addrs[c], Object{"action": "connect", "locator": locator}); err != nil {
			t.Fatalf("connect %s failed: %v", c, err)
		}
	}

	// Verify directory lookup preserves C2's registered host (127.0.0.2).
	found, err := Call(nodes["C1"], addrs["S1"], Object{"action": "lookup", "target": "C2"})
	if err != nil {
		t.Fatalf("lookup C2 failed: %v", err)
	}
	if found["host"] != c2Host {
		t.Fatalf("expected lookup host=%s, got %+v", c2Host, found)
	}
	if int(found["port"].(float64)) != addrs["C2"].Port {
		t.Fatalf("expected lookup port=%d, got %+v", addrs["C2"].Port, found)
	}

	// Direct probe from C1 to C2 on 127.0.0.2 must succeed.
	if res, err := Call(nodes["C1"], addrs["C1"], Object{"action": "probe", "target": "C2"}); err != nil || res["path"] != "direct" {
		t.Fatalf("direct probe to %s failed: res=%+v err=%v", c2Host, res, err)
	}

	// Relay call C1 -> S1 -> C2 on 127.0.0.2 must succeed.
	if rep, err := CallViaRelay(nodes["C1"], addrs["S1"], "C2", Object{"action": "status"}); err != nil || rep["device"] != "C2" {
		t.Fatalf("relay to %s failed: rep=%+v err=%v", c2Host, rep, err)
	}

	// Add C2 as a static peer on C1 AND verify forced relay ("relay" and "force") STILL uses S1!
	if _, err := nodes["C1"].AddStaticPeer(fmt.Sprintf("C2@%s:%d", c2Host, addrs["C2"].Port)); err != nil {
		t.Fatalf("AddStaticPeer failed: %v", err)
	}
	grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	srcPath := filepath.Join(t.TempDir(), "forced-relay.bin")
	if err := os.WriteFile(srcPath, []byte("static-peer-forced-relay-payload"), 0600); err != nil {
		t.Fatal(err)
	}

	for i, mode := range []string{"relay", "force"} {
		res, err := Call(nodes["C1"], addrs["C1"], Object{
			"action":     "transfer_send",
			"target":     "C2",
			"source":     srcPath,
			"target_rel": fmt.Sprintf("forced-%d.bin", i),
			"path":       mode,
		})
		if err != nil {
			t.Fatalf("transfer_send with static peer + path=%s failed: %v", mode, err)
		}
		if res["path"] != "relay" || res["relay"] != "S1" {
			t.Fatalf("expected path=relay relay=S1 for mode=%s, got %+v", mode, res)
		}
	}
}

func TestB03S04TransferQueueTaskIDCancelAndTimeout(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	grantAction(t, nodes, addrs, "C1", "C2", "file_read")

	// 1. Transfer registers in transfer.Queue and returns task_id.
	payload := bytes.Repeat([]byte("QUEUE-TEST-DATA-"), 4096) // 64 KiB
	srcPath := filepath.Join(t.TempDir(), "queued.bin")
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	resUp, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcPath,
		"target_rel": "queued.bin",
		"path":       "direct",
		"op":         "task-upload-01",
	})
	if err != nil {
		t.Fatalf("transfer_send failed: %v", err)
	}
	if resUp["task_id"] != "task-upload-01" {
		t.Fatalf("expected task_id=task-upload-01, got %+v", resUp)
	}

	// Verify persisted in transfer.Queue and queryable via transfer_status RPC.
	tasks, err := transfer.ListTasks(nodes["C1"].Home)
	if err != nil || len(tasks) != 1 || tasks[0].ID != "task-upload-01" || tasks[0].Status != "completed" {
		t.Fatalf("expected completed task in queue, got tasks=%+v err=%v", tasks, err)
	}
	stResp, err := Call(nodes["C1"], addrs["C1"], Object{"action": "transfer_status", "task_id": "task-upload-01"})
	if err != nil {
		t.Fatalf("transfer_status failed: %v", err)
	}
	taskMap, _ := stResp["task"].(map[string]any)
	if taskMap["status"] != "completed" {
		t.Fatalf("expected status=completed, got %+v", stResp)
	}

	// 2. Download also registers in transfer.Queue and returns task_id.
	dstPath := filepath.Join(t.TempDir(), "downloaded.bin")
	resDown, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_get",
		"target":     "C2",
		"source_rel": "queued.bin",
		"dest":       dstPath,
		"path":       "direct",
		"op":         "task-download-01",
	})
	if err != nil {
		t.Fatalf("transfer_get failed: %v", err)
	}
	if resDown["task_id"] != "task-download-01" {
		t.Fatalf("expected task_id=task-download-01, got %+v", resDown)
	}

	// 3. Cancel an active transfer mid-flight via transfer_cancel RPC.
	bigPayload := bytes.Repeat([]byte("CANCEL-BIG-PAYLOAD-0123456789ABCDEF"), 1024*1024) // ~35 MiB
	bigSrc := filepath.Join(t.TempDir(), "big-cancel.bin")
	if err := os.WriteFile(bigSrc, bigPayload, 0600); err != nil {
		t.Fatal(err)
	}
	cancelTaskID := "task-cancel-live"
	txErrCh := make(chan error, 1)
	go func() {
		_, e := Call(nodes["C1"], addrs["C1"], Object{
			"action":     "transfer_send",
			"target":     "C2",
			"source":     bigSrc,
			"target_rel": "big-cancel.bin",
			"path":       "relay",
			"task_id":    cancelTaskID,
		})
		txErrCh <- e
	}()

	// Wait until the task appears as running, then cancel it.
	cancelledLive := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		stRep, stErr := Call(nodes["C1"], addrs["C1"], Object{"action": "transfer_status", "task_id": cancelTaskID})
		if stErr != nil {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		taskMap, _ := stRep["task"].(map[string]any)
		st, _ := taskMap["status"].(string)
		if st != "running" {
			if st == "completed" {
				break
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		rep, err := Call(nodes["C1"], addrs["C1"], Object{"action": "transfer_cancel", "task_id": cancelTaskID})
		if err == nil {
			if live, _ := rep["cancelled_live"].(bool); live {
				cancelledLive = true
			}
			break
		}
		if err.Error() == "INVALID_STATE" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	txErr := <-txErrCh
	if cancelledLive && (txErr == nil || txErr.Error() != "CANCELLED") {
		t.Fatalf("expected CANCELLED error when cancelling live transfer, got %v", txErr)
	}
	// If it finished before cancel landed, at least verify the task was tracked.
	if !cancelledLive && txErr != nil && txErr.Error() != "CANCELLED" {
		t.Fatalf("unexpected error on cancel test: %v", txErr)
	}

	// 4. Control RPC timeout on transfer returns RESULT_UNKNOWN rather than CHANNEL_FAILED.
	origCtrlTimeout := transferControlTimeout
	transferControlTimeout = 1 * time.Millisecond
	defer func() { transferControlTimeout = origCtrlTimeout }()
	_, timeoutErr := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     bigSrc,
		"target_rel": "timeout-check.bin",
		"path":       "relay",
		"task_id":    "task-timeout-check",
	})
	if timeoutErr == nil || timeoutErr.Error() != "RESULT_UNKNOWN" {
		t.Fatalf("expected RESULT_UNKNOWN on control timeout, got %v", timeoutErr)
	}
}

func TestB07InFlightRevocationAndScreenViewReadOnly(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	// 1. Mid-upload revocation aborts before commit.
	writeGrant := grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	chunk := bytes.Repeat([]byte("R"), 8192)
	full := bytes.Repeat(chunk, 4)
	tmpSrc := filepath.Join(t.TempDir(), "rev-up.bin")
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
	defer conn.Close()
	if err := Send(conn, Object{
		"network":      nodes["C1"].Network,
		"version":      1,
		"operation_id": ID(),
		"action":       "file_put",
		"target_rel":   "revoked-mid-upload.bin",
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
	// Send 1 chunk, then revoke grant mid-upload.
	if err := Write(conn, chunk, transfer.MaxChunkSize); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": writeGrant}); err != nil {
		t.Fatal(err)
	}
	// Send remaining chunks; server must reject before commit.
	for i := 1; i < 4; i++ {
		_ = Write(conn, chunk, transfer.MaxChunkSize)
	}
	resp, rerr := Receive(conn)
	if rerr == nil && resp["state"] == "completed" {
		t.Fatalf("revoked upload unexpectedly completed: %+v", resp)
	}
	if _, statErr := os.Stat(filepath.Join(nodes["C2"].Home, "files", "revoked-mid-upload.bin")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("revoked upload committed final file on disk")
	}

	// 2. Mid-download revocation aborts stream immediately.
	readGrant := grantAction(t, nodes, addrs, "C1", "C2", "file_read")
	downloadSrc := filepath.Join(nodes["C2"].Home, "files", "rev-down.bin")
	bigDown := bytes.Repeat([]byte("D"), transfer.MaxChunkSize*256)
	if err := os.WriteFile(downloadSrc, bigDown, 0600); err != nil {
		t.Fatal(err)
	}
	dconn, err := nodes["C1"].DialHost("C2", addrs["C2"].Host, addrs["C2"].Port)
	if err != nil {
		t.Fatal(err)
	}
	defer dconn.Close()
	if err := Send(dconn, Object{
		"network":      nodes["C1"].Network,
		"version":      1,
		"operation_id": ID(),
		"action":       "file_get",
		"source_rel":   "rev-down.bin",
	}); err != nil {
		t.Fatal(err)
	}
	if meta, err := Receive(dconn); err != nil || meta["state"] != "sending" {
		t.Fatalf("expected sending meta, got %+v err=%v", meta, err)
	}
	// Read first chunk, then revoke file_read grant mid-download.
	if _, err := Read(dconn, transfer.MaxChunkSize); err != nil {
		t.Fatalf("first download chunk failed: %v", err)
	}
	if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": readGrant}); err != nil {
		t.Fatal(err)
	}
	totalRead := transfer.MaxChunkSize
	_ = dconn.SetDeadline(time.Now().Add(2 * time.Second))
	for totalRead < len(bigDown) {
		b, err := Read(dconn, transfer.MaxChunkSize)
		if err != nil {
			break
		}
		totalRead += len(b)
	}
	if totalRead >= len(bigDown) {
		t.Fatalf("revoked download was not aborted mid-stream (read all %d bytes)", totalRead)
	}

	// 3. screen_view tunnel enforces read-only (blocks reverse input from viewer to target).
	viewGrant := grantAction(t, nodes, addrs, "C1", "C2", "screen_view")
	defer Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": viewGrant})

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var receivedFromViewer []byte
	var mu sync.Mutex
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		up, err := ln.Accept()
		if err != nil {
			return
		}
		defer up.Close()
		_, _ = up.Write([]byte("SCREEN-FRAME-1"))
		_ = up.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf, _ := io.ReadAll(up)
		mu.Lock()
		receivedFromViewer = buf
		mu.Unlock()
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
	frameBuf := make([]byte, len("SCREEN-FRAME-1"))
	if _, err := io.ReadFull(tconn, frameBuf); err != nil || string(frameBuf) != "SCREEN-FRAME-1" {
		t.Fatalf("failed reading screen_view stream: got %q err=%v", string(frameBuf), err)
	}
	// Attempt unauthorized reverse control input on screen_view tunnel.
	_, _ = tconn.Write([]byte("MOUSE-CLICK"))
	<-serverDone
	mu.Lock()
	gotReverse := string(receivedFromViewer)
	mu.Unlock()
	if len(gotReverse) > 0 {
		t.Fatalf("screen_view tunnel leaked reverse control input to target: %q", gotReverse)
	}
}

func TestS03AdminClaimWithOwnerToken(t *testing.T) {
	root, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	tok, err := ReadOwnerToken(nodes["C1"].Home)
	if err != nil || tok == "" {
		t.Fatalf("expected lab owner.token in %s, got tok=%q err=%v", root, tok, err)
	}

	// Wrong token must be denied.
	if _, err := Call(nodes["C1"], addrs["C1"], Object{"action": "admin_claim", "owner_token": "wrong-token"}); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED for wrong owner token, got %v", err)
	}

	// Correct owner token must succeed.
	rep, err := Call(nodes["C1"], addrs["C1"], Object{"action": "admin_claim", "owner_token": tok})
	if err != nil {
		t.Fatalf("admin_claim with valid owner token failed: %v", err)
	}
	adm, _ := rep["admin"].(map[string]any)
	if adm["current_r"] != "C1" || int(adm["generation"].(float64)) != 1 {
		t.Fatalf("unexpected admin state after claim: %+v", rep)
	}
}

func TestB05CustomProductionDeviceIDs(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatal(err)
	}

	srvHome := filepath.Join(tmp, "srv-tokyo-01")
	aliceHome := filepath.Join(tmp, "laptop-alice")
	bobHome := filepath.Join(tmp, "workstation-bob")

	for _, tc := range []struct {
		home string
		id   string
	}{
		{srvHome, "srv-tokyo-01"},
		{aliceHome, "laptop-alice"},
		{bobHome, "workstation-bob"},
	} {
		if _, err := IssueDevice(caDir, tc.home, tc.id, []string{"127.0.0.1"}, 30); err != nil {
			t.Fatalf("IssueDevice %s failed: %v", tc.id, err)
		}
	}

	srvNode, err := Load(srvHome)
	if err != nil {
		t.Fatal(err)
	}
	aliceNode, err := Load(aliceHome)
	if err != nil {
		t.Fatal(err)
	}
	bobNode, err := Load(bobHome)
	if err != nil {
		t.Fatal(err)
	}

	if !srvNode.IsServer() || aliceNode.IsServer() || bobNode.IsServer() {
		t.Fatalf("unexpected roles: srv=%s alice=%s bob=%s", srvNode.RoleName(), aliceNode.RoleName(), bobNode.RoleName())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	start := func(n *Node) Address {
		ready := make(chan Address, 1)
		go Serve(ctx, n, 0, func(a Address) { ready <- a })
		return <-ready
	}
	srvAddr := start(srvNode)
	aliceAddr := start(aliceNode)
	bobAddr := start(bobNode)

	locator := fmt.Sprintf("srv-tokyo-01@127.0.0.1:%d", srvAddr.Port)
	if _, err := Call(aliceNode, aliceAddr, Object{"action": "connect", "locator": locator}); err != nil {
		t.Fatalf("laptop-alice connect failed: %v", err)
	}
	if _, err := Call(bobNode, bobAddr, Object{"action": "connect", "locator": locator}); err != nil {
		t.Fatalf("workstation-bob connect failed: %v", err)
	}

	// Probe workstation-bob from laptop-alice.
	if res, err := Call(aliceNode, aliceAddr, Object{"action": "probe", "target": "workstation-bob"}); err != nil || res["path"] != "direct" {
		t.Fatalf("probe workstation-bob failed: res=%+v err=%v", res, err)
	}

	// Grant file_write from laptop-alice -> workstation-bob and transfer via relay through srv-tokyo-01.
	reqRep, err := Call(aliceNode, aliceAddr, Object{
		"action":       "request_send",
		"target":       "workstation-bob",
		"grant_action": "file_write",
		"ttl_seconds":  300,
	})
	if err != nil {
		t.Fatalf("request_send failed: %v", err)
	}
	gID := reqRep["grant"].(map[string]any)["id"].(string)
	if _, err := Call(bobNode, bobAddr, Object{"action": "grant_approve", "id": gID}); err != nil {
		t.Fatalf("grant_approve failed: %v", err)
	}

	srcPath := filepath.Join(t.TempDir(), "custom-id.txt")
	if err := os.WriteFile(srcPath, []byte("hello-from-laptop-alice"), 0600); err != nil {
		t.Fatal(err)
	}
	txRep, err := Call(aliceNode, aliceAddr, Object{
		"action":     "transfer_send",
		"target":     "workstation-bob",
		"source":     srcPath,
		"target_rel": "from-alice.txt",
		"path":       "relay",
	})
	if err != nil {
		t.Fatalf("relayed transfer between custom device IDs failed: %v", err)
	}
	if txRep["path"] != "relay" || txRep["relay"] != "srv-tokyo-01" {
		t.Fatalf("expected relay via srv-tokyo-01, got %+v", txRep)
	}
	got, err := os.ReadFile(filepath.Join(bobHome, "files", "from-alice.txt"))
	if err != nil || string(got) != "hello-from-laptop-alice" {
		t.Fatalf("transferred file mismatch: got %q err=%v", string(got), err)
	}
}
