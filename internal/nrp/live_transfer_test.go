package nrp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"norain.local/norain/internal/transfer"
)

func preStagePartial(t *testing.T, stagingDir string, opt transfer.StagingAcquireOptions, data []byte) {
	t.Helper()
	store := transfer.NewStagingStore(stagingDir)
	h, err := store.Acquire(opt)
	if err != nil {
		t.Fatalf("StagingStore.Acquire failed: %v", err)
	}
	f, err := h.OpenPartForWrite(0)
	if err != nil {
		h.Release()
		t.Fatalf("OpenPartForWrite failed: %v", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		h.Release()
		t.Fatalf("write staged partial failed: %v", err)
	}
	if err := transfer.SyncAndClose(f); err != nil {
		h.Release()
		t.Fatalf("SyncAndClose staged partial failed: %v", err)
	}
	h.Release()
}

func findStagedPartByTarget(t *testing.T, stagingDir, normTarget string) (os.FileInfo, bool) {
	t.Helper()
	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		return nil, false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".meta.json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(stagingDir, e.Name()))
		if err != nil {
			continue
		}
		var meta transfer.StagingMeta
		if json.Unmarshal(b, &meta) != nil {
			continue
		}
		if transfer.NormalizeTarget(meta.NormalizedTarget) == transfer.NormalizeTarget(normTarget) {
			info, err := os.Stat(filepath.Join(stagingDir, meta.StageID+".part"))
			if err == nil {
				return info, true
			}
		}
	}
	return nil, false
}

func setupLiveTransferLab(t *testing.T) (string, map[string]*Node, map[string]Address, context.CancelFunc) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	nodes := map[string]*Node{}
	addrs := map[string]Address{}
	for _, role := range []string{"S1", "C1", "C2"} {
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
	for _, c := range []string{"C1", "C2"} {
		if _, err := Call(nodes[c], addrs[c], Object{"action": "connect", "locator": "S1@" + strconv.Itoa(addrs["S1"].Port)}); err != nil {
			cancel()
			t.Fatalf("connect %s failed: %v", c, err)
		}
	}
	return root, nodes, addrs, cancel
}

func grantAction(t *testing.T, nodes map[string]*Node, addrs map[string]Address, from, to, action string) string {
	t.Helper()
	req, err := Call(nodes[from], addrs[from], Object{
		"action":       "request_send",
		"target":       to,
		"grant_action": action,
		"ttl_seconds":  300,
	})
	if err != nil {
		t.Fatalf("request_send %s->%s %s failed: %v", from, to, action, err)
	}
	grantObj, _ := req["grant"].(map[string]any)
	grantID, _ := grantObj["id"].(string)
	if grantID == "" {
		t.Fatalf("missing grant.id in %+v", req)
	}
	if _, err := Call(nodes[to], addrs[to], Object{
		"action": "grant_approve",
		"id":     grantID,
	}); err != nil {
		t.Fatalf("grant_approve %s failed: %v", grantID, err)
	}
	return grantID
}

func TestT03T04T05T06T07LiveNetworkResumeAndNoOverwrite(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	// Grant C1 -> C2 file_write and file_read
	writeGrant := grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	readGrant := grantAction(t, nodes, addrs, "C1", "C2", "file_read")

	// Prepare 256 KiB payload
	payload := bytes.Repeat([]byte("NORAIN-LIVE-RESUME-DATA-0123456789!"), 7500)
	srcPath := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(srcPath)
	if err != nil {
		t.Fatal(err)
	}

	// T03 (Upload): Pre-stage 70% of payload in C2's staging/put and verify real NRP send resumes from 70%!
	splitAt := int64(len(payload) * 70 / 100)
	c2Files := filepath.Join(nodes["C2"].Home, "files")
	if err := os.MkdirAll(c2Files, 0700); err != nil {
		t.Fatal(err)
	}
	c2PutStaging := filepath.Join(nodes["C2"].Home, "staging", "put")
	preStagePartial(t, c2PutStaging, transfer.StagingAcquireOptions{
		TaskID:           "tx-live-up-resume",
		Source:           "C1",
		NormalizedTarget: transfer.NormalizeTarget("resumed-up.bin"),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, payload[:splitAt])
	resUp, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcPath,
		"target_rel": "resumed-up.bin",
		"path":       "direct",
		"task_id":    "tx-live-up-resume",
	})
	if err != nil {
		t.Fatalf("live resumed upload failed: %v", err)
	}
	if int64(resUp["resumed_from"].(float64)) != splitAt {
		t.Fatalf("expected upload resumed_from=%d, got %+v", splitAt, resUp)
	}
	gotHash, gotLen, err := transfer.FileDigest(filepath.Join(c2Files, "resumed-up.bin"))
	if err != nil || gotLen != wantSize || gotHash != wantHash {
		t.Fatalf("uploaded file mismatch: len=%d/%d hash=%s/%s err=%v", gotLen, wantSize, gotHash, wantHash, err)
	}

	// T03 (Download): Pre-stage 70% in C1's staging/get and verify real NRP get resumes from 70%!
	dstPath := filepath.Join(t.TempDir(), "resumed-down.bin")
	absDst, err := filepath.Abs(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	if realDst, rerr := filepath.EvalSymlinks(filepath.Dir(absDst)); rerr == nil {
		absDst = filepath.Join(realDst, filepath.Base(absDst))
	}
	c1GetStaging := filepath.Join(nodes["C1"].Home, "staging", "get")
	preStagePartial(t, c1GetStaging, transfer.StagingAcquireOptions{
		TaskID:           "tx-live-down-resume",
		Source:           "C2:resumed-up.bin",
		NormalizedTarget: transfer.NormalizeTarget(absDst),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, payload[:splitAt])
	resDown, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_get",
		"target":     "C2",
		"source_rel": "resumed-up.bin",
		"dest":       dstPath,
		"path":       "direct",
		"task_id":    "tx-live-down-resume",
	})
	if err != nil {
		t.Fatalf("live resumed download failed: %v", err)
	}
	if int64(resDown["resumed_from"].(float64)) != splitAt {
		t.Fatalf("expected download resumed_from=%d, got %+v", splitAt, resDown)
	}
	gotHash, gotLen, err = transfer.FileDigest(dstPath)
	if err != nil || gotLen != wantSize || gotHash != wantHash {
		t.Fatalf("downloaded file mismatch: len=%d/%d hash=%s/%s err=%v", gotLen, wantSize, gotHash, wantHash, err)
	}

	// T04: Source changed before resume -> stale .part prefix mismatch resets resumed_from=0 and transfers cleanly.
	staleBytes := append([]byte(nil), payload[:splitAt]...)
	staleBytes[0] ^= 0xFF // corrupt/stale prefix
	preStagePartial(t, c2PutStaging, transfer.StagingAcquireOptions{
		TaskID:           "tx-live-changed",
		Source:           "C1",
		NormalizedTarget: transfer.NormalizeTarget("changed.bin"),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, staleBytes)
	resChanged, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcPath,
		"target_rel": "changed.bin",
		"path":       "direct",
		"task_id":    "tx-live-changed",
	})
	if err != nil {
		t.Fatalf("upload after source change failed: %v", err)
	}
	if int64(resChanged["resumed_from"].(float64)) != 0 {
		t.Fatalf("expected resumed_from=0 on prefix mismatch, got %+v", resChanged)
	}
	gotHash, _, err = transfer.FileDigest(filepath.Join(c2Files, "changed.bin"))
	if err != nil || gotHash != wantHash {
		t.Fatalf("fresh file after prefix mismatch corrupted: got %s want %s err=%v", gotHash, wantHash, err)
	}

	// T06: Existing target on C2 must NOT be overwritten (TARGET_EXISTS).
	keepPath := filepath.Join(c2Files, "keep.bin")
	if err := os.WriteFile(keepPath, []byte("original-c2"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcPath,
		"target_rel": "keep.bin",
		"path":       "direct",
	}); err == nil || err.Error() != "TARGET_EXISTS" {
		t.Fatalf("expected TARGET_EXISTS, got %v", err)
	}
	keepBytes, _ := os.ReadFile(keepPath)
	if string(keepBytes) != "original-c2" {
		t.Fatal("existing target on C2 was overwritten")
	}

	// T07: Two concurrent real NRP uploads to the same target — only one succeeds!
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := Call(nodes["C1"], addrs["C1"], Object{
				"action":     "transfer_send",
				"target":     "C2",
				"source":     srcPath,
				"target_rel": "race-live.bin",
				"path":       "direct",
			})
			results <- e
		}()
	}
	wg.Wait()
	close(results)
	okCount := 0
	for e := range results {
		if e == nil {
			okCount++
		}
	}
	if okCount != 1 {
		t.Fatalf("expected exactly 1 concurrent live upload to succeed, got %d", okCount)
	}

	// T05: Revoke grants before resume -> rejected and final file not created.
	if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": writeGrant}); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(nodes["C2"], addrs["C2"], Object{"action": "grant_revoke", "id": readGrant}); err != nil {
		t.Fatal(err)
	}
	preStagePartial(t, c2PutStaging, transfer.StagingAcquireOptions{
		TaskID:           "tx-live-revoked",
		Source:           "C1",
		NormalizedTarget: transfer.NormalizeTarget("revoked-up.bin"),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, payload[:splitAt])
	if _, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcPath,
		"target_rel": "revoked-up.bin",
		"path":       "direct",
		"task_id":    "tx-live-revoked",
	}); err == nil {
		t.Fatal("expected revoked upload resume to fail")
	}
	if _, err := os.Stat(filepath.Join(c2Files, "revoked-up.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("revoked upload created final file")
	}
	if _, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_get",
		"target":     "C2",
		"source_rel": "resumed-up.bin",
		"dest":       filepath.Join(t.TempDir(), "revoked-down.bin"),
		"path":       "direct",
	}); err == nil {
		t.Fatal("expected revoked download resume to fail")
	}
}

func TestVerificationTimeoutIsBounded(t *testing.T) {
	const idle = 30 * time.Second
	for _, tc := range []struct {
		size int64
		want time.Duration
	}{
		{0, idle}, {65536, idle}, {1 << 30, 46 * time.Second},
		{10 << 30, 190 * time.Second}, {1<<63 - 1, idle + 5*time.Minute},
	} {
		if got := verificationTimeout(tc.size, idle); got != tc.want {
			t.Fatalf("verification wait for %d bytes = %s, want %s", tc.size, got, tc.want)
		}
	}
	if verificationTimeout(10<<30, 0) != 0 {
		t.Fatal("a disabled deadline must remain disabled")
	}
}

func TestT01T02IdleTimeoutRefreshAndStallDetection(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	grantAction(t, nodes, addrs, "C1", "C2", "file_write")

	origTimeout := transferIdleTimeout
	transferIdleTimeout = 150 * time.Millisecond
	defer func() { transferIdleTimeout = origTimeout }()

	// T01: Continuous paced transfer lasting > 2x idle timeout (360ms > 150ms) MUST succeed!
	conn, err := nodes["C1"].Dial("C2", addrs["C2"].Port)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("P"), 8192)
	full := bytes.Repeat(chunk, 6) // 6 chunks * 60ms = 360ms > 150ms idle timeout
	tmpSrc := filepath.Join(t.TempDir(), "paced.bin")
	if err := os.WriteFile(tmpSrc, full, 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(tmpSrc)
	if err != nil {
		t.Fatal(err)
	}
	if err := Send(conn, Object{
		"network":      nodes["C1"].Network,
		"version":      1,
		"operation_id": ID(),
		"action":       "file_put",
		"target_rel":   "paced-ok.bin",
		"size":         wantSize,
		"sha256":       wantHash,
	}); err != nil {
		t.Fatal(err)
	}
	ready, err := Receive(conn)
	if err != nil || ready["state"] != "ready" {
		t.Fatalf("expected ready, got %+v err=%v", ready, err)
	}
	if err := Send(conn, Object{"action": "file_put_resume", "resume": false, "offset": 0}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		time.Sleep(60 * time.Millisecond) // < 150ms per chunk, total 360ms > 150ms!
		if err := Write(conn, chunk, transfer.MaxChunkSize); err != nil {
			t.Fatalf("paced chunk %d failed: %v", i, err)
		}
	}
	done, err := Receive(conn)
	conn.Close()
	if err != nil || done["state"] != "completed" {
		t.Fatalf("T01 continuous paced transfer (>2x idle timeout) failed: done=%+v err=%v", done, err)
	}

	// T02: Stalled transfer (no data sent for > idle timeout) MUST fail with CHANNEL_FAILED and preserve .part!
	conn2, err := nodes["C1"].Dial("C2", addrs["C2"].Port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	if err := Send(conn2, Object{
		"network":      nodes["C1"].Network,
		"version":      1,
		"operation_id": ID(),
		"action":       "file_put",
		"target_rel":   "stalled.bin",
		"size":         wantSize,
		"sha256":       wantHash,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := Receive(conn2); err != nil {
		t.Fatal(err)
	}
	if err := Send(conn2, Object{"action": "file_put_resume", "resume": false, "offset": 0}); err != nil {
		t.Fatal(err)
	}
	// Send 1 chunk then stall longer than idle timeout
	if err := Write(conn2, chunk, transfer.MaxChunkSize); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	_ = conn2.SetDeadline(time.Now().Add(time.Second))
	stallResp, rerr := Receive(conn2)
	if rerr == nil && stallResp["error"] != "CHANNEL_FAILED" {
		t.Fatalf("expected CHANNEL_FAILED on stalled transfer, got %+v", stallResp)
	}
	// Verify partial file was preserved in C2's staging/put (and NOT in user files/) for resume!
	if _, err := os.Stat(filepath.Join(nodes["C2"].Home, "files", "stalled.bin.norain.part")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected sibling .norain.part created in files dir: %v", err)
	}
	partInfo, ok := findStagedPartByTarget(t, filepath.Join(nodes["C2"].Home, "staging", "put"), "stalled.bin")
	if !ok || partInfo.Size() != int64(len(chunk)) {
		t.Fatalf("expected preserved staged .part of %d bytes after stall, got ok=%v info=%v", len(chunk), ok, partInfo)
	}
}
