package nrp

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"norain.local/norain/internal/transfer"
)

func assertNRPFilesUnchanged(t *testing.T, expected map[string][]byte) {
	t.Helper()
	for p, want := range expected {
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("preserved file %s changed: got=%q want=%q err=%v", p, string(got), string(want), err)
		}
	}
}

func assertNRPStagingClean(t *testing.T, stagingDir string) {
	t.Helper()
	entries, err := os.ReadDir(stagingDir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatalf("read staging dir %s: %v", stagingDir, err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".part") || strings.HasSuffix(e.Name(), ".meta.json") {
			t.Fatalf("leftover staging artifact in %s: %s", stagingDir, e.Name())
		}
	}
}

func TestM01NRPUploadAndDownloadProtectUserPartFiles(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	grantAction(t, nodes, addrs, "C1", "C2", "file_write")
	grantAction(t, nodes, addrs, "C1", "C2", "file_read")

	c2Files := filepath.Join(nodes["C2"].Home, "files")
	if err := os.MkdirAll(c2Files, 0700); err != nil {
		t.Fatal(err)
	}
	dstDir := t.TempDir()

	preserved := map[string][]byte{
		filepath.Join(c2Files, "report.bin.norain.part"):   []byte("user-c2-report-part"),
		filepath.Join(c2Files, "mismatch.bin.norain.part"): []byte("user-c2-mismatch-part"),
		filepath.Join(c2Files, "fail.bin.norain.part"):     []byte("user-c2-fail-part"),
		filepath.Join(c2Files, "restart.bin.norain.part"):  []byte("user-c2-restart-part"),
		filepath.Join(c2Files, "keep.txt"):                 []byte("user-c2-unrelated"),
		filepath.Join(dstDir, "down.bin.norain.part"):      []byte("user-c1-down-part"),
		filepath.Join(dstDir, "keep-local.txt"):            []byte("user-c1-unrelated"),
	}
	for p, b := range preserved {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	payload := bytes.Repeat([]byte("M01-NRP-LIVE-DATA-0123456789ABCDEF"), 4096) // ~136 KiB
	srcPath := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	wantHash, wantSize, err := transfer.FileDigest(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	splitAt := int64(len(payload) / 2)
	c2PutStaging := filepath.Join(nodes["C2"].Home, "staging", "put")
	c1GetStaging := filepath.Join(nodes["C1"].Home, "staging", "get")

	// 1. Pre-staged upload resume protects report.bin.norain.part.
	preStagePartial(t, c2PutStaging, transfer.StagingAcquireOptions{
		TaskID:           "m01-up-ok",
		Source:           "C1",
		NormalizedTarget: transfer.NormalizeTarget("report.bin"),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, payload[:splitAt])
	resUp, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcPath,
		"target_rel": "report.bin",
		"path":       "direct",
		"task_id":    "m01-up-ok",
	})
	if err != nil || int64(resUp["resumed_from"].(float64)) != splitAt {
		t.Fatalf("upload resume failed: res=%+v err=%v", resUp, err)
	}
	assertNRPFilesUnchanged(t, preserved)
	assertNRPStagingClean(t, c2PutStaging)

	// 2. Prefix mismatch resets without touching mismatch.bin.norain.part.
	stale := append([]byte(nil), payload[:splitAt]...)
	stale[0] ^= 0xAA
	preStagePartial(t, c2PutStaging, transfer.StagingAcquireOptions{
		TaskID:           "m01-up-mismatch",
		Source:           "C1",
		NormalizedTarget: transfer.NormalizeTarget("mismatch.bin"),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, stale)
	resMis, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_send",
		"target":     "C2",
		"source":     srcPath,
		"target_rel": "mismatch.bin",
		"path":       "direct",
		"task_id":    "m01-up-mismatch",
	})
	if err != nil || int64(resMis["resumed_from"].(float64)) != 0 {
		t.Fatalf("mismatch upload failed: res=%+v err=%v", resMis, err)
	}
	assertNRPFilesUnchanged(t, preserved)
	assertNRPStagingClean(t, c2PutStaging)

	// 3. Failed file_put cleanup (oversize chunk > totalSize) does not touch fail.bin.norain.part.
	conn, err := nodes["C1"].Dial("C2", addrs["C2"].Port)
	if err != nil {
		t.Fatal(err)
	}
	if err := Send(conn, Object{
		"network":      nodes["C1"].Network,
		"version":      1,
		"operation_id": ID(),
		"action":       "file_put",
		"task_id":      "m01-up-fail",
		"target_rel":   "fail.bin",
		"size":         10,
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
	if err := Write(conn, make([]byte, 32), transfer.MaxChunkSize); err != nil {
		t.Fatal(err)
	}
	failResp, _ := Receive(conn)
	_ = conn.Close()
	if failResp["error"] != "INVALID_LENGTH" {
		t.Fatalf("expected INVALID_LENGTH, got %+v", failResp)
	}
	if _, err := os.Stat(filepath.Join(c2Files, "fail.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed file_put created final file")
	}
	assertNRPFilesUnchanged(t, preserved)
	assertNRPStagingClean(t, c2PutStaging)

	// 4. Interrupted upload + restart resume protects restart.bin.norain.part.
	conn2, err := nodes["C1"].Dial("C2", addrs["C2"].Port)
	if err != nil {
		t.Fatal(err)
	}
	if err := Send(conn2, Object{
		"network":      nodes["C1"].Network,
		"version":      1,
		"operation_id": ID(),
		"action":       "file_put",
		"task_id":      "m01-up-restart",
		"target_rel":   "restart.bin",
		"size":         wantSize,
		"sha256":       wantHash,
	}); err != nil {
		t.Fatal(err)
	}
	if ready, err := Receive(conn2); err != nil || ready["state"] != "ready" {
		t.Fatalf("expected ready, got %+v err=%v", ready, err)
	}
	if err := Send(conn2, Object{"action": "file_put_resume", "resume": false, "offset": 0}); err != nil {
		t.Fatal(err)
	}
	partialChunk := payload[:16384]
	if err := Write(conn2, partialChunk, transfer.MaxChunkSize); err != nil {
		t.Fatal(err)
	}
	// Simulate abrupt disconnect mid-transfer.
	_ = conn2.Close()

	// Wait briefly until staged part exists with 16384 bytes (or retry resume once target lock releases).
	var resRestart Object
	for attempt := 0; attempt < 20; attempt++ {
		resRestart, err = Call(nodes["C1"], addrs["C1"], Object{
			"action":     "transfer_send",
			"target":     "C2",
			"source":     srcPath,
			"target_rel": "restart.bin",
			"path":       "direct",
			"task_id":    "m01-up-restart",
		})
		if err == nil {
			break
		}
		if err.Error() != "BUSY" {
			t.Fatalf("restart upload failed unexpectedly: %v", err)
		}
	}
	if err != nil || int64(resRestart["resumed_from"].(float64)) != int64(len(partialChunk)) {
		t.Fatalf("expected resumed_from=%d after interrupted upload, got res=%+v err=%v", len(partialChunk), resRestart, err)
	}
	gotHash, gotLen, err := transfer.FileDigest(filepath.Join(c2Files, "restart.bin"))
	if err != nil || gotLen != wantSize || gotHash != wantHash {
		t.Fatalf("restart.bin mismatch: len=%d/%d hash=%s/%s err=%v", gotLen, wantSize, gotHash, wantHash, err)
	}
	assertNRPFilesUnchanged(t, preserved)
	assertNRPStagingClean(t, c2PutStaging)

	// 5. Download (file_get) protects down.bin.norain.part and keep-local.txt.
	dstPath := filepath.Join(dstDir, "down.bin")
	absDst, err := filepath.Abs(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	if realDst, rerr := filepath.EvalSymlinks(filepath.Dir(absDst)); rerr == nil {
		absDst = filepath.Join(realDst, filepath.Base(absDst))
	}
	preStagePartial(t, c1GetStaging, transfer.StagingAcquireOptions{
		TaskID:           "m01-down-ok",
		Source:           "C2:report.bin",
		NormalizedTarget: transfer.NormalizeTarget(absDst),
		ExpectedDigest:   wantHash,
		TotalSize:        wantSize,
	}, payload[:splitAt])
	resDown, err := Call(nodes["C1"], addrs["C1"], Object{
		"action":     "transfer_get",
		"target":     "C2",
		"source_rel": "report.bin",
		"dest":       dstPath,
		"path":       "direct",
		"task_id":    "m01-down-ok",
	})
	if err != nil || int64(resDown["resumed_from"].(float64)) != splitAt {
		t.Fatalf("download resume failed: res=%+v err=%v", resDown, err)
	}
	gotHash, gotLen, err = transfer.FileDigest(dstPath)
	if err != nil || gotLen != wantSize || gotHash != wantHash {
		t.Fatalf("down.bin mismatch: len=%d/%d hash=%s/%s err=%v", gotLen, wantSize, gotHash, wantHash, err)
	}
	assertNRPFilesUnchanged(t, preserved)
	assertNRPStagingClean(t, c1GetStaging)
}

func TestM01NRPConcurrentUploadsSeparatedStaging(t *testing.T) {
	_, nodes, addrs, cancel := setupLiveTransferLab(t)
	defer cancel()

	grantAction(t, nodes, addrs, "C1", "C2", "file_write")

	c2Files := filepath.Join(nodes["C2"].Home, "files")
	if err := os.MkdirAll(c2Files, 0700); err != nil {
		t.Fatal(err)
	}
	preserved := map[string][]byte{
		filepath.Join(c2Files, "shared.bin.norain.part"): []byte("user-c2-shared-part"),
		filepath.Join(c2Files, "unrelated.txt"):          []byte("user-c2-unrelated"),
	}
	for p, b := range preserved {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	tmpSrcDir := t.TempDir()
	srcA := filepath.Join(tmpSrcDir, "a.bin")
	srcB := filepath.Join(tmpSrcDir, "b.bin")
	dataA := bytes.Repeat([]byte("AAAA-CONCURRENT-NRP-"), 4096)
	dataB := bytes.Repeat([]byte("BBBB-CONCURRENT-NRP-"), 4096)
	if err := os.WriteFile(srcA, dataA, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcB, dataB, 0600); err != nil {
		t.Fatal(err)
	}
	hashA, _, _ := transfer.FileDigest(srcA)
	hashB, _, _ := transfer.FileDigest(srcB)

	type res struct {
		err error
	}
	outCh := make(chan res, 2)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, tc := range []struct {
		id  string
		src string
	}{
		{"m01-concurrent-a", srcA},
		{"m01-concurrent-b", srcB},
	} {
		wg.Add(1)
		go func(tid, s string) {
			defer wg.Done()
			<-start
			_, err := Call(nodes["C1"], addrs["C1"], Object{
				"action":     "transfer_send",
				"target":     "C2",
				"source":     s,
				"target_rel": "shared.bin",
				"path":       "direct",
				"task_id":    tid,
			})
			outCh <- res{err: err}
		}(tc.id, tc.src)
	}
	close(start)
	wg.Wait()
	close(outCh)

	wins := 0
	for r := range outCh {
		if r.err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("expected exactly 1 concurrent winner, got %d", wins)
	}
	gotHash, _, err := transfer.FileDigest(filepath.Join(c2Files, "shared.bin"))
	if err != nil || (gotHash != hashA && gotHash != hashB) {
		t.Fatalf("winner shared.bin corrupted: gotHash=%s err=%v", gotHash, err)
	}
	assertNRPFilesUnchanged(t, preserved)
	assertNRPStagingClean(t, filepath.Join(nodes["C2"].Home, "staging", "put"))
}
