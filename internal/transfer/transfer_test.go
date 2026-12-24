package transfer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestG10TransferEmptyChineseResumeConflictAndEscape(t *testing.T) {
	mgr := NewManager()
	srcDir := t.TempDir()
	dstRoot := t.TempDir()

	// 1. Empty file
	emptySrc := filepath.Join(srcDir, "empty.bin")
	if err := os.WriteFile(emptySrc, nil, 0600); err != nil {
		t.Fatal(err)
	}
	st, err := mgr.TransferFile(context.Background(), TransferOptions{
		SourcePath:  emptySrc,
		DestRoot:    dstRoot,
		DestRelPath: "empty.bin",
	})
	if err != nil || st.Status != "completed" || st.TotalBytes != 0 {
		t.Fatalf("empty file failed: %+v err=%v", st, err)
	}

	// 2. Chinese directory & filename + P2P-to-relay resumable transfer!
	payload := bytes.Repeat([]byte("中文传输测试-0123456789-"), 8192) // ~220 KiB
	cnSrc := filepath.Join(srcDir, "源数据.bin")
	if err := os.WriteFile(cnSrc, payload, 0600); err != nil {
		t.Fatal(err)
	}
	cnRel := "测试目录/子目录/中文文件.bin"

	// Part 1: direct path paused after 65536 bytes
	st1, err := mgr.TransferFile(context.Background(), TransferOptions{
		TaskID:         "tx-resume-1",
		SourcePath:     cnSrc,
		DestRoot:       dstRoot,
		DestRelPath:    cnRel,
		PathMode:       "direct",
		MaxBytesPerRun: 65536,
	})
	if err != nil || st1.Status != "paused" || st1.VerifiedBytes != 65536 {
		t.Fatalf("expected paused at 65536, got %+v err=%v", st1, err)
	}
	// Incomplete file must NOT exist at final destination
	if _, err := os.Stat(filepath.Join(dstRoot, filepath.FromSlash(cnRel))); !os.IsNotExist(err) {
		t.Fatal("incomplete transfer appeared as final file")
	}

	// Part 2: resume over relay path without restarting from zero
	st2, err := mgr.TransferFile(context.Background(), TransferOptions{
		TaskID:      "tx-resume-1",
		SourcePath:  cnSrc,
		DestRoot:    dstRoot,
		DestRelPath: cnRel,
		PathMode:    "relay",
	})
	if err != nil || st2.Status != "completed" || st2.VerifiedBytes != int64(len(payload)) || st2.Path != "relay" {
		t.Fatalf("resume failed: %+v err=%v", st2, err)
	}
	gotHash, _, err := FileDigest(filepath.Join(dstRoot, filepath.FromSlash(cnRel)))
	if err != nil || gotHash != st2.ExpectedHash {
		t.Fatalf("SHA-256 mismatch: got %s want %s", gotHash, st2.ExpectedHash)
	}

	// 3. Target conflict: default no-overwrite preserves original
	existing := filepath.Join(dstRoot, "keep.txt")
	_ = os.WriteFile(existing, []byte("original-content"), 0600)
	if _, err := mgr.TransferFile(context.Background(), TransferOptions{
		SourcePath:  cnSrc,
		DestRoot:    dstRoot,
		DestRelPath: "keep.txt",
	}); err == nil || err.Error() != "TARGET_EXISTS" {
		t.Fatalf("expected TARGET_EXISTS, got %v", err)
	}
	orig, _ := os.ReadFile(existing)
	if string(orig) != "original-content" {
		t.Fatal("original file was overwritten")
	}

	// 4. Path escape rejection
	for _, bad := range []string{"../escape.txt", "a/../../escape.txt", "/abs/path.txt", "C:\\Windows\\evil.txt"} {
		if _, err := mgr.TransferFile(context.Background(), TransferOptions{
			SourcePath:  emptySrc,
			DestRoot:    dstRoot,
			DestRelPath: bad,
		}); err == nil {
			t.Fatalf("path escape %q unexpectedly allowed", bad)
		}
	}

	// 5. Revoked grant stops transfer immediately
	revoked := false
	_, err = mgr.TransferFile(context.Background(), TransferOptions{
		SourcePath:  cnSrc,
		DestRoot:    dstRoot,
		DestRelPath: "revoked.bin",
		ChunkSize:   16384,
		CheckGrant: func() error {
			if revoked {
				return errors.New("GRANT_REQUIRED")
			}
			revoked = true
			return nil
		},
	})
	if err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected mid-transfer GRANT_REQUIRED, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstRoot, "revoked.bin")); !os.IsNotExist(err) {
		t.Fatal("revoked transfer committed final file")
	}
}

func TestT06T07T09T10T13CommitNoReplaceAndFailureStates(t *testing.T) {
	dir := t.TempDir()

	// T07: Concurrent CommitNoReplace race — only one succeeds, winner content intact.
	finalPath := filepath.Join(dir, "race-target.bin")
	const workers = 16
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		tmp := filepath.Join(dir, "tmp-"+string(rune('a'+i))+".part")
		content := bytes.Repeat([]byte{byte('A' + i)}, 1024)
		if err := os.WriteFile(tmp, content, 0600); err != nil {
			t.Fatal(err)
		}
		go func(p string) {
			errs <- CommitNoReplace(p, finalPath)
		}(tmp)
	}
	var succeeded, existsErrs int
	for i := 0; i < workers; i++ {
		err := <-errs
		if err == nil {
			succeeded++
		} else if errors.Is(err, ErrTargetExists) {
			existsErrs++
		} else {
			t.Fatalf("unexpected CommitNoReplace error: %v", err)
		}
	}
	if succeeded != 1 || existsErrs != workers-1 {
		t.Fatalf("expected 1 success and %d TARGET_EXISTS, got success=%d exists=%d", workers-1, succeeded, existsErrs)
	}

	// T06: Mid-transfer target creation must preserve original file byte-for-byte.
	srcDir := t.TempDir()
	dstRoot := t.TempDir()
	srcFile := filepath.Join(srcDir, "payload.bin")
	if err := os.WriteFile(srcFile, bytes.Repeat([]byte("new-data"), 4096), 0600); err != nil {
		t.Fatal(err)
	}
	origBytes := []byte("precious-original-content")
	origHash, _, _ := func() (string, int64, error) {
		p := filepath.Join(srcDir, "orig.bin")
		_ = os.WriteFile(p, origBytes, 0600)
		return FileDigest(p)
	}()
	mgr := NewManager()
	grantCalls := 0
	st, err := mgr.TransferFile(context.Background(), TransferOptions{
		TaskID:      "tx-mid-conflict",
		SourcePath:  srcFile,
		DestRoot:    dstRoot,
		DestRelPath: "conflict.bin",
		ChunkSize:   4096,
		CheckGrant: func() error {
			grantCalls++
			// Create target AFTER the initial pre-check (during chunk streaming) to exercise CommitNoReplace!
			if grantCalls == 2 {
				_ = os.WriteFile(filepath.Join(dstRoot, "conflict.bin"), origBytes, 0600)
			}
			return nil
		},
	})
	if err == nil || !errors.Is(err, ErrTargetExists) {
		t.Fatalf("expected TARGET_EXISTS on mid-transfer conflict, got %v", err)
	}
	// T13: Verify manager recorded terminal "failed" state (never stuck in "running").
	gotState, ok := mgr.Get("tx-mid-conflict")
	if !ok || gotState.Status != "failed" || st.Status != "failed" {
		t.Fatalf("expected failed task state, got %+v (mgr=%+v)", st, gotState)
	}
	gotOrigHash, _, err := FileDigest(filepath.Join(dstRoot, "conflict.bin"))
	if err != nil || gotOrigHash != origHash {
		t.Fatalf("original file corrupted/overwritten: got %s want %s err=%v", gotOrigHash, origHash, err)
	}

	// T09 & T10: SyncAndClose error propagation + VerifyAndCommitNoReplace length/hash rejection.
	badPart := filepath.Join(dir, "bad.part")
	if err := os.WriteFile(badPart, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyAndCommitNoReplace(badPart, filepath.Join(dir, "out1.bin"), 999, ""); err == nil || err.Error() != "INVALID_LENGTH" {
		t.Fatalf("expected INVALID_LENGTH, got %v", err)
	}
	if _, _, err := VerifyAndCommitNoReplace(badPart, filepath.Join(dir, "out2.bin"), 5, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil || err.Error() != "INTEGRITY_MISMATCH" {
		t.Fatalf("expected INTEGRITY_MISMATCH, got %v", err)
	}
	f, err := os.Create(filepath.Join(dir, "closed.bin"))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := SyncAndClose(f); err == nil {
		t.Fatal("expected SyncAndClose error on already-closed file")
	}
}

func TestE05ConcurrentTransfersSameTargetNoCorruption(t *testing.T) {
	runConcurrentCase := func(t *testing.T, workers int, sameTaskID bool) {
		t.Helper()
		mgr := NewManager()
		srcDir := t.TempDir()
		dstRoot := t.TempDir()

		expectedHashes := make(map[string]int64, workers)
		srcPaths := make([]string, workers)
		for i := 0; i < workers; i++ {
			payload := bytes.Repeat([]byte(fmt.Sprintf("worker-%02d-payload-block-", i)), 4096) // ~96 KiB
			p := filepath.Join(srcDir, fmt.Sprintf("src-%02d.bin", i))
			if err := os.WriteFile(p, payload, 0600); err != nil {
				t.Fatal(err)
			}
			h, sz, err := FileDigest(p)
			if err != nil {
				t.Fatal(err)
			}
			expectedHashes[h] = sz
			srcPaths[i] = p
		}

		type result struct {
			st  TaskState
			err error
		}
		results := make(chan result, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				opt := TransferOptions{
					SourcePath:  srcPaths[idx],
					DestRoot:    dstRoot,
					DestRelPath: "shared-target.bin",
					ChunkSize:   8192,
				}
				if sameTaskID {
					opt.TaskID = "shared-task-id"
				}
				st, err := mgr.TransferFile(context.Background(), opt)
				results <- result{st: st, err: err}
			}(i)
		}
		close(start)
		wg.Wait()
		close(results)

		var succeeded, existsErrs int
		var winnerHash string
		for r := range results {
			if r.err == nil {
				succeeded++
				if r.st.Status != "completed" {
					t.Fatalf("winning transfer not completed: %+v", r.st)
				}
				winnerHash = r.st.ExpectedHash
			} else if errors.Is(r.err, ErrTargetExists) {
				existsErrs++
			} else {
				t.Fatalf("unexpected concurrent transfer error (possible temp-file collision): %v (state=%+v)", r.err, r.st)
			}
		}
		if succeeded != 1 || existsErrs != workers-1 {
			t.Fatalf("expected 1 success and %d TARGET_EXISTS, got success=%d exists=%d", workers-1, succeeded, existsErrs)
		}

		finalPath := filepath.Join(dstRoot, "shared-target.bin")
		gotHash, gotLen, err := FileDigest(finalPath)
		if err != nil {
			t.Fatalf("failed to digest final file: %v", err)
		}
		wantLen, ok := expectedHashes[gotHash]
		if !ok || gotHash != winnerHash || gotLen != wantLen {
			t.Fatalf("final file corrupted: gotHash=%s (len=%d) winnerHash=%s wantLen=%d", gotHash, gotLen, winnerHash, wantLen)
		}

		// Ensure no orphan .part staging files remain.
		entries, err := os.ReadDir(dstRoot)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".part") {
				t.Fatalf("orphan staging file left behind: %s", e.Name())
			}
		}
	}

	t.Run("distinct-auto-task-ids", func(t *testing.T) {
		runConcurrentCase(t, 16, false)
	})
	t.Run("same-explicit-task-id", func(t *testing.T) {
		runConcurrentCase(t, 8, true)
	})
}
