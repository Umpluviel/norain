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

func assertDirFilesUnchanged(t *testing.T, expected map[string][]byte) {
	t.Helper()
	for path, want := range expected {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("expected preserved file %s missing/unreadable: %v", path, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("file %s modified: got %q, want %q", path, string(got), string(want))
		}
	}
}

func assertStagingClean(t *testing.T, stagingDir string) {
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
			t.Fatalf("orphan staging file left in %s: %s", stagingDir, e.Name())
		}
	}
}

func TestM01StagingProtectsSiblingPartAndUnrelatedFiles(t *testing.T) {
	srcDir := t.TempDir()
	dstRoot := t.TempDir()

	payload := bytes.Repeat([]byte("M01-TRANSFER-PAYLOAD-0123456789-"), 8192) // 256 KiB
	srcPath := filepath.Join(srcDir, "source.bin")
	if err := os.WriteFile(srcPath, payload, 0600); err != nil {
		t.Fatal(err)
	}

	// Pre-populate regular user files including deceptive *.norain.part names.
	preserved := map[string][]byte{
		filepath.Join(dstRoot, "doc.bin.norain.part"):          []byte("user-precious-part-doc"),
		filepath.Join(dstRoot, "mismatch.bin.norain.part"):     []byte("user-precious-part-mismatch"),
		filepath.Join(dstRoot, "digestchange.bin.norain.part"): []byte("user-precious-part-digestchange"),
		filepath.Join(dstRoot, "fail.bin.norain.part"):         []byte("user-precious-part-fail"),
		filepath.Join(dstRoot, "restart.bin.norain.part"):      []byte("user-precious-part-restart"),
		filepath.Join(dstRoot, "doc.bin.norain.part.keep"):     []byte("unrelated-keep-file"),
		filepath.Join(dstRoot, "unrelated.txt"):                []byte("unrelated-user-content"),
	}
	for p, b := range preserved {
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
	}

	mgr := NewManager()

	// 1. Normal transfer into doc.bin does not touch doc.bin.norain.part.
	st, err := mgr.TransferFile(context.Background(), TransferOptions{
		TaskID:      "tx-m01-normal",
		SourcePath:  srcPath,
		DestRoot:    dstRoot,
		DestRelPath: "doc.bin",
	})
	if err != nil || st.Status != "completed" {
		t.Fatalf("normal transfer failed: st=%+v err=%v", st, err)
	}
	gotDoc, err := os.ReadFile(filepath.Join(dstRoot, "doc.bin"))
	if err != nil || !bytes.Equal(gotDoc, payload) {
		t.Fatalf("doc.bin content mismatch: err=%v len=%d", err, len(gotDoc))
	}
	assertDirFilesUnchanged(t, preserved)
	assertStagingClean(t, filepath.Join(dstRoot, ".norain-staging"))

	// 2a. Prefix mismatch on owned staging (ExpectedDigest not yet finalized) resets cleanly,
	// cleans up the stale owned staging entry, and does not touch mismatch.bin.norain.part.
	stgStore := NewStagingStore(filepath.Join(dstRoot, ".norain-staging"))
	staleHandle, err := stgStore.Acquire(StagingAcquireOptions{
		TaskID:           "tx-m01-mismatch",
		Source:           NormalizeTarget(srcPath),
		NormalizedTarget: NormalizeTarget("mismatch.bin"),
		TotalSize:        int64(len(payload)),
	})
	if err != nil {
		t.Fatal(err)
	}
	sf, err := staleHandle.OpenPartForWrite(0)
	if err != nil {
		t.Fatal(err)
	}
	stalePrefix := append([]byte(nil), payload[:65536]...)
	stalePrefix[0] ^= 0xFF
	if _, err := sf.Write(stalePrefix); err != nil {
		t.Fatal(err)
	}
	if err := SyncAndClose(sf); err != nil {
		t.Fatal(err)
	}
	staleHandle.Release()

	resumed, err := mgr.TransferFile(context.Background(), TransferOptions{
		TaskID:      "tx-m01-mismatch",
		SourcePath:  srcPath,
		DestRoot:    dstRoot,
		DestRelPath: "mismatch.bin",
	})
	if err != nil || resumed.Status != "completed" {
		t.Fatalf("transfer after prefix mismatch failed: %+v err=%v", resumed, err)
	}
	gotMis, err := os.ReadFile(filepath.Join(dstRoot, "mismatch.bin"))
	if err != nil || !bytes.Equal(gotMis, payload) {
		t.Fatalf("mismatch.bin corrupted: err=%v", err)
	}
	assertDirFilesUnchanged(t, preserved)
	assertStagingClean(t, filepath.Join(dstRoot, ".norain-staging"))

	// 2b. Digest change after pause does not reuse prior digest's staging entry and protects digestchange.bin.norain.part.
	srcMut := filepath.Join(srcDir, "mutated.bin")
	if err := os.WriteFile(srcMut, payload, 0600); err != nil {
		t.Fatal(err)
	}
	paused, err := mgr.TransferFile(context.Background(), TransferOptions{
		TaskID:         "tx-m01-digest-change",
		SourcePath:     srcMut,
		DestRoot:       dstRoot,
		DestRelPath:    "digestchange.bin",
		MaxBytesPerRun: 65536,
	})
	if err != nil || paused.Status != "paused" {
		t.Fatalf("expected paused state, got %+v err=%v", paused, err)
	}
	mutatedPayload := append([]byte(nil), payload...)
	mutatedPayload[0] ^= 0xFF
	if err := os.WriteFile(srcMut, mutatedPayload, 0600); err != nil {
		t.Fatal(err)
	}
	resumedMut, err := mgr.TransferFile(context.Background(), TransferOptions{
		TaskID:      "tx-m01-digest-change",
		SourcePath:  srcMut,
		DestRoot:    dstRoot,
		DestRelPath: "digestchange.bin",
	})
	if err != nil || resumedMut.Status != "completed" {
		t.Fatalf("transfer after digest change failed: %+v err=%v", resumedMut, err)
	}
	gotMut, err := os.ReadFile(filepath.Join(dstRoot, "digestchange.bin"))
	if err != nil || !bytes.Equal(gotMut, mutatedPayload) {
		t.Fatalf("digestchange.bin corrupted: err=%v", err)
	}
	assertDirFilesUnchanged(t, preserved)
	// Clean the unrelated old-digest paused staging file manually via StagingStore before checking empty staging for step 3.
	if oldH, oerr := stgStore.Acquire(StagingAcquireOptions{
		TaskID:           "tx-m01-digest-change",
		Source:           NormalizeTarget(srcMut),
		NormalizedTarget: NormalizeTarget("digestchange.bin"),
		TotalSize:        int64(len(payload)),
	}); oerr == nil {
		if oldH.Resumed {
			_ = stgStore.RemoveOwned(oldH)
		} else {
			_ = stgStore.RemoveOwned(oldH)
		}
	}
	assertStagingClean(t, filepath.Join(dstRoot, ".norain-staging"))

	// 3. Failure cleanup (mid-transfer grant revocation) does not touch fail.bin.norain.part.
	calls := 0
	_, err = mgr.TransferFile(context.Background(), TransferOptions{
		TaskID:      "tx-m01-fail",
		SourcePath:  srcPath,
		DestRoot:    dstRoot,
		DestRelPath: "fail.bin",
		ChunkSize:   32768,
		CheckGrant: func() error {
			calls++
			if calls > 2 {
				return errors.New("GRANT_REQUIRED")
			}
			return nil
		},
	})
	if err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expected GRANT_REQUIRED, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstRoot, "fail.bin")); !os.IsNotExist(err) {
		t.Fatalf("failed transfer left final file")
	}
	assertDirFilesUnchanged(t, preserved)
	assertStagingClean(t, filepath.Join(dstRoot, ".norain-staging"))

	// 4. Interrupted restart (fresh Manager instance) resumes and protects restart.bin.norain.part.
	p2, err := mgr.TransferFile(context.Background(), TransferOptions{
		TaskID:         "tx-m01-restart",
		SourcePath:     srcPath,
		DestRoot:       dstRoot,
		DestRelPath:    "restart.bin",
		MaxBytesPerRun: 65536,
	})
	if err != nil || p2.Status != "paused" || p2.VerifiedBytes != 65536 {
		t.Fatalf("expected pause at 65536, got %+v err=%v", p2, err)
	}
	restartedMgr := NewManager()
	r2, err := restartedMgr.TransferFile(context.Background(), TransferOptions{
		TaskID:      "tx-m01-restart",
		SourcePath:  srcPath,
		DestRoot:    dstRoot,
		DestRelPath: "restart.bin",
	})
	if err != nil || r2.Status != "completed" || r2.VerifiedBytes != int64(len(payload)) {
		t.Fatalf("interrupted restart resume failed: %+v err=%v", r2, err)
	}
	gotRestart, err := os.ReadFile(filepath.Join(dstRoot, "restart.bin"))
	if err != nil || !bytes.Equal(gotRestart, payload) {
		t.Fatalf("restart.bin content mismatch: err=%v", err)
	}
	assertDirFilesUnchanged(t, preserved)
	assertStagingClean(t, filepath.Join(dstRoot, ".norain-staging"))
}

func TestM01ResumeRequiresFullOwnershipAndPrefixMatch(t *testing.T) {
	stgDir := t.TempDir()
	store := NewStagingStore(stgDir)

	h1, err := store.Acquire(StagingAcquireOptions{
		TaskID:           "task-1",
		Source:           "C1:/src/a.bin",
		NormalizedTarget: "out/a.bin",
		ExpectedDigest:   strings.Repeat("a", 64),
		TotalSize:        1024,
	})
	if err != nil || h1.Resumed {
		t.Fatalf("expected fresh acquire, got h=%+v err=%v", h1, err)
	}
	f, err := h1.OpenPartForWrite(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if err := SyncAndClose(f); err != nil {
		t.Fatal(err)
	}
	h1.Release()

	cases := []struct {
		name       string
		opt        StagingAcquireOptions
		wantResume bool
	}{
		{
			name: "different-task-id",
			opt: StagingAcquireOptions{
				TaskID:           "task-2",
				Source:           "C1:/src/a.bin",
				NormalizedTarget: "out/a.bin",
				ExpectedDigest:   strings.Repeat("a", 64),
				TotalSize:        1024,
			},
			wantResume: false,
		},
		{
			name: "different-source",
			opt: StagingAcquireOptions{
				TaskID:           "task-1",
				Source:           "C2:/src/a.bin",
				NormalizedTarget: "out/a.bin",
				ExpectedDigest:   strings.Repeat("a", 64),
				TotalSize:        1024,
			},
			wantResume: false,
		},
		{
			name: "different-target",
			opt: StagingAcquireOptions{
				TaskID:           "task-1",
				Source:           "C1:/src/a.bin",
				NormalizedTarget: "out/other.bin",
				ExpectedDigest:   strings.Repeat("a", 64),
				TotalSize:        1024,
			},
			wantResume: false,
		},
		{
			name: "different-digest",
			opt: StagingAcquireOptions{
				TaskID:           "task-1",
				Source:           "C1:/src/a.bin",
				NormalizedTarget: "out/a.bin",
				ExpectedDigest:   strings.Repeat("b", 64),
				TotalSize:        1024,
			},
			wantResume: false,
		},
		{
			name: "exact-ownership-match",
			opt: StagingAcquireOptions{
				TaskID:           "task-1",
				Source:           "C1:/src/a.bin",
				NormalizedTarget: "./out//a.bin",
				ExpectedDigest:   strings.Repeat("a", 64),
				TotalSize:        1024,
			},
			wantResume: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := store.Acquire(tc.opt)
			if err != nil {
				t.Fatalf("Acquire failed: %v", err)
			}
			if h.Resumed != tc.wantResume {
				_ = store.RemoveOwned(h)
				t.Fatalf("Resumed=%v, want %v (meta=%+v)", h.Resumed, tc.wantResume, h.Meta)
			}
			if tc.wantResume {
				if h.Meta.StageID != h1.Meta.StageID {
					h.Release()
					t.Fatalf("expected reused StageID %s, got %s", h1.Meta.StageID, h.Meta.StageID)
				}
				h.Release()
			} else {
				if h.Meta.StageID == h1.Meta.StageID {
					_ = store.RemoveOwned(h)
					t.Fatalf("mismatched ownership reused StageID %s", h1.Meta.StageID)
				}
				// Cleanup non-matching staging entry; h1 must remain intact.
				if err := store.RemoveOwned(h); err != nil {
					t.Fatalf("RemoveOwned non-matching failed: %v", err)
				}
			}
		})
	}

	// Verify RemoveOwned refuses removal if on-disk meta StageID does not match handle ownership.
	reacquired, err := store.Acquire(StagingAcquireOptions{
		TaskID:           "task-1",
		Source:           "C1:/src/a.bin",
		NormalizedTarget: "out/a.bin",
		ExpectedDigest:   strings.Repeat("a", 64),
		TotalSize:        1024,
	})
	if err != nil || !reacquired.Resumed {
		t.Fatalf("expected reacquire of task-1, got %+v err=%v", reacquired, err)
	}
	origMetaBytes, err := os.ReadFile(reacquired.MetaPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(origMetaBytes), reacquired.Meta.StageID, "stg-foreign-owner", 1)
	if err := os.WriteFile(reacquired.MetaPath, []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveOwned(reacquired); err == nil || err.Error() != "STAGE_OWNERSHIP_MISMATCH" {
		t.Fatalf("expected STAGE_OWNERSHIP_MISMATCH, got %v", err)
	}
	if _, err := os.Stat(reacquired.PartPath); err != nil {
		t.Fatalf("RemoveOwned deleted file despite ownership mismatch: %v", err)
	}
}

func TestM01ConcurrentTasksExclusiveStagingAndCleanup(t *testing.T) {
	runConcurrent := func(t *testing.T, workers int, sameTaskID bool) {
		t.Helper()
		mgr := NewManager()
		srcDir := t.TempDir()
		dstRoot := t.TempDir()

		preserved := map[string][]byte{
			filepath.Join(dstRoot, "race.bin.norain.part"): []byte("user-race-part-untouched"),
			filepath.Join(dstRoot, "unrelated.txt"):        []byte("user-unrelated-untouched"),
		}
		for p, b := range preserved {
			if err := os.WriteFile(p, b, 0600); err != nil {
				t.Fatal(err)
			}
		}

		expected := make(map[string]int64, workers)
		srcs := make([]string, workers)
		for i := 0; i < workers; i++ {
			payload := bytes.Repeat([]byte(fmt.Sprintf("m01-worker-%02d-", i)), 4096)
			p := filepath.Join(srcDir, fmt.Sprintf("src-%02d.bin", i))
			if err := os.WriteFile(p, payload, 0600); err != nil {
				t.Fatal(err)
			}
			h, sz, err := FileDigest(p)
			if err != nil {
				t.Fatal(err)
			}
			expected[h] = sz
			srcs[i] = p
		}

		type res struct {
			st  TaskState
			err error
		}
		outCh := make(chan res, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				tid := fmt.Sprintf("m01-race-%02d", idx)
				if sameTaskID {
					tid = "m01-shared-task"
				}
				st, err := mgr.TransferFile(context.Background(), TransferOptions{
					TaskID:      tid,
					SourcePath:  srcs[idx],
					DestRoot:    dstRoot,
					DestRelPath: "race.bin",
					ChunkSize:   8192,
				})
				outCh <- res{st: st, err: err}
			}(i)
		}
		close(start)
		wg.Wait()
		close(outCh)

		var wins, existsErrs int
		var winHash string
		for r := range outCh {
			if r.err == nil {
				wins++
				winHash = r.st.ExpectedHash
			} else if errors.Is(r.err, ErrTargetExists) {
				existsErrs++
			} else {
				t.Fatalf("unexpected concurrent error: %v (state=%+v)", r.err, r.st)
			}
		}
		if wins != 1 || existsErrs != workers-1 {
			t.Fatalf("expected 1 win and %d TARGET_EXISTS, got wins=%d exists=%d", workers-1, wins, existsErrs)
		}
		gotHash, gotLen, err := FileDigest(filepath.Join(dstRoot, "race.bin"))
		if err != nil || gotHash != winHash || gotLen != expected[winHash] {
			t.Fatalf("winner output mismatch: gotHash=%s len=%d wantHash=%s err=%v", gotHash, gotLen, winHash, err)
		}
		assertDirFilesUnchanged(t, preserved)
		assertStagingClean(t, filepath.Join(dstRoot, ".norain-staging"))
	}

	t.Run("distinct-task-ids", func(t *testing.T) { runConcurrent(t, 12, false) })
	t.Run("same-task-id", func(t *testing.T) { runConcurrent(t, 8, true) })
}
