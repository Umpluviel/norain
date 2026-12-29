package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"norain.local/norain/internal/instancelock"
)

// Exercise the actual filesystem and kernel locks. The only simulated part
// is the node, so this suite cannot signal or start any real processes.
func interruptedHandoff(t *testing.T) (Options, *journal, operations, **launch) {
	t.Helper()
	o := existing(t)
	o.Recover = true
	op, node := live(t, o)
	before, err := op.probe("", (*node).PID)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := os.MkdirTemp(o.Dir, ".install-*")
	if err != nil {
		t.Fatal(err)
	}
	j := &journal{Dir: o.Dir, Profile: o.Profile, Home: o.Home, Existing: true, Launch: *node, Before: before, OldCore: sum("old"), stage: stage}
	*node = nil
	core, err := j.acquire()
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(stage, "norain3"), "new")
	put(t, filepath.Join(stage, "docs", "guide.md"), "new guide")
	if err = j.switchFiles([]string{"docs/guide.md", "norain3"}); err != nil {
		core.Close()
		t.Fatal(err)
	}
	if err = core.Close(); err != nil {
		t.Fatal(err)
	}
	// The process and its kernel lock are gone. Nothing removed the two
	// durable names of the legacy lock or the journal describing the switch.
	assertLegacyPair(t, j)
	return o, j, op, node
}

func assertLegacyPair(t *testing.T, j *journal) os.FileInfo {
	t.Helper()
	token, lock := j.lockFiles()
	a, err := os.Lstat(token)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.Lstat(lock)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Mode().IsRegular() || !b.Mode().IsRegular() || !os.SameFile(a, b) {
		t.Fatal("legacy lock and transaction token must name one regular inode")
	}
	return a
}

// Inject only a single failed durability barrier. Other calls still reach
// the filesystem, including cleanup and the eventual retry.
func TestPowerLossBadLogDoesNotStopOldCore(t *testing.T) {
	o := existing(t)
	op, node := live(t, o)
	original := *node
	if err := os.Mkdir(filepath.Join(o.Profile, "node-errors.log"), 0700); err != nil {
		t.Fatal(err)
	}
	stopping := false
	err := o.transaction(archive(t, "norain3"), func(n int, _ string) {
		if n >= 55 {
			stopping = true
		}
	}, op)
	if err == nil || stopping || *node != original {
		t.Fatalf("unsafe log did not stop preflight: err=%v attemptedStop=%t instanceChanged=%t", err, stopping, *node != original)
	}
	assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
	for _, pattern := range []string{filepath.Join(o.Dir, ".install-*"), filepath.Join(o.Profile, "write.lock")} {
		if files, err := filepath.Glob(pattern); err != nil || len(files) > 0 {
			t.Fatal("unexpected preflight residue", files, err)
		}
	}
}

func TestPowerLossLockDurability(t *testing.T) {
	for _, failure := range []string{"none", "core", "token", "token directory", "pair", "pair directory"} {
		t.Run(failure, func(t *testing.T) {
			o := existing(t)
			stage, err := os.MkdirTemp(o.Dir, ".install-*")
			if err != nil {
				t.Fatal(err)
			}
			j := &journal{Dir: o.Dir, Profile: o.Profile, Home: o.Home, Existing: true, stage: stage}
			token, lock := j.lockFiles()
			sentinel := errors.New("injected sync failure")
			calls := []string{}
			record := func(name string) error {
				if busy, e := instancelock.Busy(o.Profile); e != nil || !busy {
					t.Fatalf("core lock missing at %s: %v", name, e)
				}
				calls = append(calls, name)
				if failure == name {
					return sentinel
				}
				return nil
			}
			state := func() string {
				if _, err := os.Lstat(lock); os.IsNotExist(err) {
					return "token"
				}
				assertLegacyPair(t, j)
				return "pair"
			}
			syncFile := func(f *os.File) error {
				kind := "core"
				if f.Name() == filepath.Join(o.Profile, "core.lock") {
					if _, err := os.Lstat(token); !os.IsNotExist(err) {
						t.Fatal("token created before core sync")
					}
				} else {
					actual, err := f.Stat()
					if err != nil {
						t.Fatal(err)
					}
					expected, err := os.Lstat(token)
					if err != nil || !os.SameFile(actual, expected) {
						t.Fatal("sync received the wrong file", err)
					}
					kind = state()
				}
				if err := record(kind); err != nil {
					return err
				}
				return f.Sync()
			}
			syncDir := func(path string) error {
				if path != o.Profile {
					t.Fatal("wrong directory", path)
				}
				if err := record(state() + " directory"); err != nil {
					return err
				}
				return syncDirectory(path)
			}
			core, err := j.acquireWith(false, syncFile, syncDir)
			want := []string{"core", "token", "token directory", "pair", "pair directory"}
			if failure == "none" {
				if err != nil || core == nil {
					t.Fatal("acquire failed", err)
				}
				if !slices.Equal(calls, want) {
					t.Errorf("wrong sync order %v", calls)
				}
			} else {
				if core != nil || !errors.Is(err, sentinel) {
					t.Fatalf("sync error lost: %v", err)
				}
				count := slices.Index(want, failure) + 1
				if len(calls) < count || !slices.Equal(calls[:count], want[:count]) {
					t.Fatalf("wrong sync prefix %v", calls)
				}
				if busy, err := instancelock.Busy(o.Profile); err != nil || busy {
					t.Fatalf("left core busy: %v", err)
				}
				if _, e := os.Lstat(lock); !os.IsNotExist(e) {
					assertLegacyPair(t, j)
				}
				core, err = j.acquireWith(true, (*os.File).Sync, syncDirectory)
				if err != nil {
					t.Fatal("retry after failed sync", err)
				}
			}
			assertLegacyPair(t, j)
			if err = j.release(core); err != nil {
				t.Fatal(err)
			}
			assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
		})
	}
}

func TestPowerLossResumeSyncFailure(t *testing.T) {
	for _, failure := range []string{"core", "pair", "directory"} {
		t.Run(failure, func(t *testing.T) {
			o, j, op, node := interruptedHandoff(t)
			cause := errors.New("interrupted while revalidating previous lock")
			syncFile := func(f *os.File) error {
				kind := "pair"
				if f.Name() == filepath.Join(o.Profile, "core.lock") {
					kind = "core"
				}
				if failure == kind {
					return cause
				}
				return f.Sync()
			}
			syncDir := func(path string) error {
				if path != o.Profile {
					t.Fatal("unexpected directory", path)
				}
				if failure == "directory" {
					return cause
				}
				return syncDirectory(path)
			}
			core, err := j.acquireWith(true, syncFile, syncDir)
			if core != nil || !errors.Is(err, cause) {
				t.Fatal("missing sync failure", err)
			}
			assertLegacyPair(t, j)
			if busy, e := instancelock.Busy(o.Profile); e != nil || busy {
				t.Fatal("left core busy", e)
			}
			if err = o.transaction(archive(t, "norain3"), quiet, op); err != nil || *node == nil {
				t.Fatal("retry failed", err)
			}
		})
	}
}

func TestPowerLossWriterWinsBeforeLink(t *testing.T) {
	o := existing(t)
	stage, err := os.MkdirTemp(o.Dir, ".install-*")
	if err != nil {
		t.Fatal(err)
	}
	j := &journal{Dir: o.Dir, Home: o.Home, Profile: o.Profile, Existing: true, stage: stage}
	_, lock := j.lockFiles()
	// A legacy writer only knows write.lock. It can claim that path
	// between the kernel-lock check and our atomic link operation.
	claim := func(path string) error {
		if err := syncDirectory(path); err != nil {
			return err
		}
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal("writer should have claimed an absent path", err)
		}
		return f.Close()
	}
	core, err := j.acquireWith(false, (*os.File).Sync, claim)
	if core != nil || err == nil {
		t.Fatal("silently took over another writer")
	}
	assertContents(t, lock, "")
	if busy, e := instancelock.Busy(o.Profile); e != nil || busy {
		t.Fatal("left core busy", e)
	}
	assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
}

func TestPowerLossReplacedTokenBeforeLink(t *testing.T) {
	o := existing(t)
	stage, err := os.MkdirTemp(o.Dir, ".install-*")
	if err != nil {
		t.Fatal(err)
	}
	j := &journal{Dir: o.Dir, Home: o.Home, Profile: o.Profile, Existing: true, stage: stage}
	token, lock := j.lockFiles()
	swap := func(path string) error {
		if err := syncDirectory(path); err != nil {
			return err
		}
		// Windows disallows renaming this open file. A writer can still
		// change its contents, invalidating the empty ownership token.
		if runtime.GOOS != "windows" {
			if err := os.Rename(token, token+".saved"); err != nil {
				return err
			}
		}
		return os.WriteFile(token, []byte("another writer"), 0600)
	}
	core, err := j.acquireWith(false, (*os.File).Sync, swap)
	if core != nil {
		core.Close()
	}
	if err == nil || core != nil {
		t.Fatal("accepted a replaced token")
	}
	assertContents(t, token, "another writer")
	if _, err := os.Lstat(lock); !os.IsNotExist(err) {
		t.Fatalf("published a foreign token as the writer lock: %v", err)
	}
	if busy, err := instancelock.Busy(o.Profile); busy || err != nil {
		t.Fatalf("did not release the kernel lock: %v", err)
	}
}

func TestPowerLossCoreLockRace(t *testing.T) {
	o, j, op, node := interruptedHandoff(t)
	payload := archive(t, "norain3")
	competitor, err := instancelock.Acquire(o.Profile)
	if err != nil {
		t.Fatal(err)
	}
	err = o.transaction(payload, quiet, op)
	if closeErr := competitor.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, instancelock.ErrBusy) || *node != nil {
		t.Fatalf("expected busy profile, got %v", err)
	}
	assertLegacyPair(t, j)
	assertContents(t, filepath.Join(o.Dir, "norain3"), "new")
	assertContents(t, filepath.Join(o.Dir, "docs", "guide.md"), "new guide")
	if err = o.transaction(payload, quiet, op); err != nil || *node == nil {
		t.Fatalf("retry: %v", err)
	}
	assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
	assertContents(t, filepath.Join(o.Dir, "docs", "guide.md"), "old guide")
}

// An offline upgrade can lose power after creating both lock names but
// before replacing "prepared" with "locked". Neither phase has any edits.
func TestPowerLossBeforeFirstEdit(t *testing.T) {
	for _, phase := range []string{"prepared", "locked"} {
		t.Run(phase, func(t *testing.T) {
			o := existing(t)
			o.Recover = true
			stage, err := os.MkdirTemp(o.Dir, ".install-*")
			if err != nil {
				t.Fatal(err)
			}
			j := &journal{Dir: o.Dir, Profile: o.Profile, Home: o.Home, Existing: true, OldCore: sum("old"), stage: stage}
			if err = j.save("prepared"); err != nil {
				t.Fatal(err)
			}
			core, err := j.acquire()
			if err != nil {
				t.Fatal(err)
			}
			if phase == "locked" {
				if err = j.save(phase); err != nil {
					core.Close()
					t.Fatal(err)
				}
			}
			if err = core.Close(); err != nil {
				t.Fatal(err)
			}
			competitor, err := instancelock.Acquire(o.Profile)
			if err != nil {
				t.Fatal(err)
			}
			payload := archive(t, "norain3")
			err = o.install(payload, quiet, ok)
			if closeErr := competitor.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			if !errors.Is(err, instancelock.ErrBusy) {
				t.Fatalf("recovery ignored competing core: %v", err)
			}
			assertLegacyPair(t, j)
			if err = o.install(payload, quiet, ok); err != nil {
				t.Fatal(err)
			}
			token, lock := j.lockFiles()
			for _, p := range []string{token, lock, stage} {
				if _, e := os.Lstat(p); !os.IsNotExist(e) {
					t.Fatalf("left %q: %v", p, e)
				}
			}
			assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
		})
	}
}

func TestPowerLossCrossDirectoryRollback(t *testing.T) {
	o, j, op, node := interruptedHandoff(t)
	// Interrupt the reverse pass immediately after moving the executable
	// out of previous/. Recovery must accept the completed rename without
	// requiring that backup to exist, and still restore previous/docs/.
	if err := j.save("restoring"); err != nil {
		t.Fatal(err)
	}
	if err := j.undo(j.Files[len(j.Files)-1]); err != nil {
		t.Fatal(err)
	}
	assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
	assertContents(t, filepath.Join(o.Dir, "docs", "guide.md"), "new guide")
	assertContents(t, filepath.Join(j.stage, "previous", "docs", "guide.md"), "old guide")
	put(t, filepath.Join(o.Profile, "network.nri"), "newer revocations")
	if err := o.transaction(archive(t, "norain3"), quiet, op); err != nil || *node == nil {
		t.Fatalf("resume reverse pass: %v", err)
	}
	assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
	assertContents(t, filepath.Join(o.Dir, "docs", "guide.md"), "old guide")
	assertContents(t, filepath.Join(o.Profile, "network.nri"), "newer revocations")
}

func TestPowerLossInvalidToken(t *testing.T) {
	o, j, op, node := interruptedHandoff(t)
	token, lock := j.lockFiles()
	if err := os.Remove(token); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" {
		// Following this symlink would make the two names appear identical.
		if err := os.Symlink(lock, token); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Mkdir(token, 0700); err != nil {
		t.Fatal(err)
	}
	if err := o.transaction(archive(t, "norain3"), quiet, op); err == nil || *node != nil {
		t.Fatal("accepted invalid lock evidence")
	}
	if _, err := os.Lstat(lock); err != nil {
		t.Fatal("lost unproven legacy lock", err)
	}
	if _, err := os.Lstat(token); err != nil {
		t.Fatal("removed untrusted token", err)
	}
	assertContents(t, filepath.Join(o.Dir, "norain3"), "new")
}

func TestPowerLossLockOwnership(t *testing.T) {
	for _, scenario := range []string{"both names", "token only", "foreign writer", "foreign writer without token"} {
		t.Run(scenario, func(t *testing.T) {
			o, j, op, node := interruptedHandoff(t)
			token, lock := j.lockFiles()
			if scenario != "both names" {
				if err := os.Remove(lock); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "foreign writer without token" {
				if err := os.Remove(token); err != nil {
					t.Fatal(err)
				}
			}
			foreign := scenario == "foreign writer" || scenario == "foreign writer without token"
			if foreign {
				put(t, lock, "other writer")
			}
			// Pin the original inode on Linux so an unlink/recreate sequence
			// cannot pass the identity check through inode number reuse.
			var original os.FileInfo
			if runtime.GOOS == "linux" && scenario == "both names" {
				f, err := os.Open(token)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				original, err = f.Stat()
				if err != nil {
					t.Fatal(err)
				}
			}
			checked := false
			op.identity = func(string, health) error {
				if foreign {
					t.Fatal("restored files under another writer's lock")
				}
				if busy, err := instancelock.Busy(o.Profile); err != nil || !busy {
					t.Fatalf("missing core lock: %v", err)
				}
				held := assertLegacyPair(t, j)
				if original != nil && !os.SameFile(original, held) {
					t.Fatal("released and recreated an existing legacy lock")
				}
				assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
				assertContents(t, filepath.Join(o.Dir, "docs", "guide.md"), "old guide")
				checked = true
				return nil
			}
			err := o.transaction(archive(t, "norain3"), quiet, op)
			if foreign {
				if err == nil || *node != nil {
					t.Fatal("unexpected success with external writer")
				}
				assertContents(t, lock, "other writer")
				assertContents(t, filepath.Join(o.Dir, "norain3"), "new")
				if _, e := loadJournal(o.Dir); e != nil {
					t.Fatal("lost recovery evidence", e)
				}
				return
			}
			if err != nil || !checked || *node == nil {
				t.Fatalf("recovery failed: %v", err)
			}
			for _, p := range []string{token, lock, j.stage} {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("left %q: %v", p, err)
				}
			}
			if busy, err := instancelock.Busy(o.Profile); err != nil || busy {
				t.Fatalf("core lock still held: %v", err)
			}
		})
	}
}
