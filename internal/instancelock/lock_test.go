package instancelock

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBusyIsReadOnly(t *testing.T) {
	dir := t.TempDir()
	if busy, err := Busy(dir); busy || err != nil {
		t.Fatalf("empty profile: busy=%v err=%v", busy, err)
	}
	path := filepath.Join(dir, "core.lock")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only probe created a lock: %v", err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := Busy(dir); err == nil {
		t.Fatal("accepted directory in place of a lock file")
	}
	if f, err := Acquire(dir); err == nil {
		f.Close()
		t.Fatal("locked a directory")
	}
}

func TestCrossProcessLock(t *testing.T) {
	if dir := os.Getenv("NORAIN_TEST_INSTANCE_DIR"); dir != "" {
		if os.Getenv("NORAIN_TEST_INSTANCE_MODE") == "crash" {
			f, err := Acquire(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			os.Exit(42) // Simulate a crash without running any defers.
		}
		if busy, err := Busy(dir); !busy || err != nil {
			t.Fatalf("busy=%v err=%v", busy, err)
		}
		if f, err := Acquire(dir); !errors.Is(err, ErrBusy) {
			if f != nil {
				f.Close()
			}
			t.Fatalf("expected ErrBusy, got %v", err)
		}
		return
	}

	dir := t.TempDir()
	child := func(mode string, code int) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCrossProcessLock$")
		cmd.Env = append(os.Environ(), "NORAIN_TEST_INSTANCE_DIR="+dir, "NORAIN_TEST_INSTANCE_MODE="+mode)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code {
			t.Fatalf("%s: expected exit code %d, got %v: %s", mode, code, err, out)
		}
	}
	f, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	child("blocked", 0)
	other, err := Acquire(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	child("crash", 42)
	if busy, err := Busy(dir); busy || err != nil {
		t.Fatalf("after crash: busy=%v err=%v", busy, err)
	}
	resumed, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	resumed.Close()
}
