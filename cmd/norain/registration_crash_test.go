package main

import (
	"errors"
	"os"
	"os/exec"
	"testing"
)

func TestRegistrationInterruptedWriter(t *testing.T) {
	if dir := os.Getenv("NORAIN_TEST_WRITER_DIR"); dir != "" {
		d := profile(dir)
		_ = d.locked(func() error {
			if err := run(t.Context(), []string{"-dir", dir, "network", "request", "-name", "Concurrent"}); err == nil {
				t.Fatal("an active registration lost its lock")
			}
			os.Exit(71)
			return nil
		})
		t.Fatal("did not acquire registration lock")
	}
	d := profile(t.TempDir())
	cmd := exec.Command(os.Args[0], "-test.run=^TestRegistrationInterruptedWriter$")
	cmd.Env = append(os.Environ(), "NORAIN_TEST_WRITER_DIR="+string(d))
	var exit *exec.ExitError
	if out, err := cmd.CombinedOutput(); !errors.As(err, &exit) || exit.ExitCode() != 71 {
		t.Fatalf("test writer: %v %s", err, out)
	}
	if err := run(t.Context(), []string{"-dir", string(d), "network", "request", "-name", "Guest"}); err != nil {
		t.Fatal("could not register after writer exited", err)
	}
	if err := run(t.Context(), []string{"-dir", string(d), "networks", "add", "Other"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(d.path("write.lock")); !os.IsNotExist(err) {
		t.Fatal("compatibility lock was left behind")
	}
	if err := os.WriteFile(d.path("write.lock"), []byte("installer"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-dir", string(d), "network", "request", "-name", "Guest"}); err == nil {
		t.Fatal("overrode foreign writer")
	}
	if raw, err := os.ReadFile(d.path("write.lock")); err != nil || string(raw) != "installer" {
		t.Fatal("installer proof was replaced")
	}
}
