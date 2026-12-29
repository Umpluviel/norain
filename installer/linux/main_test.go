//go:build linux && installer

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// This test never executes the embedded program. An invalid digest must
// fail before any directory is created or an installation is inspected.
func TestRequirePayloadDigest(t *testing.T) {
	old := payloadSHA256
	t.Cleanup(func() { payloadSHA256 = old })
	var o options
	o.Dir = filepath.Join(t.TempDir(), "installation")
	for _, hash := range []string{"", "abc", strings.Repeat("0", 64)} {
		payloadSHA256 = hash
		if err := o.install(nil); err == nil || !strings.Contains(err.Error(), "摘要") {
			t.Fatalf("accepted invalid digest %q: %v", hash, err)
		}
		if _, err := os.Lstat(o.Dir); !os.IsNotExist(err) {
			t.Fatal("invalid digest created installation")
		}
	}
}

func TestSetupRejectsConcurrentInstaller(t *testing.T) {
	old := payloadSHA256
	t.Cleanup(func() { payloadSHA256 = old })
	payloadSHA256 = fmt.Sprintf("%X", sha256.Sum256(payload))
	var o options
	o.Dir = t.TempDir()
	dir, err := os.Open(o.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err = unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err = o.install(nil); err == nil || !strings.Contains(err.Error(), "独占安装目录") {
		t.Fatalf("second installer should be rejected, got %v", err)
	}
}
