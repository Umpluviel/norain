package transfer

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestM02CrossDeviceRetryRequiresFreshAuthorization(t *testing.T) {
	root := t.TempDir()
	part, dst := filepath.Join(root, "payload"), filepath.Join(root, "result")
	if err := os.WriteFile(part, []byte("test content"), 0600); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	denied := errors.New("GRANT_REQUIRED")
	err := CommitWithFallback(part, dst, func(src, target string) error {
		attempts++
		if attempts == 1 {
			if runtime.GOOS == "windows" {
				return syscall.Errno(17)
			}
			return syscall.Errno(18)
		}
		data, err := os.ReadFile(src)
		if src == part || target != dst || err != nil || string(data) != "test content" {
			t.Fatalf("bad fallback copy: %q, %v", data, err)
		}
		return denied
	})
	if attempts != 2 || !errors.Is(err, denied) {
		t.Fatalf("commit attempts=%d err=%v", attempts, err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("unexpected destination: %v", err)
	}
	if data, err := os.ReadFile(part); err != nil || string(data) != "test content" {
		t.Fatal("original stage lost")
	}
	if files, err := os.ReadDir(filepath.Join(root, ".norain-staging")); err != nil || len(files) != 0 {
		t.Fatalf("fallback cleanup: %v, %v", files, err)
	}
}
