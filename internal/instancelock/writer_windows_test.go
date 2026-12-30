package instancelock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWriterWindowsStorage(t *testing.T) {
	dir := filepath.Join(t.TempDir(), strings.Repeat("目录", 52), strings.Repeat("网络", 55), strings.Repeat("A", 40))
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	w, err := AcquireWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "write.lock")
	// Simulate a volume that cannot create hard links. Exercise real
	// Windows exclusive creation and deletion on last handle close.
	f, err := transientMarker(path, windows.ERROR_NOT_SUPPORTED)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = os.Lstat(path); err != nil {
		t.Fatal("legacy installer cannot see marker", err)
	}
	if another, e := transientMarker(path, windows.ERROR_INVALID_FUNCTION); e == nil {
		another.Close()
		t.Fatal("replaced an occupied marker")
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("transient lock not released", err)
	}
	if _, e := transientMarker(path, os.ErrPermission); !errors.Is(e, os.ErrPermission) {
		t.Fatal("masked permission failure")
	}
}
