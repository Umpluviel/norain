package statefile

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestReadSnapshotWindowsSharing(t *testing.T) {
	for _, tc := range []string{"transient", "persistent"} {
		t.Run(tc, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "forward-runtime.json")
			const original = `{"instance":"temporary"}`
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			p, err := windows.UTF16PtrFromString(path)
			if err != nil {
				t.Fatal(err)
			}
			h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
			if err != nil {
				t.Fatal(err)
			}
			release := sync.OnceFunc(func() { _ = windows.CloseHandle(h) })
			defer release()
			if _, _, err := readSnapshot(path, 64<<10); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				t.Fatalf("expected sharing conflict before retry, got %v", err)
			}
			if tc == "transient" {
				timer := time.AfterFunc(60*time.Millisecond, release)
				defer timer.Stop()
			}
			data, info, err := ReadSnapshot(path, 64<<10)
			if tc == "transient" {
				if err != nil || info == nil || string(data) != original {
					t.Fatalf("transient: %q %v %v", data, info, err)
				}
			} else if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || data != nil || info != nil {
				t.Fatalf("persistent error lost: %q %v %v", data, info, err)
			}
			release()
			if _, _, err = ReadSnapshot(path, 1); err == nil {
				t.Fatal("oversize snapshot accepted")
			}
			if _, _, err = ReadSnapshot(filepath.Dir(path), 64<<10); err == nil {
				t.Fatal("directory accepted")
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != original {
				t.Fatalf("original changed: %q %v", got, err)
			}
		})
	}
}
