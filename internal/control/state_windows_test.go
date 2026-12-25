package control

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControlStateReplacementWithReader(t *testing.T) {
	for _, transient := range []bool{true, false} {
		name := "held"
		if transient {
			name = "released"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := NewStore("lab", "", dir)
			s.SetDeviceRole("C2", "client")
			if err := s.LastPersistError(); err != nil {
				t.Fatal(err)
			}
			// os.Open on Windows omits FILE_SHARE_DELETE. Keep the initial
			// snapshot open across the second write performed by client startup.
			f, err := os.Open(s.path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if transient {
				timer := time.AfterFunc(60*time.Millisecond, func() { _ = f.Close() })
				defer timer.Stop()
			}
			s.SetQuorum(false)
			w := s.Warnings()
			if transient {
				if w.PersistError != "" || w.PersistErrorCount != 0 {
					t.Fatalf("transient failure: %+v", w)
				}
			} else if w.PersistError == "" || w.PersistErrorCount != 1 {
				t.Fatalf("expected a single persistent failure: %+v", w)
			}
			data, err := os.ReadFile(s.path)
			if err != nil {
				t.Fatal(err)
			}
			var snap persistedState
			if err := json.Unmarshal(data, &snap); err != nil || snap.Admin.Quorum != !transient || snap.DeviceRoles["C2"] != "client" {
				t.Fatalf("wrong snapshot after replacement: quorum=%v err=%v", snap.Admin.Quorum, err)
			}
			if files, err := filepath.Glob(filepath.Join(dir, "control-state-*.tmp")); err != nil || len(files) != 0 {
				t.Fatalf("temporary state files: %v err=%v", files, err)
			}
		})
	}
}
