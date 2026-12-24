package app

import (
	"norain.local/norain/internal/config"
	"path/filepath"
	"testing"
)

func TestConcurrentAPISnapshots(t *testing.T) {
	root := filepath.Join(t.TempDir(), "preview")
	for i := 0; i < 16; i++ {
		t.Run("reader", func(t *testing.T) {
			t.Parallel()
			role := []string{"C1", "S1"}[i%2]
			for range 25 {
				result, err := Execute(role, []string{"lab", "init", "--dry-run", "--home", root})
				if err != nil {
					t.Fatal(err)
				}
				devices := result["devices"].([]string)
				if devices[0] != "S1" {
					t.Fatal("device registry was modified by an API caller")
				}
				devices[0] = "local edit"
				result, err = Execute(role, []string{"config", "schema"})
				if err != nil {
					t.Fatal(err)
				}
				fields := result["fields"].([]config.Field)
				if fields[0].Key != "network.locators" {
					t.Fatal("config schema was modified by an API caller")
				}
				fields[0].Key = "local edit"
				if _, err := Execute(role, []string{"config", "validate", "--config", "../../configs/advanced.toml"}); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
