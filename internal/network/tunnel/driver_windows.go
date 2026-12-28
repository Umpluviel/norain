package tunnel

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Check the DLL from the official 0.14.1 binary archive before loading it.
func checkDriver() error {
	want := map[string]string{
		"amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
		"arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	data, e := os.ReadFile(filepath.Join(filepath.Dir(exe), "wintun.dll"))
	if e != nil {
		return e
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != want[runtime.GOARCH] {
		return fmt.Errorf("expected official Wintun 0.14.1 for %s", runtime.GOARCH)
	}
	return nil
}
