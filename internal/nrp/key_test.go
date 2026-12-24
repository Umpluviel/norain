package nrp

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestConcurrentInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared")
	results := make(chan error, 16)
	for i := 0; i < cap(results); i++ {
		go func() { _, err := Init(dir); results <- err }()
	}
	successes := 0
	for i := 0; i < cap(results); i++ {
		if err := <-results; err == nil {
			successes++
		} else if !os.IsExist(err) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("%d initializers succeeded", successes)
	}
	for _, role := range Roles {
		if _, err := Load(filepath.Join(dir, role)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKeyStorage(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "C1")
	file := filepath.Join(home, "device.key")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if bytes.Contains(data, []byte("PRIVATE KEY")) {
			t.Fatal("plaintext key")
		}
		if _, err := unprotectKey([]byte("-----BEGIN PRIVATE KEY-----")); err == nil {
			t.Fatal("plaintext fallback")
		}
	} else {
		if err = os.Chmod(file, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(home); err == nil || err.Error() != "UNSAFE_KEY_FILE" {
			t.Fatal("insecure permissions accepted")
		}
		if err = os.Chmod(file, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(home); err != nil {
		t.Fatal(err)
	}
	other, err := os.ReadFile(filepath.Join(root, "C2", "device.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, other, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(home); err == nil || err.Error() != "IDENTITY_MISMATCH" {
		t.Fatal("mismatched key accepted")
	}
	if err = os.WriteFile(file, []byte{0, 1, 2}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(home); err == nil {
		t.Fatal("corrupt key accepted")
	}
}
