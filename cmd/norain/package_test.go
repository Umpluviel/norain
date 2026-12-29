package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUpgradeFetchHTTPS(t *testing.T) {
	const payload = "isolated release fixture"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	var cleartext atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleartext.Add(1)
		io.WriteString(w, payload)
	}))
	defer plain.Close()

	dir := t.TempDir()
	out := filepath.Join(dir, "installer")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/file", http.StatusTemporaryRedirect)
		case "/downgrade":
			http.Redirect(w, r, plain.URL, http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/oversize":
			w.Header().Set("Content-Length", fmt.Sprint(packageLimit+1))
		case "/truncated":
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)+1))
			io.WriteString(w, payload)
		case "/bad":
			io.WriteString(w, "different artifact")
		case "/existing":
			if err := os.WriteFile(out, []byte("concurrent writer"), 0600); err != nil {
				t.Error(err)
			}
			io.WriteString(w, payload)
		case "/file":
			io.WriteString(w, payload)
		default:
			w.WriteHeader(http.StatusPartialContent)
			io.WriteString(w, payload)
		}
	}))
	defer server.Close()
	// Non-parallel test. Trust only the test TLS certificate for this command.
	previous := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = previous }()

	fetch := func(path, file string) (string, error) {
		var result bytes.Buffer
		err := packageCommand([]string{"fetch", "-url", server.URL + path, "-out", file, "-sha256", digest}, &result)
		return result.String(), err
	}
	for _, p := range []string{"/downgrade", "/loop", "/oversize", "/truncated", "/bad", "/partial"} {
		if msg, err := fetch(p, out); err == nil || msg != "" {
			t.Errorf("%s must fail before publication, got %q %v", p, msg, err)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatalf("%s left temporary or published files: %v %v", p, files, err)
		}
	}
	if cleartext.Load() != 0 {
		t.Fatal("followed an HTTP redirect")
	}
	if _, err := fetch("/existing", out); err == nil {
		t.Fatal("overwrote a concurrent download")
	}
	if data, err := os.ReadFile(out); err != nil || string(data) != "concurrent writer" {
		t.Fatalf("concurrent download changed: %q %v", data, err)
	}
	target := filepath.Join(dir, "升级包 2")
	if msg, err := fetch("/redirect", target); err != nil || !strings.Contains(msg, digest) {
		t.Fatalf("valid HTTPS download failed: %q %v", msg, err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != payload {
		t.Fatalf("published wrong data: %q %v", data, err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 2 {
		t.Fatalf("unexpected files: %v %v", files, err)
	}
}
