package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
)

// Verify the external CLI contract, including byte-preserving export, without
// opening a public listener or contacting a real certificate authority.
func TestPublicProxyControl(t *testing.T) {
	d := profile(t.TempDir())
	doc := "mixed-port: 7890\n# 测试\n" + strings.Repeat("# example\n", 70000)
	token := strings.Repeat("x", 48)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req app.Request
		if r.Header.Get("Authorization") != "Bearer "+token || r.Method != "POST" || r.URL.Path != "/api" || json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Error("invalid local request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var reply app.Reply
		switch req.Action {
		case "tls-issue":
			o := req.TLS
			if o == nil || o.Host != "proxy.example.org" || o.Bind != "192.0.2.1" || o.PublicIP != "192.0.2.2" || o.Port != 20001 || o.HTTPS != 20002 || o.Challenge != "dns-01" || o.DNSHook != "/local/test-hook" || o.Email != "test@example.org" || o.Directory != "https://ca.invalid/directory" || !o.AgreeTOS {
				t.Error("TLS options were lost")
			}
		case "export":
			if req.Label != "device" || req.Peer != "" {
				t.Error("incorrect public ticket")
			}
			reply.Message = doc
		default:
			t.Errorf("unexpected action %s", req.Action)
		}
		json.NewEncoder(w).Encode(reply)
	}))
	defer server.Close()
	if err := identity.Write(d.path("control.key"), endpoint{Addr: server.Listener.Addr().String(), Token: token, PID: os.Getpid(), CoreVersion: version}); err != nil {
		t.Fatal(err)
	}
	command := func(args ...string) error {
		return run(t.Context(), append([]string{"-dir", string(d), "proxy"}, args...))
	}
	if err := command("tls", "issue", "-host", "proxy.example.org", "-bind", "192.0.2.1", "-public-ip", "192.0.2.2", "-port", "20001", "-https", "20002", "-email", "test@example.org", "-challenge", "dns-01", "-dns-hook", "/local/test-hook", "-directory", "https://ca.invalid/directory", "-agree-tos"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "profile.yaml")
	if err := command("export", "-out", path, "-label", "device"); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != doc {
		t.Fatal("subscription truncated or altered", err)
	}
	if err := os.WriteFile(path, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := command("export", "-out", path, "-label", "device"); err == nil {
		t.Fatal("overwrote existing subscription")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "preserve" {
		t.Fatal("existing output was changed", err)
	}
}
