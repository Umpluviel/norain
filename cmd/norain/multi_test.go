package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

func TestAppProxyCLIStatusWithoutSystemTunnel(t *testing.T) {
	d, _, _ := testOwner(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- d.up(ctx, []string{"-loopback", "-family", "4"}, false) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(12 * time.Second):
			t.Error("shutdown timeout")
		}
	}()
	if err := d.upgrade([]string{"health", "-timeout", "12s", "-json"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"-dir", string(d), "proxy", "app", "status", "-json"}); err != nil {
		t.Fatalf("new userspace profile should report an unconfigured local proxy: %.140s", err)
	}
}

// Serve a test endpoint owned by this process. Even when the peer over-shares,
// a normal desktop refresh must not display credentials.
func TestAppProxyCLIRequestsAndCredentials(t *testing.T) {
	d := profile(t.TempDir())
	const token = "isolated-control-test-token-not-for-production"
	var calls atomic.Int32
	var broken atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		var q struct {
			Action, Peer string
			Port         uint16
			Startup      bool
		}
		if req.Method != "POST" || req.URL.Path != "/api" || req.Header.Get("Authorization") != "Bearer "+token ||
			json.NewDecoder(req.Body).Decode(&q) != nil {
			http.Error(w, "unexpected control request", http.StatusBadRequest)
			return
		}
		switch q.Action {
		case "app-start":
			if q.Peer != "Gateway" || q.Port != 17890 || !q.Startup {
				t.Error("start lost requested listener, exit or startup preference")
			}
		case "app-startup":
			if q.Startup {
				t.Error("did not disable startup")
			}
		case "app-status", "app-credentials", "app-stop", "app-revoke":
		default:
			t.Errorf("unexpected action %q", q.Action)
		}
		if broken.Load() {
			io.WriteString(w, `{"AppProxy":{"Configured":false,"Error":"app-proxy.key 无效"}}`)
			return
		}
		io.WriteString(w, `{"AppProxy":{"Configured":true,"Address":"127.0.0.1:17890","User":"local-app-user","Password":"private-app-example"}}`)
	}))
	defer srv.Close()
	ep := endpoint{Addr: srv.Listener.Addr().String(), Token: token, PID: os.Getpid()}
	if err := identity.Write(d.path("control.key"), ep); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"start", "-exit", "Gateway", "-port", "17890", "-startup", "-json"},
		{"startup", "off", "-json"}, {"status"}, {"status", "-json"},
		{"credentials", "-json"}, {"credentials"}, {"stop", "-json"}, {"revoke", "-json"},
	} {
		var b bytes.Buffer
		if err := d.appProxyCommand(t.Context(), args, &b); err != nil {
			t.Fatal(args, err)
		}
		show := args[0] == "credentials"
		if strings.Contains(b.String(), "local-app-user") != show || strings.Contains(b.String(), "private-app-example") != show ||
			!strings.Contains(b.String(), "127.0.0.1:17890") || strings.Contains(b.String(), token) {
			t.Fatalf("wrong output or credential disclosure for %v", args)
		}
		if args[len(args)-1] == "-json" && !json.Valid(b.Bytes()) {
			t.Fatal("malformed CLI response")
		}
	}
	broken.Store(true)
	var diagnosis bytes.Buffer
	if err := d.appProxyCommand(t.Context(), []string{"status"}, &diagnosis); err != nil || !strings.Contains(diagnosis.String(), "app-proxy.key") {
		t.Fatal("configuration error hidden as a new profile", err)
	}
	before := calls.Load()
	for _, args := range [][]string{
		{}, {"unknown"}, {"start"}, {"start", "-exit", "Gateway", "-port", "65536"},
		{"start", "-exit", "Gateway", "-port", "-1"}, {"startup", "maybe"}, {"stop", "other"},
	} {
		if err := run(t.Context(), append([]string{"-dir", string(d), "proxy", "app"}, args...)); err == nil {
			t.Fatalf("accepted invalid arguments %v", args)
		}
	}
	ep.PID++
	if err := identity.Write(d.path("control.key"), ep); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-dir", string(d), "proxy", "app", "credentials"}); err == nil {
		t.Fatal("accepted unrelated endpoint")
	}
	if calls.Load() != before {
		t.Fatal("unexpected request for invalid arguments or stale PID")
	}
}
