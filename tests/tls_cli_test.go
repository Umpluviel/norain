package tests

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the installed command protocol against a temporary, user-space
// loopback node. No CA, DNS provider or system proxy is contacted.
func TestPublicTLSCommands(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "norain.exe")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", exe, "../cmd/norain").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, exe, append([]string{"-dir", filepath.Join(dir, "network")}, args...)...)
	}
	if out, err := cmd("network", "create", "-name", "Test").CombinedOutput(); err != nil {
		t.Fatalf("create: %v %s", err, out)
	}
	core := cmd("up", "-loopback", "-family", "4")
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := cmd("stop").CombinedOutput(); err != nil {
			_ = core.Process.Kill()
		}
		_ = core.Wait()
	}()
	var list []byte
	for deadline := time.Now().Add(12 * time.Second); ; {
		var err error
		if list, err = cmd("proxy", "list").CombinedOutput(); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("loopback startup: %v %s", err, list)
		}
		time.Sleep(100 * time.Millisecond)
	}
	out, err := cmd("proxy", "tls", "status", "-json").CombinedOutput()
	if err != nil {
		t.Fatalf("TLS status: %v %.160s", err, out)
	}
	var current struct {
		Host              string
		Managed, Renewing bool
		DaysLeft          int
	}
	var state struct{ TLS json.RawMessage }
	if json.Unmarshal(list, &state) != nil || json.Unmarshal(state.TLS, &current) != nil || current.Managed || current.Host != "" {
		t.Fatal("new profile should report an inactive TLS listener in proxy list")
	}
	if json.Unmarshal(out, &current) != nil || current.Managed || current.Renewing || current.Host != "" || !strings.Contains(string(out), `"DaysLeft"`) {
		t.Fatal("unexpected initial certificate status")
	}
	temp := filepath.Join(dir, "subscription.yaml")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"tls", "issue", "-bind", "192.0.2.1", "-directory", "https://127.0.0.1:1/acme"}, "-agree-tos"},
		{[]string{"tls", "status", "extra"}, "proxy tls"},
		{[]string{"export", "-label", "missing", "-exit", "Test", "-out", temp}, "-exit"},
		{[]string{"reissue"}, "-label"},
		{[]string{"export", "-label", "missing", "-out", temp}, ""},
	} {
		out, err := cmd(append([]string{"proxy"}, tc.args...)...).CombinedOutput()
		if err == nil || !strings.Contains(string(out), tc.want) {
			t.Fatalf("expected failure for %v with %q, got %v %.160s", tc.args, tc.want, err, out)
		}
	}
	if _, err := os.Stat(temp); !os.IsNotExist(err) {
		t.Fatal("unexpected subscription export")
	}
}
