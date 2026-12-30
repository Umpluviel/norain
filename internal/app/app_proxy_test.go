package app

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppProxyRequiresAuthorizedExit(t *testing.T) {
	a, _ := preferenceFixture(t, "")
	if _, err := a.Do(t.Context(), Request{Action: "app-start", Peer: "offline"}); err == nil {
		t.Fatal("started application proxy without a grant")
	}
	r, err := a.Do(t.Context(), Request{Action: "app-status"})
	if err != nil || r.AppProxy == nil || r.AppProxy.Configured || r.AppProxy.Running || r.AppProxy.Password != "" {
		t.Fatal("new profile should have no application proxy", err)
	}
}

func TestAppProxyRevokeProtectsUnrelatedDirectory(t *testing.T) {
	a, _ := preferenceFixture(t, "")
	path := filepath.Join(a.dir, "app-proxy.key")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAppProxy(a.dir); err == nil {
		t.Fatal("approved a directory as credentials")
	}
	if _, err := a.Do(t.Context(), Request{Action: "app-revoke"}); err == nil {
		t.Fatal("removed unrelated directory")
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatal("unrelated directory lost")
	}
}

func TestAppProxyRestartAndPortConflict(t *testing.T) {
	a := appProxyMesh(t, "restart")
	call := func(q Request) *AppProxyStatus {
		t.Helper()
		v, err := a.Do(t.Context(), q)
		if err != nil || v.AppProxy == nil {
			t.Fatalf("%s: %v", q.Action, err)
		}
		return v.AppProxy
	}
	waitExit := func() {
		t.Helper()
		until := time.Now().Add(20 * time.Second)
		for time.Now().Before(until) {
			for _, exit := range callStateExits(t, a) {
				if exit.Device == "Gateway" && exit.State == "ready" {
					return
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("gateway not ready")
	}
	waitExit()
	enabled := call(Request{Action: "app-start", Peer: "Gateway", Startup: true})
	if !enabled.Running || !enabled.Startup || enabled.Password != "" || enabled.User != "" {
		t.Fatal("application proxy not ready or credentials disclosed")
	}
	key := call(Request{Action: "app-credentials"})
	if err := ValidateAppProxy(a.dir); err != nil {
		t.Fatal(err)
	}
	restart := func(occupyPort bool) {
		t.Helper()
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		if occupyPort {
			other, err := net.Listen("tcp4", key.Address)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { other.Close() })
		}
		next, err := New(t.Context(), a.node, a.r, a.dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { next.Close() })
		a = next
	}
	restart(false)
	reloaded := call(Request{Action: "app-credentials"})
	if !reloaded.Running || reloaded.Address != key.Address || reloaded.Password != key.Password {
		t.Fatal("did not restore the selected port and credential")
	}
	restart(true)
	conflict := call(Request{Action: "app-status"})
	if conflict.Running || !conflict.Startup || conflict.Error == "" {
		t.Fatal("automatic startup unexpectedly switched port")
	}
	waitExit()
	if _, err := a.Do(t.Context(), Request{Action: "app-start", Peer: "Gateway", Port: key.Port}); err == nil {
		t.Fatal("manually selected port was replaced")
	}
	started := call(Request{Action: "app-start", Peer: "Gateway", Startup: true})
	if started.Port == key.Port || !started.Running || started.Error != "" {
		t.Fatal("manual auto port selection failed")
	}
	stopped := call(Request{Action: "app-stop"})
	if stopped.Running || stopped.Startup {
		t.Fatal("stopping did not disable startup")
	}
	restart(false)
	if s := call(Request{Action: "app-status"}); s.Running || s.Startup || !s.Configured {
		t.Fatal("stopped proxy resurrected on startup")
	}
	if s := call(Request{Action: "app-startup", Startup: true}); !s.Startup || s.Running {
		t.Fatal("startup preference unexpectedly enabled a live listener")
	}
	// A different profile with identical member names and IPs must not
	// restore these credentials, even if its user copies the entire file.
	other := appProxyMesh(t, "other")
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(a.dir, "app-proxy.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(other.dir, "app-proxy.key"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	wrong, err := New(t.Context(), other.node, other.r, other.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()
	if s, err := wrong.Do(t.Context(), Request{Action: "app-status"}); err != nil || s.AppProxy.Running || s.AppProxy.Error == "" {
		t.Fatal("copied credentials were accepted by another profile")
	}
	if _, err := wrong.Do(t.Context(), Request{Action: "app-credentials"}); err == nil {
		t.Fatal("exposed a different profile's credentials")
	}
}

func callStateExits(t *testing.T, a *Runtime) []ExitView {
	t.Helper()
	r, err := a.Do(t.Context(), Request{Action: "state"})
	if err != nil {
		t.Fatal(err)
	}
	return r.State.Exits
}
