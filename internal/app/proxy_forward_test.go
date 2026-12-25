package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/routing"
)

func TestForwardDryRunAndScope(t *testing.T) {
	home := t.TempDir()
	file := filepath.Join(home, "routes.toml")
	if e := os.WriteFile(file, []byte("[features]\nproxy=true\n[policy]\ndefault=\"deny\"\nroutes=[\"10 proxy:S1 service.test 443\"]\n"), 0600); e != nil {
		t.Fatal(e)
	}
	out := run(t, "C1", 0, "proxy", "forward", "--home", home, "--protocol", "nrp", "--endpoint", "S1", "--allow", "service.test:443", "--config", file, "--dry-run")
	if out["listen"] != "127.0.0.1:1080" || out["network_io"] != false {
		t.Fatal(out)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected dry-run files %v: %v", entries, err)
	}
	for _, bad := range []map[string]string{{"--allow": ""}, {"--allow": "*:443"}, {"--allow": "x.test:80,X.test:80"}, {"--endpoint": "S1@8080"}, {"--listen": "0.0.0.0:8080"}, {"--listen": "[::]:1080"}, {"--listen": "service.test:8080"}, {"--pass": "unused"}} {
		opts := map[string]string{"--home": home, "--protocol": "nrp", "--endpoint": "S1", "--allow": "service.test:443"}
		for k, v := range bad {
			opts[k] = v
		}
		if _, err := planForward("C1", opts); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	run(t, "C1", 0, "proxy", "forward", "--home", home, "--protocol", "https", "--endpoint", "127.0.0.1:443", "--dry-run")
}

func TestForwardRoutesNoFallback(t *testing.T) {
	routes, err := routing.Parse([]string{"10 proxy:S1 service.test 443", "20 proxy:S2 other.test 443", "30 block deny.test 80"})
	if err != nil {
		t.Fatal(err)
	}
	p := forwardPlan{options: proto.ForwardOptions{RemoteEndpoint: "S1", Allow: []string{"service.test:443", "other.test:443", "deny.test:80", "unknown.test:443"}, Routes: &routes}}
	noLookup := func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("unexpected local resolution")
		return nil, nil
	}
	offline := errors.New("TARGET_UNAVAILABLE")
	calls := 0
	remote := func(_ context.Context, target string) (net.Conn, error) {
		calls++
		if target != "service.test:443" {
			t.Fatal(target)
		}
		return nil, offline
	}
	for _, target := range p.options.Allow {
		_, err := p.dial(t.Context(), target, noLookup, remote)
		if target == "service.test:443" && !errors.Is(err, offline) || target != "service.test:443" && !errors.Is(err, routing.ErrBlocked) {
			t.Fatalf("%s: %v", target, err)
		}
	}
	if calls != 1 {
		t.Fatalf("unexpected exit calls %d", calls)
	}
}

func TestForwardDirectRequiresExactResolvedAddress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	name := "demo.test:" + port
	routes, err := routing.Parse([]string{"10 direct demo.test " + port, "20 direct 127.0.0.0/8 " + port})
	if err != nil {
		t.Fatal(err)
	}
	p := forwardPlan{options: proto.ForwardOptions{Allow: []string{name}, Routes: &routes}}
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip" || host != "demo.test." {
			t.Fatalf("lookup %q %q", network, host)
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	noExit := func(context.Context, string) (net.Conn, error) { t.Fatal("unexpected exit"); return nil, nil }
	if _, err := p.dial(t.Context(), name, lookup, noExit); !errors.Is(err, routing.ErrBlocked) {
		t.Fatalf("address not allowed: %v", err)
	}
	p.options.Allow = append(p.options.Allow, ln.Addr().String())
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, e := p.dial(ctx, name, lookup, noExit)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if c.RemoteAddr().String() != ln.Addr().String() {
		t.Fatal(c.RemoteAddr())
	}
}

func TestForwardRuntimeOwnership(t *testing.T) {
	for _, replace := range []bool{false, true} {
		home := t.TempDir()
		path := filepath.Join(home, "forward-runtime.json")
		if forwardStatus(home)["state"] != "stopped" {
			t.Fatal("expected stopped")
		}
		stale := forwardRuntime{Instance: "old", Updated: time.Now().Add(-time.Minute), Listen: "127.0.0.1:1"}
		if err := nrp.Save(path, stale); err != nil {
			t.Fatal(err)
		}
		if forwardStatus(home)["state"] != "unknown" {
			t.Fatal("stale record reported running")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		p := forwardPlan{home: home, options: proto.ForwardOptions{Listen: "127.0.0.1:0", RemoteProtocol: "http", RemoteEndpoint: "127.0.0.1:1", Stats: new(proto.ForwardStats)}}
		started := false
		_, err := p.serve(ctx, func(addr string) {
			defer cancel()
			started = true
			if forwardStatus(home)["state"] != "running" {
				t.Error("not ready")
			}
			if lock, e := nrp.LockForward(home); e == nil {
				lock.Close()
				t.Error("second writer accepted")
			}
			if replace {
				stale.Instance = "replacement"
				if err := nrp.Save(path, stale); err != nil {
					t.Error(err)
				}
			}
		})
		cancel()
		if err != nil || !started {
			t.Fatalf("forward start %v: %v", started, err)
		}
		state, err := readForwardRuntime(path)
		if replace && (err != nil || state.Instance != "replacement") || !replace && !os.IsNotExist(err) {
			t.Fatalf("unexpected runtime %v: %v", state, err)
		}
	}
}

func TestForwardTransportCLI(t *testing.T) {
	home := t.TempDir()
	exit := filepath.Join(home, "exit.json")
	if err := os.WriteFile(exit, []byte(`{"allow":{"C1":["127.0.0.1:12345"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, transport := range []string{"", "tcp", "quic", "udp", "auto"} {
		extra := []string{"--dry-run", "--home", home}
		if transport != "" {
			extra = append(extra, "--transport", transport)
		}
		start := run(t, "S1", 0, append([]string{"start", "--tcp-exit", exit, "--no-relay"}, extra...)...)
		if start["network_io"] != false || start["quic_enabled"] != (transport != "" && transport != "tcp") || start["relay_enabled"] != false || start["tcp_exit_enabled"] != true {
			t.Fatal(start)
		}
		forward := run(t, "C1", 0, append([]string{"proxy", "forward", "--protocol", "nrp", "--endpoint", "S1", "--allow", "127.0.0.1:12345"}, extra...)...)
		if transport == "" {
			transport = "tcp"
		}
		if forward["transport"] != transport || forward["network_io"] != false {
			t.Fatal(forward)
		}
	}
	run(t, "S1", 2, "start", "--home", home, "--dry-run", "--transport", "quic")
	run(t, "C1", 2, "status", "--home", home, "--dry-run", "--transport", "tcp")
	run(t, "C1", 2, "proxy", "forward", "--home", home, "--protocol", "https", "--endpoint", "127.0.0.1:443", "--transport", "quic", "--dry-run")
	run(t, "C1", 2, "proxy", "forward", "--home", home, "--protocol", "nrp", "--endpoint", "S1", "--allow", "127.0.0.1:12345", "--transport", "invalid", "--dry-run")
}
