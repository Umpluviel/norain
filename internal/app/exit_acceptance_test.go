package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"norain.local/norain/internal/proxy"
)

// A real userspace mesh and two authenticated SOCKS5 servers. The final
// Internet hop is replaced with a loopback-only HTTP fixture at each exit.
func TestIsolatedExitPolicy(t *testing.T) {
	seed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.Generate("owner", seed.Addr().String())
	seed.Close()
	r, _ := identity.Create(owner)
	keys := []identity.Keys{owner}
	for _, name := range []string{"primary", "backup"} {
		k, err := identity.Generate(name, "")
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
		r, err = r.Invite(owner, k.Request())
		if err != nil {
			t.Fatal(err)
		}
	}
	var nodes []*network.Node
	for _, key := range keys {
		n, err := network.Start(t.Context(), key, r, network.Options{Loopback: true, Family: "4"})
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, n)
		t.Cleanup(n.Close)
	}
	user := nodes[0]
	rt := &Runtime{node: user, me: r.Members[0], r: r, exits: map[string]record{}}
	selector := newSelector()
	var direct, primary, backup atomic.Int32
	var down [3]atomic.Bool
	var local proxy.DialFunc
	for i, n := range nodes {
		tag := keys[i].Device.Name
		fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/probe" {
				io.WriteString(w, strings.Repeat("x", 8192))
				return
			}
			io.WriteString(w, tag)
		}))
		t.Cleanup(fixture.Close)
		dial := func(ctx context.Context, proto, target string) (net.Conn, error) {
			if proto != "tcp" || target != "198.51.100.9:8080" && target != "198.51.100.10:8080" {
				return nil, errors.New("non-fixture target rejected")
			}
			if down[i].Load() {
				return nil, errors.New("simulated outage")
			}
			[]*atomic.Int32{&direct, &primary, &backup}[i].Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp4", fixture.Listener.Addr().String())
		}
		if i == 0 {
			local = dial
			continue
		}
		grant := proxy.Grant{User: "user-" + tag, Password: "test-" + tag}
		l, err := n.Tunnel.ListenTCP(1080)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		server := proxy.NewServer(n.Tunnel, dial, func(ip netip.Addr, name string, public bool) (proxy.Grant, bool) {
			return grant, !public && ip == user.Tunnel.IP && name == grant.User
		})
		go server.Serve(t.Context(), l, false)
		deadline := time.Now().Add(15 * time.Second)
		for user.Tunnel.Ping(n.Tunnel.IP, 300*time.Millisecond) != nil {
			if time.Now().After(deadline) {
				t.Fatal("mesh unavailable")
			}
			time.Sleep(75 * time.Millisecond)
		}
		id := keys[i].Device.ID()
		x := proxy.Exit{ID: id, Name: tag, Grant: grant, Address: netip.AddrPortFrom(n.Tunnel.IP, 1080)}
		probe := measureTargets(t.Context(), func(ctx context.Context, _, dst string) (net.Conn, error) {
			return x.Dial(ctx, user.Tunnel, "tcp", dst)
		}, []string{"http://198.51.100.9:8080/probe"})
		if probe.Reachable != 1 {
			t.Fatal("authenticated path probe failed", tag)
		}
		probe.measured = x
		// Keep the starting order deterministic regardless of host load.
		probe.score = int64(i * 100)
		selector.measurements[id] = probe
		rt.exits[id] = record{x, time.Now(), "ready"}
	}
	for id, rec := range rt.exits {
		rec.at = time.Now()
		rt.exits[id] = rec
	}
	selected := func(ctx context.Context, proto, target string) (net.Conn, error) {
		return selector.dial(ctx, rt, proto, target)
	}
	p, err := proxy.Enhanced("IP-CIDR,198.51.100.9/32,PROXY\nIP-CIDR,198.51.100.0/24,DIRECT", fastest)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := proxy.RunSelected(t.Context(), user.Tunnel, p, rt.lookup, local, selected)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	get := func(target, want string) {
		t.Helper()
		tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return user.Tunnel.Dial(ctx, "tcp", netip.MustParseAddrPort(addr))
		}}
		defer tr.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+target+":8080/check", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			if want == "" {
				return
			}
			t.Fatal("request failed", target, want, err, engine.Stats())
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || want == "" || string(b) != want {
			t.Fatalf("unexpected exit %q expected %q (%v) %s", b, want, err, engine.Stats())
		}
	}
	get("198.51.100.9", "primary")
	get("198.51.100.10", "owner")
	down[1].Store(true)
	get("198.51.100.9", "backup")
	down[2].Store(true)
	get("198.51.100.9", "")
	if direct.Load() != 1 || primary.Load() != 2 || backup.Load() != 2 {
		t.Fatal("unexpected egress counts", direct.Load(), primary.Load(), backup.Load())
	}
	for _, n := range nodes[1:] {
		if err := user.Tunnel.Ping(n.Tunnel.IP, 2*time.Second); err != nil {
			t.Fatal("mesh interrupted by proxy outage", err)
		}
	}
	for _, peer := range user.Status() {
		if !peer.Control {
			t.Fatal("mesh control lost during proxy outage")
		}
	}
	t.Run("conditional startup", func(t *testing.T) {
		// Only the backup is reachable now. A fixed primary cannot silently
		// start via the backup. The HTTP fixtures never leave this guest.
		down[2].Store(false)
		original := targets
		targets = []string{"http://198.51.100.9:8080/probe"}
		defer func() { targets = original }()
		for id, rec := range rt.exits {
			rec.at = time.Now()
			rt.exits[id] = rec
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		if _, ok := rt.startupProbe(ctx, &proxyPreference{Peer: keys[1].Device.ID()}); ok {
			t.Fatal("unavailable fixed exit accepted")
		}
		rt.ctx, rt.dir = ctx, t.TempDir()
		if err := rt.savePreference(Request{Mode: "global", Interface: "fixture", Peer: "auto"}); err != nil {
			t.Fatal(err)
		}
		if _, err := rt.Do(ctx, Request{Action: "startup-proxy", Name: "on"}); err != nil {
			t.Fatal(err)
		}
		rt.restorePreference()
		if !rt.requestTunnel || rt.proxyPending || rt.engine != nil || rt.routes != nil || rt.dnsRestore != nil {
			t.Fatal("expected a permission request without system capture", rt.startupStatus)
		}
	})
	// An authorization replaced while offline cannot inherit earlier health.
	for id, rec := range rt.exits {
		rec.exit.Grant.Password = "reissued"
		rt.exits[id] = rec
	}
	if len(selector.rank(rt.available())) != 0 {
		t.Fatal("new grant inherited old probe")
	}
	t.Log("three nodes, two measured authorized exits, ordered enhanced rules, primary -> backup -> block, control and ICMP intact")
}
