package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"norain.local/norain/internal/proxy"
)

func TestRankAndExpiry(t *testing.T) {
	s := newSelector()
	items := []candidate{{x: proxy.Exit{ID: "A"}}, {x: proxy.Exit{ID: "B"}}}
	a := sample{measured: items[0].x, Checked: time.Now(), Reachable: 2, score: 100}
	b := sample{measured: items[1].x, Checked: time.Now(), Reachable: 1, score: 20}
	check := func(want string) {
		t.Helper()
		s.measurements["A"], s.measurements["B"] = a, b
		s.rank(items)
		if s.current != want {
			t.Fatalf("selected %q want %q", s.current, want)
		}
	}
	check("A")
	b.Reachable, b.score = 2, 95
	check("A")
	b.score = 75
	check("B")
	b.Checked = time.Now().Add(-3 * time.Minute)
	check("A")
	a.Reachable = 0
	check("")
}

func TestExitFailover(t *testing.T) {
	seed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	user, _ := identity.Generate("user", seed.Addr().String())
	seed.Close()
	primary, _ := identity.Generate("A", "")
	backup, _ := identity.Generate("B", "")
	r, _ := identity.Create(user)
	r, _ = r.Invite(user, primary.Request())
	r, _ = r.Invite(user, backup.Request())
	start := func(k identity.Keys) *network.Node {
		n, err := network.Start(t.Context(), k, r, network.Options{Loopback: true, Family: "4"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(n.Close)
		return n
	}
	client := start(user)
	rt := &Runtime{r: r, node: client, exits: map[string]record{}}
	s := newSelector()
	for i, k := range []identity.Keys{primary, backup} {
		n := start(k)
		listener, err := n.Tunnel.ListenTCP(1080)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		g := proxy.Grant{User: "local", Password: "test"}
		server := proxy.NewServer(n.Tunnel, func(ctx context.Context, proto, target string) (net.Conn, error) {
			if i == 0 && target != "198.51.100.3:443" || i == 1 && target != "198.51.100.1:443" {
				return nil, errors.New("no route")
			}
			c, d := net.Pipe()
			go func() { defer d.Close(); d.Write([]byte{byte('A' + i)}) }()
			return c, nil
		}, func(netip.Addr, string, bool) (proxy.Grant, bool) { return g, true })
		go server.Serve(t.Context(), listener, false)
		deadline := time.Now().Add(10 * time.Second)
		for client.Tunnel.Ping(n.Tunnel.IP, 300*time.Millisecond) != nil {
			if time.Now().After(deadline) {
				t.Fatal("mesh unavailable")
			}
			time.Sleep(75 * time.Millisecond)
		}
		id := k.Device.ID()
		rt.exits[id] = record{proxy.Exit{ID: id, Address: netip.AddrPortFrom(n.Tunnel.IP, 1080), Grant: g}, time.Now(), "ready"}
		s.measurements[id] = sample{measured: rt.exits[id].exit, Checked: time.Now(), Reachable: 2, score: int64(i+1) * 100}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for id, rec := range rt.exits {
		rec.at = time.Now()
		rt.exits[id] = rec
	}
	if _, err := s.dial(ctx, rt, "tcp", "198.51.100.2:443"); err == nil || !strings.Contains(err.Error(), "未转直连") {
		t.Fatalf("both failed: %v", err)
	}
	c, err := s.dial(ctx, rt, "tcp", "198.51.100.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [1]byte
	if _, err := io.ReadFull(c, buf[:]); err != nil || buf[0] != 'B' {
		t.Fatalf("secondary response %s %v", buf, err)
	}
	var snap Snapshot
	s.describe(rt, &snap)
	if snap.SelectedExit != "B" || !strings.Contains(snap.SelectionReason, "切换至 B") {
		t.Fatal(snap.SelectionReason)
	}
	back, err := s.dial(ctx, rt, "tcp", "198.51.100.3:443")
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	back.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err = io.ReadFull(back, buf[:]); err != nil || buf[0] != 'A' {
		t.Fatalf("original exit unavailable for different target: %s %v", buf, err)
	}
	rt.exits = nil
	if _, err := s.dial(ctx, rt, "tcp", "198.51.100.1:443"); err == nil {
		t.Fatal("unauthorized fallback")
	}
}
