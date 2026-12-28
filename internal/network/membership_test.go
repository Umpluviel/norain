package network

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

func TestControlRebind(t *testing.T) {
	first, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	addr := first.Addr().String()
	timer := time.AfterFunc(90*time.Millisecond, func() { first.Close() })
	defer timer.Stop()
	next, err := listenControl(t.Context(), &net.ListenConfig{}, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if next.Addr().String() != addr {
		t.Fatal("control address changed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if c, err := listenControl(ctx, &net.ListenConfig{}, addr); err == nil {
		c.Close()
		t.Fatal("cancelled rebind succeeded")
	}
}

func TestMemberSyncWithoutOwner(t *testing.T) {
	k, r := group(t, 4, false)
	latest, e := r.Remove(k[0], k[3].Device.Name)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Start(t.Context(), k[3], latest, Options{Loopback: true}); e == nil {
		t.Fatal("removed peer started")
	}
	// Only B and C are online. C must learn the signed revocation from B.
	received := make(chan identity.Roster, 1)
	b := start(t, k[1], latest, Options{})
	c := start(t, k[2], r, Options{Update: func(next identity.Roster) error { received <- next; return nil }})
	select {
	case e := <-c.Errors():
		if !errors.Is(e, ErrUpdated) {
			t.Fatal(e)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("roster was not updated")
	}
	c.Close()
	next := <-received
	if _, ok := next.Find(k[3].Device.ID()); ok || next.Version != latest.Version {
		t.Fatal("revoked member retained")
	}
	c = start(t, k[2], next, Options{})
	waitPath(t, b, c, "direct", false)
	ping(t, c, b)
}

func TestSTUNFailover(t *testing.T) {
	k, r := group(t, 2, false)
	a := start(t, k[0], r, Options{STUN: []string{address(t, true), address(t, true)}, Family: "4"})
	b := start(t, k[1], r, Options{Family: "4"})
	wait := func(want []string) {
		t.Helper()
		until := time.Now().Add(10 * time.Second)
		for time.Now().Before(until) {
			if rows := b.Status(); len(rows) == 1 && slices.Equal(rows[0].STUN, want) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("waiting for STUN %v, got %+v", want, b.Status())
	}
	list := slices.Clone(a.opt.STUN)
	slices.Sort(list)
	wait(list)
	for _, c := range a.services {
		if pc, ok := c.(net.PacketConn); ok && pc.LocalAddr().String() == list[0] {
			pc.Close()
		}
	}
	wait(list[1:])
	ping(t, a, b)
}

func TestNoPeer(t *testing.T) {
	k, r := group(t, 2, true)
	b := start(t, k[1], r, Options{})
	if e := b.Tunnel.Ping(r.Members[0].IP, 300*time.Millisecond); e == nil {
		t.Fatal("offline peer replied")
	}
	if s := b.Status()[0]; s.Path != "unreachable" || s.Control {
		t.Fatal(s)
	}
}
