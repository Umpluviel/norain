package app

import (
	"bytes"
	"context"
	"net"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTwoMembers(t *testing.T) {
	seed, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	k1, _ := identity.Generate("alpha", seed.Addr().String())
	k2, _ := identity.Generate("beta", "")
	seed.Close()
	r, _ := identity.Create(k1)
	r, _ = r.Invite(k1, k2.Request())
	setup := func(k identity.Keys) *Runtime {
		n, e := network.Start(t.Context(), k, r, network.Options{Loopback: true})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(n.Close)
		rt, e := New(t.Context(), n, r, t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { rt.Close() })
		return rt
	}
	a, b := setup(k1), setup(k2)
	call := func(a *Runtime, q Request) Reply {
		t.Helper()
		v, e := a.Do(context.Background(), q)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	wait := func(f func() bool) {
		t.Helper()
		until := time.Now().Add(12 * time.Second)
		for time.Now().Before(until) {
			if f() {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("timeout a=%+v b=%+v", a.state(), b.state())
	}
	call(a, Request{Action: "provide", Allow: []string{"beta"}})
	wait(func() bool { _, ok := b.lookup("alpha"); return ok })
	x, _ := b.lookup("alpha")
	if _, e = x.Dial(t.Context(), b.node.Tunnel, "tcp", "127.0.0.1:8000"); e == nil {
		t.Fatal("exit allowed localhost")
	}
	data := bytes.Repeat([]byte("test-data"), 250000)
	source := filepath.Join(t.TempDir(), "example.bin")
	if e = os.WriteFile(source, data, 0600); e != nil {
		t.Fatal(e)
	}
	send := func() string { return call(b, Request{Action: "send", Peer: "alpha", Paths: []string{source}}).Message }
	id := send()
	wait(func() bool { return len(a.files.List()) == 1 })
	if a.files.List()[0].State != "pending" {
		t.Fatal("implicit acceptance")
	}
	call(a, Request{Action: "reject", ID: id})
	wait(func() bool { return b.files.List()[0].State == "rejected" })
	id = send()
	wait(func() bool { return len(a.files.List()) == 2 })
	call(a, Request{Action: "accept", ID: id, Folder: t.TempDir()})
	wait(func() bool { return b.files.List()[0].State == "completed" })
	got, e := os.ReadFile(filepath.Join(a.files.List()[0].Folder, "example.bin"))
	if e != nil || !bytes.Equal(data, got) {
		t.Fatal("bad file", e)
	}
	call(a, Request{Action: "withdraw"})
	wait(func() bool { return len(b.state().Exits) == 0 })
	if e = b.node.Tunnel.Ping(a.me.IP, time.Second); e != nil {
		t.Fatal(e)
	}
	t.Logf("member mTLS, grant discovery, reject, %d verified bytes, exit withdrawn, mesh ping OK", len(data))
}
