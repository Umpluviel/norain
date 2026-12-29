package proxy

import (
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"testing"
)

func TestProviderPauseAndResume(t *testing.T) {
	owner, _ := identity.Generate("Owner", "")
	peer, _ := identity.Generate("Peer", "")
	r, _ := identity.Create(owner)
	r, _ = r.Invite(owner, peer.Request())
	dir := t.TempDir()
	node, err := network.Start(t.Context(), owner, r, network.Options{Loopback: true, Family: "4"})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	create := func() *Provider {
		p, e := NewProvider(t.Context(), node.Tunnel, r, dir)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	p := create()
	if p.SetStartup(true) == nil {
		t.Fatal("ordinary member became provider")
	}
	id := peer.Device.ID()
	if err = p.Configure(1080, "exit", "", []string{id}, Public{}); err != nil {
		t.Fatal(err)
	}
	x, ok := p.Advertise(id)
	if !ok {
		t.Fatal("missing grant")
	}
	if err = p.SetStartup(false); err != nil {
		t.Fatal(err)
	}
	p.Close()
	p = create()
	if _, ok = p.Advertise(id); ok {
		t.Fatal("unexpected startup")
	}
	if err = p.Resume(); err != nil {
		t.Fatal(err)
	}
	if y, ok := p.Advertise(id); !ok || y != x {
		t.Fatal("lost grant")
	}
	if err = p.SetStartup(true); err != nil {
		t.Fatal(err)
	}
	p.Close()
	p = create()
	defer p.Close()
	if y, ok := p.Advertise(id); !ok || y != x {
		t.Fatal("startup lost grant")
	}
	if err = p.Configure(0, "", "", nil, Public{}); err != nil {
		t.Fatal(err)
	}
	if p.Resume() == nil {
		t.Fatal("revived withdrawn provider")
	}
}
