package proxy

import (
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
)

func TestExitAccessSharedProviderApproval(t *testing.T) {
	creator, _ := identity.Generate("Creator", "")
	deputy, _ := identity.Generate("Deputy", "")
	exit, _ := identity.Generate("Exit", "")
	other, _ := identity.Generate("Second", "")
	r, err := identity.CreateShared(creator)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []identity.Keys{deputy, exit, other} {
		r, err = r.Invite(creator, k.Request())
		if err != nil {
			t.Fatal(err)
		}
	}
	r, err = r.Remove(deputy, creator.Device.Name)
	if err != nil {
		t.Fatal(err)
	}
	actor, provider := deputy.Device.ID(), exit.Device.ID()
	if _, err := SignExitAccess(deputy, r, "grant", actor, ""); err == nil {
		t.Fatal("no provider bound")
	}
	if _, err := SignExitAccess(exit, r, "grant", actor, provider); err == nil {
		t.Fatal("provider allowed to approve their own request")
	}
	if _, err := SignExitAccess(creator, r, "grant", actor, provider); err == nil {
		t.Fatal("removed creator could issue proposals")
	}
	s, err := SignExitAccess(deputy, r, "grant", actor, provider)
	if err != nil {
		t.Fatal(err)
	}
	start := func(k identity.Keys) *Provider {
		n, e := network.Start(t.Context(), k, r, network.Options{Loopback: true})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(n.Close)
		p, e := NewProvider(t.Context(), n.Tunnel, r, t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(p.Close)
		return p
	}
	p, wrong := start(exit), start(other)
	if _, e := p.ReviewExitAccess(s, ""); e == nil {
		t.Fatal("unregistered provider")
	}
	if err := p.Configure(1080, "Exit", "", []string{other.Device.ID()}, Public{}); err != nil {
		t.Fatal(err)
	}
	if err := wrong.Configure(1080, "Exit", "", []string{provider}, Public{}); err != nil {
		t.Fatal(err)
	}
	if _, e := wrong.ReviewExitAccess(s, ""); e == nil {
		t.Fatal("wrong provider")
	}
	modified := s
	modified.Provider = other.Device.ID()
	if _, e := wrong.ReviewExitAccess(modified, ""); e == nil {
		t.Fatal("tampered provider")
	}
	v, e := p.ReviewExitAccess(s, "")
	if e != nil || v.Provider != provider {
		t.Fatal(v, e)
	}
	if _, ok := p.Advertise(actor); ok {
		t.Fatal("review enabled access")
	}
	if _, e := p.ReviewExitAccess(s, v.Digest); e != nil {
		t.Fatal(e)
	}
	if _, ok := p.Advertise(actor); !ok {
		t.Fatal("approved member unavailable")
	}
	if _, ok := wrong.Advertise(actor); ok {
		t.Fatal("another provider changed")
	}
}

func TestExitAccessExplicitReview(t *testing.T) {
	owner, _ := identity.Generate("Owner", "")
	admin, _ := identity.Generate("Admin", "")
	guest, _ := identity.Generate("Guest", "")
	r, _ := identity.Create(owner)
	r, _ = r.Invite(owner, admin.Request())
	r, _ = r.Invite(owner, guest.Request())
	target := guest.Device.ID()
	if _, e := SignExitAccess(admin, r, "grant", target, ""); e == nil {
		t.Fatal("unprivileged request")
	}
	r, err := r.Grant(owner, admin.Device.ID(), []string{"exit"}, time.Now().Add(time.Hour), false)
	if err != nil {
		t.Fatal(err)
	}
	guestReq, err := SignExitAccess(admin, r, "grant", target, "")
	if err != nil {
		t.Fatal(err)
	}
	n, err := network.Start(t.Context(), owner, r, network.Options{Loopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	dir := t.TempDir()
	p, err := NewProvider(t.Context(), n.Tunnel, r, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if _, e := p.ReviewExitAccess(guestReq, ""); e == nil {
		t.Fatal("unregistered exit")
	}
	if err := p.Configure(1080, "Example", "", []string{admin.Device.ID()}, Public{}); err != nil {
		t.Fatal(err)
	}
	tampered := guestReq
	tampered.Action = "revoke"
	if _, e := p.ReviewExitAccess(tampered, ""); e == nil {
		t.Fatal("tampered action")
	}
	review, err := p.ReviewExitAccess(guestReq, "")
	if err != nil || len(review.Digest) != 64 || review.Actor != admin.Device.ID() || review.Target != target {
		t.Fatal(review, err)
	}
	if _, ok := p.Advertise(target); ok {
		t.Fatal("review enabled access")
	}
	if _, e := p.ReviewExitAccess(guestReq, strings.Repeat("0", 64)); e == nil {
		t.Fatal("wrong confirmation")
	}
	if _, e := p.ReviewExitAccess(guestReq, review.Digest); e != nil {
		t.Fatal(e)
	}
	if _, ok := p.Advertise(target); !ok {
		t.Fatal("missing grant")
	}
	revoke, err := SignExitAccess(admin, r, "revoke", target, "")
	if err != nil {
		t.Fatal(err)
	}
	review, err = p.ReviewExitAccess(revoke, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, e := p.ReviewExitAccess(revoke, review.Digest); e != nil {
		t.Fatal(e)
	}
	if _, ok := p.Advertise(target); ok {
		t.Fatal("grant remained")
	}
	if _, e := p.ReviewExitAccess(guestReq, ""); e == nil {
		t.Fatal("replayed older approval")
	}
	if _, ok := p.Advertise(admin.Device.ID()); !ok {
		t.Fatal("other member affected")
	}
	if err := ValidateProvider(dir, r); err != nil {
		t.Fatal(err)
	}
	if got := len(p.Config().AccessHistory); got != 2 {
		t.Fatal("missing audit", got)
	}
}
