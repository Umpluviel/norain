package network

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

// A delegated or shared invitation can arrive at the guest before it
// reaches the only listener. Reproduce that ordering deterministically.
func TestSharedRegistrationWaitsForListener(t *testing.T) {
	keys, _ := group(t, 3, true)
	base, err := identity.CreateShared(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	base, err = base.Invite(keys[0], keys[1].Request())
	if err != nil {
		t.Fatal(err)
	}
	next, err := base.Invite(keys[1], keys[2].Request())
	if err != nil {
		t.Fatal(err)
	}
	slow := start(t, keys[0], base, Options{Family: "4"})
	guest := start(t, keys[2], next, Options{Family: "4", ControlRetry: func() (bool, bool) { return true, false }})
	waitControlRow(t, guest, base.Members[0].IP, func(s Status) bool {
		return s.ControlState == "backoff" && !s.NextControlRetry.IsZero() && strings.Contains(s.ControlError, "成员表")
	})
	slow.Close()
	listener := start(t, keys[0], next, Options{Family: "4"})
	waitPath(t, guest, listener, "direct", false)
	ping(t, guest, listener)
}

// Two isolated issuers both completed a registration. When the link
// comes back they must converge without an operator selecting a winner.
func TestSharedParallelEnrollmentConverges(t *testing.T) {
	keys, _ := group(t, 4, true)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	base, e := identity.CreateShared(keys[0])
	must(e)
	base, e = base.Invite(keys[0], keys[1].Request())
	must(e)
	left, e := base.Invite(keys[0], keys[2].Request())
	must(e)
	right, e := base.Invite(keys[1], keys[3].Request())
	must(e)
	receive := func(i int, r identity.Roster) (*Node, chan identity.Roster) {
		out := make(chan identity.Roster, 2)
		n := start(t, keys[i], r, Options{Family: "4", Update: func(next identity.Roster) error { out <- next; return nil }})
		return n, out
	}
	a, ax := receive(0, left)
	b, bx := receive(1, right)
	read := func(ch chan identity.Roster, old identity.Roster) identity.Roster {
		t.Helper()
		select {
		case joined := <-ch:
			if joined.Version != 4 || len(joined.Members) != 4 || joined.VerifySuccessor(old) != nil {
				t.Fatal("unverified convergence")
			}
			return joined
		case <-time.After(8 * time.Second):
			t.Fatal("did not converge on reconnection")
		}
		return identity.Roster{}
	}
	joined := read(ax, left)
	other := read(bx, right)
	if !bytes.Equal(joined.Signature, other.Signature) {
		t.Fatal("issuers chose different histories")
	}
	a.Close()
	b.Close()
	hub := start(t, keys[0], joined, Options{Family: "4"})
	c, cx := receive(2, left)
	d, dx := receive(3, right)
	if !bytes.Equal(read(cx, left).Signature, joined.Signature) || !bytes.Equal(read(dx, right).Signature, joined.Signature) {
		t.Fatal("newcomers could not follow the merge")
	}
	c.Close()
	d.Close()
	c = start(t, keys[2], joined, Options{Family: "4"})
	d = start(t, keys[3], joined, Options{Family: "4"})
	waitPath(t, c, hub, "direct", false)
	waitPath(t, d, hub, "direct", false)
	waitPath(t, c, d, "direct", false)
	ping(t, c, d)
}
