package network

import (
	"errors"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"norain.local/norain/internal/identity"
)

func TestDissolutionPropagatesBeforeShutdown(t *testing.T) {
	// The owner and the last member can both dial the middle peer, but
	// neither advertises a listener. The middle peer must pass on the
	// terminal update before it stops serving the network.
	var keys []identity.Keys
	var r identity.Roster
	for i, name := range []string{"Owner", "Middle", "Member"} {
		addr := ""
		if i == 1 {
			addr = address(t, false)
		}
		k, err := identity.Generate(name, addr)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
		if i == 0 {
			r, err = identity.Create(k)
		} else {
			r, err = r.Invite(keys[0], k.Request())
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	next, err := r.Dissolve(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	updates := make(chan identity.Roster, 2)
	opt := Options{Family: "4", Update: func(next identity.Roster) error {
		updates <- next
		return nil
	}}
	hub := start(t, keys[1], r, opt)
	member := start(t, keys[2], r, opt)
	owner := start(t, keys[0], r, Options{Family: "4"})
	ready := func(s Status) bool { return s.Control && slices.Contains(s.Capabilities, authorityFeature) }
	waitControlRow(t, hub, member.me.IP, ready)
	waitControlRow(t, owner, hub.me.IP, ready)
	if err := owner.PublishRoster(r); err == nil {
		t.Fatal("published a replayed roster")
	}
	if err := owner.PublishRoster(next); err != nil {
		t.Fatal(err)
	}
	owner.Close()
	for _, n := range []*Node{hub, member} {
		select {
		case err := <-n.Errors():
			if !errors.Is(err, ErrUpdated) {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("did not receive signed dissolution", n.me.Name)
		}
		select {
		case got := <-updates:
			if !got.Dissolved() || !slices.Equal(got.Signature, next.Signature) {
				t.Fatal("incorrect dissolution received")
			}
		default:
			t.Fatal("node stopped before it saved the dissolution")
		}
	}
}

func TestAuthorityPublicationRequiresNegotiation(t *testing.T) {
	keys, r := group(t, 2, true)
	owner := start(t, keys[0], r, Options{Family: "4"})
	legacy := rawMember(t, keys[1], owner)
	if err := websocket.JSON.Send(legacy, message{Hello: &hello{}}); err != nil {
		t.Fatal(err)
	}
	waitControlRow(t, owner, r.Members[1].IP, func(s Status) bool { return s.Negotiation == "legacy" })
	next, err := r.Dissolve(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.PublishRoster(next); err != nil {
		t.Fatal(err)
	}
	owner.Close()
	legacy.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		var msg message
		if websocket.JSON.Receive(legacy, &msg) != nil {
			return
		}
		if msg.Roster != nil && msg.Roster.Authority != nil {
			t.Fatal("sent an unverifiable update to a legacy node")
		}
	}
}
