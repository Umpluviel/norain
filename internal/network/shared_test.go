package network

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"norain.local/norain/internal/identity"
)

func sharedGroup(t *testing.T) ([]identity.Keys, identity.Roster) {
	t.Helper()
	var keys []identity.Keys
	var roster identity.Roster
	for i, name := range []string{"Creator", "Bridge", "Member"} {
		bind := ""
		if i == 1 {
			bind = address(t, false)
		}
		key, err := identity.Generate(name, bind)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
		if i == 0 {
			roster, err = identity.CreateShared(key)
		} else {
			roster, err = roster.Invite(keys[i-1], key.Request())
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return keys, roster
}

func TestSharedNetworkContinuesAfterCreatorRemoval(t *testing.T) {
	keys, r := sharedGroup(t)
	received := make(chan identity.Roster, 2)
	save := Options{Family: "4", Update: func(next identity.Roster) error { received <- next; return nil }}
	bridge := start(t, keys[1], r, save)
	creator := start(t, keys[0], r, save)
	member := start(t, keys[2], r, Options{Family: "4"})
	waitPath(t, creator, bridge, "direct", false)
	waitPath(t, member, bridge, "direct", false)
	next, err := r.Remove(keys[2], keys[0].Device.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err = member.PublishRoster(next); err != nil {
		t.Fatal(err)
	}
	member.Close()
	for _, peer := range []*Node{bridge, creator} {
		select {
		case err := <-peer.Errors():
			if !errors.Is(err, ErrUpdated) {
				t.Fatal(err)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("creator removal did not propagate to", peer.me.Name)
		}
		peer.Close()
		select {
		case got := <-received:
			if !got.Shared() || got.Owner() != keys[0].Device.ID() || !slices.Equal(got.Signature, next.Signature) {
				t.Fatal("network root or receipt changed")
			}
		default:
			t.Fatal("no durable receipt")
		}
	}
	if node, err := Start(t.Context(), keys[0], next, Options{Loopback: true}); err == nil {
		node.Close()
		t.Fatal("removed creator retained membership")
	}
	bridge = start(t, keys[1], next, Options{Family: "4"})
	member = start(t, keys[2], next, Options{Family: "4"})
	waitPath(t, bridge, member, "direct", false)
	ping(t, member, bridge)
}

func TestSharedModeRequiresExplicitNegotiation(t *testing.T) {
	keys, r := sharedGroup(t)
	bridge := start(t, keys[1], r, Options{Family: "4"})
	older := rawMember(t, keys[0], bridge)
	oldOffer := []byte(`{"Min":1,"Max":1,"Features":["roster-authority-v1","roster-shared-v1"]}`)
	if err := websocket.JSON.Send(older, message{Hello: &hello{Offer: oldOffer}}); err != nil {
		t.Fatal(err)
	}
	waitControlRow(t, bridge, r.Members[0].IP, func(s Status) bool {
		return s.ControlState == "blocked" && strings.Contains(s.ControlError, "共管") && s.Path == "unreachable"
	})
}
