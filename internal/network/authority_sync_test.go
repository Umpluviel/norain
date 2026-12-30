package network

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"norain.local/norain/internal/identity"
)

func rawMember(t *testing.T, key identity.Keys, recipient *Node) *websocket.Conn {
	t.Helper()
	cfg, err := websocket.NewConfig("wss://"+recipient.me.Address+"/mesh", "https://norain.invalid/")
	if err != nil {
		t.Fatal(err)
	}
	peer := &Node{keys: key}
	cfg.TlsConfig = peer.tlsConfig(&recipient.me)
	c, err := cfg.DialContext(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestSameVersionForkIsIsolated(t *testing.T) {
	keys, base := group(t, 3, true)
	branch := func(name string) identity.Roster {
		k, err := identity.Generate(name, "")
		if err != nil {
			t.Fatal(err)
		}
		r, err := base.Invite(keys[0], k.Request())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	left, right := branch("left"), branch("right")
	var updated atomic.Bool
	owner := start(t, keys[0], left, Options{Update: func(identity.Roster) error {
		updated.Store(true)
		return nil
	}})
	c := rawMember(t, keys[1], owner)
	if err := websocket.JSON.Send(c, message{Roster: &right}); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(3 * time.Second); ; {
		s := owner.Status()
		if len(s) > 0 && s[0].ControlState == "blocked" && strings.Contains(s[0].ControlError, "冲突") {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("same-version conflict did not block the link: %+v", s)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if updated.Load() {
		t.Fatal("fork replaced the local branch")
	}
	healthy := start(t, keys[2], left, Options{})
	waitPath(t, owner, healthy, "direct", false)
	ping(t, owner, healthy)
}

func TestSignedTransferAcrossLivePeers(t *testing.T) {
	keys, base := group(t, 3, true)
	changed, err := base.Transfer(keys[0], keys[1].Device.ID())
	if err != nil {
		t.Fatal(err)
	}
	// The former owner is the only address that accepts incoming connections.
	// The transfer already changed its virtual IP on this machine.
	a := start(t, keys[0], changed, Options{Family: "4"})
	recv := make(chan identity.Roster, 1)
	b := start(t, keys[1], base, Options{Family: "4", Update: func(r identity.Roster) error { recv <- r; return nil }})
	var got identity.Roster
	select {
	case got = <-recv:
	case <-time.After(6 * time.Second):
		t.Fatal("signed transfer never arrived", a.Status(), b.Status())
	}
	b.Close()
	if got.Owner() != keys[1].Device.ID() || got.VerifySuccessor(base) != nil {
		t.Fatal("inconsistent owner")
	}
	newOwner := start(t, keys[1], got, Options{Family: "4"})
	waitPath(t, newOwner, a, "direct", false)
	ping(t, newOwner, a)
}

func TestLegacyPeerBlockedAfterDelegation(t *testing.T) {
	keys, base := group(t, 2, true)
	managed, err := base.Grant(keys[0], keys[1].Device.ID(), []string{"invite"}, time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	a := start(t, keys[0], managed, Options{Family: "4"})
	c := rawMember(t, keys[1], a)
	if err := websocket.JSON.Send(c, message{Hello: &hello{}}); err != nil {
		t.Fatal(err)
	}
	waitControlRow(t, a, base.Members[1].IP, func(s Status) bool {
		return s.ControlState == "blocked" && strings.Contains(s.ControlError, "升级") && s.Path == "unreachable"
	})
}

func TestLongerAuthorityForkCannotOverride(t *testing.T) {
	keys, base := group(t, 3, true)
	left, err := base.Grant(keys[0], keys[1].Device.ID(), []string{"remove"}, time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	right, err := base.Grant(keys[0], keys[1].Device.ID(), []string{"invite"}, time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	longer, err := right.Revoke(keys[0], keys[1].Device.ID())
	if err != nil {
		t.Fatal(err)
	}
	var updated atomic.Bool
	owner := start(t, keys[0], left, Options{Update: func(identity.Roster) error { updated.Store(true); return nil }})
	c := rawMember(t, keys[1], owner)
	for _, msg := range []message{{Hello: &hello{Offer: localOffer("3.3.1")}}, {Roster: &longer}} {
		if err := websocket.JSON.Send(c, msg); err != nil {
			t.Fatal(err)
		}
	}
	waitControlRow(t, owner, base.Members[1].IP, func(s Status) bool {
		return s.ControlState == "blocked" && strings.Contains(s.ControlError, "冲突") && s.Path == "unreachable"
	})
	if updated.Load() {
		t.Fatal("accepted another authority history")
	}
}
