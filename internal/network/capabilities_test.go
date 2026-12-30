package network

import (
	"encoding/json"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"norain.local/norain/internal/identity"
)

func TestCapabilityAgreement(t *testing.T) {
	for _, tc := range []struct {
		label, offer, want string
		protocol           int
		endpoints          bool
	}{
		{"legacy", "", "legacy", 1, false},
		{"future overlap", `{"Program":"3.5.1","Min":1,"Max":5,"Features":["unknown","control-endpoint-v1"]}`, "negotiated", 1, true},
		{"no common feature", `{"Min":1,"Max":1,"Features":["other"]}`, "negotiated", 1, false},
		{"future incompatible", `{"Min":2,"Max":3,"Features":["control-endpoint-v1"]}`, "incompatible", 0, false},
		{"malformed", `{"Min":4,"Max":1}`, "incompatible", 0, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			a := negotiate(json.RawMessage(tc.offer))
			if a.state != tc.want || a.version != tc.protocol || a.endpoints() != tc.endpoints || len(a.features) > 1 {
				t.Fatalf("unexpected agreement %+v", a)
			}
		})
	}
	// Recreate an old decoder. Existing STUN and peer list fields survive;
	// the old reader sees no new control frame or incompatible payload.
	old := struct {
		Peers []netip.Addr
		STUN  []string
		TURN  grant
	}{}
	b, err := json.Marshal(hello{Peers: []netip.Addr{identity.Subnet.Addr().Next()}, STUN: []string{"127.0.0.1:50000"}, Offer: localOffer("3.0.2-dev.2")})
	if err != nil || json.Unmarshal(b, &old) != nil || len(old.Peers) != 1 || len(old.STUN) != 1 {
		t.Fatal("legacy hello decoding failed")
	}
	if a := negotiate(localOffer("bad\nversion")); a.program != "" || !a.endpoints() {
		t.Fatal("version field should be display-only")
	}
}

func waitControlRow(t *testing.T, n *Node, peer netip.Addr, ready func(Status) bool) Status {
	t.Helper()
	for until := time.Now().Add(18 * time.Second); time.Now().Before(until); {
		for _, row := range n.Status() {
			if row.IP == peer && ready(row) {
				return row
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("control state not reached for %s, status %+v", peer, n.Status())
	return Status{}
}

func TestGovernanceNegotiation(t *testing.T) {
	k, r := group(t, 2, true)
	a := start(t, k[0], r, Options{Family: "4"})
	b := start(t, k[1], r, Options{Family: "4"})
	s := waitControlRow(t, a, b.me.IP, func(s Status) bool { return s.Negotiation == "negotiated" })
	if !slices.Contains(s.Capabilities, "roster-authority-v1") {
		t.Fatalf("missing signed membership authority capability: %+v", s.Capabilities)
	}
}

func TestNegotiatedRecoveryWithoutOwner(t *testing.T) {
	keys, r := group(t, 1, false)
	for i, name := range []string{"Bridge", "Listener", "Client"} {
		registered := ""
		if i == 0 {
			registered = address(t, false)
		}
		k, err := identity.Generate(name, registered)
		if err != nil {
			t.Fatal(err)
		}
		r, err = r.Invite(keys[0], k.Request())
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	// Owner stays offline throughout. Initially the only remaining fixed
	// seed is down. Client and Listener have no address in the roster.
	var manual atomic.Bool
	client := start(t, keys[3], r, Options{Family: "4", ControlRetry: func() (bool, bool) { return false, manual.Swap(false) }})
	listener := start(t, keys[2], r, Options{Listen: address(t, false), Family: "4", ProgramVersion: "3.0.2-dev.2"})
	waitControlRow(t, client, r.Members[1].IP, func(s Status) bool { return s.ControlState == "manual" })
	waitControlRow(t, client, listener.me.IP, func(s Status) bool { return s.ControlState == "waiting" })
	bridge := start(t, keys[1], r, Options{Family: "4"})
	manual.Store(true)
	waitPath(t, client, listener, "direct", false)
	ping(t, client, listener)
	waitControlRow(t, client, listener.me.IP, func(s Status) bool { return !s.Control && s.ControlState == "manual" })
	client.routeChanged.Store(true)
	time.Sleep(1300 * time.Millisecond)
	for _, row := range client.Status() {
		if row.IP == listener.me.IP && (row.Control || row.ControlState != "manual" || !row.NextControlRetry.IsZero()) {
			t.Fatalf("unsolicited redial after address update: %+v", row)
		}
	}
	manual.Store(true)
	row := waitControlRow(t, client, listener.me.IP, func(s Status) bool { return s.Control && s.Negotiation == "negotiated" })
	if row.ControlSource != "discovered" || row.ProgramVersion != "3.0.2-dev.2" || row.ProtocolVersion != ProtocolVersion ||
		!slices.Equal(row.Capabilities, []string{endpointFeature, "roster-authority-v1", "roster-shared-v2"}) {
		t.Fatalf("discovery or negotiation lost: %+v", row)
	}
	bridge.Close()
	waitControlRow(t, client, bridge.me.IP, func(s Status) bool { return !s.Control })
	ping(t, client, listener)
	if r.Members[2].Address != "" || listener.me.Address != "" || r.Verify(r.Owner()) != nil {
		t.Fatal("discovery mutated the signed membership")
	}
}

func TestLiveLegacyAndIncompatibleHello(t *testing.T) {
	k, r := group(t, 2, true)
	owner := start(t, k[0], r, Options{Family: "4"})
	peer := &Node{keys: k[1], me: r.Members[1], roster: r}
	for _, offer := range []string{"", `{"Min":2,"Max":3,"Features":["control-endpoint-v1"]}`} {
		cfg, err := websocket.NewConfig("wss://"+owner.me.Address+"/mesh", "https://norain.invalid/")
		if err != nil {
			t.Fatal(err)
		}
		cfg.TlsConfig = peer.tlsConfig(&owner.me)
		c, err := cfg.DialContext(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		h := &hello{}
		if offer != "" {
			h.Offer = json.RawMessage(offer)
		}
		if err := websocket.JSON.Send(c, message{Hello: h}); err != nil {
			t.Fatal(err)
		}
		if offer == "" {
			row := waitControlRow(t, owner, peer.me.IP, func(s Status) bool { return s.Negotiation == "legacy" })
			if row.ProtocolVersion != 1 || len(row.Capabilities) != 0 || !row.Control {
				t.Fatal("incorrect legacy fallback")
			}
			c.Close()
			waitControlRow(t, owner, peer.me.IP, func(s Status) bool { return !s.Control })
		} else {
			waitControlRow(t, owner, peer.me.IP, func(s Status) bool {
				return !s.Control && s.Negotiation == "incompatible" && s.ControlState == "blocked"
			})
		}
	}
}

func TestStaleRegisteredControlRecovery(t *testing.T) {
	k, r := group(t, 2, false)
	clientKey, err := identity.Generate("Client", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err = r.Invite(k[0], clientKey.Request())
	if err != nil {
		t.Fatal(err)
	}
	start(t, k[0], r, Options{Family: "4"})
	addr := address(t, false)
	for addr == k[1].Device.Address {
		addr = address(t, false)
	}
	moved := start(t, k[1], r, Options{Listen: addr, Family: "4"})
	client := start(t, clientKey, r, Options{Family: "4", ControlRetry: func() (bool, bool) { return true, false }})
	waitControlRow(t, client, moved.me.IP, func(s Status) bool { return s.ControlSource == "discovered" && s.Negotiation == "negotiated" })
	ping(t, client, moved)
}

func TestTemporaryEndpointBoundaries(t *testing.T) {
	k, r := group(t, 4, true)
	now := time.Now().Truncate(time.Second)
	src := &Node{keys: k[1], me: r.Members[1], roster: r, opt: Options{Listen: "127.0.0.1:40567", Loopback: true}}
	hint := *src.selfEndpoint(now)
	from := hint.From
	bridge := r.Members[2].IP
	for _, tc := range []string{"valid", "no agreement", "wrong signer", "changed port", "expired", "issued in future", "changed roster", "no shared link", "forged origin", "revoked"} {
		t.Run(tc, func(t *testing.T) {
			now := now
			p := new(controlPlan)
			n := &Node{roster: r, me: r.Members[0], control: map[netip.Addr]*controlPlan{from: p},
				expiry: map[netip.Addr]time.Time{from: now.Add(time.Hour), bridge: now.Add(time.Hour)}, opt: Options{Loopback: true}}
			l := &link{peer: bridge, agreed: negotiate(localOffer("test"))}
			h := hello{Peers: []netip.Addr{from}}
			v := hint
			switch tc {
			case "no agreement":
				l.agreed = negotiate(nil)
			case "wrong signer":
				v.Signature = make([]byte, 64)
			case "changed port":
				v.Address = netip.MustParseAddrPort("127.0.0.1:40568")
			case "expired":
				now = now.Add(30 * time.Second)
			case "issued in future":
				now = now.Add(-10 * time.Second)
			case "changed roster":
				next, err := r.Remove(k[0], k[3].Device.Name)
				if err != nil {
					t.Fatal(err)
				}
				n.roster = next
			case "no shared link":
				h.Peers = nil
			case "forged origin":
				l.peer = from
				l.remote = netip.MustParseAddr("127.0.0.2")
			case "revoked":
				delete(n.expiry, from)
			}
			h.Endpoints, _ = json.Marshal([]endpointHint{v})
			n.acceptHints(l, &h, now)
			if (p.hint != nil) != (tc == "valid") {
				t.Fatal("unexpected acceptance")
			}
			if n.confirmedHint(from, now) {
				t.Fatal("unconfirmed ICE path accepted")
			}
			if l.advertised != nil {
				t.Fatal("a third-party hint was re-advertised")
			}
		})
	}
	if src.validHintAddress(netip.MustParseAddrPort("127.0.0.1:443")) || src.validHintAddress(netip.MustParseAddrPort("10.66.0.5:41000")) {
		t.Fatal("reserved address or port accepted")
	}
	src.opt.Loopback = false
	if src.validHintAddress(hint.Address) {
		t.Fatal("loopback hint escaped isolated mode")
	}
}
