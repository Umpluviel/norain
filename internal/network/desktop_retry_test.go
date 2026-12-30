package network

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestControlAddressChanges(t *testing.T) {
	n := new(Node)
	v4 := &net.IPNet{IP: net.ParseIP("192.0.2.10")}
	v6 := &net.IPNet{IP: net.ParseIP("2001:db8::1")}
	n.observeAddresses([]net.Addr{v4, v6})
	n.observeAddresses([]net.Addr{v6, v4, &net.IPNet{IP: net.ParseIP("10.66.0.2")}})
	if n.routeChanged.Load() {
		t.Fatal("ordering or a virtual address triggered a retry")
	}
	n.observeAddresses([]net.Addr{v6})
	n.observeAddresses([]net.Addr{v6, v4})
	if !n.routeChanged.Swap(false) || n.routeChanged.Load() {
		t.Fatal("expected one coalesced wake-up")
	}
	n.SetPhysical(&net.Interface{Index: 3, Name: "test"})
	if !n.routeChanged.Swap(false) {
		t.Fatal("binding change not noticed")
	}
	n.SetPhysical(&net.Interface{Index: 3, Name: "test"})
	if n.routeChanged.Load() {
		t.Fatal("unchanged binding triggered a retry")
	}
	n.SetPhysical(nil)
	if !n.routeChanged.Load() {
		t.Fatal("binding removal not noticed")
	}
}

func TestControlBackoff(t *testing.T) {
	now := time.Unix(1000, 0)
	p := new(controlPlan)
	for i := range 12 {
		if !p.start(now, true, false, false) || p.start(now, true, true, true) {
			t.Fatal("expected a single dial")
		}
		p.dialing = false
		p.failed(now, errors.New("offline"), true)
		delay := p.next.Sub(now)
		if i < 5 && delay != time.Second<<i || i >= 5 && (delay < 27*time.Second || delay > 30*time.Second) {
			t.Fatalf("retry %d delayed by %s", i+1, delay)
		}
		if p.start(p.next.Add(-time.Millisecond), true, false, false) {
			t.Fatal("retried before deadline")
		}
		row := Status{}
		p.describe(&row, true, true, false)
		if row.ControlState != "backoff" || !row.NextControlRetry.Equal(p.next) || row.ControlError == "" {
			t.Fatalf("missing retry information: %+v", row)
		}
		now = p.next
	}
	p.connected(now)
	if p.start(now, true, true, true) {
		t.Fatal("retried an active connection")
	}
	now = now.Add(10 * time.Second)
	p.disconnected(now, true)
	if !p.start(now, true, false, false) {
		t.Fatal("stable connection did not redial immediately")
	}
	p.dialing = false
	p.failed(now, errors.New("offline"), true)
	if p.next.Sub(now) != time.Second {
		t.Fatal("stable link did not reset backoff")
	}
	if !p.start(now, true, false, true) {
		t.Fatal("wake did not accelerate retry")
	}
	p.dialing = false
	p.connected(now)
	p.disconnected(now.Add(time.Second), true)
	if p.start(now.Add(time.Second), true, false, false) {
		t.Fatal("unstable connection created an immediate retry loop")
	}
}

func TestSharedEnrollmentRetryBoundaries(t *testing.T) {
	now := time.Now()
	p := new(controlPlan)
	for i := 0; i < 5; i++ {
		if !p.start(now, true, false, false) {
			t.Fatal("skipped eligible retry", i)
		}
		p.dialing = false
		p.failed(now, errPendingEnrollment, true)
		if p.blocked || p.next.Sub(now) != (time.Second<<i) || p.start(now, true, false, false) {
			t.Fatalf("unexpected delay %+v", p)
		}
		now = p.next
	}
	p.failed(now, errPendingEnrollment, true)
	if !p.blocked || p.start(now.Add(time.Hour), true, false, true) {
		t.Fatal("registration retry loop did not stop")
	}
	p = &controlPlan{attempted: true}
	p.failed(now, errPendingEnrollment, true)
	if p.start(now.Add(time.Hour), false, false, true) {
		t.Fatal("bypassed manual retry setting")
	}
	p.connected(now)
	p.disconnected(now, true)
	p.failed(now, errPendingEnrollment, true)
	if !p.blocked {
		t.Fatal("revoked identity kept retrying after an established session")
	}
	for _, e := range []error{errUnexpectedPeer, &net.OpError{Op: "remote error", Err: errors.New("tls: access denied")}, &net.OpError{Op: "remote error", Err: errors.New("tls: expired certificate")}} {
		if remoteEnrollmentDenial(e) {
			t.Fatal("treated persistent failure as delayed registration", e)
		}
	}
}

func TestControlPolicyBoundaries(t *testing.T) {
	now := time.Now()
	p := new(controlPlan)
	if !p.start(now, false, false, false) {
		t.Fatal("first connection must run with automatic retry disabled")
	}
	p.dialing = false
	p.failed(now, errors.New("offline"), true)
	if p.start(now.Add(time.Hour), false, false, true) || !p.next.IsZero() {
		t.Fatal("wake bypassed disabled policy")
	}
	if !p.start(now, false, true, false) {
		t.Fatal("manual request skipped")
	}
	p.dialing = false
	p.failed(now, &net.OpError{Op: "remote error", Err: errors.New("tls: certificate required")}, true)
	if !p.blocked || p.start(now.Add(time.Hour), true, false, true) {
		t.Fatal("remote authentication denial did not suspend automatic retry")
	}
	for _, tc := range []struct {
		addressed, expired bool
		state              string
	}{{true, false, "blocked"}, {true, true, "expired"}, {false, false, "waiting"}} {
		if !tc.addressed {
			p.connected(now)
			p.disconnected(now, true)
		}
		row := Status{}
		p.describe(&row, true, tc.addressed, tc.expired)
		b, err := json.Marshal(row)
		if err != nil || row.ControlState != tc.state || strings.Contains(string(b), "NextControlRetry") {
			t.Fatalf("unexpected retry: %s %v", b, err)
		}
	}
}

func TestControlAuthAndManualRecovery(t *testing.T) {
	keys, r := group(t, 2, true)
	wrongKeys, wrongRoster := group(t, 1, true)
	impostor := start(t, wrongKeys[0], wrongRoster, Options{Listen: keys[0].Device.Address})
	var automatic, manual atomic.Bool
	automatic.Store(true)
	n := start(t, keys[1], r, Options{ControlRetry: func() (bool, bool) {
		return automatic.Load(), manual.Swap(false)
	}})
	wait := func(state string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			row := n.Status()[0]
			if row.ControlState == state && row.NextControlRetry.IsZero() {
				if row.Control != (state == "connected") || (row.ControlError == "") != row.Control {
					t.Fatalf("unexpected control status: %+v", row)
				}
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("waiting for %s: %+v", state, n.Status())
	}
	wait("blocked")
	impostor.Close()
	a := start(t, keys[0], r, Options{})
	n.routeChanged.Store(true)
	time.Sleep(1500 * time.Millisecond)
	wait("blocked")
	manual.Store(true)
	wait("connected")
	waitPath(t, n, a, "direct", false)
	ping(t, n, a)
	automatic.Store(false)
	a.Close()
	wait("manual")
	a = start(t, keys[0], r, Options{})
	n.routeChanged.Store(true)
	time.Sleep(1500 * time.Millisecond)
	wait("manual")
	manual.Store(true)
	wait("connected")
}

func TestControlRetryPreservesDataAndOtherMembers(t *testing.T) {
	keys, r := group(t, 3, true) // Only the owner has a registered address.
	var manual atomic.Bool
	a := start(t, keys[0], r, Options{})
	b := start(t, keys[1], r, Options{ControlRetry: func() (bool, bool) {
		return false, manual.Swap(false)
	}})
	c := start(t, keys[2], r, Options{})
	waitPath(t, b, a, "direct", false)
	waitPath(t, b, c, "direct", false)
	toOwner, toPeer := persistentStream(t, b, a), persistentStream(t, b, c)
	other := make(chan *link, 1)
	a.post(func() {
		if l := a.links[b.me.IP]; l != nil {
			l.ws.SetDeadline(time.Now())
		}
		other <- a.links[c.me.IP]
	})
	before := <-other
	wait := func(state string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			if b.Status()[0].ControlState == state {
				toOwner(state)
				toPeer(state)
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("waiting for %s: %+v", state, b.Status())
	}
	wait("manual")
	manual.Store(true)
	wait("connected")
	a.post(func() { other <- a.links[c.me.IP] })
	if after := <-other; before == nil || after != before {
		t.Fatal("other member's control connection changed")
	}
}

func TestDesktopControlRetry(t *testing.T) {
	keys, r := group(t, 2, true)
	l, err := net.Listen("tcp4", keys[0].Device.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var auto, once atomic.Bool
	start(t, keys[1], r, Options{ControlRetry: func() (bool, bool) { return auto.Load(), once.Swap(false) }})
	check := func(want bool) {
		t.Helper()
		timeout := 2500 * time.Millisecond
		if want {
			timeout = 5 * time.Second
		}
		l.(*net.TCPListener).SetDeadline(time.Now().Add(timeout))
		c, e := l.Accept()
		if e == nil {
			c.Close()
		}
		if want && e != nil {
			t.Fatal(e)
		}
		if !want {
			if ne, ok := e.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("unexpected retry or error %v", e)
			}
		}
	}
	check(true)
	check(false)
	once.Store(true)
	check(true)
	check(false)
	auto.Store(true)
	check(true)
	check(true)
}
