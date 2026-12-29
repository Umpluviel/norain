package proxy

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestUserForwarderLease(t *testing.T) {
	shared := &net.Interface{Name: "shared", Index: 7, Flags: net.FlagUp}
	explicit := &net.Interface{Name: "preferred", Index: 8, Flags: net.FlagUp}
	var active *net.Interface
	var captureErr error
	var dnsIndex int
	f := userForwarder{
		capture: func() (*net.Interface, error) { return active, captureErr },
		device: func(name string) (*net.Interface, error) {
			if name != explicit.Name {
				return nil, net.ErrClosed
			}
			return explicit, nil
		},
		dns: func(index int) []netip.Addr {
			dnsIndex = index
			return []netip.Addr{netip.MustParseAddr("192.0.2.53")}
		},
	}
	lease, err := f.current()
	if err != nil {
		t.Fatal(err)
	}
	dev, r, err := f.path(lease, "unit.invalid")
	if err != nil || dev != "" || r != net.DefaultResolver || dnsIndex != 0 {
		t.Fatal("changed standalone egress")
	}
	active = shared
	lease, err = f.current()
	if err != nil {
		t.Fatal(err)
	}
	dev, r, err = f.path(lease, "unit.invalid")
	if err != nil || dev != shared.Name || r == net.DefaultResolver || !r.PreferGo || r.Dial == nil || dnsIndex != shared.Index {
		t.Fatal("unbound data or DNS", err)
	}
	f.configured = explicit.Name
	dev, r, err = f.path(lease, "unit.invalid")
	if err != nil || dev != explicit.Name || r == net.DefaultResolver || r.Dial == nil || dnsIndex != explicit.Index {
		t.Fatal("lost configured interface", err)
	}
	f.configured = "missing"
	if _, _, err = f.path(lease, "unit.invalid"); err == nil {
		t.Fatal("ignored missing device")
	}
	f.configured = ""
	f.dns = func(int) []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("198.18.0.53"), netip.MustParseAddr("fd66:6e6f:7261:696e::53"), netip.MustParseAddr("127.0.0.53")}
	}
	if _, err := f.lookup(t.Context(), "unit.invalid"); err == nil {
		t.Fatal("allowed DNS fallback to virtual resolver")
	}
	if _, err := f.dial(nil)(t.Context(), "tcp", "unit.invalid:443"); err == nil {
		t.Fatal("allowed DNS fallback for a client")
	}
	if ips, err := f.lookup(t.Context(), "192.0.2.1"); err != nil || len(ips) != 1 {
		t.Fatal("numeric address required DNS", err)
	}
	captureErr = net.ErrClosed
	if _, err = f.dial(nil)(t.Context(), "udp", "192.0.2.1:53"); !errors.Is(err, captureErr) {
		t.Fatal("ignored unverified capture")
	}
	captureErr = nil
	active = &net.Interface{Name: "lo", Index: 1, Flags: net.FlagUp | net.FlagLoopback}
	if _, err = f.current(); err == nil {
		t.Fatal("accepted loopback as underlay")
	}
}

func TestUserForwarderClosesOldFlows(t *testing.T) {
	var active atomic.Pointer[net.Interface]
	f := userForwarder{capture: func() (*net.Interface, error) { return active.Load(), nil }}
	first := &net.Interface{Name: "a", Index: 1, Flags: net.FlagUp}
	for _, next := range []*net.Interface{first, {Name: "b", Index: 2, Flags: net.FlagUp}, nil} {
		lease, err := f.current()
		if err != nil {
			t.Fatal(err)
		}
		var peers []net.Conn
		for range 2 {
			c, p := net.Pipe()
			t.Cleanup(func() { p.Close(); c.Close() })
			if _, err = f.track(lease, c); err != nil {
				t.Fatal(err)
			}
			peers = append(peers, p)
		}
		active.Store(next)
		c, p := net.Pipe()
		defer p.Close()
		if _, err = f.track(lease, c); !errors.Is(err, errForwardChanged) {
			t.Fatal("accepted connection across capture transition")
		}
		for _, peer := range append(peers, p) {
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = peer.Read(make([]byte, 1)); err == nil || isTimeoutForward(err) {
				t.Fatal("old flow retained", err)
			}
		}
	}
}

func isTimeoutForward(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func TestRouteRollbackKeepsRetryHandle(t *testing.T) {
	installErr, cleanupErr := errors.New("install"), errors.New("cleanup")
	attempts := 0
	r := &RouteSet{undo: []func() error{func() error {
		attempts++
		if attempts == 1 {
			return cleanupErr
		}
		return nil
	}}}
	retry, err := r.rollback(installErr)
	if retry != r || !errors.Is(err, installErr) || !errors.Is(err, cleanupErr) {
		t.Fatal("lost partial install state", err)
	}
	if err = retry.Close(); err != nil || attempts != 2 {
		t.Fatal("failed to retry cleanup", err)
	}
	if retry, err = r.rollback(installErr); retry != nil || !errors.Is(err, installErr) {
		t.Fatal("unexpected handle after cleanup")
	}
}

func TestProviderCaptureRetiresOnlyUnboundFlows(t *testing.T) {
	p := new(Provider)
	free, peer := net.Pipe()
	defer peer.Close()
	c, err := p.localFlow("", free, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	bound, other := net.Pipe()
	defer other.Close()
	pinned, err := p.localFlow("fixed", bound, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	p.SetCapture("capture", nil)
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = peer.Read(make([]byte, 1)); err == nil || isTimeoutForward(err) {
		t.Fatal("old unbound flow survived capture", err)
	}
	p.SetCapture("", nil)
	f := userForwarder{configured: "fixed", capture: func() (*net.Interface, error) { return nil, nil }}
	stable, err := f.track(linkID{}, pinned)
	if err != nil || stable != bound || f.watching {
		t.Fatal("pinned flow was scheduled for retirement", err)
	}
	other.SetReadDeadline(time.Now().Add(time.Second))
	go func() { stable.Write([]byte{42}) }()
	var b [1]byte
	if _, err = other.Read(b[:]); err != nil || b[0] != 42 {
		t.Fatal("lost pinned flow", err)
	}
}
