package network

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"norain.local/norain/internal/network/physical"
)

func TestUserspaceCaptureSelection(t *testing.T) {
	device := func(i int, name string) *net.Interface {
		return &net.Interface{Index: i, Name: name, Flags: net.FlagUp}
	}
	lan := device(1, "LAN")
	wifi := device(2, "WiFi")
	moved := device(3, "Mobile")
	wrong := errors.New("virtual source")
	for _, tc := range []struct {
		label        string
		route, lease *net.Interface
		direct       bool
		routeErr     error
		want         *net.Interface
	}{
		{"before capture", lan, nil, false, nil, lan},
		{"capture on another profile", lan, wifi, false, nil, wifi},
		{"route already intercepted", nil, wifi, false, wrong, wifi},
		{"specific LAN remains usable", lan, wifi, true, nil, lan},
		{"physical link changed", nil, moved, false, wrong, moved},
		{"capture ended", moved, nil, false, nil, moved},
		{"ambiguous route without lease", nil, nil, false, wrong, nil},
	} {
		t.Run(tc.label, func(t *testing.T) {
			got, err := chooseInterface(tc.route, tc.direct, tc.routeErr, tc.lease)
			if got != tc.want || (err != nil) != (tc.want == nil) {
				t.Fatalf("got %v %v", got, err)
			}
		})
	}
	n := new(Node)
	route := func(netip.AddrPort, string) (*net.Interface, bool, error) { return lan, false, nil }
	var active *net.Interface
	var leaseErr error
	reads := 0
	get := func() (*net.Interface, error) { reads++; return active, leaseErr }
	for _, dev := range []*net.Interface{nil, wifi, moved, nil} {
		active = dev
		d, err := n.boundDialer("192.0.2.10:40660", route, get)
		if err != nil || d.Control == nil {
			t.Fatalf("unpinned dial or error %v", err)
		}
	}
	if reads != 4 {
		t.Fatal("cached stale capture interface")
	}
	leaseErr = errors.New("unknown lease")
	if d, err := n.boundDialer("[2001:db8::1]:40660", route, get); d != nil || !errors.Is(err, leaseErr) {
		t.Fatal("ambiguous lease allowed")
	}
	n.SetPhysical(wifi)
	if d, err := n.boundDialer("[2001:db8::1]:40660", nil, nil); err != nil || d.Control == nil {
		t.Fatal("lost selected physical device")
	}
}

func TestIsolationDoesNotReadCapture(t *testing.T) {
	n := &Node{opt: Options{Loopback: true}}
	for _, addr := range []string{"127.0.0.1:40567", "[::1]:40567"} {
		d, err := n.boundDialer(addr, nil, nil)
		if err != nil || d.Control != nil {
			t.Fatal("loopback needs no lease or binding")
		}
		lc, err := n.opt.listener(addr)
		if err != nil || lc.Control != nil {
			t.Fatal("loopback listener needs no lease")
		}
	}
	for _, addr := range []string{"192.0.2.1:40567", "10.66.0.2:40567", "[fd66:6e6f:7261:696e::1]:40567"} {
		if _, err := n.boundDialer(addr, nil, nil); err == nil {
			t.Fatal("non-loopback dial in isolated mode")
		}
		if _, err := n.opt.listener(addr); err == nil {
			t.Fatal("non-loopback listener in isolated mode")
		}
	}
	for _, addr := range []string{"10.66.0.1", "fd66:6e6f:7261:696e::1", "::", "::ffff:10.66.0.2", "0.0.0.0"} {
		if physical.Underlay(netip.MustParseAddr(addr)) {
			t.Fatalf("invalid underlay %s", addr)
		}
	}
}
