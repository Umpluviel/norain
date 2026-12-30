package tunnel

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/tun"
)

func TestSharedAdapterAssignments(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("198.19.1.1"), netip.MustParseAddr("198.19.254.254")}
	if err := ValidateSharedIPs(ips); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSharedIPs(nil); err == nil {
		t.Fatal("accepted an empty address list")
	}
	for _, ip := range []string{"198.19.0.1", "198.19.255.1", "198.19.4.0", "198.19.4.255", "198.19.1.9", "198.19.1.1", "198.18.4.1", "10.66.0.1", "::ffff:198.19.4.1", "::1"} {
		if err := ValidateSharedIPs([]netip.Addr{ips[0], netip.MustParseAddr(ip)}); err == nil {
			t.Errorf("accepted invalid or duplicate address %v", ip)
		}
	}
	ips = nil
	for n := 1; n <= 17; n++ {
		ips = append(ips, netip.AddrFrom4([4]byte{198, 19, byte(n), 1}))
		if err := ValidateSharedIPs(ips); (err == nil) != (n <= 16) {
			t.Fatalf("%d addresses: %v", n, err)
		}
	}
}

type simulatedAdapter struct {
	tun.Device
	closed int
}

func (d *simulatedAdapter) Close() error          { d.closed++; return nil }
func (d *simulatedAdapter) Name() (string, error) { return "norain-multi", nil }

func TestSharedAdapterSetup(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("198.19.10.7"), netip.MustParseAddr("198.19.25.7")}
	for _, tt := range []struct {
		os, id   string
		commands []string
	}{
		{"windows", "51", []string{
			"netsh.exe interface ipv4 add address name=51 address=198.19.10.7 mask=255.255.255.0 store=active",
			"netsh.exe interface ipv4 add address name=51 address=198.19.25.7 mask=255.255.255.0 store=active",
			"netsh.exe interface ipv4 set subinterface 51 mtu=1280 store=active",
		}},
		{"linux", "norain-multi", []string{
			"ip addr add 198.19.10.7/24 dev norain-multi",
			"ip addr add 198.19.25.7/24 dev norain-multi",
			"ip link set dev norain-multi mtu 1280 up",
		}},
	} {
		t.Run(tt.os, func(t *testing.T) {
			d := new(simulatedAdapter)
			var cmds []string
			run := func(args ...string) error {
				cmds = append(cmds, strings.Join(args, " "))
				return nil
			}
			var checked []netip.Addr
			wait := func(ips []netip.Addr) error { checked = ips; return nil }
			dev, err := prepareShared(d, tt.os, tt.id, ips, run, wait)
			if err != nil || dev != d || d.closed != 0 || !slices.Equal(cmds, tt.commands) || !slices.Equal(checked, ips) {
				t.Fatalf("unexpected device setup %v, %v, %v, %v", dev, cmds, checked, err)
			}
			dev.Close()
		})
	}
}

func TestSharedAdapterRollback(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("198.19.10.7"), netip.MustParseAddr("198.19.25.7")}
	for fail := 1; fail <= 4; fail++ {
		d := new(simulatedAdapter)
		trigger := errors.New("failed to configure interface")
		calls := 0
		step := func(...string) error {
			calls++
			if calls == fail {
				return trigger
			}
			return nil
		}
		wait := func([]netip.Addr) error { return step() }
		dev, err := prepareShared(d, "windows", "51", ips, step, wait)
		if dev != nil || !errors.Is(err, trigger) || d.closed != 1 || calls != fail {
			t.Errorf("step %d: returned %v, error %v, closed %d after %d calls", fail, dev, err, d.closed, calls)
		}
	}
}
