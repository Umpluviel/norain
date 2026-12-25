//go:build windows

package netplane

import (
	"context"
	"encoding/binary"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type simulatedWintun struct {
	settings map[winSetting]winValue
	writes   []winSetting
	fail     int
	closed   int
	read     chan []byte
	write    chan []byte
	waiting  chan struct{}
}

func winFixture() (*simulatedWintun, TUNConfig) {
	d := &simulatedWintun{settings: map[winSetting]winValue{}, read: make(chan []byte, 4), write: make(chan []byte, 1), waiting: make(chan struct{}, 1)}
	for _, f := range []uint16{windows.AF_INET, windows.AF_INET6} {
		d.settings[winSetting{kind: "interface", family: f}] = winValue{present: true, auto: 1, metric: 22, mtu: 1500}
		d.settings[winSetting{kind: "dns", family: f}] = winValue{present: true}
	}
	d.settings[winSetting{kind: "dns", family: windows.AF_INET}] = winValue{present: true, dns: "192.0.2.2,192.0.2.1"}
	c := TUNConfig{Name: "norain0", Mode: "split", MTU: 1420,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24"), netip.MustParsePrefix("fd09::1/64")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24"), netip.MustParsePrefix("fd10::/64")},
		DNS:       []netip.Addr{netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("fd09::2"), netip.MustParseAddr("10.9.0.3")},
	}
	return d, c
}
func (d *simulatedWintun) create(string) (winSession, error)  { return d, nil }
func (d *simulatedWintun) get(k winSetting) (winValue, error) { return d.settings[k], nil }
func (d *simulatedWintun) set(k winSetting, v winValue) error {
	if len(d.writes)+1 == d.fail {
		d.fail = 0
		return errors.New("injected write failure")
	}
	d.writes = append(d.writes, k)
	if v.present {
		d.settings[k] = v
	} else {
		delete(d.settings, k)
	}
	return nil
}
func (d *simulatedWintun) shutdown() error { d.closed++; return nil }
func (d *simulatedWintun) receive() ([]byte, error) {
	select {
	case b := <-d.read:
		return b, nil
	default:
		return nil, windows.ERROR_NO_MORE_ITEMS
	}
}
func (d *simulatedWintun) wait() error {
	select {
	case d.waiting <- struct{}{}:
	default:
	}
	time.Sleep(time.Millisecond)
	return nil
}
func (d *simulatedWintun) send(b []byte) error {
	select {
	case d.write <- slices.Clone(b):
		return nil
	default:
		return windows.ERROR_BUFFER_OVERFLOW
	}
}

func TestWindowsTUNLifecycle(t *testing.T) {
	for _, mode := range []string{"lan", "split", "global"} {
		t.Run(mode, func(t *testing.T) {
			d, c := winFixture()
			c.Mode = mode
			if mode != "split" {
				c.Routes = nil
			}
			before := maps.Clone(d.settings)
			dev, e := openWindowsTUN(t.Context(), c, d.create)
			if e != nil {
				t.Fatal(e)
			}
			for _, f := range []uint16{windows.AF_INET, windows.AF_INET6} {
				v := d.settings[winSetting{kind: "interface", family: f}]
				if v.mtu != 1420 || (v.auto == 0) != (mode == "global") {
					t.Fatal(v)
				}
				servers := d.settings[winSetting{kind: "dns", family: f}].dns
				if (f == windows.AF_INET && servers != "10.9.0.2,10.9.0.3") || (f == windows.AF_INET6 && servers != "fd09::2") {
					t.Fatal(servers)
				}
			}
			routes, _ := c.EffectiveRoutes()
			for _, p := range routes {
				if !d.settings[winSetting{kind: "route", family: winFamily(p.Addr()), prefix: p}].present {
					t.Fatal("missing route", p)
				}
			}
			applied := slices.Clone(d.writes)
			slices.Reverse(applied)
			if err := dev.Close(); err != nil {
				t.Fatal(err)
			}
			if err := dev.Close(); err != nil || d.closed != 1 || !maps.Equal(before, d.settings) || !slices.Equal(applied, d.writes[len(applied):]) {
				t.Fatalf("non-idempotent or unordered cleanup %v %v", err, d.writes)
			}
		})
	}
}

func TestWindowsTUNRollback(t *testing.T) {
	d, c := winFixture()
	steps, err := windowsEdits(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= len(steps); i++ {
		d, c := winFixture()
		d.fail = i
		before := maps.Clone(d.settings)
		if dev, err := openWindowsTUN(t.Context(), c, d.create); dev != nil || err == nil || d.closed != 1 || !maps.Equal(before, d.settings) {
			t.Fatalf("write %d leaked settings: %v %v", i, err, d.settings)
		}
	}
	before := maps.Clone(d.settings)
	dev, err := openWindowsTUN(t.Context(), c, d.create)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate edits to DNS and a route after the initial commit.
	dns := winSetting{kind: "dns", family: windows.AF_INET}
	route := winSetting{kind: "route", family: windows.AF_INET, prefix: c.Routes[0]}
	d.settings[dns] = winValue{present: true, dns: "192.0.2.44"}
	d.settings[route] = winValue{present: true, metric: 99}
	before[dns], before[route] = d.settings[dns], d.settings[route]
	if err := dev.Close(); err == nil || !maps.Equal(before, d.settings) || d.closed != 1 {
		t.Fatal("external changes lost or rollback stopped early", err, d.settings)
	}
	d, c = winFixture()
	d.settings[route] = winValue{present: true, metric: 71}
	before = maps.Clone(d.settings)
	if _, e := openWindowsTUN(t.Context(), c, d.create); e == nil || !maps.Equal(before, d.settings) {
		t.Fatal("overwrote existing route")
	}
}

func TestWindowsTUNValidation(t *testing.T) {
	for _, edit := range []func(*TUNConfig){
		func(c *TUNConfig) { c.Name = "bad/name" },
		func(c *TUNConfig) { c.Name = "bad name" },
		func(c *TUNConfig) { c.MTU = 1279 },
		func(c *TUNConfig) { c.MTU = 9001 },
		func(c *TUNConfig) { c.DNS = append(c.DNS, c.DNS[0]) },
		func(c *TUNConfig) { c.DNS = []netip.Addr{netip.MustParseAddr("10.99.0.1")} },
		func(c *TUNConfig) { c.Addresses = append(c.Addresses, c.Addresses[0]) },
		func(c *TUNConfig) { c.Addresses[0] = netip.MustParsePrefix("10.0.0.2/0") },
	} {
		_, c := winFixture()
		edit(&c)
		if _, err := openWindowsTUN(t.Context(), c, func(string) (winSession, error) { t.Fatal("opened before validation"); return nil, nil }); err == nil {
			t.Fatal("invalid settings accepted")
		}
	}
	for _, addr := range []string{"10.0.0.1", "fd20::5"} {
		ip := netip.MustParseAddr(addr)
		raw := rawIP(ip)
		if ip.Is4() {
			if raw.Family != windows.AF_INET || (*windows.RawSockaddrInet4)(unsafe.Pointer(&raw)).Addr != ip.As4() {
				t.Fatal(raw)
			}
		} else if raw.Family != windows.AF_INET6 || (*windows.RawSockaddrInet6)(unsafe.Pointer(&raw)).Addr != ip.As16() {
			t.Fatal(raw)
		}
	}
}

func winPacket(version, n int) []byte {
	p := make([]byte, n)
	if version == 4 {
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:], uint16(n))
	} else {
		p[0] = 0x60
		binary.BigEndian.PutUint16(p[4:], uint16(n-40))
	}
	return p
}
func TestWindowsTUNFrames(t *testing.T) {
	for _, mtu := range []int{1280, 9000} {
		d, c := winFixture()
		c.MTU = mtu
		dev, err := openWindowsTUN(t.Context(), c, d.create)
		if err != nil {
			t.Fatal(err)
		}
		for _, family := range []int{4, 6} {
			pkt := winPacket(family, mtu)
			for _, bad := range [][]byte{nil, pkt[:19], pkt[:mtu-1], winPacket(family, mtu+1)} {
				if dev.WritePacket(t.Context(), bad) == nil {
					t.Fatal("invalid frame accepted")
				}
			}
			d.read <- pkt[:18]
			d.read <- pkt
			got, e := dev.ReadPacket(t.Context())
			if e != nil || !slices.Equal(got, pkt) {
				t.Fatal("receive truncated", e)
			}
			if e := dev.WritePacket(t.Context(), got); e != nil {
				t.Fatal(e)
			}
			if e := dev.WritePacket(t.Context(), got); !errors.Is(e, windows.ERROR_BUFFER_OVERFLOW) {
				t.Fatal("expected backpressure", e)
			}
			if !slices.Equal(<-d.write, pkt) {
				t.Fatal("send truncated")
			}
		}
		if e := dev.Close(); e != nil {
			t.Fatal(e)
		}
	}
}

func TestWindowsTUNConcurrentClose(t *testing.T) {
	d, c := winFixture()
	before := maps.Clone(d.settings)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dev, e := openWindowsTUN(ctx, c, d.create)
	if e != nil {
		t.Fatal(e)
	}
	read := make(chan error, 1)
	go func() { _, e := dev.ReadPacket(t.Context()); read <- e }()
	select {
	case <-d.waiting:
	case <-time.After(3 * time.Second):
		t.Fatal("read did not reach wait")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := dev.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	cancel()
	wg.Wait()
	select {
	case e := <-read:
		if !errors.Is(e, net.ErrClosed) {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked read after close")
	}
	if e := dev.WritePacket(t.Context(), winPacket(4, 20)); !errors.Is(e, net.ErrClosed) {
		t.Fatal(e)
	}
	if !maps.Equal(before, d.settings) || d.closed != 1 {
		t.Fatal("adapter not released exactly once")
	}
}

func TestWindowsTUNDriverMismatch(t *testing.T) {
	p := filepath.Join(t.TempDir(), "wintun.dll")
	if err := os.WriteFile(p, []byte("inert test data"), 0600); err != nil {
		t.Fatal(err)
	}
	if handle, err := loadPinnedWintun(WindowsDriver{Path: p, SHA256: strings.Repeat("0", 64)}); handle != 0 || err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected digest rejection: %v", err)
	}
}

func TestWindowsTUNCancelAndReuse(t *testing.T) {
	pool, err := NewAddressPool(netip.MustParsePrefix("10.9.0.0/24"), netip.MustParsePrefix("fd09::/64"))
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range []string{"C1", "C2"} {
		d, c := winFixture()
		want := c.Addresses
		c.Addresses, err = pool.Acquire(peer)
		if err != nil || !slices.Equal(c.Addresses, want) {
			t.Fatalf("lease for %s: %v %v", peer, c.Addresses, err)
		}
		if again, err := pool.Acquire(peer); err != nil || !slices.Equal(again, want) {
			t.Fatal("lease not stable", err)
		}
		before := maps.Clone(d.settings)
		ctx, cancel := context.WithCancel(t.Context())
		dev, err := openWindowsTUN(ctx, c, d.create)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		for _, a := range want {
			if !d.settings[winSetting{kind: "address", family: winFamily(a.Addr()), prefix: netip.PrefixFrom(a.Addr(), a.Addr().BitLen())}].present {
				cancel()
				t.Fatalf("missing address %s", a)
			}
		}
		cancel()
		wait, stop := context.WithTimeout(t.Context(), 3*time.Second)
		_, err = dev.ReadPacket(wait)
		stop()
		if !errors.Is(err, net.ErrClosed) || d.closed != 1 || !maps.Equal(before, d.settings) {
			t.Fatal("cancellation failed", err)
		}
		if !pool.Release(peer) || pool.Release(peer) {
			t.Fatal("duplicate release")
		}
	}
}

func TestWindowsTUNRollbackFailure(t *testing.T) {
	d, c := winFixture()
	before := maps.Clone(d.settings)
	dev, err := openWindowsTUN(t.Context(), c, d.create)
	if err != nil {
		t.Fatal(err)
	}
	d.fail = len(d.writes) + 1
	failed := d.writes[len(d.writes)-1]
	before[failed] = d.settings[failed]
	first := dev.Close()
	if first == nil || dev.Close() != first || d.closed != 1 || !maps.Equal(before, d.settings) {
		t.Fatalf("other rollback operations must still complete: %v %v", first, d.settings)
	}
}
