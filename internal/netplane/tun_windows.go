//go:build windows

package netplane

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

// WindowsDriver pins an already supplied Wintun library. The application does
// not fetch a driver, request elevation, or attach to an existing adapter.
type WindowsDriver struct {
	Path   string
	SHA256 string
}

type winSetting struct {
	kind   string
	family uint16
	prefix netip.Prefix
}

// Only fields owned by the operation participate in restore comparisons.
type winValue struct {
	present     bool
	mtu, metric uint32
	auto        uint8
	dns         string
}

type winEdit struct {
	key  winSetting
	want winValue
}

type winSession interface {
	get(winSetting) (winValue, error)
	set(winSetting, winValue) error
	receive() ([]byte, error)
	wait() error
	send([]byte) error
	shutdown() error
}

type WindowsTUN struct {
	session    winSession
	mu         sync.RWMutex
	closed     bool
	closeErr   error
	stop       func() bool
	undo       []func() error
	mtu        int
	ipv4, ipv6 bool
}

var _ PacketDevice = (*WindowsTUN)(nil)
var winName = regexp.MustCompile("^[a-zA-Z0-9_-]{1,32}$")

func winFamily(a netip.Addr) uint16 {
	if a.Is4() {
		return windows.AF_INET
	}
	return windows.AF_INET6
}

// Set host-only addresses and add exactly the networks selected by the shared
// policy. No operation targets a physical interface or changes firewall rules.
func windowsEdits(c TUNConfig) ([]winEdit, error) {
	if !winName.MatchString(c.Name) {
		return nil, errors.New("invalid Windows adapter name")
	}
	routes, err := c.EffectiveRoutes()
	if err != nil {
		return nil, err
	}
	var edits []winEdit
	for _, a := range c.Addresses {
		f := winFamily(a.Addr())
		if a.Bits() == 0 {
			return nil, errors.New("address prefix cannot be a default route")
		}
		edits = append(edits, winEdit{winSetting{kind: "interface", family: f}, winValue{present: true, mtu: uint32(c.MTU)}})
		p := netip.PrefixFrom(a.Addr(), a.Addr().BitLen())
		edits = append(edits, winEdit{winSetting{kind: "address", family: f, prefix: p}, winValue{present: true}})
	}
	for _, p := range routes {
		if slices.Contains(c.Addresses, p) && p.Bits() == p.Addr().BitLen() {
			continue
		}
		edits = append(edits, winEdit{winSetting{kind: "route", family: winFamily(p.Addr()), prefix: p}, winValue{present: true}})
	}
	for _, f := range []uint16{windows.AF_INET, windows.AF_INET6} {
		var servers []string
		for _, dns := range c.DNS {
			if winFamily(dns) != f {
				continue
			}
			if dns.Zone() != "" || slices.Contains(servers, dns.String()) {
				return nil, errors.New("invalid Windows DNS list")
			}
			if !slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(dns) }) {
				return nil, errors.New("DNS outside tunnel routes")
			}
			servers = append(servers, dns.String())
		}
		if len(servers) > 0 {
			edits = append(edits, winEdit{winSetting{kind: "dns", family: f}, winValue{present: true, dns: strings.Join(servers, ",")}})
		}
	}
	return edits, nil
}

func OpenWindowsTUN(ctx context.Context, cfg TUNConfig, driver WindowsDriver) (*WindowsTUN, error) {
	if cfg.MTU == 0 {
		cfg.MTU = 1420
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkDedicatedWindows(cfg); err != nil {
		return nil, err
	}
	return openWindowsTUN(ctx, cfg, func(name string) (winSession, error) { return openWintun(name, driver) })
}

func openWindowsTUN(ctx context.Context, c TUNConfig, create func(string) (winSession, error)) (*WindowsTUN, error) {
	if c.MTU == 0 {
		c.MTU = 1420
	}
	edits, err := windowsEdits(c)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	session, err := create(c.Name)
	if err != nil {
		return nil, err
	}
	t := &WindowsTUN{session: session, mtu: c.MTU}
	for _, a := range c.Addresses {
		if a.Addr().Is4() {
			t.ipv4 = true
		} else {
			t.ipv6 = true
		}
	}
	for _, edit := range edits {
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, t.Close())
		}
		if err := t.apply(edit, c.Mode == "global"); err != nil {
			return nil, errors.Join(fmt.Errorf("configure %s: %w", edit.key.kind, err), t.Close())
		}
	}
	t.mu.Lock()
	t.stop = context.AfterFunc(ctx, func() { _ = t.Close() })
	t.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, t.Close())
	}
	return t, nil
}

func (t *WindowsTUN) apply(edit winEdit, global bool) error {
	k, want := edit.key, edit.want
	old, err := t.session.get(k)
	if err != nil {
		return err
	}
	switch k.kind {
	case "route", "address":
		if old.present {
			return errors.New("network entry already exists")
		}
	case "interface":
		if global {
			want.metric = 1
		} else {
			want.auto, want.metric = old.auto, old.metric
		}
	}
	if old == want {
		return nil
	}
	if err := t.session.set(k, want); err != nil {
		return err
	}
	t.undo = append(t.undo, func() error {
		now, err := t.session.get(k)
		if err != nil {
			return err
		}
		if now == old {
			return nil
		}
		if now != want {
			return fmt.Errorf("%s changed externally; not overwritten", k.kind)
		}
		return t.session.set(k, old)
	})
	got, err := t.session.get(k)
	if err != nil {
		return err
	}
	if got != want {
		return errors.New("Windows did not confirm requested setting")
	}
	return nil
}

// Close serializes teardown with packet operations. The read wait is bounded,
// so cancellation never frees a ring while a receive buffer is being copied.
func (t *WindowsTUN) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed {
		t.closed = true
		if t.stop != nil {
			t.stop()
		}
		for i := len(t.undo) - 1; i >= 0; i-- {
			t.closeErr = errors.Join(t.closeErr, t.undo[i]())
		}
		t.undo = nil
		t.closeErr = errors.Join(t.closeErr, t.session.shutdown())
	}
	return t.closeErr
}

func (t *WindowsTUN) validPacket(b []byte) bool {
	if len(b) < 20 || len(b) > t.mtu {
		return false
	}
	switch b[0] >> 4 {
	case 4:
		h := int(b[0]&15) * 4
		return t.ipv4 && h >= 20 && h <= len(b) && int(binary.BigEndian.Uint16(b[2:])) == len(b)
	case 6:
		return t.ipv6 && len(b) >= 40 && int(binary.BigEndian.Uint16(b[4:]))+40 == len(b)
	}
	return false
}

func (t *WindowsTUN) ReadPacket(ctx context.Context) ([]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		t.mu.RLock()
		if t.closed {
			t.mu.RUnlock()
			return nil, net.ErrClosed
		}
		pkt, err := t.session.receive()
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			err = t.session.wait()
			t.mu.RUnlock()
			if err != nil {
				return nil, err
			}
			continue
		}
		t.mu.RUnlock()
		if err != nil {
			return nil, err
		}
		// Virtual adapters may emit control traffic for an unused family.
		if t.validPacket(pkt) {
			return pkt, nil
		}
	}
}

func (t *WindowsTUN) WritePacket(ctx context.Context, pkt []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed {
		return net.ErrClosed
	}
	if !t.validPacket(pkt) {
		return errors.New("invalid IP packet or MTU exceeded")
	}
	return t.session.send(pkt)
}

// ValidateWindowsTUN checks Windows-specific constraints without loading any DLL.
func ValidateWindowsTUN(c TUNConfig) error { _, err := windowsEdits(c); return err }
