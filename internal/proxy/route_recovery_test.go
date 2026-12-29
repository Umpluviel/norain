package proxy

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"norain.local/norain/internal/identity"
)

func exampleClaim() routeClaim {
	host := netip.MustParseAddr("192.0.2.3")
	if runtime.GOOS == "linux" {
		return routeClaim{Family: 4, Selector: "to", Pref: 17998, Protocol: 216, Host: host}
	}
	return routeClaim{Family: 4, Index: 6, Metric: 4138, Host: host, Gateway: netip.MustParseAddr("192.0.2.1")}
}

func TestRouteCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	c := exampleClaim()
	var present, changed, busy bool
	var adds, dels int
	open := func() *routeJournal {
		j := newRouteJournal(dir, "TestTUN")
		j.probe = func(got routeClaim) (bool, error) {
			if c != got {
				t.Fatal("unexpected route")
			}
			if changed {
				return false, errRouteOwnership
			}
			return present, nil
		}
		j.run = func(a ...string) (string, error) {
			saved, err := identity.Read[routeJournal](j.path)
			if err != nil || !slices.Equal(saved.Entries, []routeClaim{c}) {
				t.Fatal("missing write-ahead record")
			}
			switch {
			case slices.Equal(a, c.args(true)):
				adds++
				present = true
			case slices.Equal(a, c.args(false)):
				dels++
				if busy {
					return "", errors.New("temporary failure")
				}
				present = false
			default:
				t.Fatal("unexpected command")
			}
			return "", nil
		}
		return j
	}
	// Death after writing intent but before the add should issue no removal.
	if err := open().save([]routeClaim{c}); err != nil {
		t.Fatal(err)
	}
	if err := open().recover(); err != nil || dels != 0 {
		t.Fatal("deleted an absent route", err)
	}
	present = true
	if _, err := open().install(c); err == nil || adds != 0 {
		t.Fatal("took ownership of pre-existing route")
	}
	present = false
	if _, err := open().install(c); err != nil || adds != 1 {
		t.Fatal("failed installation", err)
	}
	changed = true
	if err := open().recover(); !errors.Is(err, errRouteOwnership) || dels != 0 {
		t.Fatal("deleted changed route", err)
	}
	changed = false
	busy = true
	if err := open().recover(); err == nil || dels != 1 || !present {
		t.Fatal("failed cleanup lost", err)
	}
	busy = false
	if err := open().recover(); err != nil || dels != 2 || present {
		t.Fatal("retry failed", err)
	}
	if err := open().recover(); err != nil || dels != 2 {
		t.Fatal("not idempotent", err)
	}
	if _, err := os.Stat(filepath.Join(dir, routeFile)); !os.IsNotExist(err) {
		t.Fatal("orphaned journal")
	}
}

func TestRouteInvalidJournal(t *testing.T) {
	dir := t.TempDir()
	j := newRouteJournal(dir, "TestTUN")
	j.probe = func(routeClaim) (bool, error) { t.Fatal("probed invalid journal"); return false, nil }
	j.run = func(...string) (string, error) { t.Fatal("executed untrusted text"); return "", nil }
	for _, raw := range []string{"null", `{"Version":1,"Shell":"bad"}`, `{"Version":1,"Version":2}`} {
		if err := os.WriteFile(j.path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if err := j.recover(); err == nil {
			t.Fatal("accepted", raw)
		}
	}
	c := exampleClaim()
	invalid := c
	invalid.Host = netip.MustParseAddr("10.66.0.3")
	for _, entries := range [][]routeClaim{{invalid, c}, {c, c}} {
		if err := j.save(entries); err != nil {
			t.Fatal(err)
		}
		if err := j.recover(); err == nil {
			t.Fatal("accepted malformed entry")
		}
	}
	if err := j.save([]routeClaim{c}); err != nil {
		t.Fatal(err)
	}
	j.Tunnel = "other"
	if err := j.recover(); err == nil {
		t.Fatal("wrong tunnel")
	}
}

func TestRouteCloseRetainsFailures(t *testing.T) {
	calls := 0
	ok := false
	r := &RouteSet{undo: []func() error{
		func() error { calls++; return nil },
		func() error {
			calls++
			if !ok {
				return errors.New("locked")
			}
			return nil
		},
	}}
	if r.Close() == nil || calls != 2 || len(r.undo) != 1 {
		t.Fatal("cleanup retry not saved")
	}
	ok = true
	if r.Close() != nil || calls != 3 || len(r.undo) != 0 {
		t.Fatal("retried unrelated operation")
	}
}

func TestRouteHotFailedInstallReconciles(t *testing.T) {
	r := &RouteSet{hot: map[netip.Addr]*RouteSet{}}
	want := map[netip.Addr]bool{exampleClaim().Host: true}
	adds, removes := 0, 0
	add := func(ip netip.Addr) (*RouteSet, error) {
		adds++
		if adds > 1 {
			return &RouteSet{}, nil
		}
		return &RouteSet{undo: []func() error{func() error {
			removes++
			if removes < 3 {
				return errors.New("locked")
			}
			return nil
		}}}, errors.New("interrupted")
	}
	for range 2 {
		if r.reconcile(want, add) == nil {
			t.Fatal("reported unresolved cleanup as success")
		}
	}
	if err := r.reconcile(want, add); err != nil || adds != 2 || removes != 3 {
		t.Fatal("did not finish cleanup before retry", err, adds, removes)
	}
}
