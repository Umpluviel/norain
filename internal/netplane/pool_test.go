package netplane

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
)

func TestAddressPool(t *testing.T) {
	p4, p6 := netip.MustParsePrefix("10.77.0.0/30"), netip.MustParsePrefix("fd40::/64")
	p, err := NewAddressPool(p6, p4)
	if err != nil {
		t.Fatal(err)
	}
	first, e := p.Acquire("A")
	if e != nil || len(first) != 2 || first[0].String() != "fd40::1/64" || first[1].String() != "10.77.0.1/30" {
		t.Fatalf("first %v %v", first, e)
	}
	first[0] = netip.Prefix{}
	again, e := p.Acquire("A")
	if e != nil || again[0].String() != "fd40::1/64" {
		t.Fatal("mutable or unstable lease")
	}
	second, e := p.Acquire("B")
	if e != nil || second[1].String() != "10.77.0.2/30" {
		t.Fatal(second, e)
	}
	next := slices.Clone(p.next)
	if _, e := p.Acquire("C"); e == nil || !slices.Equal(next, p.next) {
		t.Fatal("broadcast issued or partial allocation")
	}
	if p.Release("missing") || !p.Release("A") || p.Release("A") {
		t.Fatal("release was not idempotent")
	}
	reused, e := p.Acquire("C")
	if e != nil || !slices.Equal(again, reused) {
		t.Fatalf("reuse %v %v", reused, e)
	}
	if _, e := p.Acquire(""); e == nil {
		t.Fatal("empty identifier accepted")
	}
	for _, bad := range [][]netip.Prefix{nil, {p4, p4}, {netip.MustParsePrefix("10.0.0.1/8")}, {netip.MustParsePrefix("0.0.0.0/0")}, {netip.MustParsePrefix("::/0")}, {netip.MustParsePrefix("fc00::/6")}} {
		if _, err := NewAddressPool(bad...); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	for _, s := range []string{"10.1.0.0/31", "fd01::/127", "10.1.0.1/32", "fd01::1/128"} {
		subnet := netip.MustParsePrefix(s)
		p, e := NewAddressPool(subnet)
		if e != nil {
			t.Fatal(e)
		}
		for i := 0; i < 3; i++ {
			_, e = p.Acquire(fmt.Sprintf("C%d", i))
			if (e == nil) != (i < 1<<(subnet.Addr().BitLen()-subnet.Bits())) {
				t.Fatalf("capacity of %s: %d", s, i)
			}
		}
	}
}

func TestAddressPoolConcurrent(t *testing.T) {
	p, e := NewAddressPool(netip.MustParsePrefix("10.0.3.0/24"), netip.MustParsePrefix("fd03::/64"))
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	var all [64][]netip.Prefix
	for i := range all {
		wg.Go(func() {
			lease, err := p.Acquire(fmt.Sprintf("node-%d", i))
			if err != nil {
				t.Error(err)
				return
			}
			all[i] = lease
		})
	}
	wg.Wait()
	seen := map[netip.Addr]bool{}
	for _, lease := range all {
		for _, a := range lease {
			if seen[a.Addr()] {
				t.Fatal("duplicate lease", a)
			}
			seen[a.Addr()] = true
		}
	}
	if len(seen) != 128 {
		t.Fatal("incomplete leases")
	}
}
