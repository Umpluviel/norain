package proxy

import (
	"errors"
	"net/netip"
	"testing"
)

func TestMeshBeforePolicy(t *testing.T) {
	valid := func(string) bool { return true }
	for _, rule := range []string{"MATCH,REJECT", "MATCH,@fastest", "IP-CIDR,10.66.0.0/24,exit\nMATCH,DIRECT"} {
		p, err := Parse(rule, valid)
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range []string{"10.66.0.1", "10.66.0.254", "::ffff:10.66.0.3"} {
			if p.Decide(netip.MustParseAddr(addr), "") != Direct {
				t.Fatal(rule, addr)
			}
		}
	}
}
func TestHotRoutes(t *testing.T) {
	a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::1")
	r := RouteSet{static: map[netip.Addr]bool{a: true}, hot: map[netip.Addr]*RouteSet{}}
	attempts := 0
	install := func(ip netip.Addr) (*RouteSet, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("retry")
		}
		return &RouteSet{}, nil
	}
	want := map[netip.Addr]bool{a: true, b: true}
	if r.reconcile(want, install) == nil || len(r.hot) > 0 {
		t.Fatal("forgot failed route")
	}
	for range 2 {
		if err := r.reconcile(want, install); err != nil {
			t.Fatal(err)
		}
	}
	if attempts != 2 || r.hot[b] == nil {
		t.Fatal("duplicate or missing")
	}
	if err := r.reconcile(map[netip.Addr]bool{c: true}, install); err != nil || r.hot[c] == nil || len(r.hot) != 1 {
		t.Fatal("replacement", err)
	}
	if r.Close() != nil || len(r.hot) > 0 {
		t.Fatal("cleanup")
	}
}
