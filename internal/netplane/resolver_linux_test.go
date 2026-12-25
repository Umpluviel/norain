package netplane

import (
	"net/netip"
	"os"
	"testing"
)

func TestResolverJournal(t *testing.T) {
	root, e := os.OpenRoot(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	write := func(s string) {
		t.Helper()
		if e := root.WriteFile("resolv.conf", []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	expect := func(s string) {
		t.Helper()
		b, e := root.ReadFile("resolv.conf")
		if e != nil || string(b) != s {
			t.Fatalf("got %q %v", b, e)
		}
	}
	const original = "# original\nnameserver 127.0.0.1\n"
	const active = "nameserver 10.1.2.3\n"
	write(original)
	apply := func() *ResolverLease {
		t.Helper()
		lease, e := ApplyResolver(root, "A", []netip.Addr{netip.MustParseAddr("10.1.2.3")})
		if e != nil {
			t.Fatal(e)
		}
		expect(active)
		return lease
	}
	lease := apply()
	if RestoreResolver(root, "A") == nil {
		t.Fatal("live session lost lock")
	}
	if e := lease.Restore(); e != nil {
		t.Fatal(e)
	}
	expect(original)
	lease = apply()
	// Simulate a process exit without rollback.
	lease.dir.Close()
	if RestoreResolver(root, "B") == nil {
		t.Fatal("unrelated owner restored file")
	}
	expect(active)
	if e := RestoreResolver(root, "A"); e != nil {
		t.Fatal(e)
	}
	expect(original)
	lease = apply()
	write("externally changed")
	if lease.Restore() == nil || RestoreResolver(root, "A") == nil {
		t.Fatal("unexpected restore")
	}
	expect("externally changed")
	write(active)
	if e := RestoreResolver(root, "A"); e != nil {
		t.Fatal(e)
	}
	expect(original)
	if e := RestoreResolver(root, "A"); e != nil {
		t.Fatal(e)
	}
}
