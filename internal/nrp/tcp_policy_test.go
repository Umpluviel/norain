package nrp

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTCPExitPolicyValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	const good = `"allow":{"C1":["127.0.0.1:8080"]}`
	bad := []string{
		`{}`, `{"allow":null}`, `{"allow":{"*":["127.0.0.1:8080"]}}`,
		`{"allow":{"C1":[]}}`, `{"allow":{"C1":["*:8080"]}}`,
		`{"allow":{"C1":["service.test:443"]}}`,
		`{"allow":{"C1":["127.0.0.1:8080","[::ffff:127.0.0.1]:8080"]}}`,
		`{"allow":{"C1":["127.0.0.1:0"]}}`,
		"{" + good + "," + good + "}", "{" + good + "}{}",
		"{" + good + `,"ALLOW":{"C2":["127.0.0.1:8080"]}}`,
		"{" + good + `,"routes":["1 proxy:S1 * 80"]}`,
		"{" + good + `,"max_sessions":25}`,
		"{" + good + `,"idle_seconds":0}`,
		"{" + good + `,"idle_seconds":3601}`,
		"{" + good + "}" + strings.Repeat(" ", 64<<10),
	}
	for i, s := range bad {
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadTCPPolicy(path); err == nil {
			t.Errorf("accepted invalid configuration %d", i)
		}
	}
	if err := os.WriteFile(path, []byte("{"+good+"}"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadTCPPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	e, err := p.compile()
	if err != nil || cap(e.slots) != 8 || e.idle != time.Minute {
		t.Fatalf("incorrect defaults: %v, %v", e, err)
	}
	p.Allow["C1"][0] = "127.0.0.1:8888"
	if _, err := e.resolve(t.Context(), "C1", "127.0.0.1:8888", "S1", nil); err == nil {
		t.Fatal("allow list modified after compile")
	}
}

func TestTCPExitDomainPolicy(t *testing.T) {
	p := TCPPolicy{
		Allow:  map[string][]string{"C1": {"service.test:8000", "127.0.0.1:8000"}},
		Routes: []string{"10 proxy:S1 service.test 8000", "20 proxy:S1 127.0.0.0/8 8000"},
	}
	e, err := p.compile()
	if err != nil {
		t.Fatal(err)
	}
	ips := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	calls := 0
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		calls++
		if network != "ip" || host != "service.test." {
			t.Fatalf("unexpected lookup %q %q", network, host)
		}
		return ips, nil
	}
	for _, tc := range [][3]string{{"C2", "service.test:8000", "S1"}, {"C1", "service.test:8001", "S1"}, {"C1", "service.test:8000", "S2"}} {
		if _, err := e.resolve(t.Context(), tc[0], tc[1], tc[2], lookup); err == nil || calls != 0 {
			t.Fatalf("unexpected lookup %v: %v, %d", tc, err, calls)
		}
	}
	addr, err := e.resolve(t.Context(), "C1", "service.test:8000", "S1", lookup)
	if err != nil || addr.String() != "127.0.0.1:8000" || calls != 1 {
		t.Fatalf("allowed: %v %v %d", addr, err, calls)
	}
	ips = append(ips, netip.MustParseAddr("127.0.0.2"))
	if _, err := e.resolve(t.Context(), "C1", "service.test:8000", "S1", lookup); err == nil || calls != 2 {
		t.Fatalf("mixed response: %v, %d", err, calls)
	}
}
