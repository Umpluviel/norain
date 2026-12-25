package app

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestTUNPlanCLI(t *testing.T) {
	for _, tc := range []struct {
		mode, extra string
		want        []string
		mtu         int
	}{
		{"lan", "", []string{"10.9.0.0/24", "fd09::/64"}, 1420},
		{"split", "--routes 10.10.0.0/24,fd10::/64 --mtu 1280 --dry-run", []string{"10.9.0.0/24", "fd09::/64", "10.10.0.0/24", "fd10::/64"}, 1280},
		{"global", "--mtu 9000", []string{"0.0.0.0/0", "::/0"}, 9000},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			args := strings.Fields("--json tun plan --name norain0 --addresses 10.9.0.1/24,fd09::1/64 --mode " + tc.mode + " " + tc.extra)
			out, err := Execute("C1", args)
			if err != nil || out["applied"] != false || out["network_io"] != false || out["dry_run"] != true || out["mtu"] != tc.mtu {
				t.Fatalf("unsafe or unexpected plan %#v %v", out, err)
			}
			var want []netip.Prefix
			for _, p := range tc.want {
				want = append(want, netip.MustParsePrefix(p))
			}
			if routes, ok := out["routes"].([]netip.Prefix); !ok || !slices.Equal(routes, want) {
				t.Fatalf("routes %v, want %v", routes, want)
			}
		})
	}
}

func TestTUNPlanRejectsInvalidCLI(t *testing.T) {
	const base = "tun plan --name norain0 --addresses 10.9.0.1/24 --mode "
	for _, args := range []string{
		"tun", "tun apply", "tun plan", "tun plan --mode --name bad", "tun plan --name norain0 --addresses 10.9.0.1/24,10.9.0.1/24 --mode lan",
		base + "split", base + "lan --yes", base + "lan --mtu 1279", base + "lan --mtu 9001", base + "lan --mtu bogus", base + "lan --mode global", base + "lan --dry-run --dry-run", base + "lan --dns fd09::1", base + "lan --dns 10.9.0.3,10.9.0.3", base + "lan --routes 10.10.0.0/24", base + "split --routes 0.0.0.0/0", base + "split --routes 10.10.0.1/24",
		"dns --json", "dns lookup --json --json", "hy2 serve --dry-run", "hy2 forward --config dummy --yes", "hy2 plan",
	} {
		if out, err := Execute("C1", strings.Fields(args)); err == nil {
			t.Errorf("accepted %q: %v", args, out)
		}
	}
}

func TestTUNPlanPoolCLI(t *testing.T) {
	const plan = "tun plan --mode lan --name norain0 "
	for _, s := range []string{"--pool 10.9.0.0/24", "--peer C1", "--pool 10.9.0.0/24 --addresses 10.9.0.1/24 --peer C1", "--pool 8.8.8.0/24 --peer C1"} {
		if _, err := Execute("C1", strings.Fields(plan+s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	out, err := Execute("C1", strings.Fields(plan+"--pool 10.9.0.0/24,fd09::/64 --peer C1 --dns 10.9.0.2,fd09::2 --json"))
	want := []netip.Prefix{netip.MustParsePrefix("10.9.0.1/24"), netip.MustParsePrefix("fd09::1/64")}
	if got, ok := out["addresses"].([]netip.Prefix); err != nil || !ok || !slices.Equal(got, want) || out["applied"] != false {
		t.Fatalf("bad preview %v %v", out, err)
	}
}
