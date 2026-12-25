package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

func TestTUNPlanWindowsOnly(t *testing.T) {
	args := []string{"tun", "run", "--home", t.TempDir(), "--name", "norain-lab", "--mode", "lan", "--addresses", "10.9.0.1/24,fd09::1/64", "--endpoint", "S1", "--allowed-ips", "10.9.0.2/32,fd09::2/128", "--dns", "fd09::2"}
	if out, err := Execute("C1", args); err != nil || out["applied"] != false || out["network_io"] != false {
		t.Fatal(out, err)
	}
	for _, flags := range [][]string{{"--apply"}, {"--apply", "--dedicated"}, {"--apply", "--dry-run"}, {"--watch-parent"}, {"--apply", "--dedicated", "--wintun", "wintun.dll", "--sha256", "bad"}} {
		if out, err := Execute("C1", append(args, flags...)); err == nil {
			t.Fatal("unsafe", out)
		}
	}
}
func TestTUNPlanWindowsOptIn(t *testing.T) {
	opts := map[string]string{"--home": t.TempDir(), "--name": "norain-lab", "--mode": "lan", "--addresses": "10.9.0.1/24", "--endpoint": "S1", "--allowed-ips": "10.9.0.2/32", "--wintun": "C:\\mock\\wintun.dll", "--sha256": strings.Repeat("0", 64)}
	flags := map[string]bool{"--apply": true, "--dedicated": true}
	calls := 0
	run := func(role, action string, d dedicatedTUN) error {
		calls++
		if d.cfg.Name != "norain-lab" || action != "restore" && (len(d.policy.Remote) != 1 || d.cfg.MTU != 1420) {
			t.Fatal("invalid runtime configuration")
		}
		return nil
	}
	for k, v := range map[string]string{"--name": "Ethernet", "--mode": "global", "--addresses": "192.0.2.3/24", "--endpoint": "", "--allowed-ips": "10.9.0.1/32", "--dns": "10.9.0.3", "--wintun": "wintun.dll", "--sha256": "bad"} {
		bad := maps.Clone(opts)
		bad[k] = v
		if _, err := windowsTUNCommand("C1", "run", bad, flags, run); err == nil {
			t.Fatal("unsafe config accepted", k)
		}
	}
	if calls != 0 {
		t.Fatal("unsafe launch")
	}
	if _, err := windowsTUNCommand("C1", "run", opts, flags, run); err != nil {
		t.Fatal(err)
	}
	opts["--endpoint"] = "C1"
	if _, err := windowsTUNCommand("S1", "serve", opts, flags, run); err != nil {
		t.Fatal(err)
	}
	if _, err := windowsTUNCommand("S1", "restore", map[string]string{"--home": opts["--home"], "--name": opts["--name"]}, flags, run); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatal(calls)
	}
}

func TestTUNPlanWindowsStop(t *testing.T) {
	owner := fmt.Sprintf("Local\\Norain-Sim-%x", sha256.Sum256([]byte(t.TempDir())))
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	response := make(chan error, 1)
	err := withTUNStop(ctx, owner, func(child context.Context) error {
		if err := withTUNStop(child, owner, func(context.Context) error { t.Fatal("duplicate owner"); return nil }); err == nil {
			t.Fatal("duplicate allowed")
		}
		go func() { response <- requestTUNStop(owner) }()
		<-child.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if e := <-response; e != nil {
		t.Fatal(e)
	}
	if requestTUNStop(owner) == nil {
		t.Fatal("stale stop succeeded")
	}
}
