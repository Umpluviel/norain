package app

import (
	"slices"
	"testing"
)

func TestLinuxTUNPreview(t *testing.T) {
	home := t.TempDir()
	client := []string{"tun", "run", "--home", home, "--name", "trial0", "--addresses", "10.84.0.1/24", "--mode", "lan", "--endpoint", "S1", "--allowed-ips", "10.84.0.2/32"}
	for _, args := range [][]string{client, append(slices.Clone(client), "--dns", "10.84.0.2", "--dry-run"), {"tun", "restore", "--home", home, "--name", "trial0"}} {
		r, e := Execute("C1", args)
		if e != nil || r["applied"] != false || r["network_io"] != false {
			t.Fatalf("unsafe preview: %v %v", r, e)
		}
	}
	for _, args := range [][]string{client[:len(client)-2], append(slices.Clone(client), "--port", "8000"), append(slices.Clone(client), "--dns", "10.84.0.9"), append(slices.Clone(client), "--watch-parent"), append(slices.Clone(client), "--apply", "--dry-run")} {
		if _, e := Execute("C1", args); e == nil {
			t.Fatal("accepted invalid command", args)
		}
	}
	if _, e := Execute("S1", client); e == nil {
		t.Fatal("wrong node role accepted")
	}
}
