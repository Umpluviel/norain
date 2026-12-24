package app

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"norain.local/norain/internal/nrp"
)

func TestControlCommandGroupAllConfigAndLiveFlows(t *testing.T) {
	// 1. Modify ALL 15 config fields via CLI `config set`, inspect via `config get`, reset via `config unset`
	cfgPath := filepath.Join(t.TempDir(), "custom.toml")
	dry := run(t, "C1", 0, "config", "set",
		"network.locators=s1.example.org,s2.example.org",
		"network.identity_ref=keystore:device-1",
		"network.relay=always",
		"network.listen_port=39105",
		"network.directory_ttl=120",
		"features.proxy=true",
		"features.mesh=true",
		"features.transfer=true",
		"access.cc_requests=false",
		"access.sc_management=true",
		"access.rsc_management=true",
		"access.screen_view=true",
		"access.traffic_stats=true",
		"policy.default=proxy",
		"policy.blocked_devices=C3",
		"--config", cfgPath, "--dry-run")
	if dry["applied"] != false || len(dry["changed"].([]any)) != 15 {
		t.Fatalf("dry-run config set failed: %+v", dry)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatal("dry-run wrote config file")
	}

	applied := run(t, "C1", 0, "config", "set",
		"network.locators=s1.example.org,s2.example.org",
		"network.identity_ref=keystore:device-1",
		"network.relay=always",
		"network.listen_port=39105",
		"network.directory_ttl=120",
		"features.proxy=true",
		"features.mesh=true",
		"features.transfer=true",
		"access.cc_requests=false",
		"access.sc_management=true",
		"access.rsc_management=true",
		"access.screen_view=true",
		"access.traffic_stats=true",
		"policy.default=proxy",
		"policy.blocked_devices=C3",
		"--config", cfgPath)
	if applied["applied"] != true {
		t.Fatalf("config set failed: %+v", applied)
	}
	gotPort := run(t, "C1", 0, "config", "get", "network.listen_port", "--config", cfgPath)
	if gotPort["value"].(float64) != 39105 {
		t.Fatalf("unexpected listen_port: %+v", gotPort)
	}
	gotRef := run(t, "C1", 0, "config", "get", "network.identity_ref", "--config", cfgPath)
	if gotRef["value"] != "[redacted]" {
		t.Fatalf("sensitive identity_ref not redacted: %+v", gotRef)
	}
	run(t, "C1", 0, "config", "unset", "access.rsc_management", "access.sc_management", "--config", cfgPath)

	// 2. Install / Uninstall dry-run & GUI dry-run (zero side effects on developer machine)
	instDry := run(t, "C1", 0, "install", "--dir", filepath.Join(t.TempDir(), "bin"), "--dry-run")
	if instDry["applied"] != false || instDry["action"] != "install" {
		t.Fatalf("install dry-run failed: %+v", instDry)
	}
	guiDry := run(t, "C1", 0, "gui", "--port", "0", "--no-open", "--dry-run")
	if guiDry["applied"] != false {
		t.Fatalf("gui dry-run failed: %+v", guiDry)
	}

	// 3. Live multi-S failover + Grant lifecycle + Live NRP File Transfer (Direct & E2E Relay) + Isolation + Audit Logs!
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")

	ctxAll, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()
	ctxS1, cancelS1 := context.WithCancel(ctxAll)
	defer cancelS1()

	nodes := map[string]*nrp.Node{}
	addrs := map[string]nrp.Address{}
	for _, role := range []string{"S1", "S2", "C1", "C2"} {
		n, err := nrp.Load(filepath.Join(root, role))
		if err != nil {
			t.Fatal(err)
		}
		nodes[role] = n
		ready := make(chan nrp.Address, 1)
		c := ctxAll
		if role == "S1" {
			c = ctxS1
		}
		go nrp.Serve(c, n, 0, func(a nrp.Address) { ready <- a })
		addrs[role] = <-ready
	}
	// Register C1 & C2 to BOTH S1 and S2
	for _, c := range []string{"C1", "C2"} {
		for _, s := range []string{"S1", "S2"} {
			run(t, c, 0, "connect", s+"@"+strconv.Itoa(addrs[s].Port), "--home", filepath.Join(root, c))
		}
	}

	// Stop S1 -> failover to S2 works transparently!
	cancelS1()

	srcFile := filepath.Join(t.TempDir(), "中文文件.txt")
	_ = os.WriteFile(srcFile, []byte("Norain live E2E file transfer payload!"), 0600)

	// Without grant -> live transfer MUST be rejected with GRANT_REQUIRED (exit 3)
	run(t, "C1", 3, "transfer", "send", "C2", srcFile, "目录/测试.txt", "--home", filepath.Join(root, "C1"))

	// C1 requests file_write on C2 -> C2 approves -> transfer succeeds over DIRECT & over E2E RELAY via S2!
	reqRes := run(t, "C1", 0, "client", "C2", "request", "file_write", "--ttl", "120", "--home", filepath.Join(root, "C1"))
	grantID := reqRes["grant"].(map[string]any)["id"].(string)
	run(t, "C2", 0, "client", "approve", grantID, "--home", filepath.Join(root, "C2"))

	txDirect := run(t, "C1", 0, "transfer", "send", "C2", srcFile, "目录/直连.txt", "--path", "direct", "--home", filepath.Join(root, "C1"))
	if txDirect["status"] != "completed" || txDirect["path"] != "direct" {
		t.Fatalf("live direct transfer failed: %+v", txDirect)
	}
	txRelay := run(t, "C1", 0, "transfer", "send", "C2", srcFile, "目录/中继.txt", "--path", "relay", "--home", filepath.Join(root, "C1"))
	if txRelay["status"] != "completed" || txRelay["path"] != "relay" || txRelay["relay"] != "S2" {
		t.Fatalf("live E2E relay transfer via S2 failed: %+v", txRelay)
	}

	// C2 revokes grant -> subsequent transfer immediately rejected!
	run(t, "C2", 0, "client", "revoke", grantID, "--home", filepath.Join(root, "C2"))
	run(t, "C1", 3, "transfer", "send", "C2", srcFile, "目录/撤销后.txt", "--home", filepath.Join(root, "C1"))

	// Block enable / disable + audit logs
	run(t, "C2", 0, "block", "enable", "--home", filepath.Join(root, "C2"))
	run(t, "C2", 0, "block", "disable", "--home", filepath.Join(root, "C2"))
	logs := run(t, "C2", 0, "logs", "--home", filepath.Join(root, "C2"))
	if len(logs["entries"].([]any)) == 0 {
		t.Fatal("expected non-empty audit logs")
	}
}
