package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

func TestPhase2CLICommands(t *testing.T) {
	// Dry-run proxy serve & test
	out := run(t, "S1", 0, "proxy", "serve", "--protocol", "socks5", "--allow", "127.0.0.1:9000", "--udp", "--dry-run")
	if out["applied"] != false || out["udp_enabled"] != true {
		t.Fatalf("unexpected proxy serve dry-run: %+v", out)
	}
	out = run(t, "C1", 0, "proxy", "test", "--protocol", "http", "--endpoint", "127.0.0.1:18080", "--target", "127.0.0.1:9000", "--dry-run")
	if out["applied"] != false || out["network_io"] != false {
		t.Fatalf("unexpected proxy test dry-run: %+v", out)
	}

	// Protocol import redacts password
	imp := run(t, "C1", 0, "protocol", "import", "--format", "url", "--input", "https://alice:topsecret@127.0.0.1:18443")
	raw, _ := json.Marshal(imp)
	if bytes.Contains(raw, []byte("topsecret")) {
		t.Fatal("password leaked in protocol import output")
	}
	if imp["contains_credentials"] != true {
		t.Fatalf("expected contains_credentials=true: %+v", imp)
	}

	// Protocol export (mihomo & standalone)
	exp := run(t, "S1", 0, "protocol", "export", "--protocol", "socks5", "--format", "mihomo", "--endpoint", "127.0.0.1:1080", "--udp")
	if !strings.Contains(exp["content"].(string), "udp: true") {
		t.Fatalf("expected udp: true in mihomo export: %+v", exp)
	}
	bundleDir := filepath.Join(t.TempDir(), "bundle")
	expD := run(t, "S1", 0, "protocol", "export", "--protocol", "http", "--format", "standalone", "--endpoint", "127.0.0.1:18080", "--allow", "127.0.0.1:9000", "--out", bundleDir)
	if expD["applied"] != true || expD["mode"] != "D" {
		t.Fatalf("unexpected standalone export: %+v", expD)
	}

	// Live proxy test via CLI against an in-process echo + proxy
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := ln.Addr().String()
	srv, err := proto.NewServer(proto.Options{Protocol: proto.ProtocolHTTP, Listen: "127.0.0.1:0", Allow: []string{echoAddr}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	go srv.Serve(ctx, func(a string) { ready <- a })
	defer cancel()
	proxyAddr := <-ready

	probe := run(t, "C1", 0, "proxy", "test", "--protocol", "http", "--endpoint", proxyAddr, "--target", echoAddr, "--payload", "cli-echo")
	if probe["ok"] != true || probe["match"] != true {
		t.Fatalf("cli proxy test failed: %+v", probe)
	}
}

func TestDebugStagedDiagnostics(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")

	// Offline debug reports local NOT_RUNNING and skips network stages
	d1 := run(t, "C1", 0, "debug", "C2", "--home", filepath.Join(root, "C1"))
	if d1["ok"] != false || d1["network_io"] != false {
		t.Fatalf("expected offline debug ok=false: %+v", d1)
	}

	// Start S1, C1, C2 and verify end-to-end debug passes all 4 stages
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nodes := map[string]*nrp.Node{}
	addrs := map[string]nrp.Address{}
	for _, name := range []string{"S1", "C1", "C2"} {
		n, err := nrp.Load(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		nodes[name] = n
		ready := make(chan nrp.Address, 1)
		go nrp.Serve(ctx, n, 0, func(a nrp.Address) { ready <- a })
		addrs[name] = <-ready
	}
	for _, c := range []string{"C1", "C2"} {
		if _, err := nrp.Call(nodes[c], addrs[c], nrp.Object{"action": "connect", "locator": "S1@" + strconv.Itoa(addrs["S1"].Port)}); err != nil {
			t.Fatal(err)
		}
	}
	d2 := run(t, "C1", 0, "debug", "C2", "--home", filepath.Join(root, "C1"))
	if d2["ok"] != true || d2["network_io"] != true {
		t.Fatalf("expected online debug ok=true: %+v", d2)
	}
	// Dry-run debug does not send network packets
	d3 := run(t, "C1", 0, "debug", "C2", "--home", filepath.Join(root, "C1"), "--dry-run")
	if d3["network_io"] != false || d3["dry_run"] != true {
		t.Fatalf("expected dry-run debug network_io=false: %+v", d3)
	}
	// Monitor & proxy status
	st := run(t, "C1", 0, "monitor", "status", "--home", filepath.Join(root, "C1"))
	if st["network_io"] != false {
		t.Fatalf("expected monitor status network_io=false: %+v", st)
	}
}
