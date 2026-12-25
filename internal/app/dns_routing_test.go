package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/config"
	"norain.local/norain/internal/nrp"
)

func TestConfiguredDNSProxy(t *testing.T) {
	local, exit := newRouteDNS(t, false), newRouteDNS(t, true)
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "reply "+r.Host) }))
	defer origin.Close()
	ip := origin.Listener.Addr().String()
	host, port, _ := net.SplitHostPort(ip)
	if host != "127.0.0.1" {
		t.Fatal("expected IPv4 loopback")
	}
	n, _ := strconv.Atoi(port)
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	allow := []string{ip, "nrp-route.test:" + port, "nrp-wrong.test:" + port}
	rules := []string{"10 proxy:S1 geosite:lab " + port, "10 proxy:S1 geoip:lab " + port}
	data := []string{"geosite:lab nrp-route.test", "geosite:lab nrp-wrong.test", "geoip:lab 127.0.0.1/32"}
	policy, _ := json.Marshal(map[string]any{"allow": map[string][]string{"C1": allow}, "routes": rules, "datasets": data, "dns": []string{"test udp://" + exit.address}})
	file := filepath.Join(root, "exit.json")
	if err := os.WriteFile(file, policy, 0600); err != nil {
		t.Fatal(err)
	}
	p, err := nrp.LoadTCPPolicy(file)
	if err != nil {
		t.Fatal(err)
	}
	server, sAddr := c17Node(t, filepath.Join(root, "S1"), p)
	client, cAddr := c17Node(t, filepath.Join(root, "C1"), nrp.TCPPolicy{})
	call := func(node *nrp.Node, a nrp.Address, msg nrp.Object) nrp.Object {
		t.Helper()
		o, err := nrp.Call(node, a, msg)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	call(client, cAddr, nrp.Object{"action": "connect", "locator": fmt.Sprintf("S1@127.0.0.1:%d", sAddr.Port)})
	grant := call(client, cAddr, nrp.Object{"action": "request_send", "target": "S1", "grant_action": "tcp_connect", "ttl_seconds": 300})
	call(server, sAddr, nrp.Object{"action": "grant_approve", "id": grant["grant"].(map[string]any)["id"]})
	cfg := filepath.Join(root, "routes.toml")
	v := config.Defaults()
	v["features.proxy"] = true
	v["policy.default"] = "deny"
	v["policy.dns"] = []string{". udp://" + local.address}
	v["policy.application"] = "chat"
	v["policy.datasets"] = []string{"geosite:lab placeholder.test", "geoip:lab 127.0.0.20/32"}
	v["policy.routes"] = []string{rules[0], "10 direct client-route.test " + port + " app:chat", "10 direct geoip:lab " + port + " app:chat", "20 block denied.test " + port}
	if err := config.SaveTOML(cfg, v); err != nil {
		t.Fatal(err)
	}
	for _, input := range [][2]string{{"geosite:lab", "full:nrp-route.test\nDOMAIN,nrp-wrong.test\n"}, {"geoip:lab", "IP-CIDR,127.0.0.1/32,no-resolve\n"}} {
		src := filepath.Join(root, "rules.txt")
		if err := os.WriteFile(src, []byte(input[1]), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"import", "--config", cfg, "--dataset", input[0], "--source", src, "--sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(input[1])))}
		if _, err := dnsCommand(t.Context(), args); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(src, []byte("incorrect"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := dnsCommand(t.Context(), args); err == nil || err.Error() != "DATASET_DIGEST_MISMATCH" {
			t.Fatal("bad digest accepted")
		}
	}
	allow = append(allow, "client-route.test:"+port, "denied.test:"+port)
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		_, err := serveProxyForward(ctx, "C1", map[string]string{"--listen": "127.0.0.1:0", "--protocol": "nrp", "--endpoint": "S1", "--home": client.Home, "--allow": strings.Join(allow, ","), "--config": cfg}, func(a string) { ready <- a })
		done <- err
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("shutdown timeout")
		}
	}()
	var proxy string
	select {
	case proxy = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("startup timeout")
	}
	for _, socks := range []bool{false, true} {
		for _, tc := range []struct {
			name    string
			status  int
			l, e, h int32
		}{
			{"client-route.test", 200, 2, 0, 1}, {"nrp-route.test", 200, 0, 2, 1}, {"denied.test", 403, 0, 0, 0}, {"nrp-wrong.test", 403, 0, 2, 0},
		} {
			l, e, h := local.queries.Load(), exit.queries.Load(), hits.Load()
			routeRequest(t, proxy, tc.name, n, socks, tc.status)
			if local.queries.Load()-l != tc.l || exit.queries.Load()-e != tc.e || hits.Load()-h != tc.h {
				t.Fatalf("%s socks=%v local=%d exit=%d hits=%d", tc.name, socks, local.queries.Load()-l, exit.queries.Load()-e, hits.Load()-h)
			}
		}
	}
	status := call(server, sAddr, nrp.Object{"action": "status"})["tcp_exit"].(map[string]any)
	if fmt.Sprint(status["bytes_in"]) == "0" || fmt.Sprint(status["bytes_out"]) == "0" {
		t.Fatal("no traffic at S1")
	}
	t.Logf("client DNS=%d exit DNS=%d origin hits=%d S1 in/out=%v/%v", local.queries.Load(), exit.queries.Load(), hits.Load(), status["bytes_in"], status["bytes_out"])
}
func TestDNSUpdateRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "live.toml")
	candidate := filepath.Join(dir, "next.toml")
	v := config.Defaults()
	v["features.proxy"] = true
	v["policy.default"] = "deny"
	v["policy.datasets"] = []string{"geosite:lab a.test", "geoip:lab 127.0.0.1/32"}
	v["policy.routes"] = []string{"1 direct geosite:lab 443", "1 direct geoip:lab 443"}
	if err := config.SaveTOML(path, v); err != nil {
		t.Fatal(err)
	}
	update := []string{"update", "--config", path, "--candidate", candidate}
	check := func(a, b string) {
		t.Helper()

		if _, err := dnsCommand(t.Context(), []string{"decide", "--config", path, "--target", a + ":443"}); err != nil {
			t.Fatal(err)
		}
		if _, err := dnsCommand(t.Context(), []string{"decide", "--config", path, "--target", b + ":443"}); err == nil {
			t.Fatal("unexpected route")
		}
		cur, err := config.Load(path)
		if err != nil || cur["features.proxy"] != true {
			t.Fatal("changed unrelated config")
		}
	}
	check("a.test", "b.test")
	v["features.proxy"] = false
	v["policy.datasets"] = []string{"geosite:lab b.test", "geoip:lab 127.0.0.2/32"}
	if err := config.SaveTOML(candidate, v); err != nil {
		t.Fatal(err)
	}
	if _, err := dnsCommand(t.Context(), update); err != nil {
		t.Fatal(err)
	}
	check("b.test", "a.test")
	check("127.0.0.2", "127.0.0.1")
	if err := os.WriteFile(candidate, []byte("[policy]\ndatasets=['geoip:lab broken']"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := dnsCommand(t.Context(), update); err == nil {
		t.Fatal("accepted bad update")
	}
	check("b.test", "a.test")
	if _, err := dnsCommand(t.Context(), []string{"rollback", "--config", path}); err != nil {
		t.Fatal(err)
	}
	check("a.test", "b.test")
	check("127.0.0.1", "127.0.0.2")
}
