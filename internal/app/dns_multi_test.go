package app

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"norain.local/norain/internal/config"
	"norain.local/norain/internal/nrp"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMultiExitDNS(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	client, cAddr := c17Node(t, filepath.Join(root, "C1"), nrp.TCPPolicy{})
	call := func(n *nrp.Node, a nrp.Address, o nrp.Object) nrp.Object {
		t.Helper()
		v, err := nrp.Call(n, a, o)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	var hits [2]atomic.Int32
	var addr [2]nrp.Address
	var server [2]*nrp.Node
	var dns [2]*routeDNS
	var ports [2]int
	var rules, allow []string
	var grant [2]func()
	var stopFirst context.CancelFunc
	var stopped chan error
	for i, id := range []string{"S1", "S2"} {
		dns[i] = newRouteDNS(t, true)
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits[i].Add(1); fmt.Fprint(w, "reply "+r.Host) }))
		defer origin.Close()
		ip := origin.Listener.Addr().String()
		host, port, _ := net.SplitHostPort(ip)
		if host != "127.0.0.1" {
			t.Fatal(ip)
		}
		ports[i], _ = strconv.Atoi(port)
		target := "nrp-route.test:" + port
		allow = append(allow, target)
		rule := "1 proxy:" + id + " nrp-route.test " + port
		rules = append(rules, rule)
		p := nrp.TCPPolicy{Allow: map[string][]string{"C1": {target, ip}}, Routes: []string{rule, "1 proxy:" + id + " 127.0.0.1 " + port}, DNS: []string{"test udp://" + dns[i].address}}
		home := filepath.Join(root, id)
		if i == 0 {
			n, err := nrp.Load(home)
			if err != nil {
				t.Fatal(err)
			}
			server[i] = n
			ctx, cancel := context.WithCancel(t.Context())
			stopFirst = cancel
			defer cancel()
			ready := make(chan nrp.Address, 1)
			stopped = make(chan error, 1)
			go func() { stopped <- nrp.ServeHostTCP(ctx, n, "127.0.0.1", 0, func(a nrp.Address) { ready <- a }, p) }()
			select {
			case addr[i] = <-ready:
			case err := <-stopped:
				t.Fatal(err)
			case <-time.After(8 * time.Second):
				t.Fatal("S1 startup")
			}
		} else {
			server[i], addr[i] = c17Node(t, home, p)
		}
		call(client, cAddr, nrp.Object{"action": "connect", "locator": fmt.Sprintf("%s@127.0.0.1:%d", id, addr[i].Port)})
		grant[i] = func() {
			g := call(client, cAddr, nrp.Object{"action": "request_send", "target": id, "grant_action": "tcp_connect", "ttl_seconds": 300})
			call(server[i], addr[i], nrp.Object{"action": "grant_approve", "id": g["grant"].(map[string]any)["id"]})
		}
	}
	grant[1]()
	v := config.Defaults()
	v["features.proxy"] = true
	v["policy.default"] = "deny"
	v["policy.routes"] = append(rules, "1 proxy:S3 unknown.test 443")
	path := filepath.Join(root, "multi.toml")
	if err := config.SaveTOML(path, v); err != nil {
		t.Fatal(err)
	}
	proxy, stop := c17Forward(t, client.Home, strings.Join(append(allow, "unknown.test:443"), ","), map[string]string{"--endpoint": "S1,S2", "--config": path})
	defer func() {
		s := stop()
		t.Logf("exits=%v", s.Exits)
		if s.Exits["S1"].Connected != 1 || s.Exits["S2"].Connected != 2 {
			t.Error("per-exit counters")
		}
	}()
	routeRequest(t, proxy, "nrp-route.test", ports[0], false, 403)
	routeRequest(t, proxy, "unknown.test", 443, false, 403)
	if dns[0].queries.Load()+dns[1].queries.Load() != 0 {
		t.Fatal("unauthorized DNS")
	}
	grant[0]()
	routeRequest(t, proxy, "nrp-route.test", ports[0], false, 200)
	routeRequest(t, proxy, "nrp-route.test", ports[1], true, 200)
	for i := range 2 {
		if hits[i].Load() != 1 || dns[i].queries.Load() != 2 {
			t.Fatal("wrong exit")
		}
	}
	stopFirst()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("shutdown")
	}
	routeRequest(t, proxy, "nrp-route.test", ports[0], false, 502)
	if hits[1].Load() != 1 || dns[1].queries.Load() != 2 {
		t.Fatal("silently retried on S2")
	}
	routeRequest(t, proxy, "nrp-route.test", ports[1], false, 200)
	if hits[1].Load() != 2 || dns[1].queries.Load() != 4 {
		t.Fatal("S2 unavailable")
	}
}
