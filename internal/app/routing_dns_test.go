package app

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

// Each side has its own loopback-only DNS server. No configured external
// nameserver receives traffic, including retries and the timeout case.
type routeDNS struct {
	address                             string
	resolver                            net.Resolver
	queries, lookups, dropped, timeouts atomic.Int32
}

func newRouteDNS(t *testing.T, exit bool, additionalNames ...string) *routeDNS {
	t.Helper()
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &routeDNS{address: sock.LocalAddr().String()}
	d.resolver.PreferGo = true
	d.resolver.StrictErrors = true
	d.resolver.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network != "udp" {
			return nil, errors.New("unexpected DNS transport")
		}
		return (&net.Dialer{}).DialContext(ctx, "udp4", sock.LocalAddr().String())
	}
	done := make(chan struct{})
	t.Cleanup(func() { sock.Close(); <-done })
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, peer, err := sock.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			// The test only issues queries of the form <single-label>.test.
			if n < 24 || int(q[12])+23 > n {
				t.Errorf("malformed DNS query length %d", n)
				continue
			}
			end := 13 + int(q[12])
			name := strings.ToLower(string(q[13:end]))
			if string(q[end:end+6]) != "\x04test\x00" || !slices.Contains(additionalNames, name) && ((exit && name != "nrp-route" && name != "nrp-timeout" && name != "nrp-wrong") || (!exit && name != "client-route")) {
				t.Errorf("unexpected DNS question at exit=%v: %s", exit, name)
				continue
			}
			d.queries.Add(1)
			if name == "nrp-timeout" {
				d.dropped.Add(1)
				continue
			}
			qtype := binary.BigEndian.Uint16(q[end+6:])
			reply := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end+10]...)
			switch qtype {
			case 1:
				reply[7] = 1
				last := byte(1)
				if name == "nrp-wrong" {
					last = 2
				}
				reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, last)
			case 28: // No AAAA records for this IPv4-only origin.
			default:
				t.Errorf("unexpected DNS question type %d", qtype)
				continue
			}
			if _, err := sock.WriteTo(reply, peer); err != nil {
				t.Errorf("DNS response: %v", err)
			}
		}
	}()
	return d
}

func (d *routeDNS) lookup(ctx context.Context, network, name string) ([]netip.Addr, error) {
	d.lookups.Add(1)
	if name == "nrp-timeout.test." {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
	}
	ips, err := d.resolver.LookupNetIP(ctx, network, name)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && err != nil {
		d.timeouts.Add(1)
	}
	return ips, err
}

func routeRequest(t *testing.T, proxy, host string, port int, socks bool, want int) {
	t.Helper()
	c, err := net.DialTimeout("tcp4", proxy, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(12 * time.Second))
	br := bufio.NewReader(c)
	if socks {
		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			t.Fatal(err)
		}
		var reply [10]byte
		if _, err := io.ReadFull(br, reply[:2]); err != nil || reply[0] != 5 || reply[1] != 0 {
			t.Fatalf("SOCKS greeting: %v %v", reply, err)
		}
		req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
		if _, err := c.Write(binary.BigEndian.AppendUint16(req, uint16(port))); err != nil {
			t.Fatal(err)
		}
		code := map[int]byte{200: 0, 403: 2, 502: 5}[want]
		if _, err := io.ReadFull(br, reply[:]); err != nil || reply[0] != 5 || reply[1] != code {
			t.Fatalf("SOCKS reply %v err=%v, want REP %d", reply, err, code)
		}
	} else {
		if _, err := fmt.Fprintf(c, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", host, port, host, port); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("CONNECT status %d, want %d", resp.StatusCode, want)
		}
	}
	if want != 200 {
		return
	}
	if _, err := fmt.Fprintf(c, "GET /echo HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(data) != "reply "+host {
		t.Fatalf("origin reply %q %v", data, err)
	}
}

func TestRoutingDNSProxyLoopback(t *testing.T) {
	local, exit := newRouteDNS(t, false), newRouteDNS(t, true)
	var hits, remoteCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "reply "+r.Host)
	}))
	t.Cleanup(origin.Close)
	ip := origin.Listener.Addr().String()
	host, port, err := net.SplitHostPort(ip)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("expected IPv4 loopback origin: %s", ip)
	}
	portNum, _ := strconv.Atoi(port)
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	allow := []string{ip}
	var rules []string
	for _, name := range []string{"nrp-route.test", "nrp-timeout.test", "nrp-wrong.test"} {
		allow = append(allow, name+":"+port)
		rules = append(rules, "10 proxy:S1 "+name+" "+port)
	}
	server, sAddr := c17Node(t, filepath.Join(root, "S1"), nrp.TCPPolicy{
		Allow:  map[string][]string{"C1": allow},
		Routes: append(rules, "10 proxy:S1 127.0.0.1 "+port), Lookup: exit.lookup,
	})
	client, cAddr := c17Node(t, filepath.Join(root, "C1"), nrp.TCPPolicy{})
	call := func(node *nrp.Node, a nrp.Address, msg nrp.Object) nrp.Object {
		t.Helper()
		result, err := nrp.Call(node, a, msg)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	call(client, cAddr, nrp.Object{"action": "connect", "locator": fmt.Sprintf("S1@127.0.0.1:%d", sAddr.Port)})
	grant := call(client, cAddr, nrp.Object{"action": "request_send", "target": "S1", "grant_action": "tcp_connect", "ttl_seconds": 300})
	call(server, sAddr, nrp.Object{"action": "grant_approve", "id": grant["grant"].(map[string]any)["id"]})

	cfg := filepath.Join(root, "routes.toml")
	rules = append(rules, "10 direct client-route.test "+port, "10 direct 127.0.0.1 "+port, "0 block denied.test "+port)
	text := "[features]\nproxy=true\n[policy]\ndefault='deny'\nroutes=['" + strings.Join(rules, "','") + "']\n"
	if err := os.WriteFile(cfg, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	allow = append(allow, "client-route.test:"+port, "denied.test:"+port)
	p, err := planForward("C1", map[string]string{"--listen": "127.0.0.1:0", "--protocol": "nrp", "--endpoint": "S1", "--home": client.Home, "--allow": strings.Join(allow, ","), "--config": cfg})
	if err != nil {
		t.Fatal(err)
	}
	p.options.DialTarget = func(ctx context.Context, target string) (net.Conn, error) {
		return p.dial(ctx, target, local.lookup, func(ctx context.Context, name string) (net.Conn, error) {
			remoteCalls.Add(1)
			addr, err := nrp.ResolveTCPExit(client, "S1")
			if err != nil {
				return nil, err
			}
			return nrp.DialTCP(ctx, client, addr, name)
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- proto.ServeForward(ctx, p.options, func(a string) { ready <- a }); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("proxy shutdown: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("proxy shutdown timed out")
		}
	})
	var proxy string
	select {
	case proxy = <-ready:
	case err := <-done:
		t.Fatalf("proxy startup: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("proxy startup timed out")
	}
	for _, scheme := range []string{"CONNECT", "SOCKS5"} {
		for _, tc := range []struct {
			name              string
			status            int
			local, exit, hits int32
		}{
			{"client-route.test", 200, 1, 0, 1},
			{"nrp-route.test", 200, 0, 1, 1},
			{"denied.test", 403, 0, 0, 0},
			{"nrp-wrong.test", 403, 0, 1, 0},
			{"nrp-timeout.test", 502, 0, 1, 0},
		} {
			t.Run(scheme+"/"+tc.name, func(t *testing.T) {
				l, e, r, h := local.lookups.Load(), exit.lookups.Load(), remoteCalls.Load(), hits.Load()
				routeRequest(t, proxy, tc.name, portNum, scheme == "SOCKS5", tc.status)
				if local.lookups.Load()-l != tc.local || exit.lookups.Load()-e != tc.exit || remoteCalls.Load()-r != tc.exit || hits.Load()-h != tc.hits {
					t.Fatalf("local DNS=%d, exit DNS=%d, remote calls=%d, hits=%d", local.lookups.Load()-l, exit.lookups.Load()-e, remoteCalls.Load()-r, hits.Load()-h)
				}
			})
		}
	}
	t.Logf("loopback UDP queries: client=%d exit=%d dropped=%d timeouts=%d HTTP hits=%d", local.queries.Load(), exit.queries.Load(), exit.dropped.Load(), exit.timeouts.Load(), hits.Load())
	if exit.dropped.Load() < 2 || exit.timeouts.Load() != 2 || local.queries.Load() < 2 || hits.Load() != 4 {
		t.Fatal("missing loopback DNS evidence")
	}
}
