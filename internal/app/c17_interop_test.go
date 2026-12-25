package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

func c17Node(t *testing.T, home string, policy nrp.TCPPolicy) (*nrp.Node, nrp.Address) {
	t.Helper()
	return c17NodeOptions(t, home, nrp.ServiceOptions{TCPExit: policy})
}

func c17NodeOptions(t *testing.T, home string, options nrp.ServiceOptions) (*nrp.Node, nrp.Address) {
	t.Helper()
	node, err := nrp.Load(home)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan nrp.Address, 1)
	done := make(chan error, 1)
	go func() {
		done <- nrp.ServeHostWithOptions(ctx, node, "127.0.0.1", 0, func(a nrp.Address) { ready <- a }, options)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s shutdown: %v", node.Device, err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s shutdown timeout", node.Device)
		}
	})
	select {
	case address := <-ready:
		return node, address
	case err := <-done:
		t.Fatalf("%s startup: %v", node.Device, err)
	case <-time.After(10 * time.Second):
		t.Fatal("NRP startup timeout")
	}
	return nil, nrp.Address{}
}

func c17Forward(t *testing.T, home, allow string, extra ...map[string]string) (string, func() proto.ForwardSnapshot) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan struct{})
	var result Result
	var err error
	go func() {
		defer close(done)
		opts := map[string]string{
			"--listen": "127.0.0.1:0", "--protocol": "nrp", "--endpoint": "S1", "--home": home, "--allow": allow,
		}
		for _, m := range extra {
			for k, v := range m {
				opts[k] = v
			}
		}
		result, err = serveProxyForward(ctx, "C1", opts, func(a string) { ready <- a })
	}()
	stop := func() proto.ForwardSnapshot {
		cancel()
		select {
		case <-done:
			stats, ok := result["stats"].(proto.ForwardSnapshot)
			if err != nil || !ok || result["state"] != "stopped" {
				t.Errorf("forward shutdown: %v, %v", result, err)
			}
			return stats
		case <-time.After(10 * time.Second):
			t.Error("forward shutdown timeout")
		}
		return proto.ForwardSnapshot{}
	}
	t.Cleanup(func() { stop() })
	select {
	case a := <-ready:
		return a, stop
	case <-done:
		t.Fatalf("forward startup: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("forward startup timeout")
	}
	return "", stop
}

// Exercise the actual dual-protocol listener and the registered NRP exit.
// The origin holds a response open until the exit tears down its connection.
func TestC17ProxyExitLifecycle(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	upload := bytes.Repeat([]byte("client\x00"), 8192)
	download := bytes.Repeat([]byte("origin\xff"), 12288)
	var hits atomic.Int32
	closed := make(chan struct{}, 2)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		data, err := io.ReadAll(io.LimitReader(r.Body, int64(len(upload)+1)))
		if err != nil || r.Method != "POST" || !bytes.Equal(data, upload) {
			t.Errorf("unexpected upload length=%d err=%v", len(data), err)
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write(download)
		if r.URL.Path == "/stream" {
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				closed <- struct{}{}
			case <-time.After(15 * time.Second):
				t.Error("origin stream outlived grant")
			}
		}
	}))
	t.Cleanup(origin.Close)
	var blockedHits atomic.Int32
	blockedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { blockedHits.Add(1); w.WriteHeader(418) })
	localBlocked := httptest.NewTLSServer(blockedHandler)
	t.Cleanup(localBlocked.Close)
	exitBlocked := httptest.NewTLSServer(blockedHandler)
	t.Cleanup(exitBlocked.Close)
	target := origin.Listener.Addr().String()
	server, sAddr := c17Node(t, filepath.Join(root, "S1"), nrp.TCPPolicy{Allow: map[string][]string{"C1": {target}}, MaxSessions: 4, IdleTimeout: time.Minute})
	client, cAddr := c17Node(t, filepath.Join(root, "C1"), nrp.TCPPolicy{})
	call := func(n *nrp.Node, a nrp.Address, msg nrp.Object) nrp.Object {
		t.Helper()
		data, err := nrp.Call(n, a, msg)
		if err != nil {
			t.Fatalf("%s %s: %v", n.Device, msg["action"], err)
		}
		return data
	}
	call(client, cAddr, nrp.Object{"action": "connect", "locator": fmt.Sprintf("S1@127.0.0.1:%d", sAddr.Port)})
	grant := func(ttl int) string {
		t.Helper()
		data := call(client, cAddr, nrp.Object{"action": "request_send", "target": "S1", "grant_action": "tcp_connect", "ttl_seconds": ttl})
		id := data["grant"].(map[string]any)["id"].(string)
		call(server, sAddr, nrp.Object{"action": "grant_approve", "id": id})
		return id
	}
	proxy, stop := c17Forward(t, client.Home, target+","+exitBlocked.Listener.Addr().String())
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	request := func(scheme, targetURL string, allowed bool) io.ReadCloser {
		t.Helper()
		var status atomic.Int32
		transport := &http.Transport{
			Proxy:             http.ProxyURL(&url.URL{Scheme: scheme, Host: proxy}),
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
			OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, r *http.Response) error {
				status.Store(int32(r.StatusCode))
				return nil
			},
		}
		t.Cleanup(transport.CloseIdleConnections)
		c := &http.Client{Transport: transport, Timeout: 12 * time.Second}
		before := hits.Load()
		resp, err := c.Post(targetURL, "application/octet-stream", bytes.NewReader(upload))
		if resp != nil {
			t.Cleanup(func() { resp.Body.Close() })
		}
		if !allowed {
			if err == nil || resp != nil || blockedHits.Load() != 0 || hits.Load() != before ||
				(scheme == "http" && status.Load() != http.StatusForbidden) ||
				(scheme == "socks5" && !strings.Contains(err.Error(), "connection not allowed by ruleset")) {
				t.Fatalf("%s expected policy rejection, got %v", scheme, err)
			}
			return nil
		}
		if err != nil {
			t.Fatalf("%s POST: %v", scheme, err)
		}
		buf := make([]byte, len(download))
		if _, err := io.ReadFull(resp.Body, buf); err != nil || !bytes.Equal(buf, download) || resp.StatusCode != 200 || hits.Load() != before+1 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
			t.Fatalf("%s response %d, err=%v", scheme, resp.StatusCode, err)
		}
		return resp.Body
	}
	schemes := []string{"http", "socks5"}
	for _, scheme := range schemes {
		request(scheme, origin.URL, false)
	}
	id := grant(300)
	for _, scheme := range schemes {
		request(scheme, localBlocked.URL, false)
		request(scheme, exitBlocked.URL, false)
		body := request(scheme, origin.URL, true)
		extra, err := io.ReadAll(body)
		body.Close()
		if err != nil || len(extra) > 0 {
			t.Fatalf("invalid response tail: %v", err)
		}
	}
	waitClosed := func(body io.ReadCloser) {
		t.Helper()
		select {
		case <-closed:
		case <-time.After(6 * time.Second):
			t.Fatal("origin connection still open after grant ended")
		}
		if n, err := body.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("stream active after authorization ended: n=%d err=%v", n, err)
		}
		body.Close()
	}
	active := request("http", origin.URL+"/stream", true)
	call(server, sAddr, nrp.Object{"action": "grant_revoke", "id": id})
	waitClosed(active)
	for _, scheme := range schemes {
		request(scheme, origin.URL, false)
	}
	grant(2)
	waitClosed(request("socks5", origin.URL+"/stream", true))
	for _, scheme := range schemes {
		request(scheme, origin.URL, false)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		exit := call(server, sAddr, nrp.Object{"action": "status"})["tcp_exit"].(map[string]any)
		live := forwardStatus(client.Home)
		snap, ok := live["stats"].(forwardRuntime)
		if exit["enabled"] == true && exit["active"] == float64(0) &&
			exit["bytes_in"].(float64) >= float64(4*len(upload)) && exit["bytes_out"].(float64) >= float64(4*len(download)) &&
			ok && live["state"] == "running" && snap.Listen == proxy && snap.Protocol == "nrp" && snap.Endpoint == "S1" &&
			snap.Connected == 4 && snap.Denied == 10 && snap.Active == 0 &&
			snap.BytesSent >= uint64(4*len(upload)) && snap.BytesReceived >= uint64(4*len(download)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected counters: exit=%+v forward=%+v", exit, live)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Stop with live traffic and a valid grant. This closure must come from
	// proxy shutdown, independently of the previous revocation and expiry.
	grant(300)
	pending := request("http", origin.URL+"/stream", true)
	final := stop()
	waitClosed(pending)
	if final.Active != 0 || final.Accepted != 15 || final.Connected != 5 || final.Denied != 10 ||
		forwardStatus(client.Home)["state"] != "stopped" || hits.Load() != 5 || blockedHits.Load() != 0 {
		t.Fatalf("unexpected final state: %+v", final)
	}
	ln, err := net.Listen("tcp4", proxy)
	if err != nil {
		t.Fatalf("proxy port not released: %v", err)
	}
	ln.Close()
	t.Logf("requests=%d blocked origin requests=%d forward=%+v", hits.Load(), blockedHits.Load(), final)
}
