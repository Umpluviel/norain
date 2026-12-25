//go:build norain_crosshost

package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
)

func c17RPC(t *testing.T, n *nrp.Node, a nrp.Address, r nrp.Object) nrp.Object {
	t.Helper()
	out, e := nrp.Call(n, a, r)
	if e != nil {
		t.Fatalf("C17 %s: %v", r["action"], e)
	}
	return out
}

func c17Chat(t *testing.T, stream io.ReadWriter, client bool) string {
	t.Helper()
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Error("random marker")
		return ""
	}
	own := hex.EncodeToString(id[:])
	var a, b string
	if client {
		a = own
	} else {
		b = own
	}
	lines := []string{"你好，Linux", "收到，Windows", "你好，Windows", "收到，Linux"}
	transcript := sha256.New()
	reader := bufio.NewReader(io.LimitReader(stream, 512))
	for i, line := range lines {
		mark := &a
		if i >= 2 {
			mark = &b
		}
		if client == (i == 0 || i == 3) {
			if _, e := fmt.Fprintf(stream, "%s %s\n", line, *mark); e != nil {
				t.Error("chat send")
				return ""
			}
		} else {
			msg, e := reader.ReadString('\n')
			if e != nil {
				t.Error("chat recv")
				return ""
			}
			if *mark == "" {
				*mark = strings.TrimSuffix(strings.TrimPrefix(msg, line+" "), "\n")
				if raw, err := hex.DecodeString(*mark); err != nil || len(raw) != 8 || *mark == own {
					t.Error("chat marker")
					return ""
				}
			}
			if msg != line+" "+*mark+"\n" {
				t.Error("chat mismatch")
				return ""
			}
		}
		fmt.Fprintf(transcript, "%s %s\n", line, *mark)
	}
	fmt.Fprintln(os.Stderr, "C17 chat complete")
	return hex.EncodeToString(transcript.Sum(nil))
}

func c17RemoteServer(t *testing.T, w *c17Wire) {
	home := t.TempDir()
	csr, err := c17CreateServer(home)
	if err != nil {
		t.Fatal("server identity")
	}
	w.send(c17Frame{Kind: "csr", Body: csr})
	cfg := w.next(t, "identity")
	if err := c17InstallServer(home, cfg.Body); err != nil {
		t.Fatalf("server certificate: %v", err)
	}
	var hits atomic.Int32
	chat := make(chan string, 1)
	cut := make(chan bool, 1)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/chat":
			conn, rwbuf, e := rw.(http.Hijacker).Hijack()
			if e != nil {
				t.Error("upgrade")
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(15 * time.Second))
			fmt.Fprint(rwbuf, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: c17\r\n\r\n")
			rwbuf.Flush()
			chat <- c17Chat(t, conn, false)
		case "/stream":
			fmt.Fprint(rw, "START")
			rw.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				cut <- true
			case <-time.After(20 * time.Second):
				cut <- false
			}
		case "/http", "/socks5", "/restored":
			body, e := io.ReadAll(io.LimitReader(r.Body, 32769))
			if e != nil || len(body) != 32768 || !bytes.HasPrefix(body, []byte("C17"+r.URL.Path+" ")) {
				t.Error("upload failed")
				rw.WriteHeader(400)
				return
			}
			reply := append([]byte("linux:"), body...)
			fmt.Fprintf(os.Stderr, "C17 Linux path=%s received=%d reply=%d\n", r.URL.Path, len(body), len(reply))
			_, _ = rw.Write(reply)
		default:
			t.Error("unexpected origin request")
			rw.WriteHeader(400)
		}
	}))
	t.Cleanup(origin.Close)
	target := origin.Listener.Addr().String()
	node, addr := c17Node(t, home, nrp.TCPPolicy{Allow: map[string][]string{"C1": {target}}, MaxSessions: 4, IdleTimeout: time.Minute})
	if cfg.Port < 1024 || cfg.Port > 65535 {
		t.Fatal("invalid callback")
	}
	w.bridge(t, fmt.Sprintf("127.0.0.1:%d", addr.Port), cfg.Port, -1)
	w.send(c17Frame{Kind: "ready", Body: origin.Certificate().Raw, Target: target})
	steps := []string{"grant_approve"}
	for _, phase := range c17Segments {
		if phase.id == "04-revoke" {
			steps = append(steps, "grant_revoke")
		}
		if phase.id == "05-restored" {
			steps = append(steps, "grant_approve")
		}
		steps = append(steps, phase.id)
	}
	index := 0
	for _, step := range append(steps, "finish") {
		op := w.next(t, step)
		if index < len(c17Segments) && step == c17Segments[index].id {
			phase := c17Segments[index]
			index++
			until := time.Now().Add(5 * time.Second)
			for {
				ex := c17RPC(t, node, addr, nrp.Object{"action": "status"})["tcp_exit"].(map[string]any)
				if ex["active"] == float64(phase.active) {
					counts, _ := json.Marshal([]float64{ex["bytes_in"].(float64), ex["bytes_out"].(float64)})
					w.send(c17Frame{Kind: "measured", Body: counts})
					break
				}
				if time.Now().After(until) {
					t.Fatal("exit activity", step, ex["active"])
				}
				time.Sleep(50 * time.Millisecond)
			}
			continue
		}
		if step != "finish" {
			c17RPC(t, node, addr, nrp.Object{"action": step, "id": op.Grant})
			if step == "grant_revoke" {
				select {
				case ok := <-cut:
					if !ok {
						t.Fatal("no cancellation")
					}
				case <-time.After(8 * time.Second):
					t.Fatal("stream still active")
				}
			}
			w.send(c17Frame{Kind: "ok"})
			continue
		}
		select {
		case digest := <-chat:
			if digest == "" || op.Target != digest {
				t.Fatal("transcript mismatch")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("chat timeout")
		}
		stat := c17RPC(t, node, addr, nrp.Object{"action": "status"})
		ex := stat["tcp_exit"].(map[string]any)
		if stat["tls"] != "TLS1.3" || hits.Load() != 5 || ex["active"] != float64(0) {
			t.Fatalf("unexpected server status hits=%d active=%v", hits.Load(), ex["active"])
		}
		fmt.Fprintf(os.Stderr, "C17 Linux requests=%d tls=TLS1.3 active=0 bytes_in=%.0f bytes_out=%.0f\n", hits.Load(), ex["bytes_in"], ex["bytes_out"])
		out, _ := json.Marshal([]float64{ex["bytes_in"].(float64), ex["bytes_out"].(float64)})
		w.send(c17Frame{Kind: "done", Body: out})
	}
}

func c17RemoteClient(t *testing.T, w *c17Wire) {
	home := t.TempDir()
	signed, err := c17CreateClient(home, w.next(t, "csr").Body)
	if err != nil {
		t.Fatal("client identity")
	}
	node, addr := c17Node(t, home, nrp.TCPPolicy{})
	w.send(c17Frame{Kind: "identity", Body: signed, Port: addr.Port})
	cfg := w.next(t, "ready")
	h, _, err := net.SplitHostPort(cfg.Target)
	if err != nil || h != "127.0.0.1" {
		t.Fatal("unexpected target")
	}
	ca, err := x509.ParseCertificate(cfg.Body)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	dest := w.bridge(t, fmt.Sprintf("127.0.0.1:%d", addr.Port), 0, 1)
	c17RPC(t, node, addr, nrp.Object{"action": "connect", "locator": "S1@" + dest})
	proxy, stop := c17Forward(t, home, cfg.Target)
	approve := func() string {
		req := c17RPC(t, node, addr, nrp.Object{"action": "request_send", "target": "S1", "grant_action": "tcp_connect", "ttl_seconds": 300})
		id := req["grant"].(map[string]any)["id"].(string)
		w.send(c17Frame{Kind: "grant_approve", Grant: id})
		w.next(t, "ok")
		return id
	}
	var keep []*http.Transport
	var traces []*c17Trace
	var prev c17Counts
	index := 0
	measure := func(i int) {
		t.Helper()
		phase := c17Segments[index]
		index++
		sampleAfter := time.Now()
		deadline := sampleAfter.Add(6 * time.Second)
		for {
			local, ok := forwardStatus(home)["stats"].(forwardRuntime)
			if ok && !local.Updated.Before(sampleAfter) && local.Active == int64(phase.active) && local.Connected == uint64(phase.connected) && local.BytesSent >= prev[0]+phase.minTx && local.BytesReceived >= prev[1]+phase.minRx {
				w.send(c17Frame{Kind: phase.id})
				var remote []uint64
				if json.Unmarshal(w.next(t, "measured").Body, &remote) != nil || len(remote) != 2 {
					t.Fatal("missing exit counters")
				}
				c := c17Counts{local.BytesSent, local.BytesReceived, remote[0], remote[1]}
				c.check(t, prev, phase, traces[i])
				prev = c
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("activity timeout", phase.id, local.Active, local.Connected)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	request := func(scheme, path string, allow bool) io.ReadCloser {
		t.Helper()
		var status atomic.Int32
		tr := &http.Transport{
			Proxy:           http.ProxyURL(&url.URL{Scheme: scheme, Host: proxy}),
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
			OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, r *http.Response) error {
				status.Store(int32(r.StatusCode))
				return nil
			},
		}
		t.Cleanup(tr.CloseIdleConnections)
		c := http.Client{Transport: tr, Timeout: 20 * time.Second}
		body := make([]byte, 32768)
		rand.Read(body)
		copy(body, []byte("C17/"+path+" "))
		req, e := http.NewRequest(http.MethodPost, "https://"+cfg.Target+"/"+path, bytes.NewReader(body))
		if e != nil {
			t.Fatal("request setup")
		}
		if path == "chat" || path == "stream" {
			req.Body = nil
			req.GetBody = nil
			req.ContentLength = 0
		}
		if path == "chat" {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "c17")
			c.Timeout = 0
			req = req.WithContext(t.Context())
		} else if path == "http" || path == "socks5" {
			keep = append(keep, tr)
		} else {
			req.Close = true
		}
		if allow {
			trace := new(c17Trace)
			traces = append(traces, trace)
			req = trace.track(tr, req)
		}
		resp, e := c.Do(req)
		if !allow {
			if resp != nil {
				resp.Body.Close()
			}
			if resp != nil || e == nil || (scheme == "http" && status.Load() != 403) || (scheme == "socks5" && !strings.Contains(e.Error(), "connection not allowed by ruleset")) {
				t.Fatalf("policy rejection expected %s", scheme)
			}
			fmt.Fprintf(os.Stderr, "C17 denied %s %s\n", scheme, path)
			return nil
		}
		if e != nil {
			t.Fatalf("C17 %s %s: %v", scheme, path, e)
		}
		if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || (scheme == "http" && status.Load() != 200) {
			t.Fatal("tunnel or TLS verification failed")
		}
		t.Cleanup(func() { resp.Body.Close() })
		if path == "chat" || path == "stream" {
			return resp.Body
		}
		got, e := io.ReadAll(io.LimitReader(resp.Body, 32776))
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 || !bytes.Equal(got, append([]byte("linux:"), body...)) {
			t.Fatalf("C17 payload mismatch %s", path)
		}
		fmt.Fprintf(os.Stderr, "C17 Windows path=/%s sent=%d reply=%d\n", path, len(body), len(got))
		return nil
	}
	request("http", "ungranted", false)
	id := approve()
	request("http", "http", true)
	measure(0)
	request("socks5", "socks5", true)
	measure(1)
	live := []float64{float64(prev[2]), float64(prev[3])}
	if prev[0] != prev[2] || prev[1] != prev[3] || prev[0] < 65536 || prev[1] < 65548 {
		t.Fatal("live accounting mismatch", prev)
	}
	fmt.Fprintf(os.Stderr, "C17 Windows live=2 bytes_sent=%d bytes_received=%d\n", prev[0], prev[1])
	for i, tr := range keep {
		tr.CloseIdleConnections()
		measure(i)
	}
	chat := request("http", "chat", true)
	digest := c17Chat(t, chat.(io.ReadWriter), true)
	chat.Close()
	measure(2)
	stream := request("socks5", "stream", true)
	head := make([]byte, 5)
	if _, e := io.ReadFull(stream, head); e != nil || string(head) != "START" {
		t.Fatal("stream start failed")
	}
	measure(3)
	w.send(c17Frame{Kind: "grant_revoke", Grant: id})
	w.next(t, "ok")
	if n, e := stream.Read(head); e == nil || n != 0 {
		t.Fatal("revoked stream still readable")
	}
	stream.Close()
	measure(3)
	request("http", "revoked", false)
	request("socks5", "revoked", false)
	approve()
	request("socks5", "restored", true)
	measure(4)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		current, ok := forwardStatus(home)["stats"].(forwardRuntime)
		if ok && current.Connected == 5 && current.Active == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	s := stop()
	fmt.Fprintf(os.Stderr, "C17 Windows accepted=%d connected=%d denied=%d active=%d bytes_sent=%d bytes_received=%d\n", s.Accepted, s.Connected, s.Denied, s.Active, s.BytesSent, s.BytesReceived)
	if s.Accepted != 8 || s.Connected != 5 || s.Denied != 3 || s.Active != 0 || s.Paths["nrp"].Transport != "tcp" || s.Paths["nrp"].Connected != 5 {
		t.Fatalf("unexpected proxy counts %+v", s)
	}
	w.send(c17Frame{Kind: "finish", Target: digest})
	var counts []float64
	if json.Unmarshal(w.next(t, "done").Body, &counts) != nil || len(counts) != 2 ||
		counts[0] < live[0]+32768 || counts[1] < live[1]+32774 || float64(s.BytesSent) < live[0]+32768 || float64(s.BytesReceived) < live[1]+32774 {
		t.Fatalf("missing restored traffic %d/%d vs %v", s.BytesSent, s.BytesReceived, counts)
	}
	fmt.Fprintf(os.Stderr, "C17 final_equal=%t\n", counts[0] == float64(s.BytesSent) && counts[1] == float64(s.BytesReceived))
}
