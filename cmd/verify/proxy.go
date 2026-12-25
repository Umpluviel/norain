package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"
)

// A distinct TLS origin and a fresh transport per request prevent both
// ambient proxy settings and connection reuse from hiding a failed revoke.
type proxyOrigin struct {
	*httptest.Server
	clientID, serverID, transport string
	hits                          atomic.Int32
	transports                    []*http.Transport
}

func (o *proxyOrigin) Close() {
	for _, tr := range o.transports {
		tr.CloseIdleConnections()
	}
	o.Server.Close()
}

func newProxyOrigin(clientID, serverID, transport string) *proxyOrigin {
	o := &proxyOrigin{clientID: clientID, serverID: serverID, transport: transport}
	o.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.hits.Add(1)
		data, err := io.ReadAll(io.LimitReader(r.Body, 256))
		if err != nil || r.Method != http.MethodPost || r.TLS == nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write(append([]byte("echo:"), data...))
	}))
	return o
}

var errProxyDenied = errors.New("proxy rejected CONNECT with HTTP 403")

func (o *proxyOrigin) post(scheme, listen string) error {
	tr := o.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: scheme, Host: listen})
	tr.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
		if resp.StatusCode == http.StatusForbidden {
			return errProxyDenied
		}
		return nil
	}
	o.transports = append(o.transports, tr)
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	payload := []byte(rand.Text())
	resp, err := client.Post(o.URL, "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil || resp.StatusCode != http.StatusOK || !bytes.Equal(reply, append([]byte("echo:"), payload...)) {
		return errors.New("incorrect HTTPS proxy echo")
	}
	return nil
}

func (o *proxyOrigin) writePolicy(dir string) string {
	data, err := json.Marshal(map[string]any{
		"allow":        map[string][]string{o.clientID: {o.Listener.Addr().String()}},
		"max_sessions": 8, "idle_seconds": 60, "routes": []string{},
	})
	must(err)
	path := filepath.Join(dir, o.serverID+"-exit.json")
	must(os.WriteFile(path, data, 0600))
	return path
}

type jsonCall func(string, ...string) map[string]any

// Compare both ends while the two complete echoes are still on live HTTPS
// connections. During teardown a local write need not reach the remote socket.
func verifyOverview(call jsonCall, client, server, c1, s1, transport string, approved bool) map[string]any {
	var forward, exit map[string]any
	active := float64(0)
	if approved {
		active = 2
	}
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); {
		left := call(client, "monitor", "overview", "--home", c1)
		right := call(server, "monitor", "overview", "--home", s1)
		cAlias, _ := left["nrp"].(map[string]any)["device_alias"].(string)
		sAlias, _ := right["nrp"].(map[string]any)["device_alias"].(string)
		forward, _ = left["forward"].(map[string]any)
		exit, _ = right["tcp_exit"].(map[string]any)
		sent, _ := forward["bytes_sent"].(float64)
		received, _ := forward["bytes_received"].(float64)
		match := sent == exit["bytes_received"] && received == exit["bytes_sent"]
		if cAlias != "" && sAlias != "" && cAlias != sAlias && sent > 0 && received > 0 &&
			(!approved || match) && forward["active"] == active && exit["active"] == active &&
			overviewPath(forward, "nrp", sAlias, nil) && overviewPath(exit, "direct", cAlias, approved) {
			// The path is populated only after a successful upstream dial.
			// Read its transport and counters from the same overview sample.
			row := forward["paths"].([]any)[0].(map[string]any)
			if row["transport"] != transport || row["connected"] != float64(2) {
				panic(fmt.Errorf("expected two successful %s connections, got %v", transport, row))
			}
			return map[string]any{"client_path": "nrp", "exit_path": "direct", "aliases_matched": true,
				"client_transport": row["transport"], "connected": row["connected"],
				"authorized": approved, "active": active, "byte_counts_match": match,
				"client_sent": sent, "client_received": received, "exit_received": exit["bytes_received"], "exit_sent": exit["bytes_sent"]}
		}
		time.Sleep(125 * time.Millisecond)
	}
	panic(fmt.Errorf("proxy monitor did not converge: forward=%v exit=%v", forward, exit))
}

func overviewPath(channel map[string]any, path, peer string, authorized any) bool {
	rows, _ := channel["paths"].([]any)
	if channel["state"] != "running" || len(rows) != 1 {
		return false
	}
	row, _ := rows[0].(map[string]any)
	return row["path"] == path && row["device_alias"] == peer && row["active"] == channel["active"] &&
		row["bytes_sent"] == channel["bytes_sent"] && row["bytes_received"] == channel["bytes_received"] &&
		(authorized == nil || row["authorized"] == authorized)
}

func verifyTransport(stats map[string]any, transport string) error {
	if stats["enabled"] != true || stats["quic_enabled"] != (transport == "quic") {
		return errors.New("unexpected exit transport configuration")
	}
	rows, _ := stats["transports"].([]any)
	seen := map[string]bool{}
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		name, _ := row["transport"].(string)
		in, inOK := row["bytes_in"].(float64)
		out, outOK := row["bytes_out"].(float64)
		if seen[name] || !inOK || !outOK || (name != "tcp" && name != "quic") {
			return errors.New("invalid transport counters")
		}
		seen[name] = true
		if name == transport {
			if row["active"] != float64(2) || in <= 0 || out <= 0 || in != stats["bytes_in"] || out != stats["bytes_out"] {
				return fmt.Errorf("missing live %s traffic: %v", transport, stats)
			}
		} else if row["active"] != float64(0) || in != 0 || out != 0 {
			return fmt.Errorf("unexpected fallback to %s", name)
		}
	}
	if !seen[transport] || !seen["tcp"] {
		return errors.New("missing exit transport counters")
	}
	return nil
}

func (o *proxyOrigin) verify(client, server, lab string, call jsonCall) map[string]any {
	c1, s1 := filepath.Join(lab, o.clientID), filepath.Join(lab, o.serverID)
	req := call(client, "client", o.serverID, "request", "tcp_connect", "--ttl", "300", "--home", c1)
	id := req["grant"].(map[string]any)["id"].(string)
	call(server, "client", "approve", id, "--home", s1)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, client, "proxy", "forward", "--home", c1, "--protocol", "nrp",
		"--endpoint", o.serverID, "--transport", o.transport, "--allow", o.Listener.Addr().String(), "--listen", "127.0.0.1:0")
	cmd.Stderr = os.Stderr
	must(cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	var state struct{ Listen string }
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		b, err := os.ReadFile(filepath.Join(c1, "forward-runtime.json"))
		if err == nil && json.Unmarshal(b, &state) == nil && state.Listen != "" {
			break
		}
		select {
		case err := <-done:
			panic(fmt.Errorf("proxy forward exited before ready: %v", err))
		case <-time.After(25 * time.Millisecond):
		}
	}
	addr, err := netip.ParseAddrPort(state.Listen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		panic("missing or non-loopback proxy listener")
	}
	for _, scheme := range []string{"http", "socks5"} {
		if err := o.post(scheme, state.Listen); err != nil {
			panic(fmt.Errorf("HTTPS via %s proxy: %w", scheme, err))
		}
	}
	before := verifyOverview(call, client, server, c1, s1, o.transport, true)
	stats := call(server, "status", "--home", s1)["tcp_exit"].(map[string]any)
	must(verifyTransport(stats, o.transport))
	call(server, "client", "revoke", id, "--home", s1)
	if err := o.post("http", state.Listen); !errors.Is(err, errProxyDenied) || o.hits.Load() != 2 {
		panic(fmt.Errorf("expected HTTP 403 after revoke, got %v with %d target hits", err, o.hits.Load()))
	}
	after := verifyOverview(call, client, server, c1, s1, o.transport, false)
	select {
	case err := <-done:
		panic(fmt.Errorf("proxy forward exited during revocation: %v", err))
	default:
	}
	return map[string]any{"client": o.clientID, "endpoint": o.serverID, "transport": o.transport,
		"transports": stats["transports"], "https_posts": 2, "http_connect": true, "socks5": true, "echoes_verified": 2,
		"before_revoke": before, "after_revoke": after,
		"revoked_post_blocked": true, "revoked_connect_status": 403, "bytes_in": stats["bytes_in"], "bytes_out": stats["bytes_out"]}
}
