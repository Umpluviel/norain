//go:build norain_crosshost

package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
)

type publicObservation struct{ URL, IP, Network string }

func TestPublicInternetExit(t *testing.T) {
	if os.Getenv("NORAIN_PUBLIC_ACCEPTANCE") != "yes" {
		t.Skip("explicit authorized public acceptance required")
	}
	c17PairedTest(t, publicInternetClient, publicInternetServer)
}

func publicNext(t *testing.T, w *c17Wire, kind string) c17Frame {
	t.Helper()
	select {
	case f, ok := <-w.control:
		if !ok || f.Kind != kind {
			t.Fatalf("expected public %s, channel closed or unexpected message", kind)
		}
		return f
	case <-time.After(11 * time.Minute):
		t.Fatalf("public %s timed out", kind)
	}
	return c17Frame{}
}

func observePublic(ctx context.Context, client *http.Client, endpoint string) (string, [32]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return "", [32]byte{}, err
	}
	req.Header.Set("User-Agent", "Norain-3-public-acceptance")
	r, err := client.Do(req)
	if err != nil {
		return "", [32]byte{}, err
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	sum := sha256.Sum256(data)
	if err != nil || r.StatusCode != 200 || len(data) > 8192 {
		return "", sum, errors.New("PUBLIC_OBSERVER_FAILED")
	}
	var ip string
	if strings.Contains(endpoint, "ipify.org") {
		var result struct {
			IP string `json:"ip"`
		}
		if json.Unmarshal(data, &result) != nil {
			return "", sum, errors.New("PUBLIC_OBSERVER_JSON")
		}
		ip = result.IP
	} else {
		for _, line := range strings.Split(string(data), "\n") {
			if value, ok := strings.CutPrefix(line, "ip="); ok {
				ip = value
			}
		}
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.IsGlobalUnicast() || a.IsPrivate() {
		return "", sum, errors.New("PUBLIC_OBSERVER_ADDRESS")
	}
	return a.String(), sum, nil
}

func publicInternetServer(t *testing.T, w *c17Wire) {
	home := t.TempDir()
	csr, e := c17CreateServer(home)
	if e != nil {
		t.Fatal(e)
	}
	w.send(c17Frame{Kind: "csr", Body: csr})
	if e = c17InstallServer(home, publicNext(t, w, "signed").Body); e != nil {
		t.Fatal(e)
	}
	n, e := nrp.Load(home)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 13*time.Minute)
	defer cancel()
	var observed []publicObservation
	for _, endpoint := range []string{"https://api.ipify.org?format=json", "https://www.cloudflare.com/cdn-cgi/trace"} {
		for _, network := range []string{"tcp4", "tcp6"} {
			d := net.Dialer{Timeout: 5 * time.Second}
			tr := &http.Transport{Proxy: nil, DialContext: func(c context.Context, _ string, a string) (net.Conn, error) { return d.DialContext(c, network, a) }}
			client := &http.Client{Transport: tr, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			ip, _, err := observePublic(ctx, client, endpoint)
			tr.CloseIdleConnections()
			if err != nil {
				fmt.Fprintf(os.Stderr, "baseline %s %s unavailable: %T\n", endpoint, network, err)
				continue
			}
			observed = append(observed, publicObservation{endpoint, ip, network})
		}
	}
	if len(observed) == 0 {
		t.Fatal("server has no verified direct Internet baseline")
	}
	policy := filepath.Join(home, "public-exit.json")
	data, _ := json.Marshal(map[string]any{"allow": map[string][]string{"C1": {"public"}}, "max_sessions": 4, "idle_seconds": 30})
	if e = os.WriteFile(policy, data, 0600); e != nil {
		t.Fatal(e)
	}
	binary := os.Getenv("NORAIN_PUBLIC_SERVER_BINARY")
	if binary == "" {
		t.Fatal("server release binary required")
	}
	cmd := exec.CommandContext(ctx, binary, "start", "--home", home, "--host", "0.0.0.0", "--port", "0", "--port-range", "39000:40000", "--no-relay", "--tcp-exit", policy, "--json")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done; fmt.Fprintln(os.Stderr, "public packaged node stopped") }()
	var address nrp.Address
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		address, e = nrp.Local(n)
		if e == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if e != nil || address.Port < 39000 || address.Port > 40000 {
		t.Fatal("missing kernel-assigned permitted-range port")
	}
	address.Host = "127.0.0.1"
	body, _ := json.Marshal(observed)
	w.send(c17Frame{Kind: "ready", Port: address.Port, Body: body})
	fmt.Fprintf(os.Stderr, "READY public port=%d mTLS=true relay=false baselines=%d\n", address.Port, len(observed))
	request := publicNext(t, w, "grant")
	rows, e := nrp.Call(n, address, nrp.Object{"action": "requests_list"})
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, row := range rows["grants"].([]any) {
		g := row.(map[string]any)
		if g["id"] == request.Grant && g["actor"] == "C1" && g["target"] == "S1" && g["action"] == "tcp_connect" && g["status"] == "pending" {
			found = true
		}
	}
	if !found {
		t.Fatal("unexpected public grant")
	}
	if _, e = nrp.Call(n, address, nrp.Object{"action": "grant_approve", "id": request.Grant}); e != nil {
		t.Fatal(e)
	}
	w.send(c17Frame{Kind: "approved"})
	publicNext(t, w, "complete")
	status, e := nrp.Call(n, address, nrp.Object{"action": "status"})
	if e != nil {
		t.Fatal(e)
	}
	summary, _ := json.Marshal(status["tcp_exit"])
	fmt.Fprintf(os.Stderr, "public exit counters %s\n", summary)
	if _, e = nrp.Call(n, address, nrp.Object{"action": "grant_revoke", "id": request.Grant}); e != nil {
		t.Fatal(e)
	}
	w.send(c17Frame{Kind: "revoked", Body: summary})
	publicNext(t, w, "finish")
}

func publicInternetClient(t *testing.T, w *c17Wire) {
	home := t.TempDir()
	signed, e := c17CreateClient(home, publicNext(t, w, "csr").Body)
	if e != nil {
		t.Fatal(e)
	}
	w.send(c17Frame{Kind: "signed", Body: signed})
	n, e := nrp.Load(home)
	if e != nil {
		t.Fatal(e)
	}
	iface := os.Getenv("NORAIN_PUBLIC_INTERFACE")
	if iface == "" {
		t.Fatal("explicit physical interface required")
	}
	if e = n.BindOutboundInterface(iface); e != nil {
		t.Fatal(e)
	}
	info := publicNext(t, w, "ready")
	var observed []publicObservation
	if json.Unmarshal(info.Body, &observed) != nil {
		t.Fatal("baseline metadata")
	}
	target := os.Getenv("NORAIN_PUBLIC_ADDRESS")
	ip, e := netip.ParseAddr(target)
	if e != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		t.Fatal("explicit public address required")
	}
	a := nrp.Address{Device: "S1", Host: target, Port: info.Port}
	if _, e = n.AddStaticPeer(fmt.Sprintf("S1@%s:%d", target, info.Port)); e != nil {
		t.Fatal(e)
	}
	gate := os.Getenv("NORAIN_PUBLIC_GATE")
	ready := os.Getenv("NORAIN_PUBLIC_READY")
	if gate == "" || ready == "" {
		t.Fatal("explicit approval gate paths required")
	}
	state, _ := json.Marshal(map[string]any{"port": info.Port, "target": target, "interface": iface, "ready": true, "baselines": observed})
	if e = os.WriteFile(ready, state, 0600); e != nil {
		t.Fatal(e)
	}
	fmt.Fprintln(os.Stderr, "READY awaiting explicit public ingress approval")
	for end := time.Now().Add(10 * time.Minute); ; {
		if b, err := os.ReadFile(gate); err == nil {
			var approval struct {
				Port     int    `json:"port"`
				Target   string `json:"target"`
				Approved bool   `json:"approved"`
			}
			if json.Unmarshal(b, &approval) != nil || !approval.Approved || approval.Port != info.Port || approval.Target != target {
				t.Fatal("approval gate does not match live listener")
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("approval gate timed out")
		}
		time.Sleep(200 * time.Millisecond)
	}
	conn, e := n.DialHost("S1", a.Host, a.Port)
	if e != nil {
		t.Fatalf("physical mTLS: %v", e)
	}
	local := conn.NetConn().LocalAddr().String()
	stateTLS := conn.ConnectionState()
	conn.Close()
	if strings.HasPrefix(local, "172.19.") || stateTLS.Version != 0x0304 {
		t.Fatal("unexpected physical TLS source or version")
	}
	fmt.Fprintf(os.Stderr, "physical source=%s TLS=1.3 authenticated=S1\n", local)
	r, e := nrp.Call(n, a, nrp.Object{"action": "grant_submit", "grant_action": "tcp_connect", "ttl_seconds": 300})
	if e != nil {
		t.Fatal(e)
	}
	w.send(c17Frame{Kind: "grant", Grant: r["grant"].(map[string]any)["id"].(string)})
	publicNext(t, w, "approved")
	// The packaged proxy uses the explicit static exit. NAT clients do not
	// need a reverse directory callback for an outbound-only proxy session.
	localContext, stopLocal := context.WithCancel(t.Context())
	localReady := make(chan nrp.Address, 1)
	localDone := make(chan error, 1)
	go func() {
		localDone <- nrp.ServeHostWithOptions(localContext, n, "127.0.0.1", 0, func(a nrp.Address) { localReady <- a }, nrp.ServiceOptions{})
	}()
	t.Cleanup(func() {
		stopLocal()
		select {
		case err := <-localDone:
			if err != nil {
				t.Errorf("public local node shutdown: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("public local node shutdown timeout")
		}
	})
	select {
	case <-localReady:
	case err := <-localDone:
		t.Fatalf("public local node startup: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("public local node startup timeout")
	}
	if resolved, err := nrp.ResolveTCPExit(n, "S1"); err != nil || resolved != a {
		t.Fatalf("registered exit lookup: %+v %v", resolved, err)
	}
	fmt.Fprintln(os.Stderr, "explicit static exit lookup verified; reverse callback not required")
	binary := os.Getenv("NORAIN_PUBLIC_CLIENT_BINARY")
	if binary == "" {
		t.Fatal("client release binary required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "proxy", "forward", "--home", home, "--protocol", "nrp", "--endpoint", "S1", "--transport", "tcp", "--allow", "public", "--listen", "127.0.0.1:0", "--bind-interface", iface, "--json")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	var proxy string
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		st, e := readForwardRuntime(filepath.Join(home, "forward-runtime.json"))
		if e == nil {
			proxy = st.Listen
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if proxy == "" {
		t.Fatal("packaged proxy did not start")
	}
	var success int
	endpoints := map[string]map[string]bool{}
	for _, b := range observed {
		if endpoints[b.URL] == nil {
			endpoints[b.URL] = map[string]bool{}
		}
		endpoints[b.URL][b.IP] = true
	}
	for _, scheme := range []string{"http", "socks5"} {
		for endpoint, ips := range endpoints {
			tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: scheme, Host: proxy}), DisableKeepAlives: true}
			client := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			ip, hash, e := observePublic(ctx, client, endpoint)
			tr.CloseIdleConnections()
			if e != nil || !ips[ip] {
				st, _ := readForwardRuntime(filepath.Join(home, "forward-runtime.json"))
				t.Fatalf("public %s observer %s returned %s: %v (proxy last_error=%s)", scheme, endpoint, ip, e, st.LastError)
			}
			fmt.Fprintf(os.Stderr, "INTERNET scheme=%s observer=%s observed_exit=%s body_sha256=%x matched_server_baseline=true\n", scheme, endpoint, ip, hash)
			success++
		}
	}
	if success < 2 {
		t.Fatal("missing actual Internet proxy results")
	}
	w.send(c17Frame{Kind: "complete"})
	revoked := publicNext(t, w, "revoked")
	if c, e := nrp.DialTCP(context.Background(), n, a, "api.ipify.org:443"); e == nil {
		c.Close()
		t.Fatal("revocation did not stop a direct NRP connection")
	} else if e.Error() != "GRANT_REQUIRED" {
		t.Fatalf("unexpected post-revoke result %v", e)
	}
	fmt.Fprintf(os.Stderr, "PUBLIC_PASS requests=%d source_interface=%s SSH_business_streams=0 revoked=true exit_stats=%s\n", success, iface, revoked.Body)
	w.send(c17Frame{Kind: "finish"})
}
