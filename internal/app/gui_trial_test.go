//go:build norain_crosshost

package app

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
)

// Explicitly opted-in GUI trial. SSH frames carry only public pairing material,
// commands and summaries. The actual desktop owns all client service sockets.
func TestGUITrial(t *testing.T) {
	if os.Getenv("NORAIN_GUI_TRIAL") != "yes" {
		t.Skip("authorized GUI trial only")
	}
	c17PairedTest(t, guiTrialClient, guiTrialServer)
}

func guiTrialServer(t *testing.T, w *c17Wire) {
	dir := os.Getenv("NORAIN_GUI_DIRECTORY")
	if !strings.HasPrefix(dir, "/tmp/norain3-gui.") || filepath.Base(dir) == "norain3-gui." {
		t.Fatal("isolated server directory required")
	}
	home := filepath.Join(dir, "identity")
	if err := os.Mkdir(home, 0700); err != nil {
		t.Fatal(err)
	}
	csr, err := c17CreateServer(home)
	if err != nil {
		t.Fatal(err)
	}
	w.send(c17Frame{Kind: "csr", Body: csr})
	if err = c17InstallServer(home, publicNext(t, w, "signed").Body); err != nil {
		t.Fatal(err)
	}
	n, err := nrp.Load(home)
	if err != nil {
		t.Fatal(err)
	}
	var observations []publicObservation
	for _, endpoint := range []string{"https://api.ipify.org?format=json", "https://www.cloudflare.com/cdn-cgi/trace"} {
		for _, network := range []string{"tcp4", "tcp6"} {
			d := net.Dialer{Timeout: 5 * time.Second}
			tr := &http.Transport{Proxy: nil, DialContext: func(c context.Context, _ string, a string) (net.Conn, error) { return d.DialContext(c, network, a) }}
			ip, _, e := observePublic(t.Context(), &http.Client{Transport: tr, Timeout: 8 * time.Second}, endpoint)
			tr.CloseIdleConnections()
			if e == nil {
				observations = append(observations, publicObservation{endpoint, ip, network})
			}
		}
	}
	if len(observations) < 2 {
		t.Fatal("Internet baseline unavailable")
	}
	policy := filepath.Join(dir, "exit.json")
	if err = os.WriteFile(policy, []byte(`{"allow":{"C1":["public"]},"max_sessions":8,"idle_seconds":60}`), 0600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(dir, "node.log"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	// This group owns only the new server and removes only its private temp
	// directory after the bounded lifetime. The keep marker survives SSH exit.
	script := `d=$1; shift; cleanup() { cd /tmp; case "$d" in /tmp/norain3-gui.????????) rm -rf -- "$d";; esac; }; trap cleanup EXIT; timeout --kill-after=5s 86400s "$@"`
	cmd := exec.Command("sh", "-c", script, "norain-gui-trial", dir, os.Getenv("NORAIN_GUI_SERVER_BINARY"), "start", "--home", home, "--host", "0.0.0.0", "--port", "0", "--port-range", "39000:40000", "--no-relay", "--tcp-exit", policy, "--json")
	detachGUITrial(cmd)
	cmd.Stdout = log
	cmd.Stderr = log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	keep := false
	var local nrp.Address
	defer func() {
		if keep {
			_ = cmd.Process.Release()
			return
		}
		if local.Port > 0 {
			_, _ = nrp.Call(n, local, nrp.Object{"action": "stop"})
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			stopGUITrial(cmd)
			<-done
		}
	}()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		local, err = nrp.Local(n)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(observations)
	w.send(c17Frame{Kind: "ready", Port: local.Port, Body: body, Target: dir})
	fmt.Fprintf(os.Stderr, "GUI_READY port=%d mTLS=true detached=true max_lifetime=24h\n", local.Port)
	var grantID string
	for {
		var f c17Frame
		select {
		case next, ok := <-w.control:
			if !ok || next.Kind != "gui" {
				t.Fatal("GUI command channel closed")
			}
			f = next
		case <-time.After(55 * time.Minute):
			t.Fatal("GUI interaction timed out")
		}
		result := nrp.Object{"action": f.Target}
		switch f.Target {
		case "approve":
			r, e := nrp.Call(n, local, nrp.Object{"action": "requests_list"})
			if e != nil {
				t.Fatal(e)
			}
			var ids []string
			for _, raw := range r["grants"].([]any) {
				g := raw.(map[string]any)
				if g["actor"] == "C1" && g["target"] == "S1" && g["action"] == "tcp_connect" && g["status"] == "pending" {
					ids = append(ids, g["id"].(string))
				}
			}
			if len(ids) != 1 {
				t.Fatalf("expected exactly one GUI request, got %d", len(ids))
			}
			grantID = ids[0]
			if _, e = nrp.Call(n, local, nrp.Object{"action": "grant_approve", "id": grantID}); e != nil {
				t.Fatal(e)
			}
			result["grant"] = grantID
		case "revoke":
			if grantID == "" {
				t.Fatal("missing GUI grant")
			}
			if _, e := nrp.Call(n, local, nrp.Object{"action": "grant_revoke", "id": grantID}); e != nil {
				t.Fatal(e)
			}
		case "status":
			r, e := nrp.Call(n, local, nrp.Object{"action": "status"})
			if e != nil {
				t.Fatal(e)
			}
			result["tcp_exit"] = r["tcp_exit"]
		case "finish":
			keep = string(f.Body) == "keep"
			if keep {
				if err = os.WriteFile(filepath.Join(dir, "KEEP"), []byte(time.Now().UTC().Add(24*time.Hour).Format(time.RFC3339)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			result["kept"] = keep
			body, _ := json.Marshal(result)
			w.send(c17Frame{Kind: "result", Body: body})
			return
		default:
			t.Fatal("unknown GUI trial command")
		}
		body, _ := json.Marshal(result)
		w.send(c17Frame{Kind: "result", Body: body})
	}
}

func guiTrialClient(t *testing.T, w *c17Wire) {
	target := net.ParseIP(os.Getenv("NORAIN_GUI_SERVER_IP"))
	if target == nil || target.To4() == nil || !target.IsGlobalUnicast() || target.IsPrivate() {
		t.Fatal("set NORAIN_GUI_SERVER_IP to the public IPv4 of your test server")
	}
	home, control := os.Getenv("NORAIN_GUI_HOME"), os.Getenv("NORAIN_GUI_CONTROL")
	if !filepath.IsAbs(home) || !filepath.IsAbs(control) {
		t.Fatal("explicit isolated paths required")
	}
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	req, e := x509.ParseCertificateRequest(publicNext(t, w, "csr").Body)
	if e != nil || req.CheckSignature() != nil || req.Subject.CommonName != "S1" {
		t.Fatal("GUI server CSR")
	}
	n, e := c17Local(home, "C1")
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(n.Config.Certificates[0].Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	issue, e := c17IssuerDuration(25 * time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	client, e := issue("C1", "client", 2, cert.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	server, e := issue("S1", "server", 3, req.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	if e = c17Bind(n, client); e != nil {
		t.Fatal(e)
	}
	body, _ := json.Marshal(server)
	w.send(c17Frame{Kind: "signed", Body: body})
	info := publicNext(t, w, "ready")
	var observations []publicObservation
	if json.Unmarshal(info.Body, &observations) != nil {
		t.Fatal("GUI baseline")
	}
	ready := map[string]any{"home": home, "port": info.Port, "target": target.String(), "peer": fmt.Sprintf("S1@%s:%d", target, info.Port), "interface": "WLAN", "server_directory": info.Target, "cert_expires_utc": time.Now().UTC().Add(25 * time.Hour).Format(time.RFC3339), "baselines": observations}
	body, _ = json.Marshal(ready)
	if e = os.WriteFile(filepath.Join(control, "ready.json"), body, 0600); e != nil {
		t.Fatal(e)
	}
	fmt.Fprintln(os.Stderr, "GUI_READY waiting for real window actions")
	last := ""
	for end := time.Now().Add(55 * time.Minute); time.Now().Before(end); time.Sleep(150 * time.Millisecond) {
		data, err := os.ReadFile(filepath.Join(control, "command.json"))
		if err != nil {
			continue
		}
		var command struct{ ID, Action, Body string }
		if json.Unmarshal(data, &command) != nil || command.ID == "" || command.ID == last {
			continue
		}
		last = command.ID
		var result any
		if command.Action == "check" || command.Action == "denied" {
			st, err := readForwardRuntime(filepath.Join(home, "forward-runtime.json"))
			if err != nil || st.OutboundInterface != "WLAN" {
				t.Fatalf("GUI runtime binding: %+v %v", st, err)
			}
			checks := 0
			for _, scheme := range []string{"http", "socks5"} {
				for _, endpoint := range []string{"https://api.ipify.org?format=json", "https://www.cloudflare.com/cdn-cgi/trace"} {
					tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: scheme, Host: st.Listen}), DisableKeepAlives: true}
					ip, hash, err := observePublic(t.Context(), &http.Client{Transport: tr, Timeout: 15 * time.Second}, endpoint)
					tr.CloseIdleConnections()
					if command.Action == "denied" {
						if err == nil {
							t.Fatal("GUI proxy allowed after revoke")
						}
						checks++
						continue
					}
					matched := false
					for _, b := range observations {
						matched = matched || b.URL == endpoint && b.IP == ip
					}
					if err != nil || !matched {
						t.Fatalf("GUI Internet %s %s: %s %v", scheme, endpoint, ip, err)
					}
					fmt.Fprintf(os.Stderr, "GUI_INTERNET scheme=%s observer=%s exit=%s sha256=%x\n", scheme, endpoint, ip, hash)
					checks++
				}
			}
			result = map[string]any{"action": command.Action, "checks": checks, "listen": st.Listen, "interface": st.OutboundInterface, "passed": true}
		} else {
			w.send(c17Frame{Kind: "gui", Target: command.Action, Body: []byte(command.Body)})
			f := publicNext(t, w, "result")
			if json.Unmarshal(f.Body, &result) != nil {
				t.Fatal("GUI result")
			}
		}
		body, _ = json.Marshal(map[string]any{"id": command.ID, "result": result})
		if err = os.WriteFile(filepath.Join(control, "result.json"), body, 0600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(os.Stderr, "GUI_COMMAND %s %s\n", command.Action, body)
		if command.Action == "finish" {
			return
		}
	}
	t.Fatal("GUI trial interaction timed out")
}
