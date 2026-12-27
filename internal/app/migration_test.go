package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/config"
	"norain.local/norain/internal/proto"
)

const oldClient = `schema=1
[local]
listen="0.0.0.0"
port=2082
[proxy]
protocol="auto"
server="demo.example"
traffic_mode="tun"
password="NEVER-EXPORT-secret"
credential_ref="NEVER-EXPORT-ref"
[proxy.hysteria2]
port=8101
[proxy.trojan]
port=8102
[proxy.tls]
server_name="edge.example"
certificate_path="NEVER-EXPORT-path"
insecure=true
[routing]
default_action="direct"
proxy_domains=["example.org","full:only.test","198.51.100.0/24","203.0.113.4","cache.steamstatic.com"]
direct_domains=["full:free.test","10.0.0.0/8"]
isolation_allowlist=["NEVER-EXPORT-site"]
[monitor]
test_url="NEVER-EXPORT-url"
`

func TestClientMigration(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "cfg.toml")
	out := filepath.Join(dir, "新配置.toml")
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.WriteFile(file, []byte(oldClient), 0600))
	args := []string{"config", "migrate", "--input", file, "--out", out}
	for _, invalid := range [][]string{nil, {"--dry-run", "--yes"}, {"--yes", "--autostart"}, {"--dry-run", "--pass", "no"}} {
		if _, e := Execute("C1", append(args, invalid...)); e == nil {
			t.Fatal("accepted invalid arguments")
		}
	}
	if _, e := Execute("S1", append(args, "--yes")); e == nil {
		t.Fatal("server accepted client migration")
	}
	result, e := Execute("C1", append(args, "--dry-run"))
	must(e)
	raw, e := json.Marshal(result)
	must(e)
	if result["applied"] != false || result["network_io"] != false || bytes.Contains(raw, []byte("NEVER-EXPORT")) || !bytes.Contains(raw, []byte("proxy.tls.insecure")) {
		t.Fatal("unsafe preview")
	}
	if _, e = os.Stat(out); !os.IsNotExist(e) {
		t.Fatal("wrote on preview")
	}
	m, e := PreviewClientMigration(file)
	must(e)
	must(os.WriteFile(file, []byte(oldClient+"# changed"), 0600))
	if e = m.Save(out); e == nil || e.Error() != "PREVIEW_CHANGED" {
		t.Fatal("accepted changed input")
	}
	must(os.WriteFile(file, []byte(oldClient), 0600))
	_, e = Execute("C1", append(args, "--yes"))
	must(e)
	for _, dst := range []string{file, out} {
		if e = m.Save(dst); e == nil || e.Error() != "ALREADY_EXISTS" {
			t.Fatal("overwrote file", e)
		}
	}
	input, e := os.ReadFile(file)
	must(e)
	if string(input) != oldClient {
		t.Fatal("legacy file modified")
	}
	output, e := os.ReadFile(out)
	must(e)
	if bytes.Contains(output, []byte("NEVER-EXPORT")) || bytes.Contains(output, []byte("insecure")) {
		t.Fatal("unsafe export")
	}
	p, _, e := config.ReadNative(out)
	must(e)
	if !p.RequireCA || p.Listen != "127.0.0.1:2082" || p.Endpoint != "demo.example:8101" || p.Fallback != "demo.example:8102" || p.ServerName != "edge.example" {
		t.Fatal("mapping mismatch")
	}
	must(os.Remove(file))
	for host, want := range map[string]string{"x.example.org": "proxy", "notexample.org": "direct", "only.test": "proxy", "x.only.test": "direct", "198.51.100.255": "proxy", "203.0.113.4": "proxy", "203.0.113.5": "direct", "community.akamai.steamstatic.com": "proxy", "cdn.steamstatic.com": "direct", "cache.steamstatic.com": "proxy", "steamcommunity.com": "proxy"} {
		result, e = Execute("C1", []string{"route", "explain", host + ":4443", "--profile", out})
		must(e)
		if result["action"] != want {
			t.Errorf("%s %v", host, result)
		}
	}
	f := []string{"proxy", "forward", "--profile", out}
	result, e = Execute("C1", append(f, "--dry-run"))
	must(e)
	if result["ca_required"] != true || result["protocol"] != "auto" || result["network_io"] != false {
		t.Fatal(result)
	}
	for _, flags := range [][]string{{"--endpoint", "other:443", "--dry-run"}, {"--pass", "inline", "--dry-run"}, {"--listen", "0.0.0.0:80", "--dry-run"}, {"--system-proxy"}, {"--protocol", "direct", "--dry-run"}, {"--udp", "--dry-run"}} {
		if _, e = Execute("C1", append(f, flags...)); e == nil {
			t.Fatal("invalid combination", flags[0])
		}
	}
	if _, e = Execute("C1", f); e == nil || e.Error() != "CA_REQUIRED" {
		t.Fatal(e)
	}
	if _, e = Execute("C1", append(f, "--ca", out)); e == nil || e.Error() != "CREDENTIAL_REQUIRED" {
		t.Fatal(e)
	}
}

func TestMigrationFailureAndDefaults(t *testing.T) {
	const base = "schema=1\n[proxy]\nserver='hub.example'\n"
	m, e := config.MigrateClient([]byte(base))
	if e != nil || len(m.Profile.Proxy) != 87 || m.Profile.Protocol != "hy2" || m.Profile.Endpoint != "hub.example:443" {
		t.Fatal("bad defaults", e)
	}
	for _, bad := range []string{strings.Replace(base, "schema=1", "schema=2", 1), base + "Server='malicious.test'", base + "protocol='fake'", base + "[routing]\nproxy_domains=['abc.test']\ndirect_domains=['ABC.TEST']", base + "[routing]\nproxy_domains=['https://user:password@foo/']", base + "[proxy.hysteria2]\nport=0", base + "[local]\nport=65536", base + "[proxy.tls]\nserver_name='bad name'"} {
		if _, err := config.MigrateClient([]byte(bad)); err == nil {
			t.Fatal("accepted invalid legacy input")
		}
	}
	empty, e := config.MigrateClient([]byte(base + "[routing]\nproxy_domains=[]\nsteam_direct=false\nserver_direct=false"))
	if e != nil || len(empty.Profile.Proxy) != 0 || empty.Profile.SteamDirect || empty.Profile.ServerDirect {
		t.Fatal("explicit choices ignored", e)
	}
}

func TestMigratedForwardInterop(t *testing.T) {
	engine := os.Getenv("NORAIN_TEST_SING_BOX")
	if !filepath.IsAbs(engine) {
		t.Skip("requires local sing-box")
	}
	dir := t.TempDir()
	cert, key, e := proto.GenerateTLS([]string{"rc3.test"}, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	ca := filepath.Join(dir, "cert.pem")
	if os.WriteFile(ca, cert, 0600) != nil || os.WriteFile(filepath.Join(dir, "key.pem"), key, 0600) != nil {
		t.Fatal("test certificate")
	}
	home := filepath.Join(dir, "unissued")
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "local") }))
	defer direct.Close()
	hp, tp := nativeFreePort(t), nativeFreePort(t)
	stopHY := nativePeer(t, engine, dir, "hysteria2", hp)
	nativePeer(t, engine, dir, "trojan", tp)
	t.Setenv("NORAIN_TEST_MIGRATED_PASS", "test-only")
	for _, protocol := range []string{"hysteria2", "trojan", "auto"} {
		t.Run(protocol, func(t *testing.T) {
			cwd := t.TempDir()
			old, out := filepath.Join(cwd, "cfg.toml"), filepath.Join(cwd, "migrated.toml")
			text := fmt.Sprintf(`schema=1
[proxy]
protocol="%s"
server="127.0.0.1"
[proxy.hysteria2]
port=%d
[proxy.trojan]
port=%d
[proxy.tls]
server_name="rc3.test"
certificate_path="does-not-exist"
[routing]
proxy_domains=["upstream.invalid"]
direct_domains=["127.0.0.1"]
server_direct=false
default_action="proxy"
`, protocol, hp, tp)
			if e := os.WriteFile(old, []byte(text), 0600); e != nil {
				t.Fatal(e)
			}
			if _, e := Execute("C1", []string{"config", "migrate", "--input", old, "--out", out, "--yes"}); e != nil {
				t.Fatal(e)
			}
			if e := os.Remove(old); e != nil {
				t.Fatal(e)
			}
			opts := map[string]string{"--profile": out, "--listen": "127.0.0.1:0", "--ca": ca}
			ctx, cancel := context.WithCancel(t.Context())
			ready, done := make(chan string, 1), make(chan error, 1)
			go func() {
				listen := func(a string) { ready <- a }
				if protocol == "auto" {
					opts["--home"] = home
					plan, e := PlanDesktopForward(opts)
					if e == nil {
						e = plan.ServeProfile(ctx, "test-only", listen)
					}
					done <- e
				} else {
					opts["--pass-env"] = "NORAIN_TEST_MIGRATED_PASS"
					_, e := serveProxyForward(ctx, "C1", opts, listen)
					done <- e
				}
			}()
			defer cancel()
			var address string
			select {
			case address = <-ready:
			case e := <-done:
				t.Fatal(e)
			case <-time.After(5 * time.Second):
				t.Fatal("forward timed out")
			}
			defer func() {
				cancel()
				if e := <-done; e != nil {
					t.Error(e)
				}
			}()
			check := func(scheme, dest, want string) {
				proxy, _ := url.Parse(scheme + "://" + address)
				tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
				defer tr.CloseIdleConnections()
				resp, e := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get(dest)
				if e != nil {
					t.Fatal(e)
				}
				b, e := io.ReadAll(resp.Body)
				resp.Body.Close()
				if e != nil || string(b) != want {
					t.Fatal(scheme, want, resp.StatusCode, e)
				}
				t.Log(scheme, "via", want)
			}
			check("http", direct.URL, "local")
			want := protocol
			if protocol == "auto" {
				want = "hysteria2"
			}
			check("http", "http://upstream.invalid/a", want)
			if protocol == "auto" {
				stopHY()
				want = "trojan"
			}
			check("socks5", "http://upstream.invalid/b", want)
			if _, e := os.Stat(home); !os.IsNotExist(e) {
				t.Fatal("profile created an identity directory")
			}
		})
	}
}
