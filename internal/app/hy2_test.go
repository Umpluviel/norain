package app

import (
	"encoding/json"
	"norain.local/norain/internal/proto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHY2Commands(t *testing.T) {
	home := t.TempDir()
	put := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(home, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cert, key, err := proto.GenerateTLS([]string{"hy.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	put("cert.pem", cert)
	put("key.pem", key)
	listen := "listen='127.0.0.1:9876'\n"
	server := listen + "auth='private-example'\nallow=['127.0.0.1:1234']\ncert='cert.pem'\nkey='key.pem'\n"
	client := listen + "uri='hy2://private-example@127.0.0.1:1234/?sni=hy.test'\nnetwork='udp'\ntarget='127.0.0.1:5555'\nca='cert.pem'\n"
	invoke := func(mode, conf string, exit int) Result {
		t.Helper()
		path := put("test.toml", []byte(conf))
		role := "C1"
		if mode == "serve" {
			role = "S1"
		}
		out := run(t, role, exit, "hy2", mode, "--home", home, "--config", path, "--dry-run")
		raw, _ := json.Marshal(out)
		if strings.Contains(string(raw), "private-example") || strings.Contains(string(raw), "key.pem") {
			t.Fatal("sensitive field in status")
		}
		return out
	}
	for mode, conf := range map[string]string{"serve": server, "forward": client} {
		out := invoke(mode, conf, 0)
		if out["mode"] != mode || out["protocol"] != "hy2" || out["transport"] != "quic" || out["network_io"] != false || out["applied"] != false {
			t.Fatal(out)
		}
	}
	for _, bad := range []string{client + "insecure=true", client + "auth='other'", strings.Replace(client, "sni=", "insecure=1&sni=", 1), strings.Replace(client, "127.0.0.1:9876", "0.0.0.0:9876", 1)} {
		invoke("forward", bad, 2)
	}
	invoke("serve", strings.Replace(server, "'127.0.0.1:1234'", "", 1), 2)
	invoke("serve", server+"target='127.0.0.1:1'", 2)
	put("modules.json", []byte("{\"proxy\":false}"))
	invoke("serve", server, 5)
	invoke("forward", client, 5)
}
