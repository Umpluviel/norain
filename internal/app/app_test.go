package app

import (
	"bytes"
	"encoding/json"
	"norain.local/norain/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, role string, want int, args ...string) Result {
	t.Helper()
	var buf bytes.Buffer
	if code := Render(&buf, role, append(args, "--json")); code != want {
		t.Fatalf("exit %d, expected %d: %s", code, want, buf.String())
	}
	var out Result
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}
func TestBothCLIs(t *testing.T) {
	for _, role := range []string{"C1", "S1"} {
		for _, cmd := range []string{"--help", "commands", "--version", "check", "config schema", "protocol list", "protocol info NRP"} {
			run(t, role, 0, strings.Fields(cmd)...)
		}
		for _, file := range []string{"minimal", "features", "advanced"} {
			path := filepath.Join("..", "..", "configs", file+".toml")
			for _, verb := range []string{"validate", "show", "plan"} {
				out := run(t, role, 0, "config", verb, "--config", path)
				b, _ := json.Marshal(out)
				if bytes.Contains(b, []byte("s1.example.org")) || bytes.Contains(b, []byte("keystore:device")) {
					t.Fatal("unredacted config")
				}
			}
		}
		run(t, role, 2, "--bad")
		run(t, role, 2, "check", "--base", "ignored.toml")
		run(t, role, 2, "config", "schema", "--config", "ignored.toml")
		run(t, role, 2, "lab", "init", "--home", filepath.Join(t.TempDir(), "unused"), "--config", "ignored.toml", "--yes")
		run(t, role, 2, "check", "--json")
		run(t, role, 2, "config", "validate")
		run(t, role, 0, "start", "--dry-run")
		run(t, role, 5, "unknown")
		run(t, role, 5, "protocol", "info", "missing")
	}
}
func TestLab(t *testing.T) {
	root := filepath.Join(t.TempDir(), "网络")
	run(t, "S1", 0, "lab", "init", "--home", root, "--dry-run")
	run(t, "S1", 3, "lab", "init", "--home", root)
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("preview wrote files")
	}
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	run(t, "S1", 4, "lab", "init", "--home", root, "--yes")
	seen := map[any]bool{}
	for _, name := range []string{"C1", "C2", "C3", "S1", "S2"} {
		v := run(t, name, 0, "identity", "show", "--home", filepath.Join(root, name))
		if v["device"] != name || seen[v["sha256"]] {
			t.Fatal("wrong or reused identity")
		}
		seen[v["sha256"]] = true
	}
	run(t, "C1", 4, "identity", "show", "--home", filepath.Join(root, "S1"))
}
func TestCatalog(t *testing.T) {
	var m map[string]Result
	if err := json.Unmarshal(matrix, &m); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"HTTP CONNECT", "HTTPS proxy", "SOCKS5", "Hysteria2", "Trojan", "Shadowsocks", "VLESS", "TCP", "UDP", "QUIC", "WireGuard", "OpenVPN", "IKEv2/IPsec", "Mesh", "DNS split", "DNS", "DoH", "DoT", "SSH", "SFTP", "RDP", "HTTPS API", "NRP"} {
		wantStatus := "pending"
		switch name {
		case "Hysteria2", "NRP", "HTTP CONNECT", "HTTPS proxy", "SOCKS5", "TCP":
			wantStatus = "native-lab"
		}
		if m[name]["status"] != wantStatus {
			t.Fatalf("%s status=%v, want %s", name, m[name]["status"], wantStatus)
		}
		for _, k := range []string{"roles", "platforms", "transport", "version", "formats_planned", "limits", "evidence", "components", "capabilities"} {
			if _, ok := m[name][k]; !ok {
				t.Fatal(name, k)
			}
		}
	}
}
func TestSchema(t *testing.T) {
	v, err := config.Load("../../configs/advanced.toml")
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != len(config.Schema) {
		t.Fatal("schema drift")
	}
	if len(v.Diff(v)) != 0 || len(v.Diff(config.Defaults())) != 5 {
		t.Fatal("diff mismatch", v.Diff(config.Defaults()))
	}
}
