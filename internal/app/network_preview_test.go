package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetworkHelpAndDryRun(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("USERPROFILE", root)
	home := filepath.Join(root, "isolated")
	for _, command := range []string{"--help", "start --help", "proxy forward --help", "tun plan --help", "tun run --help", "tun restore --help", "dns import --help", "hy2 forward --help"} {
		out, err := Execute("C1", strings.Fields(command))
		text, _ := out["help"].(string)
		if err != nil || !strings.Contains(text, "tun plan") || !strings.Contains(text, "--dedicated") || !strings.Contains(text, "dns import") || !strings.Contains(text, "proxy forward --protocol nrp") {
			t.Fatalf("missing help for %q: %v", command, err)
		}
	}
	const marker = "private-placeholder-a9b721"
	for _, command := range []string{"start --dry-run", "proxy forward --protocol nrp --endpoint S1 --allow test.invalid:443 --transport quic --dry-run", "proxy forward --protocol https --endpoint test.invalid:443 --user example --pass " + marker + " --dry-run", "tun run --name norain-demo --endpoint S1 --mode lan --addresses 10.9.0.1/24 --allowed-ips 10.9.0.2/32", "tun restore --name norain-demo"} {
		args := append(strings.Fields(command), "--home", home, "--json")
		var buf bytes.Buffer
		code := Render(&buf, "C1", args)
		var obj Result
		if code != 0 || json.Unmarshal(buf.Bytes(), &obj) != nil || obj["network_io"] != false || obj["applied"] != false || strings.Contains(buf.String(), marker) || strings.Contains(buf.String(), "isolated") {
			t.Fatalf("unsafe preview %q status=%d result=%s", command, code, buf.String())
		}
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("side effects: %v %v", entries, err)
	}
}
