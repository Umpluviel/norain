package app

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"norain.local/norain/internal/config"
)

func TestDNSImport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "active.toml")
	src := filepath.Join(dir, "sample.txt")
	v := config.Defaults()
	v["policy.datasets"] = []string{"geoip:lab 127.0.0.1/32", "geosite:lab old.test"}
	v["policy.routes"] = []string{"10 direct geoip:lab 443", "10 direct geosite:lab 443"}
	if err := config.SaveTOML(path, v); err != nil {
		t.Fatal(err)
	}
	importText := func(label, body string, wrongDigest, want bool) {
		t.Helper()
		if err := os.WriteFile(src, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if wrongDigest {
			body += "x"
		}
		args := []string{"import", "--config", path, "--dataset", label, "--source", src, "--sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(body)))}
		if _, err := dnsCommand(t.Context(), args); (err == nil) != want {
			t.Fatalf("import %s err=%v", label, err)
		}
	}
	check := func(target string, allowed bool) {
		t.Helper()
		if _, err := dnsCommand(t.Context(), []string{"decide", "--config", path, "--target", target + ":443"}); (err == nil) != allowed {
			t.Fatalf("%s: %v", target, err)
		}
	}
	importText("geoip:lab", "# synthetic example\nIP-CIDR,127.0.0.2/32,no-resolve\nIP-CIDR6,::1/128", false, true)
	check("127.0.0.1", false)
	check("127.0.0.2", true)
	check("[::1]", true)
	check("old.test", true)
	importText("geosite:lab", "domain:example.test\nfull:only.test\nDOMAIN-SUFFIX,alpha.test\nDOMAIN,beta.test # exact", false, true)
	check("foo.example.test", true)
	check("only.test", true)
	check("foo.only.test", false)
	check("foo.alpha.test", true)
	check("beta.test", true)
	check("foo.beta.test", false)
	check("old.test", false)
	check("127.0.0.2", true)
	importText("geosite:lab", "include:abc", false, false)
	importText("geosite:lab", "full:other.test", true, false)
	importText("geoip:lab", "IP-CIDR,127.0.0.1/32\nIP-CIDR6,127.0.0.2/32", false, false)
	check("foo.alpha.test", true)
	check("127.0.0.1", false)
	run(t, "C1", 0, "dns", "rollback", "--config", path)
	check("foo.alpha.test", false)
	check("old.test", true)
	check("127.0.0.2", true)
	run(t, "C1", 0, "dns", "decide", "--config", path, "--target", "old.test:443")
}
func TestDNSLookupCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.toml")
	v := config.Defaults()
	d := newRouteDNS(t, false)
	v["policy.dns"] = []string{"test udp://" + d.address}
	if err := config.SaveTOML(path, v); err != nil {
		t.Fatal(err)
	}
	run(t, "C1", 0, "dns", "lookup", "--config", path, "--name", "client-route.test", "--network", "ip4")
	if d.queries.Load() != 1 {
		t.Fatal("expected one A query")
	}
	for _, args := range [][]string{
		{"lookup", "--config", path, "--name", "blocked.invalid"},
		{"lookup", "--config", path, "--name", "client-route.test", "--network", "invalid"},
		{"lookup", "--config", path, "--name", "client-route.test", "--name", "client-route.test"},
		{"lookup", "--config", path, "--name", "client-route.test", "--unknown", "yes"},
	} {
		if _, err := dnsCommand(t.Context(), args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	if d.queries.Load() != 1 {
		t.Fatal("unmatched query escaped")
	}
}
