package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProxyNativeCLI(t *testing.T) {
	t.Setenv("NORAIN_TEST_PASS", "fixture-secret")
	run := func(args string) (Result, error) {
		return Execute("C1", strings.Fields("proxy forward --dry-run "+args))
	}
	out, e := run("--protocol auto --endpoint localhost:4443 --fallback-endpoint localhost:443 --sni name.test --pass-env NORAIN_TEST_PASS --server-direct --steam-direct --system-proxy")
	if e != nil || out["network_io"] != false || out["system_proxy"] != true || out["server_direct"] != true || out["steam_direct"] != true {
		t.Fatal(e, out)
	}
	data, _ := json.Marshal(out)
	if strings.Contains(string(data), "fixture-secret") {
		t.Fatal("password disclosed")
	}
	if _, err := run("--protocol direct --listen 127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"--protocol direct --listen 0.0.0.0:2080",
		"--protocol direct --endpoint localhost:443",
		"--protocol auto --endpoint localhost:443 --pass-env NORAIN_TEST_PASS --fallback-endpoint unrelated.test:443",
		"--protocol auto --endpoint localhost:443 --pass-env NORAIN_TEST_PASS --pass other",
		"--protocol hy2 --endpoint localhost:443 --fallback-endpoint localhost:444",
		"--protocol nrp --endpoint S1 --allow a.test:443 --server-direct",
		"--protocol direct --system-proxy",
	} {
		if _, e := run(s); e == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if _, e := Execute("C1", strings.Fields("proxy forward --protocol auto --endpoint localhost:443 --pass-env NORAIN_TEST_PASS --system-proxy")); e == nil {
		t.Fatal("expected explicit opt-in")
	}
}
