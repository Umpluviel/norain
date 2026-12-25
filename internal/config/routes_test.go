package config

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"norain.local/norain/internal/routing"
)

func TestRoutingSampleAndRedaction(t *testing.T) {
	v, err := Load("../../configs/routing.toml")
	if os.IsNotExist(err) && os.Getenv("NORAIN_DISPOSABLE") == "1" {
		t.Skip("the diskless guest does not include source configuration examples")
	}
	if err != nil {
		t.Fatal(err)
	}
	if v["features.proxy"] != true || v["policy.default"] != "deny" {
		t.Fatal("routing example must enable the proxy and default to deny")
	}
	p, err := routing.Parse(v["policy.routes"].([]string))
	if err != nil {
		t.Fatal(err)
	}
	for target, action := range map[string]string{"service.test:8443": "proxy", "127.0.0.1:8080": "direct", "127.0.0.2:8443": "block", "service.test:443": "block"} {
		d, err := p.Decide(target)
		if d.Action != action || (err != nil) != (action == "block") {
			t.Errorf("%s: %+v %v", target, d, err)
		}
	}
	if v.Public()["policy.routes"] != "[redacted]" {
		t.Fatal("public output contains routes")
	}
	if _, got, err := Get(v, "policy.routes"); err != nil || got != "[redacted]" {
		t.Fatalf("get: %v %v", got, err)
	}
	reset, changed, err := Unset(v, "policy.routes")
	if err != nil || !slices.Equal(changed, []string{"policy.routes"}) || len(reset["policy.routes"].([]string)) != 0 {
		t.Fatalf("unset %v %v", changed, err)
	}
}

func TestRouteValidation(t *testing.T) {
	for _, raw := range []string{"true", "[1]", "['10 proxy: service.test 8443']", "['10 direct 127.0.0.1 8443', 'bad']", "[" + strings.Repeat("'10 direct 127.0.0.1 8443',", 257) + "]"} {
		if _, err := Parse([]byte("[policy]\nroutes=" + raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

func TestPublishedConfigSchema(t *testing.T) {
	data, err := os.ReadFile("../../docs/config-schema.json")
	if os.IsNotExist(err) && os.Getenv("NORAIN_DISPOSABLE") == "1" {
		t.Skip("the diskless guest does not include source documentation")
	}
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(map[string]any{"fields": Schema, "scope": "client+server", "reload": "next invocation"})
	if err != nil || !bytes.Equal(bytes.TrimSpace(data), want) {
		t.Fatalf("published CLI configuration schema differs: %v", err)
	}
}
