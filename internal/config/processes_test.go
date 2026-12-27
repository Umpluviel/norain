package config

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestProcessRoutingConfiguration(t *testing.T) {
	v := Defaults()
	v["policy.processes"] = []string{"browser 12345 browser.exe", "download 12346 download.exe"}
	v["policy.routes"] = []string{"10 proxy:S1 sample.test 443 app:browser", "10 direct sample.test 443 app:download"}
	path := filepath.Join(t.TempDir(), "apps.toml")
	if err := SaveTOML(path, v); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil || !reflect.DeepEqual(loaded, v) {
		t.Fatalf("roundtrip: %v %v", loaded, err)
	}
	if loaded.Public()["policy.processes"] != "[redacted]" {
		t.Fatal("process metadata exposed")
	}
	for app, action := range map[string]string{"browser": "proxy", "download": "direct"} {
		p, err := loaded.RoutePolicy(app)
		if err != nil {
			t.Fatal(err)
		}
		d, err := p.Decide("sample.test:443")
		if err != nil || d.Action != action {
			t.Fatalf("%s: %+v %v", app, d, err)
		}
	}
	for name, change := range map[string]func(Values){
		"single-label": func(v Values) { v["policy.application"] = "browser" },
		"single-pid":   func(v Values) { v["policy.application_pid"] = int64(12345) },
		"duplicate-pid": func(v Values) {
			v["policy.processes"] = []string{"browser 12345 browser.exe", "download 12345 download.exe"}
		},
		"duplicate-label": func(v Values) {
			v["policy.processes"] = []string{"browser 12345 browser.exe", "browser 12346 other.exe"}
		},
		"unknown-label": func(v Values) { v["policy.routes"] = []string{"1 direct sample.test 443 app:unknown"} },
		"path":          func(v Values) { v["policy.processes"] = []string{"browser 12345 C:/browser.exe"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := Defaults()
			for k, x := range v {
				c[k] = x
			}
			change(c)
			b, _ := MarshalTOML(c)
			if _, err := Parse(b); err == nil {
				t.Fatal("invalid process mapping accepted")
			}
		})
	}
}

func TestRoutingPresetConfiguration(t *testing.T) {
	for _, mode := range []string{"auto", "split", "global", "direct"} {
		t.Run(mode, func(t *testing.T) {
			v, err := Parse([]byte("[policy]\npreset='" + mode + "'\nexit='S1'\n"))
			if err != nil {
				t.Fatal(err)
			}
			p, err := v.RoutePolicy("")
			if err != nil {
				t.Fatal(err)
			}
			d, m, err := p.Explain("example.test:443")
			want := "proxy"
			if mode == "direct" {
				want = "direct"
			}
			if err != nil || d.Action != want || m.Source != mode {
				t.Fatalf("%+v %+v %v", d, m, err)
			}
		})
	}
	for _, raw := range []string{"preset='unknown'\nexit='S1'", "preset='global'", "exit='S1'", "preset='auto'\nexit='S1,S2'"} {
		if _, err := Parse([]byte("[policy]\n" + raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}
