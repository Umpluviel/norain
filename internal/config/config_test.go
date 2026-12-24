package config

import (
	"strings"
	"testing"
)

func TestReject(t *testing.T) {
	for _, text := range []string{
		"unknown = true", "[access]\nsc_management='true'", "[features]\nmesh=true",
		"[network]\nlocators=['A','a']", "[network]\nlocators=['https://user:secret@host']",
		"[network]\nlocators=['999.1.1.1']", "[network]\nidentity_ref='secret'",
		"[network]\nrelay='always'", "[network]\nrelay='unknown'",
		"[features]\nproxy=true", "[policy]\ndefault='proxy'", "[access]\nrsc_management=true",
		"[network]\nlocators=[1]", "[network]\nlocators=['::','127.0.0.1']",
		"x=1\nx=2", strings.Repeat(" ", 65537),
	} {
		if _, err := Parse([]byte(text)); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("invalid input accepted or leaked")
		}
	}
}
func TestAddresses(t *testing.T) {
	if _, err := Parse([]byte("[network]\nlocators=['127.0.0.1','::1','s1.test']")); err != nil {
		t.Fatal(err)
	}
}
func FuzzConfig(f *testing.F) {
	f.Add([]byte("[network]\nrelay='auto'"))
	f.Add([]byte("[]"))
	f.Fuzz(func(t *testing.T, b []byte) { Parse(b) })
}

func TestStableDiagnostic(t *testing.T) {
	for i := 0; i < 100; i++ {
		_, err := Parse([]byte("[features]\nmesh=1\ntransfer=1\n[access]\nscreen_view=1"))
		if e, ok := err.(Invalid); !ok || e.Field != "access.screen_view" {
			t.Fatalf("unstable diagnostic: %#v", err)
		}
	}
}
