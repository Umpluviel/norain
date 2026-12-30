package proxy

import "testing"

func TestAutomaticTLSOptions(t *testing.T) {
	opt := TLSOptions{Bind: "192.168.10.5", PublicIP: "203.0.113.16", AgreeTOS: true}
	cfg, err := normalizeTLSOptions(opt)
	if err != nil || cfg.Host != "203-0-113-16.sslip.io" || cfg.Port != 1443 || cfg.HTTPS != 8443 {
		t.Fatalf("unexpected options: %+v %v", cfg, err)
	}
	opt.Host = "Example.NET"
	cfg, err = normalizeTLSOptions(opt)
	if err != nil || cfg.Host != "example.net" {
		t.Fatal("explicit domain did not take precedence", cfg, err)
	}
	opt.Host = "203.0.113.16"
	cfg, err = normalizeTLSOptions(opt)
	if err != nil || cfg.Host != opt.Host {
		t.Fatal("IP SAN not requested", cfg, err)
	}
	opt.Challenge = "dns-01"
	if _, err = normalizeTLSOptions(opt); err == nil {
		t.Error("DNS proof for IP")
	}
	opt.Challenge = "http-01"
	opt.Port = 80
	if _, err = normalizeTLSOptions(opt); err == nil {
		t.Error("conflicting challenge port")
	}
	opt.Port = 0
	opt.Host = "user:secret@site.example.com"
	if _, err = normalizeTLSOptions(opt); err == nil {
		t.Error("accepted malformed host")
	}
	opt.Host = ""
	opt.PublicIP = ""
	if _, err = normalizeTLSOptions(opt); err == nil {
		t.Error("automatic DNS must require a public IP")
	}
}
