package proxy

import (
	"context"
	"testing"
)

func TestTLSIssueRequiresConsent(t *testing.T) {
	p := &Provider{ctx: t.Context()}
	if err := p.IssueTLS(context.Background(), TLSOptions{Bind: "192.0.2.12", Host: "proxy.example.org"}); err == nil {
		t.Fatal("issued without agreeing to the CA terms")
	}
	if p.TLSStatus().Renewing {
		t.Fatal("unexpected order")
	}
}
