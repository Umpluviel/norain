package nrp

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestCertificateRefreshQUICNegotiation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, e := Init(root); e != nil {
		t.Fatal(e)
	}
	authority := filepath.Join(t.TempDir(), "authority")
	nodes := map[string]*Node{}
	addrs := map[string]Address{}
	for _, id := range []string{"S1", "C1"} {
		home := filepath.Join(root, id)
		csr, info, e := CertificateRequest(home)
		if e != nil {
			t.Fatal(e)
		}
		leaf, ca, e := SignRefreshRequest(authority, info["network"].(string), id, info["role"].(string), info["key_sha256"].(string), csr, false)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = InstallRefreshedCertificate(home, leaf, ca, true); e != nil {
			t.Fatal(e)
		}
		n, e := Load(home)
		if e != nil {
			t.Fatal(e)
		}
		nodes[id] = n
		options := ServiceOptions{}
		if id == "S1" {
			options.EnableQUIC = true
			options.IPHandler = func(ctx context.Context, _ string, _ net.Conn) { <-ctx.Done() }
		}
		ctx, cancel := context.WithCancel(t.Context())
		ready := make(chan Address, 1)
		done := make(chan error, 1)
		go func() { done <- ServeHostWithOptions(ctx, n, Host, 0, func(a Address) { ready <- a }, options) }()
		select {
		case a := <-ready:
			addrs[id] = a
		case e := <-done:
			cancel()
			t.Fatal(e)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("startup timeout")
		}
		t.Cleanup(func() {
			cancel()
			select {
			case e := <-done:
				if e != nil {
					t.Error(e)
				}
			case <-time.After(5 * time.Second):
				t.Error("shutdown timeout")
			}
		})
	}
	if _, e := nodes["C1"].AddStaticPeer(fmt.Sprintf("S1@127.0.0.1:%d", addrs["S1"].Port)); e != nil {
		t.Fatal(e)
	}
	grantAction(t, nodes, addrs, "C1", "S1", "ip_tunnel")
	x, e := NewIPExitClient(nodes["C1"], "S1", "")
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	c, e := x.DialIP(t.Context())
	if e != nil {
		t.Fatal("refreshed certificate lost QUIC negotiation:", e)
	}
	c.Close()
}
