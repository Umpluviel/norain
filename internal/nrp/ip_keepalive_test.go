package nrp

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestDedicatedIPSurvivesQuietInterval(t *testing.T) {
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, IPHandler: func(ctx context.Context, _ string, _ net.Conn) { <-ctx.Done() }})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "ip_tunnel")
	x, err := NewIPExitClient(l.nodes["C1"], "S1", "")
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	config := x.muxConfig()
	config.MaxIdleTimeout = 400 * time.Millisecond
	if config.KeepAlivePeriod > 0 {
		config.KeepAlivePeriod = 100 * time.Millisecond
	}
	m, err := x.openMuxConfigured(t.Context(), l.addrs["S1"], config)
	if err != nil {
		t.Fatal(err)
	}
	x.addr, x.mux = l.addrs["S1"], m
	if c, err := x.DialTCP(t.Context(), l.target); c != nil || err == nil {
		t.Fatal("IP-only client permitted TCP")
	}
	c, err := x.DialIP(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-c.(*packetConn).ctx.Done():
		t.Fatal("quiet IP tunnel closed before its grant expired")
	case <-time.After(1100 * time.Millisecond):
	}
}
