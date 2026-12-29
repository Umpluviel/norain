package app

import (
	"context"
	"testing"
	"time"
)

func TestStartupWithoutExitsCanStop(t *testing.T) {
	a, _ := preferenceFixture(t, "")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.ctx = ctx
	if err := a.savePreference(Request{Mode: "global", Interface: "fixture", Peer: "auto"}); err != nil {
		t.Fatal(err)
	}
	if p, fields, err := readPreference(a.dir); err != nil || p.Enabled || string(fields["OnAvailable"]) != "false" {
		t.Fatal("manual use opted in without consent", err)
	}
	if _, err := a.Do(ctx, Request{Action: "startup-proxy", Name: "on"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { a.restorePreference(); close(done) }()
	until := time.Now().Add(time.Second)
	for {
		a.change.Lock()
		pending := a.proxyPending
		active := a.engine != nil || a.routes != nil || a.dnsRestore != nil
		a.change.Unlock()
		if active {
			t.Fatal("unexpected capture")
		}
		if pending {
			break
		}
		if time.Now().After(until) {
			t.Fatal("no visible waiting state")
		}
		time.Sleep(time.Millisecond * 10)
	}
	if _, err := a.Do(ctx, Request{Action: "stop"}); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	p, _, err := readPreference(a.dir)
	if err != nil || p.Enabled || a.proxyPending || a.requestTunnel {
		t.Fatal("manual stop lost", err)
	}
}
