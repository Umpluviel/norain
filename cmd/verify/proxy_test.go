package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProxyDenialRequiresForbidden(t *testing.T) {
	origin := newProxyOrigin("C1", "S1", "tcp")
	defer origin.Close()
	for _, code := range []int{http.StatusForbidden, http.StatusBadGateway} {
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect || r.Host != origin.Listener.Addr().String() {
				t.Errorf("unexpected request %s %s", r.Method, r.Host)
			}
			w.WriteHeader(code)
		}))
		err := origin.post("http", proxy.Listener.Addr().String())
		proxy.Close()
		if err == nil || errors.Is(err, errProxyDenied) != (code == http.StatusForbidden) || origin.hits.Load() != 0 {
			t.Fatalf("status %d produced %v, target hits %d", code, err, origin.hits.Load())
		}
	}
}

func TestOverviewPathChecksIdentityAndCounters(t *testing.T) {
	row := map[string]any{"path": "direct", "device_alias": "peer", "active": float64(2),
		"bytes_sent": float64(5284), "bytes_received": float64(3646), "authorized": true}
	channel := map[string]any{"state": "running", "active": float64(2), "bytes_sent": float64(5284),
		"bytes_received": float64(3646), "paths": []any{row}}
	if !overviewPath(channel, "direct", "peer", true) {
		t.Fatal("valid sample rejected")
	}
	for key, bad := range map[string]any{"path": "relay", "device_alias": "other", "active": float64(1),
		"bytes_sent": float64(5285), "bytes_received": float64(3645), "authorized": false} {
		old := row[key]
		row[key] = bad
		if overviewPath(channel, "direct", "peer", true) {
			t.Errorf("accepted inconsistent %s", key)
		}
		row[key] = old
	}
}

func TestQUICVerificationRejectsFallback(t *testing.T) {
	tcp := map[string]any{"transport": "tcp", "active": float64(0), "bytes_in": float64(0), "bytes_out": float64(0)}
	quic := map[string]any{"transport": "quic", "active": float64(2), "bytes_in": float64(11), "bytes_out": float64(17)}
	stats := map[string]any{"enabled": true, "quic_enabled": true, "bytes_in": float64(11), "bytes_out": float64(17),
		"transports": []any{tcp, quic}}
	if err := verifyTransport(stats, "quic"); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]any{{quic}, {tcp}, {tcp, quic, quic}} {
		stats["transports"] = invalid
		if verifyTransport(stats, "quic") == nil {
			t.Fatalf("accepted missing or repeated counters: %v", invalid)
		}
	}
	stats["transports"] = []any{tcp, quic}
	tcp["bytes_in"] = float64(1)
	if verifyTransport(stats, "quic") == nil {
		t.Fatal("accepted a TCP fallback")
	}
}
