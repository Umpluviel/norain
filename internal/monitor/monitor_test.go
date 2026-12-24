package monitor

import (
	"strings"
	"testing"
)

func TestS10PrometheusMonotonicCounters(t *testing.T) {
	a := NewAnalyzer(true, 1)

	a.Record(FlowRecord{
		ID:       "f1",
		Protocol: "tcp",
		BytesTX:  120,
		BytesRX:  40,
	})
	m1 := a.PrometheusMetrics()
	if !strings.Contains(m1, "norain_bytes_tx_total 120\n") {
		t.Fatalf("expected norain_bytes_tx_total 120, got:\n%s", m1)
	}
	if !strings.Contains(m1, "norain_bytes_rx_total 40\n") {
		t.Fatalf("expected norain_bytes_rx_total 40, got:\n%s", m1)
	}
	if !strings.Contains(m1, "norain_flows_total 1\n") {
		t.Fatalf("expected norain_flows_total 1, got:\n%s", m1)
	}

	// Evict flow 1 from capacity-1 ring buffer by recording flow 2 with 5 TX bytes.
	a.Record(FlowRecord{
		ID:       "f2",
		Protocol: "tcp",
		BytesTX:  5,
		BytesRX:  7,
	})
	if len(a.List()) != 1 {
		t.Fatalf("expected ring buffer capacity 1, got %d", len(a.List()))
	}

	m2 := a.PrometheusMetrics()
	if !strings.Contains(m2, "norain_bytes_tx_total 125\n") {
		t.Fatalf("expected monotonic norain_bytes_tx_total 125 (never dropping to 5), got:\n%s", m2)
	}
	if !strings.Contains(m2, "norain_bytes_rx_total 47\n") {
		t.Fatalf("expected monotonic norain_bytes_rx_total 47, got:\n%s", m2)
	}
	if !strings.Contains(m2, "norain_flows_total 2\n") {
		t.Fatalf("expected monotonic norain_flows_total 2, got:\n%s", m2)
	}
	if !strings.Contains(m2, `norain_flows_by_protocol{protocol="tcp"} 2`+"\n") {
		t.Fatalf("expected monotonic norain_flows_by_protocol=2, got:\n%s", m2)
	}
	if !strings.Contains(m2, "norain_bytes_tx_windowed 5\n") {
		t.Fatalf("expected windowed gauge norain_bytes_tx_windowed 5, got:\n%s", m2)
	}
}
