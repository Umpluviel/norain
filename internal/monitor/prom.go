package monitor

import (
	"fmt"
	"slices"
	"strings"
)

// PrometheusMetrics renders the Analyzer state in standard Prometheus text exposition format.
func (a *Analyzer) PrometheusMetrics() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var windowTX, windowRX uint64
	for _, f := range a.flows {
		windowTX += f.BytesTX
		windowRX += f.BytesRX
	}
	var b strings.Builder
	b.WriteString("# HELP norain_flows_total Total recorded flows since analyzer start.\n")
	b.WriteString("# TYPE norain_flows_total counter\n")
	fmt.Fprintf(&b, "norain_flows_total %d\n", a.totalFlows)
	b.WriteString("# HELP norain_bytes_tx_total Total transmitted bytes across analyzed flows.\n")
	b.WriteString("# TYPE norain_bytes_tx_total counter\n")
	fmt.Fprintf(&b, "norain_bytes_tx_total %d\n", a.totalTX)
	b.WriteString("# HELP norain_bytes_rx_total Total received bytes across analyzed flows.\n")
	b.WriteString("# TYPE norain_bytes_rx_total counter\n")
	fmt.Fprintf(&b, "norain_bytes_rx_total %d\n", a.totalRX)
	b.WriteString("# HELP norain_flows_windowed Current number of flows in analyzer ring buffer.\n")
	b.WriteString("# TYPE norain_flows_windowed gauge\n")
	fmt.Fprintf(&b, "norain_flows_windowed %d\n", len(a.flows))
	b.WriteString("# HELP norain_bytes_tx_windowed Transmitted bytes currently in analyzer ring buffer.\n")
	b.WriteString("# TYPE norain_bytes_tx_windowed gauge\n")
	fmt.Fprintf(&b, "norain_bytes_tx_windowed %d\n", windowTX)
	b.WriteString("# HELP norain_bytes_rx_windowed Received bytes currently in analyzer ring buffer.\n")
	b.WriteString("# TYPE norain_bytes_rx_windowed gauge\n")
	fmt.Fprintf(&b, "norain_bytes_rx_windowed %d\n", windowRX)
	if len(a.totalByProto) > 0 {
		b.WriteString("# HELP norain_flows_by_protocol Total recorded flows by protocol.\n")
		b.WriteString("# TYPE norain_flows_by_protocol counter\n")
		keys := make([]string, 0, len(a.totalByProto))
		for k := range a.totalByProto {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "norain_flows_by_protocol{protocol=%q} %d\n", k, a.totalByProto[k])
		}
	}
	return b.String()
}
