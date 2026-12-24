package monitor

import (
	"net"
	"slices"
	"sync"
	"time"
)

type FlowRecord struct {
	ID         string    `json:"flow_id"`
	Protocol   string    `json:"protocol"`
	Source     string    `json:"source"`
	Target     string    `json:"target"`
	TLS        string    `json:"tls"`
	Action     string    `json:"action"` // allowed, denied, error
	BytesTX    uint64    `json:"bytes_tx"`
	BytesRX    uint64    `json:"bytes_rx"`
	DurationMS int64     `json:"duration_ms"`
	StartedAt  time.Time `json:"started_at"`
	EndedAt    time.Time `json:"ended_at"`
}

// Analyzer records per-flow telemetry in a bounded ring buffer when enabled on the server,
// while also maintaining monotonic cumulative counters for Prometheus exposition.
type Analyzer struct {
	mu           sync.RWMutex
	enabled      bool
	maxLen       int
	flows        []FlowRecord
	totalFlows   uint64
	totalTX      uint64
	totalRX      uint64
	totalByProto map[string]uint64
}

func NewAnalyzer(enabled bool, maxLen int) *Analyzer {
	if maxLen <= 0 {
		maxLen = 512
	}
	return &Analyzer{
		enabled:      enabled,
		maxLen:       maxLen,
		totalByProto: map[string]uint64{},
	}
}

func (a *Analyzer) SetEnabled(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.enabled = on
}

func (a *Analyzer) Enabled() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.enabled
}

func (a *Analyzer) Record(rec FlowRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.enabled {
		return
	}
	a.totalFlows++
	a.totalTX += rec.BytesTX
	a.totalRX += rec.BytesRX
	if a.totalByProto == nil {
		a.totalByProto = map[string]uint64{}
	}
	a.totalByProto[rec.Protocol]++
	if len(a.flows) >= a.maxLen {
		a.flows = a.flows[1:]
	}
	a.flows = append(a.flows, rec)
}

func (a *Analyzer) List() []FlowRecord {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return slices.Clone(a.flows)
}

func (a *Analyzer) Summary() map[string]any {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var tx, rx uint64
	byProto := map[string]int{}
	for _, f := range a.flows {
		tx += f.BytesTX
		rx += f.BytesRX
		byProto[f.Protocol]++
	}
	return map[string]any{
		"enabled":     a.enabled,
		"flow_count":  len(a.flows),
		"total_tx":    tx,
		"total_rx":    rx,
		"by_protocol": byProto,
	}
}

type InterfaceSnapshot struct {
	Name  string   `json:"name"`
	Up    bool     `json:"up"`
	MTU   int      `json:"mtu"`
	Addrs []string `json:"addrs"`
}

// InspectLocalTraffic returns a read-only snapshot of all local host network interfaces
// and active addresses for arbitrary local traffic visibility.
func InspectLocalTraffic() ([]InterfaceSnapshot, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]InterfaceSnapshot, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		sAddrs := make([]string, 0, len(addrs))
		for _, a := range addrs {
			sAddrs = append(sAddrs, a.String())
		}
		out = append(out, InterfaceSnapshot{
			Name:  iface.Name,
			Up:    iface.Flags&net.FlagUp != 0,
			MTU:   iface.MTU,
			Addrs: sAddrs,
		})
	}
	return out, nil
}
