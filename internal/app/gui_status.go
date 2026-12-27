package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/statefile"
)

// Only public counters cross the overview boundary. In particular, endpoint
// addresses, targets, runtime paths and error messages are never forwarded.
type overviewUDP struct {
	Enabled         bool    `json:"enabled"`
	Active          *uint64 `json:"active"`
	Associations    *uint64 `json:"associations"`
	Sent            *uint64 `json:"bytes_sent"`
	Received        *uint64 `json:"bytes_received"`
	PacketsSent     *uint64 `json:"packets_sent"`
	PacketsReceived *uint64 `json:"packets_received"`
	Dropped         *uint64 `json:"dropped"`
}

type overviewChannel struct {
	multipleExits bool
	UDP           *overviewUDP        `json:"udp,omitempty"`
	State         string              `json:"state"`
	Active        *uint64             `json:"active"`
	Sent          *uint64             `json:"bytes_sent"`
	Received      *uint64             `json:"bytes_received"`
	Denied        *uint64             `json:"denied,omitempty"`
	Failures      *uint64             `json:"errors,omitempty"`
	LastError     string              `json:"last_error,omitempty"`
	Paths         []overviewPath      `json:"paths,omitempty"`
	QUICEnabled   *bool               `json:"quic_enabled,omitempty"`
	Transports    []overviewTransport `json:"transports,omitempty"`
}

type overviewTransport struct {
	Transport string  `json:"transport"`
	Active    *uint64 `json:"active"`
	Sent      *uint64 `json:"bytes_sent"`
	Received  *uint64 `json:"bytes_received"`
}

type overviewPath struct {
	Path       string  `json:"path"`
	Connected  *uint64 `json:"connected,omitempty"`
	Transport  string  `json:"transport,omitempty"`
	Device     string  `json:"device_alias,omitempty"`
	Active     *uint64 `json:"active"`
	Sent       *uint64 `json:"bytes_sent"`
	Received   *uint64 `json:"bytes_received"`
	Authorized *bool   `json:"authorized,omitempty"`
}

func (p overviewPath) used() bool {
	for _, n := range []*uint64{p.Connected, p.Active, p.Sent, p.Received} {
		if n != nil && *n > 0 {
			return true
		}
	}
	return false
}

func overviewAlias(network, device string) string {
	if network == "" || !nrp.ValidDeviceID(device) {
		return ""
	}
	sum := sha256.Sum256([]byte(network + "\x00" + device))
	return hex.EncodeToString(sum[:6])
}

type proxySample struct {
	Exits       map[string]overviewPath `json:"exits"`
	UDP         *overviewUDP            `json:"udp"`
	Listen      string                  `json:"listen"`
	Instance    string                  `json:"instance"`
	Updated     time.Time               `json:"updated_at"`
	Connections *uint64                 `json:"active_connections"`
	TX          *uint64                 `json:"bytes_tx"`
	RX          *uint64                 `json:"bytes_rx"`
	Active      *uint64                 `json:"active"`
	Sent        *uint64                 `json:"bytes_sent"`
	Received    *uint64                 `json:"bytes_received"`
	Denied      *uint64                 `json:"denied"`
	Failures    *uint64                 `json:"errors"`
	LastError   string                  `json:"last_error"`
	Endpoint    string                  `json:"remote_endpoint"`
	Paths       map[string]overviewPath `json:"paths"`
}

func sampleChannel(home, name, network string) overviewChannel {
	unknown := overviewChannel{State: "unknown"}
	path := filepath.Join(home, name)
	b, current, err := statefile.ReadSnapshot(path, 64<<10)
	if os.IsNotExist(err) {
		return overviewChannel{State: "stopped"}
	}
	var sample proxySample
	if err != nil || json.Unmarshal(b, &sample) != nil || sample.Listen == "" {
		return unknown
	}
	now := time.Now()
	fresh := func(at time.Time) bool { return !at.After(now) && now.Sub(at) <= 3*time.Second }
	if !fresh(current.ModTime()) {
		return unknown
	}
	if name == "proxy-runtime.json" {
		return overviewChannel{State: "running", Active: sample.Connections, Sent: sample.TX, Received: sample.RX}
	}
	if sample.Instance == "" || !fresh(sample.Updated) {
		return unknown
	}
	result := overviewChannel{State: "running", Active: sample.Active, Sent: sample.Sent, Received: sample.Received, Denied: sample.Denied, Failures: sample.Failures}
	result.multipleExits = len(sample.Exits) > 1
	if sample.UDP != nil && sample.UDP.Enabled {
		result.UDP = sample.UDP
	}
	switch sample.LastError {
	case "TIMEOUT", "BUSY", "NOT_RUNNING", "IDENTITY_MISMATCH", "CHANNEL_FAILED", "LOCAL_CONFLICT", "BLOCKED", "TARGET_UNAVAILABLE", "POLICY_DENIED", "GRANT_REQUIRED":
		result.LastError = sample.LastError
	}
	for _, kind := range []string{"direct", "nrp", "upstream"} {
		if p, ok := sample.Paths[kind]; ok && p.used() {
			row := overviewPath{Path: kind, Connected: p.Connected, Active: p.Active, Sent: p.Sent, Received: p.Received}
			if kind == "nrp" {
				if !result.multipleExits {
					row.Device = overviewAlias(network, sample.Endpoint)
				}
				row.Transport = "unknown"
				if p.Transport == "tcp" || p.Transport == "quic" {
					row.Transport = p.Transport
				}
			}
			result.Paths = append(result.Paths, row)
		}
	}
	return result
}

func exitChannel(raw any, network string) overviewChannel {
	var stats struct {
		Enabled     *bool   `json:"enabled"`
		Active      *uint64 `json:"active"`
		In          *uint64 `json:"bytes_in"`
		Out         *uint64 `json:"bytes_out"`
		QUICEnabled *bool   `json:"quic_enabled"`
		Transports  []struct {
			Transport string  `json:"transport"`
			Active    *uint64 `json:"active"`
			In        *uint64 `json:"bytes_in"`
			Out       *uint64 `json:"bytes_out"`
		} `json:"transports"`
		Clients []struct {
			Device     string  `json:"device"`
			Path       string  `json:"path"`
			Authorized *bool   `json:"authorized"`
			Active     *uint64 `json:"active"`
			In         *uint64 `json:"bytes_in"`
			Out        *uint64 `json:"bytes_out"`
		} `json:"clients"`
	}
	b, err := json.Marshal(raw)
	if err != nil || json.Unmarshal(b, &stats) != nil || stats.Enabled == nil {
		return overviewChannel{State: "unknown"}
	}
	if !*stats.Enabled {
		return overviewChannel{State: "disabled"}
	}
	result := overviewChannel{State: "running", Active: stats.Active, Sent: stats.Out, Received: stats.In}
	result.QUICEnabled = stats.QUICEnabled
	for _, t := range stats.Transports {
		if t.Transport == "tcp" || t.Transport == "quic" {
			result.Transports = append(result.Transports, overviewTransport{Transport: t.Transport, Active: t.Active, Sent: t.Out, Received: t.In})
		}
	}
	for _, c := range stats.Clients {
		row := overviewPath{Path: "unknown", Device: overviewAlias(network, c.Device), Active: c.Active, Sent: c.Out, Received: c.In, Authorized: c.Authorized}
		if row.used() && (c.Path == "direct" || c.Path == "relay") {
			row.Path = c.Path
		}
		result.Paths = append(result.Paths, row)
	}
	return result
}

func monitorOverview(role, home string, dry bool) Result {
	return monitorAccountingOverview(role, home, dry, "both")
}

func monitorAccountingOverview(role, home string, dry bool, mode string) Result {
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	node := Result{"state": "unknown"}
	out := Result{"network_io": false, "nrp": node, "tcp_exit": overviewChannel{State: "unknown"}, "udp_exit": overviewChannel{State: "unknown"}}
	defer func() {
		out["accounting"] = accountingView(mode, out["forward"].(overviewChannel), out["tcp_exit"].(overviewChannel), out["udp_exit"].(overviewChannel))
	}()
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		out["proxy"], out["forward"] = overviewChannel{State: "unknown"}, overviewChannel{State: "unknown"}
		return out
	}
	// Sample the two heartbeat files after the local query, which may time out.
	var network string
	if !dry {
		if _, err := os.Lstat(filepath.Join(home, "runtime.json")); os.IsNotExist(err) {
			node["state"] = "stopped"
		} else if err == nil {
			network = readOverviewNode(role, home, out, node)
		}
	}
	out["proxy"] = sampleChannel(home, "proxy-runtime.json", network)
	out["forward"] = sampleChannel(home, "forward-runtime.json", network)
	return out
}

func readOverviewNode(role, home string, out, node Result) string {
	n, addr, err := loopbackStatusNode(role, home)
	if err != nil {
		return ""
	}
	out["network_io"] = true
	status, err := nrp.Call(n, addr, nrp.Object{"action": "status"})
	if err != nil || status["state"] != "running" {
		return ""
	}
	node["state"] = "running"
	if isolated, ok := status["isolated"].(bool); ok {
		node["isolated"] = isolated
	}
	if total, ok := status["relay_bytes"].(float64); ok && total >= 0 {
		node["relay_bytes"] = total
	}
	node["device_alias"] = overviewAlias(n.Network, n.Device)
	out["tcp_exit"] = exitChannel(status["tcp_exit"], n.Network)
	out["udp_exit"] = exitChannel(status["udp_exit"], n.Network)
	return n.Network
}
