package scan

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"time"
)

const DiscoverGroup = "239.255.77.77:39199"

type DiscoveredNode struct {
	Device string `json:"device"`
	Addr   string `json:"addr"`
	Port   int    `json:"port,omitempty"`
}

// DiscoverLAN sends a single gentle UDP multicast query to find consenting Norain nodes
// on the local LAN without performing noisy TCP port sweeps.
func DiscoverLAN(ctx context.Context, wait time.Duration) ([]DiscoveredNode, error) {
	if wait <= 0 {
		wait = 1500 * time.Millisecond
	}
	raddr, err := net.ResolveUDPAddr("udp4", DiscoverGroup)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_, _ = conn.WriteToUDP([]byte("NORAIN_DISCOVER_V1"), raddr)
	_ = conn.SetReadDeadline(time.Now().Add(wait))

	seen := map[string]bool{}
	var out []DiscoveredNode
	buf := make([]byte, 1024)
	for {
		if ctx.Err() != nil {
			break
		}
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		var node DiscoveredNode
		if json.Unmarshal(buf[:n], &node) == nil && strings.TrimSpace(node.Device) != "" {
			if node.Addr == "" {
				node.Addr = src.IP.String()
			}
			key := node.Device + "@" + node.Addr
			if !seen[key] {
				seen[key] = true
				out = append(out, node)
			}
		}
	}
	return out, nil
}
