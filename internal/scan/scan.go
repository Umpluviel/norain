package scan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxHostsPerScan = 256
	MaxPortsPerScan = 1024
	DefaultTimeout  = 350 * time.Millisecond
	LegalWarning    = "安全警告：目标包含公网 IP/网段。未经明确书面授权对公网主机或网段进行扫描可能触犯相关法律法规及服务商条款，请仅对您拥有或已获书面授权的资产执行探测！"
)

var DefaultProbePorts = []int{22, 80, 443, 3389, 8080, 8443, 39101}

func IsPrivateOrLoopback(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// ParsePorts parses comma-separated ports and ranges like "22,80,443,8000-8010".
func ParsePorts(spec string) ([]int, error) {
	if strings.TrimSpace(spec) == "" {
		return slices.Clone(DefaultProbePorts), nil
	}
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(a))
			end, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			for p := start; p <= end; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
					if len(out) > MaxPortsPerScan {
						return nil, errors.New("INVALID_ARGUMENT")
					}
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
			if len(out) > MaxPortsPerScan {
				return nil, errors.New("INVALID_ARGUMENT")
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	slices.Sort(out)
	return out, nil
}

// ExpandCIDR returns up to MaxHostsPerScan IPv4/IPv6 addresses from cidr and reports whether any is public.
func ExpandCIDR(cidr string) ([]netip.Addr, bool, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return nil, false, errors.New("INVALID_ARGUMENT")
	}
	pfx = pfx.Masked()
	var addrs []netip.Addr
	hasPublic := false
	for addr := pfx.Addr(); pfx.Contains(addr); addr = addr.Next() {
		if len(addrs) >= MaxHostsPerScan {
			return nil, false, errors.New("INVALID_ARGUMENT")
		}
		if !IsPrivateOrLoopback(addr) {
			hasPublic = true
		}
		addrs = append(addrs, addr)
		if !addr.Next().IsValid() {
			break
		}
	}
	return addrs, hasPublic, nil
}

type PortHit struct {
	Port      int     `json:"port"`
	Open      bool    `json:"open"`
	LatencyMS float64 `json:"latency_ms"`
}

type HostResult struct {
	Host      string    `json:"host"`
	OpenPorts []PortHit `json:"open_ports"`
}

// ScanPorts checks TCP reachability on the given host and port list with bounded concurrency.
func ScanPorts(ctx context.Context, host string, ports []int, timeout time.Duration) []PortHit {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	var mu sync.Mutex
	var open []PortHit
	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	for _, p := range ports {
		port := p
		select {
		case <-ctx.Done():
			break
		case sem <- struct{}{}:
		}
		wg.Go(func() {
			defer func() { <-sem }()
			t0 := time.Now()
			d := net.Dialer{Timeout: timeout}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err == nil {
				c.Close()
				ms := float64(time.Since(t0).Microseconds()) / 1000.0
				mu.Lock()
				open = append(open, PortHit{Port: port, Open: true, LatencyMS: ms})
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	slices.SortFunc(open, func(a, b PortHit) int { return a.Port - b.Port })
	return open
}

// ScanCIDR discovers reachable hosts in a subnet by probing the given TCP ports.
func ScanCIDR(ctx context.Context, addrs []netip.Addr, ports []int, timeout time.Duration) []HostResult {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	var mu sync.Mutex
	var found []HostResult
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, a := range addrs {
		ipStr := a.String()
		select {
		case <-ctx.Done():
			break
		case sem <- struct{}{}:
		}
		wg.Go(func() {
			defer func() { <-sem }()
			hits := ScanPorts(ctx, ipStr, ports, timeout)
			if len(hits) > 0 {
				mu.Lock()
				found = append(found, HostResult{Host: ipStr, OpenPorts: hits})
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	slices.SortFunc(found, func(a, b HostResult) int { return strings.Compare(a.Host, b.Host) })
	return found
}
