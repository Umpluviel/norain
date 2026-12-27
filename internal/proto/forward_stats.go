package proto

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"norain.local/norain/internal/routing"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ForwardStats tracks tunnel payload only, excluding local proxy handshakes.
// A reconnect means the first successful new tunnel after a dial failure.
// No request bytes are replayed.
type ForwardStats struct {
	route                      atomic.Pointer[ForwardRouteSnapshot]
	exits                      atomic.Pointer[map[string]*forwardPath]
	udp                        forwardUDPStats
	fallbacks                  atomic.Uint64
	accepted, denied, failures atomic.Uint64
	direct, nrp, upstream      forwardPath
	lastError                  atomic.Pointer[string]
}

// This is a last-observed connection outcome, not an aggregate or a promise
// about future connections. Destinations, PIDs and DNS addresses are omitted.
type ForwardRouteSnapshot struct {
	routing.Match
	Action        string `json:"action"`
	RequestedExit string `json:"requested_exit,omitempty"`
	ActualExit    string `json:"actual_exit,omitempty"`
	DNS           string `json:"dns_source"`
	State         string `json:"state"`
}

type forwardPath struct {
	transport             atomic.Pointer[string]
	connected, reconnects atomic.Uint64
	active                atomic.Int64
	tx, rx                atomic.Uint64
	disconnected          atomic.Bool
	lastError             atomic.Pointer[string]
}

type ForwardPathSnapshot struct {
	Transport     string `json:"transport,omitempty"`
	Connected     uint64 `json:"connected"`
	Active        int64  `json:"active"`
	BytesSent     uint64 `json:"bytes_sent"`
	BytesReceived uint64 `json:"bytes_received"`
	Reconnects    uint64 `json:"reconnects"`
	LastError     string `json:"last_error"`
}

type ForwardSnapshot struct {
	Routing   *ForwardRouteSnapshot          `json:"routing,omitempty"`
	Exits     map[string]ForwardPathSnapshot `json:"exits,omitempty"`
	UDP       UDPStats                       `json:"udp"`
	Fallbacks uint64                         `json:"fallbacks"`
	ForwardPathSnapshot
	Accepted uint64                         `json:"accepted"`
	Denied   uint64                         `json:"denied"`
	Errors   uint64                         `json:"errors"`
	Paths    map[string]ForwardPathSnapshot `json:"paths"`
}

func (p *forwardPath) snapshot() ForwardPathSnapshot {
	out := ForwardPathSnapshot{
		Connected: p.connected.Load(), Active: p.active.Load(),
		BytesSent: p.tx.Load(), BytesReceived: p.rx.Load(), Reconnects: p.reconnects.Load(),
	}
	if transport := p.transport.Load(); transport != nil {
		out.Transport = *transport
	}
	if msg := p.lastError.Load(); msg != nil {
		out.LastError = *msg
	}
	return out
}

func (s *ForwardStats) Snapshot() ForwardSnapshot {
	out := ForwardSnapshot{
		UDP: s.udp.snapshot(), Fallbacks: s.fallbacks.Load(),
		Accepted: s.accepted.Load(), Denied: s.denied.Load(), Errors: s.failures.Load(),
		Paths: map[string]ForwardPathSnapshot{"direct": s.direct.snapshot(), "nrp": s.nrp.snapshot(), "upstream": s.upstream.snapshot()},
	}
	if r := s.route.Load(); r != nil {
		copy := *r
		out.Routing = &copy
	}
	if exits := s.exits.Load(); exits != nil {
		out.Exits = map[string]ForwardPathSnapshot{}
		var total ForwardPathSnapshot
		for id, p := range *exits {
			path := p.snapshot()
			out.Exits[id] = path
			total.Connected += path.Connected
			total.Active += path.Active
			total.BytesSent += path.BytesSent
			total.BytesReceived += path.BytesReceived
			total.Reconnects += path.Reconnects
		}
		// Report the common transport only when it is unambiguous.
		for _, path := range out.Exits {
			if path.Connected == 0 {
				continue
			}
			if total.Transport != "" && total.Transport != path.Transport {
				total.Transport = ""
				break
			}
			total.Transport = path.Transport
		}
		out.Paths["nrp"] = total
	}
	for _, path := range out.Paths {
		out.Connected += path.Connected
		out.Active += path.Active
		out.BytesSent += path.BytesSent
		out.BytesReceived += path.BytesReceived
		out.Reconnects += path.Reconnects
	}
	if msg := s.lastError.Load(); msg != nil {
		out.LastError = *msg
	}
	return out
}

func (s *ForwardStats) fail(code string) {
	s.failures.Add(1)
	s.lastError.Store(&code)
}

type payloadWriter struct {
	dst        net.Conn
	count      *atomic.Uint64
	afterWrite func()
}

func (w payloadWriter) Write(p []byte) (int, error) {
	// Limit a blocked write even if the other direction is still active.
	_ = w.dst.SetWriteDeadline(time.Now().Add(time.Minute))
	n, err := w.dst.Write(p)
	_ = w.dst.SetWriteDeadline(time.Time{})
	w.count.Add(uint64(n))
	if n > 0 && w.afterWrite != nil {
		w.afterWrite()
	}
	return n, err
}

// ForwardListen resolves localhost without consulting the system resolver.
func ForwardListen(addr string) (string, error) {
	if addr == "" {
		addr = "127.0.0.1:1080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", errors.New("INVALID_ARGUMENT")
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() || ip.Zone() != "" || ip.Is4In6() {
		return "", errors.New("POLICY_DENIED")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || strconv.FormatUint(n, 10) != port {
		return "", errors.New("INVALID_ARGUMENT")
	}
	return net.JoinHostPort(ip.String(), port), nil
}

func forwardError(err error) string {
	switch err.Error() {
	case "POLICY_DENIED", "GRANT_REQUIRED", "ROUTE_BLOCKED", "ACCESS_DENIED", "PERMISSION_DENIED", "UNAUTHORIZED", "NOT_AUTHORIZED", "FORBIDDEN", "REVOKED":
		return "POLICY_DENIED"
	case "DATAGRAM_TOO_LARGE", "DATAGRAM_UNAVAILABLE", "UNSUPPORTED", "BUSY", "INCOMPATIBLE", "NOT_RUNNING", "IDENTITY_MISMATCH", "CHANNEL_FAILED", "LOCAL_CONFLICT", "BLOCKED", "TARGET_UNAVAILABLE":
		return err.Error()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "TIMEOUT"
	}
	return "TARGET_UNAVAILABLE"
}
