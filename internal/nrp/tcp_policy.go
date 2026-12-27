package nrp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"norain.local/norain/internal/dnsroute"
	"norain.local/norain/internal/routing"
)

// TCPPolicy is an opt-in, per-device exact allow list or public Internet scope. A domain requires
// both its own entry and explicit numeric entries for all returned addresses.
type TCPPolicy struct {
	DNS, Datasets []string
	Application   string
	Allow         map[string][]string
	Routes        []string
	// Lookup optionally supplies the exit's resolver. Nil uses the default resolver.
	Lookup      routing.Lookup
	MaxSessions int
	IdleTimeout time.Duration
}

// LoadTCPPolicy validates an explicit startup file before opening a listener.
func LoadTCPPolicy(path string) (TCPPolicy, error) {
	invalid := errors.New("INVALID_SETTINGS")
	info, err := os.Stat(path)
	if err != nil {
		return TCPPolicy{}, err
	}
	const maxSize = 64 << 10
	if !info.Mode().IsRegular() || info.Size() > maxSize {
		return TCPPolicy{}, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return TCPPolicy{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return TCPPolicy{}, err
	}
	if len(data) > maxSize || !utf8.Valid(data) || checkValue(json.NewDecoder(bytes.NewReader(data)), 0) != nil {
		return TCPPolicy{}, invalid
	}
	// Struct decoding accepts case aliases that could otherwise merge two allow lists.
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return TCPPolicy{}, invalid
	}
	var p TCPPolicy
	for key, v := range fields {
		if string(v) == "null" {
			return TCPPolicy{}, invalid
		}
		switch key {
		case "allow":
			err = json.Unmarshal(v, &p.Allow)
		case "dns":
			err = json.Unmarshal(v, &p.DNS)
		case "datasets":
			err = json.Unmarshal(v, &p.Datasets)
		case "application":
			err = json.Unmarshal(v, &p.Application)
		case "routes":
			err = json.Unmarshal(v, &p.Routes)
		case "max_sessions":
			err = json.Unmarshal(v, &p.MaxSessions)
			if p.MaxSessions < 1 {
				return TCPPolicy{}, invalid
			}
		case "idle_seconds":
			var seconds int
			err = json.Unmarshal(v, &seconds)
			if seconds < 1 || seconds > 3600 {
				return TCPPolicy{}, invalid
			}
			p.IdleTimeout = time.Duration(seconds) * time.Second
		default:
			return TCPPolicy{}, invalid
		}
		if err != nil {
			return TCPPolicy{}, invalid
		}
	}
	if len(p.Allow) == 0 {
		return TCPPolicy{}, invalid
	}
	if _, err := p.compile(); err != nil {
		return TCPPolicy{}, err
	}
	return p, nil
}

type tcpExit struct {
	quicEnabled bool
	tcp, quic   exitCounters
	clients     map[string]*tcpClientPolicy
	routes      *routing.Policy
	lookup      routing.Lookup
	slots       chan struct{}
	idle        time.Duration
}

func (c *tcpClientPolicy) permits(target string) bool {
	return c != nil && (c.public && routing.PublicTarget(target) || c.allow[target])
}

type tcpClientPolicy struct {
	public bool
	allow  map[string]bool
	exitCounters
}

type exitCounters struct {
	active            atomic.Int32
	bytesIn, bytesOut atomic.Uint64
}

func (s *Service) tcpExitStatus() Object {
	return s.exitStatus(s.tcpExit, "tcp_connect")
}
func (s *Service) exitStatus(e *tcpExit, action string) Object {
	if e == nil {
		return Object{"enabled": false, "quic_enabled": false, "active": 0, "max_sessions": 0, "bytes_in": 0, "bytes_out": 0, "clients": []Object{}, "transports": []Object{}}
	}
	approved := map[string]bool{}
	if !s.isolated.Load() {
		for _, g := range s.store.ListGrants(s.node.Device) {
			if g.Network == s.node.Network && g.Target == s.node.Device && g.Action == action && g.Status == "approved" && !slices.Contains(s.settings.Blocked, g.Actor) {
				approved[g.Actor] = true
			}
		}
	}
	var active int32
	var in, out uint64
	var clients []Object
	for _, device := range slices.Sorted(maps.Keys(e.clients)) {
		c := e.clients[device]
		a, b, n := c.bytesIn.Load(), c.bytesOut.Load(), c.active.Load()
		in += a
		out += b
		active += n
		clients = append(clients, Object{"device": device, "active": n, "bytes_in": a, "bytes_out": b, "authorized": approved[device], "path": "direct"})
	}
	var transports []Object
	if action == "tcp_connect" {
		transports = []Object{e.tcp.snapshot("tcp")}
	}
	if e.quicEnabled {
		transports = append(transports, e.quic.snapshot("quic"))
	}
	return Object{"enabled": true, "quic_enabled": e.quicEnabled, "active": active, "max_sessions": cap(e.slots), "bytes_in": in, "bytes_out": out, "clients": clients, "transports": transports}
}

func (c *exitCounters) snapshot(name string) Object {
	return Object{"transport": name, "active": c.active.Load(), "bytes_in": c.bytesIn.Load(), "bytes_out": c.bytesOut.Load()}
}

func (p TCPPolicy) compile() (*tcpExit, error) {
	invalid := errors.New("INVALID_SETTINGS")
	if p.Allow == nil && p.MaxSessions == 0 && p.IdleTimeout == 0 && p.Routes == nil && p.Lookup == nil && p.DNS == nil && p.Datasets == nil && p.Application == "" {
		return nil, nil
	}
	if p.MaxSessions == 0 {
		p.MaxSessions = 8
	}
	if p.IdleTimeout == 0 {
		p.IdleTimeout = time.Minute
	}
	// ServeHost admits 32 total connections. Reserve room for control RPCs.
	// Keep the local status response within MaxControl even for full-length device IDs.
	if len(p.Allow) == 0 || len(p.Allow) > 64 || p.MaxSessions < 1 || p.MaxSessions > 24 || p.IdleTimeout < time.Second || p.IdleTimeout > time.Hour {
		return nil, invalid
	}
	e := &tcpExit{clients: make(map[string]*tcpClientPolicy), slots: make(chan struct{}, p.MaxSessions), idle: p.IdleTimeout}
	e.lookup = p.Lookup
	if len(p.DNS) > 0 {
		if e.lookup != nil || len(p.Routes) == 0 {
			return nil, invalid
		}
		r, err := dnsroute.Parse(p.DNS)
		if err != nil {
			return nil, invalid
		}
		e.lookup = r.LookupNetIP
	}
	if len(p.Routes) == 0 && (len(p.Datasets) > 0 || p.Application != "") {
		return nil, invalid
	}
	if e.lookup == nil {
		e.lookup = net.DefaultResolver.LookupNetIP
	}
	if len(p.Routes) > 0 {
		routes, err := routing.Compile(p.Routes, p.Datasets, p.Application)
		if err != nil {
			return nil, invalid
		}
		e.routes = &routes
	}
	for device, targets := range p.Allow {
		if !ValidDeviceID(device) || len(targets) == 0 {
			return nil, invalid
		}
		if len(targets) == 1 && targets[0] == routing.Public {
			e.clients[device] = &tcpClientPolicy{public: true}
			continue
		}
		entries := make(map[string]bool, len(targets))
		for _, target := range targets {
			name, err := routing.Normalize(target)
			if err != nil || entries[name] {
				return nil, invalid
			}
			if _, err := netip.ParseAddrPort(name); err != nil && e.routes == nil {
				return nil, invalid
			}
			entries[name] = true
		}
		e.clients[device] = &tcpClientPolicy{allow: entries}
	}
	return e, nil
}

func (e *tcpExit) resolve(ctx context.Context, peer, target, exit string, lookup routing.Lookup) (netip.AddrPort, error) {
	denied := errors.New("POLICY_DENIED")
	client := e.clients[peer]
	if !client.permits(target) {
		return netip.AddrPort{}, denied
	}
	if e.routes == nil && !client.public {
		v, err := netip.ParseAddrPort(target)
		if err != nil {
			return netip.AddrPort{}, denied
		}
		return v, nil
	}
	var addrs []netip.AddrPort
	var err error
	if client.public {
		addrs, err = routing.ResolvePublic(ctx, target, exit, e.routes, lookup)
	} else {
		addrs, err = e.routes.Resolve(ctx, target, exit, lookup)
	}
	if errors.Is(err, routing.ErrDNS) {
		return netip.AddrPort{}, errors.New("TARGET_UNAVAILABLE")
	}
	if err != nil || len(addrs) == 0 {
		return netip.AddrPort{}, denied
	}
	for _, addr := range addrs {
		if !client.permits(addr.String()) {
			return netip.AddrPort{}, denied
		}
	}
	return addrs[0], nil
}
