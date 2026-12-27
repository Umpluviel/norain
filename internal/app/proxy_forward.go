package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"

	"norain.local/norain/internal/config"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/routing"
)

type forwardPlan struct {
	outboundInterface                     string
	pair                                  *exitPair
	primaryFingerprint, backupFingerprint string
	options                               proto.ForwardOptions
	home                                  string
	lookup                                routing.Lookup
	udp                                   bool
	systemProxy                           bool
	requireCA                             bool
}

func planForward(role string, opts map[string]string) (forwardPlan, error) {
	var p forwardPlan
	p.outboundInterface = opts["--bind-interface"]
	if p.outboundInterface != "" && (opts["--profile"] != "" || !strings.EqualFold(opts["--protocol"], "nrp")) {
		return p, errors.New("INVALID_ARGUMENT")
	}
	if e := nrp.ValidateOutboundInterface(p.outboundInterface); e != nil {
		return p, e
	}
	if err := checkModuleEnabled(role, "proxy", opts); err != nil {
		return p, err
	}
	if hasExitOptions(opts) && (opts["--profile"] != "" || !strings.EqualFold(opts["--protocol"], "nrp")) {
		return p, errors.New("INVALID_ARGUMENT")
	}
	if opts["--profile"] != "" {
		return planProfile(role, opts)
	}
	listen, err := proto.ForwardListen(opts["--listen"])
	if err != nil {
		return p, err
	}
	p.home = opts["--home"]
	if p.home == "" {
		p.home = filepath.Join(".lab", role)
	}
	p.udp = opts["--udp"] == "true"
	p.systemProxy = opts["--system-proxy"] == "true"
	protocol := strings.ToLower(strings.TrimSpace(opts["--protocol"]))
	if protocol == "" {
		protocol = proto.ProtocolHTTPS
	}
	endpoint := opts["--endpoint"]
	p.options = proto.ForwardOptions{Listen: listen, RemoteProtocol: protocol, RemoteEndpoint: endpoint, Username: opts["--user"], Password: opts["--pass"], CAFile: opts["--ca"], Stats: new(proto.ForwardStats)}
	if protocol == "nrp" && opts["--allow"] == routing.Public {
		p.options.Allow = []string{routing.Public}
	} else if opts["--allow"] != "" {
		for _, item := range strings.Split(opts["--allow"], ",") {
			target, e := routing.Normalize(item)
			if e != nil || slices.Contains(p.options.Allow, target) || len(p.options.Allow) >= 256 {
				return p, errors.New("INVALID_ARGUMENT")
			}
			p.options.Allow = append(p.options.Allow, target)
		}
	}
	if p.systemProxy && protocol == "direct" {
		return p, errors.New("INVALID_ARGUMENT")
	}
	if protocol == "direct" {
		if endpoint != "" || opts["--user"] != "" || opts["--pass"] != "" || opts["--ca"] != "" || opts["--config"] != "" || opts["--transport"] != "" || p.udp {
			return p, errors.New("INVALID_ARGUMENT")
		}
	}
	if opts["--pass-env"] != "" || opts["--sni"] != "" || protocol == "auto" {
		if !slices.Contains([]string{"hy2", "trojan", "auto"}, protocol) || opts["--user"] != "" {
			return p, errors.New("INVALID_ARGUMENT")
		}
		p.options.ServerName = opts["--sni"]
		if s := p.options.ServerName; s != "" {
			if _, err := routing.Normalize(net.JoinHostPort(s, "443")); err != nil {
				return p, errors.New("INVALID_ARGUMENT")
			}
		}
		if env := opts["--pass-env"]; env != "" {
			if opts["--pass"] != "" || strings.Contains(env, "=") {
				return p, errors.New("INVALID_ARGUMENT")
			}
			p.options.Password = os.Getenv(env)
			if p.options.Password == "" {
				return p, errors.New("INVALID_ARGUMENT")
			}
		}
		if p.options.Password == "" {
			return p, errors.New("INVALID_ARGUMENT")
		}
	}
	if fallback := opts["--fallback-endpoint"]; fallback != "" {
		if protocol != "auto" {
			return p, errors.New("INVALID_ARGUMENT")
		}
		canonical, e := routing.Normalize(fallback)
		if e != nil {
			return p, errors.New("INVALID_ARGUMENT")
		}
		h1, _, _ := net.SplitHostPort(canonical)
		primary, e := routing.Normalize(endpoint)
		h2, _, _ := net.SplitHostPort(primary)
		if e != nil || h1 != h2 {
			return p, errors.New("INVALID_ARGUMENT")
		}
		p.options.FallbackEndpoint = canonical
	}
	p.options.SteamDirect = opts["--steam-direct"] == "true"
	p.options.ServerDirect = opts["--server-direct"] == "true"
	if (p.options.SteamDirect || p.options.ServerDirect) && (protocol == "nrp" || protocol == "direct") {
		return p, errors.New("INVALID_ARGUMENT")
	}
	if protocol == "direct" {
		return p, nil
	}
	if protocol != "nrp" {
		if protocol == "hy2" {
			p.options.Transport = "quic"
		}
		if opts["--config"] != "" || opts["--transport"] != "" || p.udp {
			return p, errors.New("INVALID_ARGUMENT")
		}
		if _, err := routing.Normalize(endpoint); err != nil {
			return p, errors.New("INVALID_ARGUMENT")
		}
		if !slices.Contains([]string{"auto", "http", "https", "socks5", "trojan", "ss", "vless", "hy2"}, protocol) {
			return p, errors.New("UNSUPPORTED")
		}
		return p, nil
	}
	p.options.Transport = opts["--transport"]
	if p.options.Transport == "" {
		p.options.Transport = "tcp"
		if p.udp {
			p.options.Transport = "quic"
		}
	}
	if p.udp && p.options.Transport == "tcp" || !slices.Contains([]string{"tcp", "quic", "udp", "auto"}, p.options.Transport) {
		return p, errors.New("INVALID_ARGUMENT")
	}
	if p.outboundInterface != "" && p.options.Transport != "tcp" {
		return p, errors.New("BOUND_INTERFACE_REQUIRES_TCP")
	}
	devices := strings.Split(endpoint, ",")
	if len(devices) > 16 || len(devices) > 1 && (opts["--config"] == "" || p.udp) {
		return p, errors.New("INVALID_ARGUMENT")
	}
	for i, id := range devices {
		if !nrp.ValidDeviceID(id) || slices.Contains(devices[:i], id) {
			return p, errors.New("INVALID_ARGUMENT")
		}
	}
	if nrp.InferDeviceRole(role) == "server" || len(p.options.Allow) == 0 || p.options.Username != "" || p.options.Password != "" || p.options.CAFile != "" {
		return p, errors.New("INVALID_ARGUMENT")
	}
	if err := checkModuleEnabled(role, "mesh", opts); err != nil {
		return p, err
	}
	if file := opts["--config"]; file != "" {
		v, e := config.Load(file)
		if e != nil {
			return p, e
		}
		if v["features.proxy"] == false {
			return p, errors.New("MODULE_DISABLED")
		}
		p.options.VerifyClient, e = loadProcessGuard(v)
		if e != nil {
			return p, e
		}
		p.options.PolicyForClient, e = loadProcessPolicies(v)
		if e != nil {
			return p, e
		}
		if (p.options.VerifyClient != nil || p.options.PolicyForClient != nil) && p.udp {
			return p, errors.New("POLICY_DENIED")
		}
		if p.options.PolicyForClient != nil {
			// Previews have no verified local connection, and therefore deny.
			p.options.Routes = &routing.Policy{}
			p.lookup, e = loadRoutingLookup(v)
		} else {
			p.options.Routes, p.lookup, e = loadDNSRouting(v)
		}
		if e != nil {
			return p, e
		}
		p.options.DirectDNS = "client-system"
		if len(v["policy.dns"].([]string)) > 0 {
			p.options.DirectDNS = "client-configured"
		}
		if exit, _ := v["policy.exit"].(string); exit != "" && !slices.Contains(devices, exit) {
			return p, errors.New("INVALID_ARGUMENT")
		}
	}
	if len(devices) > 1 && p.options.Routes == nil {
		return p, errors.New("INVALID_ARGUMENT")
	}
	if hasExitOptions(opts) {
		p.pair, err = planExitPair(role, opts, p)
		if err != nil {
			return p, err
		}
	}
	return p, nil
}

// Never resolve a proxied name on the client. Only an explicit direct rule
// can reach local DNS, and the resolved address must pass the same policy.
func (p forwardPlan) dial(ctx context.Context, target string, lookup routing.Lookup, remote func(context.Context, string) (net.Conn, error)) (net.Conn, error) {
	return p.dialPolicy(ctx, target, p.options.Routes, lookup, remote)
}

func (p forwardPlan) dialPolicy(ctx context.Context, target string, policy *routing.Policy, lookup routing.Lookup, remote func(context.Context, string) (net.Conn, error)) (net.Conn, error) {
	public := len(p.options.Allow) == 1 && p.options.Allow[0] == routing.Public
	if public && !routing.PublicTarget(target) || !public && !slices.Contains(p.options.Allow, target) {
		return nil, routing.ErrBlocked
	}
	if policy == nil {
		return remote(ctx, target)
	}
	decision, err := policy.Decide(target)
	if err != nil {
		return nil, err
	}
	switch decision.Action {
	case "proxy":
		if !slices.Contains(strings.Split(p.options.RemoteEndpoint, ","), decision.Exit) {
			return nil, routing.ErrBlocked
		}
		return remote(ctx, decision.Target)
	case "direct":
		addresses, e := policy.Resolve(ctx, target, "", lookup)
		if e != nil {
			return nil, e
		}
		for _, addr := range addresses {
			if public && !routing.PublicIP(addr.Addr()) || !public && !slices.Contains(p.options.Allow, addr.String()) || addr.String() == p.options.Listen {
				return nil, routing.ErrBlocked
			}
		}
		var dialer net.Dialer
		for _, addr := range addresses {
			conn, e := dialer.DialContext(ctx, "tcp", addr.String())
			if e == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	return nil, routing.ErrBlocked
}

func runProxyForward(role string, opts map[string]string, flags map[string]bool) (Result, error) {
	if flags["--system-proxy"] && !flags["--dry-run"] && !flags["--yes"] {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	for _, k := range []string{"--steam-direct", "--server-direct", "--system-proxy"} {
		if flags[k] {
			opts[k] = "true"
		}
	}
	if flags["--udp"] {
		opts["--udp"] = "true"
	}
	if flags["--dry-run"] {
		p, err := planForward(role, opts)
		if err != nil {
			return nil, err
		}
		return Result{
			"outbound_interface": p.outboundInterface,
			"accounting":         snapshotAccounting(opts["--accounting"], proto.ForwardSnapshot{}),
			"failover":           p.pair.snapshot(), "action": "proxy_forward", "listen": p.options.Listen, "allow": p.options.Allow,
			"steam_direct": p.options.SteamDirect, "server_direct": p.options.ServerDirect,
			"system_proxy": p.systemProxy, "fallback_endpoint": p.options.FallbackEndpoint,
			"udp": p.udp, "transport": p.options.Transport, "protocol": p.options.RemoteProtocol,
			"remote_protocol": p.options.RemoteProtocol, "remote_endpoint": p.options.RemoteEndpoint,
			"applied": false, "network_io": false, "ca_required": p.requireCA, "profile": p.options.NativeRules != nil,
		}, nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	return serveProxyForward(ctx, role, opts, func(addr string) {
		fmt.Fprintf(os.Stderr, "Norain proxy forward (SOCKS5+HTTP) listening on %s\n", addr)
	})
}

func serveProxyForward(ctx context.Context, role string, opts map[string]string, ready func(string)) (Result, error) {
	p, err := planForward(role, opts)
	if err != nil {
		return nil, err
	}
	return servePlannedForward(ctx, role, opts, p, ready)
}

func servePlannedForward(ctx context.Context, role string, opts map[string]string, p forwardPlan, ready func(string)) (Result, error) {
	if p.options.NativeRules != nil {
		if p.requireCA && p.options.CAFile == "" {
			return nil, errors.New("CA_REQUIRED")
		}
		if p.options.Password == "" && opts["--pass-env"] != "" {
			p.options.Password = os.Getenv(opts["--pass-env"])
		}
		if p.options.Password == "" {
			return nil, errors.New("CREDENTIAL_REQUIRED")
		}
	}
	if p.options.RemoteProtocol == "nrp" {
		n, e := nrp.Load(p.home)
		if e != nil {
			return nil, e
		}
		if e = n.BindOutboundInterface(p.outboundInterface); e != nil {
			return nil, e
		}
		if p.primaryFingerprint != "" && n.Fingerprint != p.primaryFingerprint {
			return nil, errors.New("PREVIEW_CHANGED")
		}
		if !nodeMatchesRole(n, role) || !n.IsClient() || n.Device == p.options.RemoteEndpoint {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		clients := map[string]*nrp.ExitClient{}
		for _, id := range strings.Split(p.options.RemoteEndpoint, ",") {
			client, e := nrp.NewExitClient(n, id, p.options.Transport)
			if e != nil {
				return nil, e
			}
			clients[id] = client
			defer client.Close()
		}
		if p.lookup == nil {
			p.lookup = net.DefaultResolver.LookupNetIP
		}
		if p.pair != nil {
			second := n
			if p.pair.home != "" {
				second, e = nrp.Load(p.pair.home)
				if e != nil {
					return nil, e
				}
			}
			if p.backupFingerprint != "" && second.Fingerprint != p.backupFingerprint {
				return nil, errors.New("PREVIEW_CHANGED")
			}
			if e = second.BindOutboundInterface(p.outboundInterface); e != nil {
				return nil, e
			}
			p.options.BackupExit = p.pair.snapshot().Backup
			backup, e := nrp.NewExitClient(second, p.options.BackupExit, "tcp")
			if e != nil {
				return nil, e
			}
			defer backup.Close()
			primary := clients[p.options.RemoteEndpoint]
			p.options.DialPair = p.pairDialer(primary, backup)
			stop := p.pair.monitor(ctx, primary, backup)
			defer stop()
		} else {
			p.options.DialRoute = func(c context.Context, target string, policy *routing.Policy) (net.Conn, error) {
				return p.dialPolicy(c, target, policy, p.lookup, func(c context.Context, target string) (net.Conn, error) {
					id := p.options.RemoteEndpoint
					if len(clients) > 1 {
						d, err := policy.Decide(target)
						if err != nil || d.Action != "proxy" {
							return nil, routing.ErrBlocked
						}
						id = d.Exit
					}
					if clients[id] == nil {
						return nil, routing.ErrBlocked
					}
					return clients[id].DialTCP(c, target)
				})
			}
			p.options.DialTarget = func(c context.Context, target string) (net.Conn, error) {
				return p.options.DialRoute(c, target, p.options.Routes)
			}
		}
		if p.udp {
			client := clients[p.options.RemoteEndpoint]
			p.options.DialUDP = client.DialUDP
			p.options.UDPMaxPayload = func(c context.Context) (int, error) {
				caps, e := client.Capabilities(c)
				if e != nil {
					return 0, e
				}
				if !caps.Datagram || !caps.QUIC || !caps.Multiplex || caps.MaxPayload <= 0 {
					return 0, errors.New("DATAGRAM_UNAVAILABLE")
				}
				return min(nrp.MaxUDPPayload, caps.MaxPayload), nil
			}
		}
	}
	// Existing standard-upstream invocations without a Home remain stateless.
	if p.options.RemoteProtocol != "nrp" && opts["--home"] == "" {
		p.home = ""
	}
	out, err := p.serve(ctx, ready)
	if st, ok := out["stats"].(proto.ForwardSnapshot); ok {
		out["accounting"] = snapshotAccounting(opts["--accounting"], st)
	}
	return out, err
}
