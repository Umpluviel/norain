package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"norain.local/norain/internal/netplane"
	"norain.local/norain/internal/nrp"
)

func runTUNCommand(role, action string, opts map[string]string, flags map[string]bool) (Result, error) {
	bad := errors.New("INVALID_ARGUMENT")
	name, home, endpoint := opts["--name"], opts["--home"], opts["--endpoint"]
	server := action == "serve"
	apply := flags["--apply"]
	if home == "" || name == "" || len(name) > 15 || strings.ContainsAny(name, " %:/\\\t\r\n\x00") || flags["--watch-parent"] && (!apply || action != "restore") {
		return nil, bad
	}
	out := Result{"action": "tun_" + action, "applied": false, "network_io": false, "name": name}
	var cfg netplane.TUNConfig
	var policy netplane.TunnelConfig
	port := 0
	bindHost, portRange, outboundInterface := opts["--host"], opts["--port-range"], opts["--bind-interface"]
	if bindHost == "" {
		bindHost = nrp.Host
	}
	if action != "restore" {
		if !server && (opts["--host"] != "" || portRange != "") || server && bindHost != "0.0.0.0" && bindHost != nrp.Host {
			return nil, bad
		}
		if e := nrp.ValidateOutboundInterface(outboundInterface); e != nil {
			return nil, e
		}
		if portRange != "" {
			if _, _, e := nrp.ParsePortRange(portRange); e != nil || opts["--port"] != "0" {
				return nil, bad
			}
		}
	}
	if action != "restore" {
		if !nrp.ValidDeviceID(endpoint) || server != (nrp.InferDeviceRole(role) == "server") || !server && opts["--port"] != "" || server && opts["--dns"] != "" {
			return nil, bad
		}
		if s := opts["--port"]; s != "" {
			p, e := strconv.ParseUint(s, 10, 16)
			if e != nil || p == 0 && portRange == "" {
				return nil, bad
			}
			port = int(p)
		}
		plan, e := tunPlan(opts)
		if e != nil {
			return nil, e
		}
		cfg = netplane.TUNConfig{Name: name, Addresses: plan["addresses"].([]netip.Prefix), MTU: plan["mtu"].(int), Mode: opts["--mode"], DNS: plan["dns"].([]netip.Addr)}
		if cfg.Mode == "split" {
			for _, s := range strings.Split(opts["--routes"], ",") {
				p, e := netip.ParsePrefix(s)
				if e != nil {
					return nil, bad
				}
				cfg.Routes = append(cfg.Routes, p)
			}
		}
		policy.MTU = cfg.MTU
		for _, a := range cfg.Addresses {
			policy.Local = append(policy.Local, netip.PrefixFrom(a.Addr(), a.Addr().BitLen()))
		}
		for _, s := range strings.Split(opts["--allowed-ips"], ",") {
			p, e := netip.ParsePrefix(s)
			if e != nil || p != p.Masked() || p.Addr().Is4In6() || server && p.Bits() != p.Addr().BitLen() {
				return nil, bad
			}
			policy.Remote = append(policy.Remote, p)
		}
		if len(cfg.DNS) > 3 {
			return nil, bad
		}
		for _, dns := range cfg.DNS {
			ok := false
			for _, p := range policy.Remote {
				ok = ok || p.Contains(dns)
			}
			routed := false
			for _, prefix := range plan["routes"].([]netip.Prefix) {
				routed = routed || prefix.Contains(dns)
			}
			if !ok || !routed {
				return nil, bad
			}
		}
		out["plan"] = plan
		out["endpoint"] = endpoint
		out["allowed_ips"] = policy.Remote
		out["outbound_interface"], out["host"], out["port_range"] = outboundInterface, bindHost, portRange
	}
	if !apply {
		return out, nil
	}
	n, e := nrp.Load(home)
	if e != nil {
		return nil, e
	}
	if !nodeMatchesRole(n, role) || n.Device == endpoint {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	owner := n.Network + "|" + n.Device + "|" + n.Fingerprint + "|" + name
	if action == "restore" {
		root, e := os.OpenRoot("/etc")
		if e != nil {
			return nil, e
		}
		defer root.Close()
		if flags["--watch-parent"] {
			st, e := os.Stdin.Stat()
			if e != nil || st.Mode()&os.ModeNamedPipe == 0 {
				return nil, bad
			}
			signal.Ignore(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			fmt.Println("RESOLVER_WATCH_READY")
			if _, e = io.Copy(io.Discard, os.Stdin); e != nil {
				return nil, e
			}
		}
		e = netplane.RestoreResolver(root, owner)
		for retry := 0; flags["--watch-parent"] && errors.Is(e, syscall.EWOULDBLOCK) && retry < 20; retry++ {
			time.Sleep(50 * time.Millisecond)
			e = netplane.RestoreResolver(root, owner)
		}
		if e != nil {
			return nil, resolverError(e)
		}
		out["applied"] = true
		return out, nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	if server {
		if e = n.BindOutboundInterface(outboundInterface); e != nil {
			return nil, e
		}
		handler := func(child context.Context, peer string, c net.Conn) {
			if peer != endpoint {
				return
			}
			err := runLinuxLink(child, c, cfg, policy, home, owner)
			if err != nil && child.Err() == nil {
				fmt.Fprintln(os.Stderr, "TUN:", err)
			}
		}
		e = nrp.ServeHostWithOptions(ctx, n, bindHost, port, func(nrp.Address) {}, nrp.ServiceOptions{PortRange: portRange, EnableQUIC: true, IPHandler: handler})
	} else {
		exit, err := nrp.NewIPExitClient(n, endpoint, outboundInterface)
		if err != nil {
			return nil, err
		}
		defer exit.Close()
		c, err := exit.DialIP(ctx)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		e = runLinuxLink(ctx, c, cfg, policy, home, owner)
	}
	if e != nil {
		return nil, e
	}
	return Result{"state": "stopped", "device": n.Device, "name": name}, nil
}

func resolverError(e error) error {
	switch {
	case errors.Is(e, netplane.ErrResolverConflict):
		return errors.New("OPERATION_CONFLICT")
	case errors.Is(e, syscall.EWOULDBLOCK), errors.Is(e, os.ErrExist):
		return errors.New("BUSY")
	}
	return e
}

func runLinuxLink(ctx context.Context, c net.Conn, cfg netplane.TUNConfig, policy netplane.TunnelConfig, home, owner string) (err error) {
	servers := cfg.DNS
	cfg.DNS = nil
	dev, err := netplane.OpenLinuxTUN(ctx, cfg)
	if err != nil {
		return err
	}
	defer dev.Close()
	if len(servers) > 0 {
		root, e := os.OpenRoot("/etc")
		if e != nil {
			return e
		}
		defer root.Close()
		stop, e := resolverWatch(home, cfg.Name)
		if e != nil {
			return e
		}
		defer func() { err = resolverError(errors.Join(err, stop())) }()
		lease, e := netplane.ApplyResolver(root, owner, servers)
		if e != nil {
			return e
		}
		defer func() { err = errors.Join(err, lease.Restore()) }()
	}
	err = netplane.RunTunnel(ctx, dev, c, policy)
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return err
}

func resolverWatch(home, name string) (func() error, error) {
	exe, e := os.Executable()
	if e != nil {
		return nil, e
	}
	cmd := exec.Command(exe, "tun", "restore", "--home", home, "--name", name, "--apply", "--watch-parent")
	cmd.Stderr = os.Stderr
	pipe, e := cmd.StdinPipe()
	if e != nil {
		return nil, e
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		pipe.Close()
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		pipe.Close()
		return nil, e
	}
	r := bufio.NewReader(out)
	stop := func() error { pipe.Close(); io.Copy(io.Discard, r); return cmd.Wait() }
	line, e := r.ReadString('\n')
	if e != nil || line != "RESOLVER_WATCH_READY\n" {
		stop()
		return nil, errors.New("DNS_WATCH_FAILED")
	}
	return stop, nil
}
