package app

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"norain.local/norain/internal/netplane"
	"norain.local/norain/internal/nrp"
)

// Parse only the flags belonging to each new command. Keep the legacy global
// parser from accepting these options on unrelated commands.
func networkExtension(role string, args []string) (Result, bool, error) {
	if len(args) == 0 {
		return nil, false, nil
	}
	if args[0] == "--json" && len(args) > 1 {
		args = append(slices.Clone(args[1:]), "--json")
	}
	if !slices.Contains([]string{"tun", "dns", "hy2"}, args[0]) {
		return nil, false, nil
	}
	bad := errors.New("INVALID_ARGUMENT")
	if slices.Contains(args, "--help") {
		return Result{"help": helpText(extractHomeArg(args))}, true, nil
	}
	if len(args) < 2 || !slices.Contains(nrp.Roles, role) {
		return nil, true, bad
	}
	if args[0] == "dns" {
		rest := slices.Clone(args[1:])
		if i := slices.Index(rest, "--json"); i >= 0 {
			rest = slices.Delete(rest, i, i+1)
			if slices.Contains(rest, "--json") {
				return nil, true, bad
			}
		}
		if len(rest) == 0 {
			return nil, true, bad
		}
		out, err := dnsCommand(context.Background(), rest)
		return out, true, err
	}
	runTUN := args[0] == "tun" && slices.Contains([]string{"run", "restore", "serve"}, args[1])
	var allowed []string
	switch {
	case runTUN && args[1] == "restore":
		allowed = []string{"--home", "--name"}
	case runTUN:
		allowed = []string{"--home", "--name", "--addresses", "--routes", "--mode", "--mtu", "--dns", "--endpoint", "--allowed-ips", "--port", "--port-range", "--host", "--bind-interface"}
	case args[0] == "tun" && args[1] == "plan":
		allowed = []string{"--name", "--addresses", "--pool", "--peer", "--routes", "--dns", "--mtu", "--mode"}
	case args[0] == "hy2" && (args[1] == "serve" || args[1] == "forward"):
		allowed = []string{"--config", "--home"}
	default:
		return nil, true, bad
	}
	if runtime.GOOS == "windows" && runTUN && args[1] != "restore" {
		allowed = append(allowed, "--wintun", "--sha256")
	}
	opts := map[string]string{}
	flags := map[string]bool{}
	for i := 2; i < len(args); i++ {
		k := args[i]
		if k == "--json" || k == "--dry-run" || (runTUN && k == "--apply") || (runtime.GOOS == "windows" && runTUN && k == "--dedicated") || (runTUN && args[1] == "restore" && k == "--watch-parent") {
			if flags[k] {
				return nil, true, bad
			}
			flags[k] = true
			continue
		}
		if !slices.Contains(allowed, k) || opts[k] != "" || i+1 == len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "-") {
			return nil, true, bad
		}
		i++
		opts[k] = args[i]
	}
	if runTUN {
		if flags["--apply"] && flags["--dry-run"] {
			return nil, true, bad
		}
		out, err := runTUNCommand(role, args[1], opts, flags)
		return out, true, err
	}
	if args[0] == "hy2" {
		if opts["--config"] == "" {
			return nil, true, bad
		}
		out, err := runHY2(role, args[1], opts, flags)
		return out, true, err
	}
	out, err := tunPlan(opts)
	return out, true, err
}

func tunPlan(opts map[string]string) (Result, error) {
	c := netplane.TUNConfig{Name: opts["--name"], MTU: 1420, Mode: opts["--mode"]}
	bad := errors.New("INVALID_ARGUMENT")
	if text := opts["--mtu"]; text != "" {
		n, err := strconv.ParseUint(text, 10, 16)
		if err != nil {
			return nil, bad
		}
		c.MTU = int(n)
	}
	var pool []netip.Prefix
	for key, dst := range map[string]*[]netip.Prefix{"--pool": &pool, "--addresses": &c.Addresses, "--routes": &c.Routes} {
		if opts[key] == "" {
			continue
		}
		for _, s := range strings.Split(opts[key], ",") {
			p, e := netip.ParsePrefix(s)
			if e != nil || slices.Contains(*dst, p) {
				return nil, bad
			}
			*dst = append(*dst, p)
		}
	}
	if len(pool) > 0 || opts["--peer"] != "" {
		if len(c.Addresses) > 0 {
			return nil, bad
		}
		p, err := netplane.NewAddressPool(pool...)
		if err != nil {
			return nil, bad
		}
		c.Addresses, err = p.Acquire(opts["--peer"])
		if err != nil {
			return nil, bad
		}
		defer p.Release(opts["--peer"])
	}
	if opts["--dns"] != "" {
		for _, s := range strings.Split(opts["--dns"], ",") {
			ip, e := netip.ParseAddr(s)
			if e != nil || ip.Zone() != "" || slices.Contains(c.DNS, ip) {
				return nil, bad
			}
			c.DNS = append(c.DNS, ip)
		}
	}
	routes, err := c.EffectiveRoutes()
	if err != nil {
		return nil, bad
	}
	if err := validateTUNPlatform(c); err != nil {
		return nil, bad
	}
	return Result{"platform": runtime.GOOS, "action": "tun_plan", "name": c.Name, "mode": c.Mode, "addresses": c.Addresses,
		"preview_pool": pool, "routes": routes, "dns": c.DNS, "mtu": c.MTU, "dry_run": true, "applied": false, "network_io": false}, nil
}
