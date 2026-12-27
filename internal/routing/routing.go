// Package routing selects a route before DNS and pins approved numeric targets
// on the selected node. It never opens sockets or chooses a fallback resolver.
package routing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type Lookup func(context.Context, string, string) ([]netip.Addr, error)

type Decision struct {
	Action string `json:"action"`
	Exit   string `json:"exit,omitempty"`
	Target string `json:"target"`
}

type rule struct {
	set                  *dataset
	suffix, app          string
	line                 int
	priority             uint16
	action, exit, domain string
	prefix               netip.Prefix
	port                 uint16
}

type Policy struct {
	rules                      []rule
	preset, defaultExit, app   string
	domesticNames, domesticIPs *dataset
}

var (
	ErrBlocked = errors.New("ROUTE_BLOCKED")
	ErrTarget  = errors.New("INVALID_ROUTE_TARGET")
	ErrDNS     = errors.New("ROUTE_DNS_FAILED")
	label      = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
	device     = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$")
)

func validIP(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() && ip.String() != "255.255.255.255"
}

func domainName(name string) (string, error) {
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 || strings.Trim(name, "0123456789.") == "" {
		return "", ErrTarget
	}
	for _, part := range strings.Split(name, ".") {
		if !label.MatchString(part) {
			return "", ErrTarget
		}
	}
	return strings.ToLower(name), nil
}

func number(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0, ErrTarget
	}
	return uint16(n), nil
}

// Normalize accepts exactly one host:port, never a URL or a scoped address.
func Normalize(target string) (string, error) {
	host, service, err := net.SplitHostPort(target)
	if err != nil || net.JoinHostPort(host, service) != target {
		return "", ErrTarget
	}
	if port, err := number(service); err != nil || port == 0 {
		return "", ErrTarget
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !validIP(ip.Unmap()) {
			return "", ErrTarget
		}
		host = ip.Unmap().String()
	} else if host, err = domainName(host); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, service), nil
}

func parseRule(line string, sets map[string]*dataset) (rule, error) {
	var r rule
	f := strings.Fields(line)
	if len(f) == 5 {
		var ok bool
		r.app, ok = strings.CutPrefix(f[4], "app:")
		if !ok || !device.MatchString(r.app) {
			return r, ErrTarget
		}
		f = f[:4]
	}
	if len(f) != 4 || strings.ContainsAny(line, "\r\n") {
		return r, ErrTarget
	}
	var err error
	r.priority, err = number(f[0])
	if err != nil {
		return r, err
	}
	r.port, err = number(f[3])
	if err != nil || r.port == 0 {
		return r, ErrTarget
	}
	switch f[1] {
	case "block", "direct":
		r.action = f[1]
	default:
		id, ok := strings.CutPrefix(f[1], "proxy:")
		if !ok || !device.MatchString(id) {
			return r, ErrTarget
		}
		r.action, r.exit = "proxy", id
	}
	switch {
	case strings.HasPrefix(f[2], "suffix:"):
		r.suffix, err = domainName(f[2][7:])
	case strings.HasPrefix(f[2], "geoip:"), strings.HasPrefix(f[2], "geosite:"):
		r.set = sets[f[2]]
		if r.set == nil {
			return r, ErrTarget
		}
	case strings.Contains(f[2], "/"):
		p, err := netip.ParsePrefix(f[2])
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return r, ErrTarget
		}
		r.prefix = p
	default:
		if ip, e := netip.ParseAddr(f[2]); e == nil {
			ip = ip.Unmap()
			if !validIP(ip) {
				return r, ErrTarget
			}
			r.prefix = netip.PrefixFrom(ip, ip.BitLen())
		} else {
			r.domain, err = domainName(f[2])
		}
	}
	return r, err
}

// Parse compiles "priority action domain-or-prefix port" rules. Explicit
// blocks always win. Other matches use ascending priority then file order.
func Parse(lines []string) (Policy, error) {
	return Compile(lines, nil, "")
}

// Compile binds optional app: selectors to the locally configured listener profile.
func Compile(lines, datasets []string, app string) (Policy, error) {
	var p Policy
	if app != "" && !device.MatchString(app) {
		return p, ErrTarget
	}
	sets, err := compileDatasets(datasets)
	if err != nil {
		return p, err
	}
	p.domesticNames, p.domesticIPs = sets["geosite:cn"], sets["geoip:cn"]
	p.app = app
	if len(lines) > 256 {
		return p, errors.New("TOO_MANY_ROUTES")
	}
	for i, line := range lines {
		r, err := parseRule(line, sets)
		if err != nil {
			return Policy{}, fmt.Errorf("INVALID_ROUTE_RULE[%d]: %w", i, err)
		}
		if r.app != "" && app == "" {
			return Policy{}, ErrTarget
		}
		if r.app == "" || r.app == app {
			r.line = i + 1
			p.rules = append(p.rules, r)
		}
	}
	slices.SortStableFunc(p.rules, func(a, b rule) int {
		if (a.action == "block") != (b.action == "block") {
			if a.action == "block" {
				return -1
			}
			return 1
		}
		return int(a.priority) - int(b.priority)
	})
	return p, nil
}

// Decide performs no DNS lookup. A zero-value Policy denies every target.
func (p Policy) Decide(target string) (Decision, error) {
	d, _, err := p.Explain(target)
	return d, err
}

// Explain is a pre-DNS policy decision. An exit must independently
// authorize the destination and resolve it at the selected node.
func (p Policy) Explain(target string) (Decision, Match, error) {
	name, err := Normalize(target)
	m := Match{Application: p.app, Source: "default-deny"}
	d := Decision{Action: "block", Target: name}
	if err != nil {
		return d, m, err
	}
	host, service, _ := net.SplitHostPort(name)
	port, _ := number(service)
	ip, _ := netip.ParseAddr(host)
	for _, r := range p.rules {
		if r.port != port || !r.matches(host, ip) {
			continue
		}
		m.Source = "rule"
		m.Rule = r.line
		if r.action == "block" {
			return d, m, ErrBlocked
		}
		d.Action, d.Exit = r.action, r.exit
		return d, m, nil
	}
	if p.preset == "" {
		return d, m, ErrBlocked
	}
	d.Action, m.Source = p.presetAction(host, ip)
	if d.Action == "proxy" {
		d.Exit = p.defaultExit
	}
	return d, m, nil
}

// Resolve must run on the selected node. The empty exit denotes a direct
// route. Callers dial only the returned numeric addresses, never the name.
func (p Policy) Resolve(ctx context.Context, target, exit string, lookup Lookup) ([]netip.AddrPort, error) {
	return p.resolve(ctx, target, exit, lookup, false)
}
func (p Policy) resolve(ctx context.Context, target, exit string, lookup Lookup, public bool) ([]netip.AddrPort, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, original, err := p.Explain(target)
	if err != nil {
		return nil, err
	}
	if d.Exit != exit {
		return nil, ErrBlocked
	}
	return resolveTarget(ctx, d, lookup, func(ip netip.Addr) bool {
		if public && !PublicIP(ip) {
			return false
		}
		_, service, _ := net.SplitHostPort(d.Target)
		route, match, e := p.Explain(net.JoinHostPort(ip.String(), service))
		if e != nil {
			return false
		}
		// A preset direct domain may resolve outside the domestic dataset.
		// Explicit address rules and the caller's target scope still apply.
		if p.preset != "" && original.Rule == 0 && match.Rule == 0 && d.Action == "direct" {
			return true
		}
		return route.Action == d.Action && route.Exit == exit
	})
}
func resolveTarget(ctx context.Context, d Decision, lookup Lookup, accept func(netip.Addr) bool) ([]netip.AddrPort, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if ap, err := netip.ParseAddrPort(d.Target); err == nil {
		if !accept(ap.Addr()) {
			return nil, ErrBlocked
		}
		return []netip.AddrPort{ap}, nil
	}
	if lookup == nil {
		return nil, ErrDNS
	}
	host, service, _ := net.SplitHostPort(d.Target)
	port, _ := number(service)
	// Absolute name prevents appending a system search suffix.
	ips, err := lookup(ctx, "ip", host+".")
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDNS, err)
	}
	if len(ips) == 0 {
		return nil, ErrDNS
	}
	var out []netip.AddrPort
	seen := make(map[netip.Addr]bool)
	for _, ip := range ips {
		ip = ip.Unmap()
		if !validIP(ip) {
			return nil, ErrBlocked
		}
		ap := netip.AddrPortFrom(ip, port)
		if !accept(ip) {
			return nil, ErrBlocked
		}
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ap)
		}
	}
	return out, nil
}
