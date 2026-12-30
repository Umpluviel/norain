package proxy

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	child "norain.local/norain/internal/command"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/physical"
	"norain.local/norain/internal/resourceguard"
)

// RouteSet only deletes entries for which the corresponding add succeeded.
// No default route, DNS server or system proxy setting is overwritten.
type RouteSet struct {
	dev            *net.Interface
	capture        []netip.Prefix
	static         map[netip.Addr]bool
	hot            map[netip.Addr]*RouteSet
	gateway        map[int]string
	undo           []func() error
	journal        *routeJournal
	tunIndex       int
	tunName        string
	pendingCleanup bool
}

func command(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, e := child.Quiet(exec.CommandContext(ctx, args[0], args[1:]...)).CombinedOutput()
	if e != nil {
		return "", fmt.Errorf("%s: %w %s", strings.Join(args, " "), e, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// Only addresses and capture routes bound to the ephemeral TUN may use this
// helper. A physical host route or Linux rule must go through persistRoute.
func (r *RouteSet) addTunnel(args ...string) error {
	if _, e := command(args...); e != nil {
		return e
	}
	undo := slices.Clone(args)
	for i, v := range undo {
		if v == "add" {
			undo[i] = "del"
			if runtime.GOOS == "windows" {
				undo[i] = "delete"
				// netsh accepts a prefix on address creation only.
				if i+3 < len(undo) && undo[i+1] == "address" {
					undo[i+3], _, _ = strings.Cut(undo[i+3], "/")
				}
			}
			break
		}
	}
	r.undo = append(r.undo, func() error {
		dev, err := net.InterfaceByName(r.tunName)
		if err != nil || dev.Index != r.tunIndex {
			return errRouteOwnership
		}
		_, err = command(undo...)
		return err
	})
	return nil
}
func (r *RouteSet) Close() error {
	var errs []error
	for ip, sub := range r.hot {
		if err := sub.Close(); err != nil {
			errs = append(errs, err)
		} else {
			delete(r.hot, ip)
		}
	}
	var remaining []func() error
	for i := len(r.undo) - 1; i >= 0; i-- {
		if e := r.undo[i](); e != nil {
			errs = append(errs, e)
			remaining = append(remaining, r.undo[i])
		}
	}
	slices.Reverse(remaining)
	r.undo = remaining
	return errors.Join(errs...)
}
func InstallRoutes(dir, iface, tunName string, bypass []netip.Addr, capture []netip.Prefix) (*RouteSet, error) {
	dev, e := net.InterfaceByName(iface)
	if e != nil || dev.Flags&net.FlagLoopback != 0 || strings.EqualFold(iface, tunName) || physical.IsSharedInterface(dev.Name) || dev.Flags&net.FlagUp == 0 {
		return nil, errors.New("请选择已连接的物理网卡")
	}
	tun, e := net.InterfaceByName(tunName)
	if e != nil {
		return nil, errors.New("先使用 up -tun 启动系统网卡")
	}
	if len(capture) == 0 {
		capture = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"), netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
	}
	for _, p := range capture {
		if !p.IsValid() || p.Bits() < 1 || p.Addr().Is4In6() || p != p.Masked() ||
			p.Bits() >= identity.Subnet.Bits() && identity.Subnet.Contains(p.Addr()) ||
			p.Bits() >= identity.SharedSubnet.Bits() && identity.SharedSubnet.Contains(p.Addr()) {
			return nil, errors.New("invalid capture range")
		}
	}
	if err := resourceguard.CheckProxy(capture); err != nil {
		return nil, err
	}
	journal := newRouteJournal(dir, tunName)
	if _, err := os.Lstat(journal.path); !os.IsNotExist(err) {
		return nil, errors.New("上次路由清理尚未完成，请检查 routes-recovery.json 并重启节点")
	}
	r := &RouteSet{tunName: tunName, tunIndex: tun.Index, journal: journal, dev: dev, capture: capture, static: map[netip.Addr]bool{}, hot: map[netip.Addr]*RouteSet{}, gateway: map[int]string{}}
	for _, ip := range bypass {
		if physical.Underlay(ip) && ip.Zone() == "" {
			r.static[ip] = true
		}
	}
	for _, family := range []int{4, 6} {
		var dst []string
		for _, p := range capture {
			if p.Addr().Is4() == (family == 4) {
				dst = append(dst, p.String())
			}
		}
		if len(dst) == 0 {
			continue
		}
		var hosts []string
		for _, ip := range bypass {
			if !r.static[ip] || ip.Is4() != (family == 4) {
				continue
			}
			h := netip.PrefixFrom(ip, ip.BitLen()).String()
			if !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
		if runtime.GOOS == "linux" {
			e = r.linux(family, dev, dst, hosts)
		} else if runtime.GOOS == "windows" {
			e = r.windows(family, dev, dst, hosts)
		} else {
			e = errors.New("unsupported OS")
		}
		if e != nil {
			return r.rollback(e)
		}
	}
	return r, nil
}

// Keep the retry handle while any route installed before the failure remains.
func (r *RouteSet) rollback(cause error) (*RouteSet, error) {
	if err := r.Close(); err != nil {
		return r, errors.Join(cause, err)
	}
	return nil, cause
}

const proxyV6 = "fd66:6e6f:7261:696e::1/128"

func (r *RouteSet) linux(family int, dev *net.Interface, dst, hosts []string) error {
	fam := "-" + strconv.Itoa(family)
	const table = "40663"
	rules, e := command("ip", fam, "rule", "show")
	if e != nil {
		return e
	}
	for _, line := range strings.Split(rules, "\n") {
		pref, _, _ := strings.Cut(line, ":")
		p, _ := strconv.Atoi(strings.TrimSpace(pref))
		if p >= 17400 && p <= 17999 || strings.Contains(line, "lookup "+table) {
			return errors.New("Norain policy-routing priorities or table already in use")
		}
	}
	if routes, _ := command("ip", fam, "route", "show", "table", table); routes != "" {
		return errors.New("routing table 40663 in use")
	}
	if family == 6 {
		if e = r.addTunnel("ip", fam, "addr", "add", proxyV6, "dev", r.tunName, "nodad"); e != nil {
			return e
		}
	}
	for _, d := range dst {
		if e = r.addTunnel("ip", fam, "route", "add", d, "dev", r.tunName, "table", table, "proto", strconv.Itoa(200+rand.IntN(50))); e != nil {
			return e
		}
	}
	pref := 17400
	addRule := func(selector, oif string, host netip.Addr) error {
		if pref > 17997 {
			return errors.New("too many underlay exclusions")
		}
		c := routeClaim{Family: family, Pref: pref, Selector: selector, OIF: oif, Host: host, Protocol: 200 + rand.IntN(50)}
		pref++
		return r.persistRoute(c)
	}
	// Keep the main table's more-specific routes such as the LAN and mesh.
	if e = addRule("main", "", netip.Addr{}); e != nil {
		return e
	}
	if e = addRule("physical", dev.Name, netip.Addr{}); e != nil {
		return e
	}
	addrs, e := net.InterfaceAddrs()
	if e != nil {
		return e
	}
	for _, a := range addrs {
		p, e := netip.ParsePrefix(a.String())
		if e != nil {
			continue
		}
		ip := p.Addr()
		if !physical.Underlay(ip) || ip.Is4() != (family == 4) {
			continue
		}
		if e = addRule("from", "", ip); e != nil {
			return e
		}
	}
	for _, h := range hosts {
		if e = addRule("to", "", netip.MustParsePrefix(h).Addr()); e != nil {
			return e
		}
	}
	return r.persistRoute(routeClaim{Family: family, Pref: 17999, Selector: "capture", Protocol: 200 + rand.IntN(50)})
}
func (r *RouteSet) windows(family int, dev *net.Interface, dst, hosts []string) error {
	fam := "ipv" + strconv.Itoa(family)
	idx := strconv.Itoa(dev.Index)
	def := "0.0.0.0/0"
	if family == 6 {
		def = "::/0"
	}
	if len(hosts) > 0 {
		query := "Get-NetRoute -DestinationPrefix '" + def + "' -InterfaceIndex " + idx + " -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop"
		gw := r.gateway[family]
		if gw == "" {
			var err error
			gw, err = command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query)
			if err != nil {
				return err
			}
		}
		a, e := netip.ParseAddr(gw)
		if e != nil || a.Is4() != (family == 4) {
			return errors.New("未找到所选物理网卡的默认网关")
		}
		r.gateway[family] = gw
		for _, h := range hosts {
			ip := netip.MustParsePrefix(h).Addr()
			local := false
			addrs, _ := dev.Addrs()
			for _, v := range addrs {
				if p, e := netip.ParsePrefix(v.String()); e == nil && p.Contains(ip) {
					local = true
				}
			}
			if local {
				continue
			}
			if e = r.persistRoute(routeClaim{Family: family, Index: dev.Index, Host: ip, Gateway: a, Metric: 2048 + rand.IntN(6144)}); e != nil {
				return e
			}
		}
	}
	if family == 6 && len(dst) > 0 {
		if e := r.addTunnel("netsh.exe", "interface", fam, "add", "address", r.tunName, proxyV6, "store=active"); e != nil {
			return e
		}
	}
	for _, d := range dst {
		if e := r.addWindowsCapture(family, netip.MustParsePrefix(d)); e != nil {
			return e
		}
	}
	return nil
}

func (r *RouteSet) addWindowsCapture(family int, prefix netip.Prefix) error {
	gw := netip.IPv4Unspecified()
	if family == 6 {
		gw = netip.IPv6Unspecified()
	}
	c := routeClaim{Family: family, Index: r.tunIndex, Gateway: gw, Metric: 2048 + rand.IntN(6144), capture: prefix}
	if present, err := r.journal.probe(c); err != nil {
		return err
	} else if present {
		return errRouteOwnership
	}
	if _, err := r.journal.run(c.args(true)...); err != nil {
		return err
	}
	r.undo = append(r.undo, func() error {
		present, err := r.journal.probe(c)
		if err != nil || !present {
			return err
		}
		_, err = r.journal.run(c.args(false)...)
		return err
	})
	return nil
}
