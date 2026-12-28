package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	child "norain.local/norain/internal/command"
	"norain.local/norain/internal/identity"
)

// RouteSet only deletes entries for which the corresponding add succeeded.
// No default route, DNS server or system proxy setting is overwritten.
type RouteSet struct {
	dev     *net.Interface
	capture []netip.Prefix
	static  map[netip.Addr]bool
	hot     map[netip.Addr]*RouteSet
	gateway map[int]string
	undo    [][]string
	tunName string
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
func (r *RouteSet) add(args ...string) error {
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
	r.undo = append(r.undo, undo)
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
	var remaining [][]string
	for i := len(r.undo) - 1; i >= 0; i-- {
		if _, e := command(r.undo[i]...); e != nil {
			errs = append(errs, e)
			remaining = append(remaining, r.undo[i])
		}
	}
	slices.Reverse(remaining)
	r.undo = remaining
	return errors.Join(errs...)
}
func InstallRoutes(iface, tunName string, bypass []netip.Addr, capture []netip.Prefix) (*RouteSet, error) {
	dev, e := net.InterfaceByName(iface)
	if e != nil || dev.Flags&net.FlagLoopback != 0 || strings.EqualFold(iface, tunName) || dev.Flags&net.FlagUp == 0 {
		return nil, errors.New("请选择已连接的物理网卡")
	}
	if _, e = net.InterfaceByName(tunName); e != nil {
		return nil, errors.New("先使用 up -tun 启动系统网卡")
	}
	if len(capture) == 0 {
		capture = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"), netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
	}
	for _, p := range capture {
		if !p.IsValid() || p.Bits() < 1 || p.Addr().Is4In6() || p != p.Masked() || p.Bits() >= identity.Subnet.Bits() && identity.Subnet.Contains(p.Addr()) {
			return nil, errors.New("invalid capture range")
		}
	}
	r := &RouteSet{tunName: tunName, dev: dev, capture: capture, static: map[netip.Addr]bool{}, hot: map[netip.Addr]*RouteSet{}, gateway: map[int]string{}}
	for _, ip := range bypass {
		r.static[ip] = true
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
			if !ip.IsGlobalUnicast() || ip.Is4() != (family == 4) || identity.Subnet.Contains(ip) {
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
			return nil, errors.Join(e, r.Close())
		}
	}
	return r, nil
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
		if e = r.add("ip", fam, "addr", "add", proxyV6, "dev", r.tunName, "nodad"); e != nil {
			return e
		}
	}
	for _, d := range dst {
		if e = r.add("ip", fam, "route", "add", d, "dev", r.tunName, "table", table); e != nil {
			return e
		}
	}
	pref := 17400
	addRule := func(rule ...string) error {
		if pref > 17997 {
			return errors.New("too many underlay exclusions")
		}
		args := []string{"ip", fam, "rule", "add", "pref", strconv.Itoa(pref)}
		pref++
		return r.add(append(args, rule...)...)
	}
	// Keep the main table's more-specific routes such as the LAN and mesh.
	if e = addRule("lookup", "main", "suppress_prefixlength", "0"); e != nil {
		return e
	}
	if e = addRule("oif", dev.Name, "lookup", "main"); e != nil {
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
		if !ip.IsGlobalUnicast() || ip.Is4() != (family == 4) || identity.Subnet.Contains(ip) || ip == netip.MustParsePrefix(proxyV6).Addr() {
			continue
		}
		if e = addRule("from", ip.String(), "lookup", "main"); e != nil {
			return e
		}
	}
	for _, h := range hosts {
		if e = addRule("to", h, "lookup", "main"); e != nil {
			return e
		}
	}
	return r.add("ip", fam, "rule", "add", "pref", "17999", "iif", "lo", "lookup", table)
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
			if e = r.add("netsh.exe", "interface", fam, "add", "route", h, idx, gw, "store=active"); e != nil {
				return e
			}
		}
	}
	if family == 6 && len(dst) > 0 {
		if e := r.add("netsh.exe", "interface", fam, "add", "address", r.tunName, proxyV6, "store=active"); e != nil {
			return e
		}
	}
	for _, d := range dst {
		if e := r.add("netsh.exe", "interface", fam, "add", "route", d, r.tunName, "store=active"); e != nil {
			return e
		}
	}
	return nil
}
