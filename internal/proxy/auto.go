package proxy

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// Snapshots are reproducible with scripts/refresh-auto.ps1. Never fetch
// rules, resolve a target or contact a third-party API on a forwarding path.
//
//go:embed data/cn.cidr
var ranges string

//go:embed data/domains.gz
var domainData []byte

type autoData struct {
	domains  []string
	networks map[netip.Prefix]struct{}
	bits     [2][]int
}

var loadAuto = sync.OnceValues(func() (*autoData, error) {
	z, err := gzip.NewReader(bytes.NewReader(domainData))
	if err != nil {
		return nil, err
	}
	defer z.Close()
	b, err := io.ReadAll(io.LimitReader(z, 8<<20))
	if err != nil {
		return nil, err
	}
	d := &autoData{domains: strings.Split(string(b), "\n"), networks: map[netip.Prefix]struct{}{}}
	if len(b) >= 8<<20 || len(d.domains) < 1000 || !slices.IsSorted(d.domains) || d.domains[0] == "" {
		return nil, errors.New("内置域名表校验失败")
	}
	for _, s := range strings.Fields(ranges) {
		p, e := netip.ParsePrefix(s)
		if e != nil || p != p.Masked() || p.Bits() == 0 || p.Addr().Is4In6() {
			return nil, fmt.Errorf("内置地址表无效 %q", s)
		}
		d.networks[p] = struct{}{}
		family := 0
		if p.Addr().Is6() {
			family = 1
		}
		if !slices.Contains(d.bits[family], p.Bits()) {
			d.bits[family] = append(d.bits[family], p.Bits())
		}
	}
	if len(d.bits[0]) == 0 || len(d.bits[1]) == 0 {
		return nil, errors.New("内置地址表缺少 IPv4 或 IPv6")
	}
	return d, nil
})

func (d *autoData) contains(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	family := 0
	if ip.Is6() {
		family = 1
	}
	for _, length := range d.bits[family] {
		if _, ok := d.networks[netip.PrefixFrom(ip, length).Masked()]; ok {
			return true
		}
	}
	return false
}

var community = []string{"steamcommunity.com", "steamcommunity-a.akamaihd.net", "steamusercontent.com", "steamusercontent-a.akamaihd.net", "community.akamai.steamstatic.com", "steam-chat.com", "steam.tv"}
var downloads = []string{"steampowered.com", "steamstatic.com", "steamcontent.com", "steamgames.com", "steamserver.net", "valvesoftware.com", "valve.net", "steamdeck.com", "steamchina.com", "s.team", "steamcdn-a.akamaihd.net", "steamstatic-a.akamaihd.net", "steamstore-a.akamaihd.net", "steamvideo-a.akamaihd.net", "steampipe.akamaized.net"}

func (d *autoData) decide(ip netip.Addr, host, exit string) (string, string) {
	// Specific Steam exceptions take priority over their parent suffix.
	for suffix := host; suffix != ""; {
		if slices.Contains(community, suffix) {
			return exit, "Steam 社区"
		}
		if slices.Contains(downloads, suffix) {
			return Direct, "Steam 下载与服务"
		}
		_, suffix, _ = strings.Cut(suffix, ".")
	}
	for suffix := host; suffix != ""; {
		if suffix == "cn" || suffix == "xn--fiqs8s" || suffix == "xn--fiqz9s" {
			return Direct, "国内域名后缀"
		}
		if _, found := slices.BinarySearch(d.domains, suffix); found {
			return Direct, "国内域名表"
		}
		_, suffix, _ = strings.Cut(suffix, ".")
	}
	if d.contains(ip) {
		return Direct, "国内 IP 表"
	}
	return exit, "未命中直连规则"
}

// Automatic uses the same ordered rules as the manual modes. MATCH is
// reserved for the auto classifier so it cannot silently be shadowed.
func Automatic(text, exit string, valid func(string) bool) (Policy, error) {
	if exit == "" || exit == Direct || exit == Reject {
		return Policy{}, errors.New("请选择有效出口")
	}
	p, e := Parse(strings.TrimSpace(text)+"\nMATCH,"+exit, func(s string) bool { return s == "PROXY" || valid(s) })
	if e != nil {
		return Policy{}, e
	}
	for i := range p.Rules {
		if p.Rules[i].Action == "PROXY" {
			p.Rules[i].Action = exit
		}
	}
	p.auto, e = loadAuto()
	return p, e
}

// Enhanced overrides the automatic decision only for explicit DIRECT/PROXY rules.
func Enhanced(text, exit string) (Policy, error) {
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ",")
		if len(f) != 3 || (strings.TrimSpace(f[2]) != Direct && strings.TrimSpace(f[2]) != "PROXY") {
			return Policy{}, fmt.Errorf("第 %d 行请使用 类型,目标,DIRECT 或 类型,目标,PROXY，无需 MATCH", i+1)
		}
	}
	return Automatic(text, exit, func(s string) bool { return s == exit })
}

// Explain is a local, DNS-free prediction. A hostname alone cannot use
// IP rules, and an IP alone cannot use observed DNS names.
func Explain(target, ipText, rules string) (string, error) {
	var ip netip.Addr
	var err error
	if ipText != "" {
		ip, err = netip.ParseAddr(ipText)
		if err != nil || ip.Zone() != "" {
			return "", errors.New("请填写有效 IP")
		}
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target)), ".")
	if a, e := netip.ParseAddr(host); e == nil {
		if ip.IsValid() || a.Zone() != "" {
			return "", errors.New("请只填写一个目标 IP")
		}
		ip, host = a, ""
	} else if host != "" {
		if len(host) > 253 || strings.ContainsAny(host, "/:?#@[] \\") {
			return "", errors.New("请填写域名或 IP，不含协议和端口")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", errors.New("无效域名")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return "", errors.New("请填写 ASCII 域名，国际域名请使用 Punycode")
				}
			}
		}
	} else if !ip.IsValid() {
		return "", errors.New("请输入要判断的域名或 IP")
	}
	p, e := Automatic(rules, "PROXY", func(s string) bool { return s != "" })
	if e != nil {
		return "", e
	}
	action, reason := p.Decision(ip.Unmap(), host)
	switch action {
	case Direct:
		action = "直连"
	case Reject:
		action = "拒绝"
	case "PROXY":
		action = "所选出口"
	default:
		action = "指定出口 " + action
	}
	return action + " · " + reason, nil
}
