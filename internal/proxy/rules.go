package proxy

import (
	"errors"
	"fmt"
	"net/netip"
	"norain.local/norain/internal/identity"
	"strings"
)

const Direct = "DIRECT"
const Reject = "REJECT"

type Rule struct {
	line                int
	Kind, Value, Action string
	prefix              netip.Prefix
}
type Policy struct {
	Rules []Rule
	auto  *autoData
}

func Parse(text string, valid func(string) bool) (Policy, error) {
	var out Policy
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ",")
		for j := range f {
			f[j] = strings.TrimSpace(f[j])
		}
		bad := fmt.Errorf("第 %d 行规则无效", i+1)
		if len(out.Rules) > 0 && out.Rules[len(out.Rules)-1].Kind == "MATCH" {
			return out, bad
		}
		r := Rule{line: i + 1, Kind: strings.ToUpper(f[0]), Action: f[len(f)-1]}
		if r.Action != Direct && r.Action != Reject && !valid(r.Action) {
			return out, fmt.Errorf("第 %d 行出口不可用或未授权", i+1)
		}
		if r.Kind == "MATCH" {
			if len(f) != 2 {
				return out, bad
			}
		} else {
			if len(f) != 3 || f[1] == "" {
				return out, bad
			}
			r.Value = strings.ToLower(f[1])
			switch r.Kind {
			case "IP-CIDR", "IP-CIDR6":
				p, e := netip.ParsePrefix(r.Value)
				if e != nil || p.Addr().Is6() != (r.Kind == "IP-CIDR6") {
					return out, bad
				}
				r.prefix = p
			case "DOMAIN", "DOMAIN-SUFFIX":
				r.Value = strings.Trim(r.Value, ".")
				if r.Value == "" || strings.ContainsAny(r.Value, " /:*") {
					return out, bad
				}
			default:
				return out, bad
			}
		}
		out.Rules = append(out.Rules, r)
	}
	if len(out.Rules) == 0 || out.Rules[len(out.Rules)-1].Kind != "MATCH" {
		return out, errors.New("最后一条须为 MATCH,动作")
	}
	return out, nil
}
func (p Policy) Decide(ip netip.Addr, host string) string {
	action, _ := p.Decision(ip, host)
	return action
}
func (p Policy) Decision(ip netip.Addr, host string) (string, string) {
	if identity.SharedSubnet.Contains(ip.Unmap()) {
		return Reject, "共享网卡地址不经系统代理转发"
	}
	if identity.Subnet.Contains(ip.Unmap()) {
		return Direct, "虚拟网络"
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, r := range p.Rules {
		switch r.Kind {
		case "MATCH":
			if p.auto != nil {
				return p.auto.decide(ip, host, r.Action)
			}
			return r.Action, "默认规则"
		case "DOMAIN":
			if host == r.Value {
				return r.Action, fmt.Sprintf("用户规则 第 %d 行 %s", r.line, r.Kind)
			}
		case "DOMAIN-SUFFIX":
			if host == r.Value || strings.HasSuffix(host, "."+r.Value) {
				return r.Action, fmt.Sprintf("用户规则 第 %d 行 %s", r.line, r.Kind)
			}
		case "IP-CIDR", "IP-CIDR6":
			if r.prefix.Contains(ip) {
				return r.Action, fmt.Sprintf("用户规则 第 %d 行 %s", r.line, r.Kind)
			}
		}
	}
	return Reject, "无匹配规则"
}
