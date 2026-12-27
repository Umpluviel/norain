package routing

import (
	"net/netip"
	"strings"
)

// NativeRules matches all destination ports on a standard upstream. It does
// not relax the mandatory per-port rules used by NRP access policies.
type NativeRules struct {
	entries   []rule
	otherwise string
	steam     bool
}

func CompileNative(proxy, direct []string, otherwise string, steam bool) (*NativeRules, error) {
	if otherwise != "proxy" && otherwise != "direct" || len(proxy)+len(direct) > 4096 {
		return nil, ErrTarget
	}
	p := &NativeRules{otherwise: otherwise, steam: steam}
	seen := map[string]string{}
	for _, group := range []struct {
		list   []string
		action string
	}{{proxy, "proxy"}, {direct, "direct"}} {
		for _, raw := range group.list {
			s := strings.ToLower(strings.TrimSpace(raw))
			r := rule{action: group.action}
			var err error
			var key string
			if exact, ok := strings.CutPrefix(s, "full:"); ok {
				r.domain, err = domainName(exact)
				key = "full:" + r.domain
			} else if ip, e := netip.ParseAddr(s); e == nil {
				if !validIP(ip.Unmap()) {
					return nil, ErrTarget
				}
				r.prefix = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
				key = r.prefix.String()
			} else if strings.Contains(s, "/") {
				r.prefix, err = netip.ParsePrefix(s)
				if err != nil || r.prefix.Addr().Is4In6() {
					return nil, ErrTarget
				}
				r.prefix = r.prefix.Masked()
				key = r.prefix.String()
			} else {
				r.suffix, err = domainName(strings.TrimPrefix(s, "."))
				key = r.suffix
			}
			if err != nil || seen[key] != "" && seen[key] != r.action {
				return nil, ErrTarget
			}
			seen[key] = r.action
			p.entries = append(p.entries, r)
		}
	}
	return p, nil
}

// Action is evaluated on the normalized host before any client DNS query.
func (p *NativeRules) Action(host string) string {
	ip, _ := netip.ParseAddr(host)
	for _, r := range p.entries {
		if r.matches(host, ip) {
			return r.action
		}
	}
	if p.steam {
		if a := SteamAction(host); a != "" {
			return a
		}
	}
	return p.otherwise
}
