package proxy

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

// Include the license with the bundled address table even when a user
// downloads the subscription without installing Norain.
//
//go:embed data/NOTICES.txt
var subscriptionNotices string

const selector = "Norain"

// No network rule provider, geo database download or DNS lookup is required
// to load these rules. A hostname that is not a direct exception goes to
// the selected SOCKS5 exit for resolution.
var subscriptionRules = sync.OnceValue(func() []string {
	rules := []string{"DOMAIN,localhost,DIRECT"}
	for _, suffix := range []string{
		"localhost", "local", "lan", "home.arpa",
		"cn", "xn--fiqs8s", "xn--fiqz9s", "baidu.com", "qq.com", "weixin.com",
		"taobao.com", "alipay.com", "jd.com", "bilibili.com", "163.com", "weibo.com",
	} {
		rules = append(rules, "DOMAIN-SUFFIX,"+suffix+",DIRECT")
	}
	addPrefix := func(prefix string) {
		kind := "IP-CIDR"
		if strings.Contains(prefix, ":") {
			kind = "IP-CIDR6"
		}
		rules = append(rules, kind+","+prefix+",DIRECT,no-resolve")
	}
	for _, prefix := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
		"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		addPrefix(prefix)
	}
	for prefix := range strings.FieldsSeq(ranges) {
		addPrefix(prefix)
	}
	return append(rules, "MATCH,"+selector)
})

// Subscription emits one self-contained YAML 1.2 document in JSON syntax so
// existing JSON importers and new Clash/Mihomo profiles share the same bytes.
func Subscription(name, host string, port uint16, g Grant, public bool) []byte {
	// Preserve the advertised name apart from names reserved by Clash or us.
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL", "NORAIN":
		name = "Norain · " + name
	}
	node := map[string]any{
		"name": name, "type": "socks5", "server": host, "port": port,
		"username": g.User, "password": g.Password, "udp": !public,
	}
	if public {
		node["tls"], node["sni"], node["skip-cert-verify"] = true, host, false
	}
	group := map[string]any{"name": selector, "type": "select", "proxies": []string{name, "DIRECT"}}
	v, _ := json.MarshalIndent(map[string]any{
		"mixed-port": 7890, "allow-lan": false, "mode": "rule", "log-level": "warning",
		"proxies": []any{node}, "proxy-groups": []any{group}, "rules": subscriptionRules(),
		"x-norain-notices": subscriptionNotices,
	}, "", "  ")
	return v
}
