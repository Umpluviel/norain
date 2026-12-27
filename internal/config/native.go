package config

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"norain.local/norain/internal/routing"
	"norain.local/norain/internal/statefile"
)

var ErrProfile = errors.New("INVALID_PROXY_PROFILE")

// NativeProfile is intentionally free of secrets, file paths and hooks.
// Neither legacy credential references nor TLS verification bypasses are valid here.
type NativeProfile struct {
	Format       string   `toml:"format" json:"format"`
	Listen       string   `toml:"listen" json:"listen"`
	Protocol     string   `toml:"protocol" json:"protocol"`
	Endpoint     string   `toml:"endpoint" json:"endpoint"`
	Fallback     string   `toml:"fallback" json:"fallback"`
	ServerName   string   `toml:"server_name" json:"server_name"`
	RequireCA    bool     `toml:"require_ca" json:"require_ca"`
	ServerDirect bool     `toml:"server_direct" json:"server_direct"`
	SteamDirect  bool     `toml:"steam_direct" json:"steam_direct"`
	Default      string   `toml:"default_action" json:"default_action"`
	Proxy        []string `toml:"proxy_domains" json:"proxy_domains"`
	Direct       []string `toml:"direct_domains" json:"direct_domains"`
}

const NativeFormat = "norain-proxy-v1"

func ReadNative(path string) (NativeProfile, *routing.NativeRules, error) {
	b, _, err := statefile.ReadSnapshot(path, 65536)
	if err != nil {
		return NativeProfile{}, nil, ErrProfile
	}
	return parseNative(b)
}

func parseNative(b []byte) (NativeProfile, *routing.NativeRules, error) {
	var p NativeProfile
	var raw map[string]any
	bad := func() (NativeProfile, *routing.NativeRules, error) { return NativeProfile{}, nil, ErrProfile }
	if len(b) > 65536 || toml.Unmarshal(b, &raw) != nil || !canonicalKeys(raw) || toml.NewDecoder(bytes.NewReader(b)).DisallowUnknownFields().Decode(&p) != nil ||
		p.Format != NativeFormat || !slices.Contains([]string{"auto", "hy2", "trojan"}, p.Protocol) {
		return bad()
	}
	listen, e := netip.ParseAddrPort(p.Listen)
	if e != nil || !listen.Addr().IsLoopback() || listen.Addr().Is4In6() || listen.Addr().Zone() != "" || listen.Port() == 0 {
		return bad()
	}
	endpoint, e := routing.Normalize(p.Endpoint)
	if e != nil || endpoint != p.Endpoint {
		return bad()
	}
	if p.Protocol == "auto" {
		fallback, e := routing.Normalize(p.Fallback)
		a, _, _ := net.SplitHostPort(endpoint)
		z, _, _ := net.SplitHostPort(fallback)
		if e != nil || fallback != p.Fallback || a != z {
			return bad()
		}
	} else if p.Fallback != "" {
		return bad()
	}
	if _, e = routing.Normalize(net.JoinHostPort(p.ServerName, "443")); e != nil {
		return bad()
	}
	rules, e := routing.CompileNative(p.Proxy, p.Direct, p.Default, p.SteamDirect)
	if e != nil {
		return bad()
	}
	return p, rules, nil
}

// Only recognize the client schema. No old executable, credential store,
// certificate or learned-rule file is opened by this conversion.
type legacyClient struct {
	Schema int
	Local  struct {
		Listen string
		Port   int
	}
	Proxy struct {
		Server, Protocol  string
		Traffic           string `toml:"traffic_mode"`
		Hysteria2, Trojan struct{ Port int }
		TLS               struct {
			Name     string `toml:"server_name"`
			Cert     string `toml:"certificate_path"`
			Insecure bool
		}
	}
	Routing struct {
		Proxy   []string `toml:"proxy_domains"`
		Direct  []string `toml:"direct_domains"`
		Default string   `toml:"default_action"`
		Steam   bool     `toml:"steam_direct"`
		Server  bool     `toml:"server_direct"`
	}
}

type Migration struct {
	Profile  NativeProfile `json:"profile"`
	Traffic  string        `json:"previous_traffic_mode"`
	Skipped  []string      `json:"not_migrated"`
	Warnings []string      `json:"warnings"`
	content  []byte
}

func (m Migration) Bytes() []byte { return bytes.Clone(m.content) }

func MigrateClient(data []byte) (Migration, error) {
	bad := func() (Migration, error) { return Migration{}, errors.New("INVALID_LEGACY_CONFIG") }
	var c legacyClient
	c.Local.Listen = "127.0.0.1"
	c.Local.Port = 2080
	c.Proxy.Protocol = "hysteria2"
	c.Proxy.Traffic = "mixed"
	c.Proxy.Hysteria2.Port, c.Proxy.Trojan.Port = 443, 443
	c.Routing.Default = "proxy"
	c.Routing.Steam, c.Routing.Server = true, true
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	var raw map[string]any
	if len(data) > 1<<20 || toml.Unmarshal(data, &raw) != nil || toml.Unmarshal(data, &c) != nil || c.Schema != 1 || c.Proxy.Server == "" ||
		!slices.Contains([]string{"hysteria2", "auto", "trojan"}, c.Proxy.Protocol) ||
		!slices.Contains([]string{"mixed", "tun", "transparent", "system-proxy"}, c.Proxy.Traffic) {
		return bad()
	}
	if !canonicalKeys(raw) {
		return bad()
	}
	if _, ok := raw["proxy"].(map[string]any); !ok {
		return bad()
	}
	if _, ok := raw["schema"]; !ok {
		return bad()
	}
	if c.Proxy.TLS.Name == "" {
		c.Proxy.TLS.Name = c.Proxy.Server
	}
	m := Migration{Traffic: c.Proxy.Traffic}
	r, _ := raw["routing"].(map[string]any)
	if _, exists := r["proxy_domains"]; !exists {
		c.Routing.Proxy = slices.Clone(legacyProxyDomains)
	}
	ip, e := netip.ParseAddr(c.Local.Listen)
	if e != nil || ip.Zone() != "" {
		return bad()
	}
	if !ip.IsLoopback() || ip.Is4In6() {
		c.Local.Listen = "127.0.0.1"
		m.Warnings = append(m.Warnings, "local.listen → 127.0.0.1")
	}
	p := NativeProfile{Format: NativeFormat, Listen: net.JoinHostPort(c.Local.Listen, strconv.Itoa(c.Local.Port)), Protocol: c.Proxy.Protocol, ServerName: c.Proxy.TLS.Name, RequireCA: c.Proxy.TLS.Cert != "", SteamDirect: c.Routing.Steam, ServerDirect: c.Routing.Server, Default: c.Routing.Default, Proxy: c.Routing.Proxy, Direct: c.Routing.Direct}
	if p.Protocol == "hysteria2" {
		p.Protocol = "hy2"
	}
	endpoint := func(port int) string {
		value, _ := routing.Normalize(net.JoinHostPort(c.Proxy.Server, strconv.Itoa(port)))
		return value
	}
	p.Endpoint = endpoint(c.Proxy.Hysteria2.Port)
	if p.Protocol == "trojan" {
		p.Endpoint = endpoint(c.Proxy.Trojan.Port)
	}
	if p.Protocol == "auto" {
		p.Fallback = endpoint(c.Proxy.Trojan.Port)
	}
	if c.Proxy.TLS.Insecure {
		m.Warnings = append(m.Warnings, "TLS 验证已强制启用，请核对证书和服务器名称")
	}
	if p.RequireCA {
		m.Warnings = append(m.Warnings, "启动时需用 --ca 指定独立的 CA 证书")
	}
	if m.Traffic != "mixed" {
		m.Warnings = append(m.Warnings, "只启用本地应用代理，不自动更改系统代理或 TUN")
	}
	if p.Protocol == "auto" {
		m.Warnings = append(m.Warnings, "自动模式使用 HY2 主线路与 Trojan 备用线路")
	}
	m.Warnings = append(m.Warnings, "请单独提供出口密码，不导入旧凭据或密钥")
	m.Skipped = skippedLegacy(raw)
	b, e := toml.Marshal(p)
	if e != nil {
		return bad()
	}
	m.Profile, _, e = parseNative(b)
	if e != nil {
		return bad()
	}
	m.content = b
	return m, nil
}

// Legacy keys were lowercase. Reject case aliases instead of letting the
// case-insensitive struct decoder silently replace a validated field.
func canonicalKeys(raw map[string]any) bool {
	for k, v := range raw {
		if strings.ToLower(k) != k || strings.Contains(k, ".") {
			return false
		}
		if fields, ok := v.(map[string]any); ok && !canonicalKeys(fields) {
			return false
		}
	}
	return true
}

func skippedLegacy(raw map[string]any) []string {
	var skipped []string
	// Emit known field names only. Arbitrary map keys can contain confidential data.
	known := strings.Fields("schema local.listen local.port proxy.server proxy.protocol proxy.hysteria2.port proxy.trojan.port proxy.tls.server_name routing.proxy_domains routing.direct_domains routing.default_action routing.server_direct routing.steam_direct")
	omissions := strings.Fields("app local.probe_port proxy.traffic_mode proxy.credential_ref proxy.password proxy.trojan.multiplex proxy.tls.certificate_path proxy.tls.insecure proxy.selection routing.isolation_allowlist routing.rule_set routing.learn routing.update_interval_hours routing.allow_lan_in_isolation tun compat dns monitor maintain supervisor logging")
	var walk func(string, map[string]any)
	walk = func(prefix string, group map[string]any) {
		for key, value := range group {
			path := prefix + key
			switch {
			case slices.Contains(known, path):
				continue
			case slices.Contains(omissions, path):
				skipped = append(skipped, path)
			case slices.Contains([]string{"local", "proxy", "proxy.hysteria2", "proxy.trojan", "proxy.tls", "routing"}, path):
				if sub, ok := value.(map[string]any); ok {
					walk(path+".", sub)
				}
			default:
				skipped = append(skipped, "其他未识别字段")
			}
		}
	}
	walk("", raw)
	slices.Sort(skipped)
	return slices.Compact(skipped)
}
