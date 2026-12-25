package proto

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
)

// EngineInfo declares external engine dependencies, licenses, and availability
// (per README Section 01.1: never silently install external services).
type EngineInfo struct {
	Protocol   string `json:"protocol"`
	Binary     string `json:"binary"`
	Installed  bool   `json:"installed"`
	Path       string `json:"path,omitempty"`
	License    string `json:"license"`
	Privileges string `json:"privileges"`
	MissingErr string `json:"missing_behavior"`
}

func ProbeExternalEngines() []EngineInfo {
	specs := []EngineInfo{
		{Protocol: "WireGuard", Binary: "wg", License: "GPLv2 / MIT", Privileges: "Admin/CAP_NET_ADMIN for TUN", MissingErr: "ENGINE_NOT_INSTALLED (config export still works)"},
		{Protocol: "OpenVPN", Binary: "openvpn", License: "GPLv2", Privileges: "Admin/root + TAP/TUN driver", MissingErr: "ENGINE_NOT_INSTALLED (ovpn export still works)"},
		{Protocol: "IKEv2/IPsec", Binary: "swanctl", License: "GPLv2 / OS Built-in", Privileges: "Admin/root", MissingErr: "ENGINE_NOT_INSTALLED (profile export still works)"},
		{Protocol: "Hysteria2", Binary: "hysteria", License: "MIT", Privileges: "Unprivileged user", MissingErr: "Optional reference executable absent (standard HY2 core is built in)"},
		{Protocol: "SSH", Binary: "ssh", License: "BSD", Privileges: "Unprivileged user", MissingErr: "ENGINE_NOT_INSTALLED"},
	}
	for i := range specs {
		if p, err := exec.LookPath(specs[i].Binary); err == nil {
			specs[i].Installed = true
			specs[i].Path = p
		}
	}
	return specs
}

// ExportWireGuard generates a standalone WireGuard .conf file (Mode D compatible).
func ExportWireGuard(privKeyRef, addressCIDR, peerPubKey, endpoint, allowedIPs string) (string, error) {
	if privKeyRef == "" || addressCIDR == "" || peerPubKey == "" || endpoint == "" {
		return "", errors.New("INVALID_ARGUMENT")
	}
	if allowedIPs == "" {
		allowedIPs = "10.199.0.0/16"
	}
	return fmt.Sprintf(`[Interface]
# Replace PrivateKey with local key from %s (never commit private keys)
PrivateKey = <INSERT_LOCAL_PRIVATE_KEY>
Address = %s

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = %s
PersistentKeepalive = 25
`, privKeyRef, addressCIDR, peerPubKey, endpoint, allowedIPs), nil
}

// ExportOpenVPN generates a standalone OpenVPN 2.6 .ovpn client profile.
func ExportOpenVPN(host string, port int, protoMode, caFile string) (string, error) {
	if host == "" || port < 1 || port > 65535 {
		return "", errors.New("INVALID_ARGUMENT")
	}
	if protoMode == "" {
		protoMode = "udp"
	}
	if caFile == "" {
		caFile = "ca.crt"
	}
	return fmt.Sprintf(`client
dev tun
proto %s
remote %s %d
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.3
ca %s
verb 3
`, protoMode, host, port, caFile), nil
}

// ExportHysteria2URI generates a standard hy2:// URI (strictly verifying certificates).
func ExportHysteria2URI(auth, host string, port int, sni, tag string) (string, error) {
	if !validHYPassword(auth) || host == "" || port < 1 || port > 65535 || strings.ContainsAny(host, " /?#@") {
		return "", errors.New("INVALID_ARGUMENT")
	}
	if sni == "" {
		sni = host
	}
	u := url.URL{Scheme: "hy2", Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: "/", User: url.User(auth), RawQuery: url.Values{"sni": {sni}, "insecure": {"0"}}.Encode(), Fragment: strings.TrimSpace(tag)}
	return u.String(), nil
}
