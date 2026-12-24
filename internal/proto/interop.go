package proto

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

type EndpointProfile struct {
	Name     string `json:"name,omitempty" toml:"name,omitempty"`
	Protocol string `json:"protocol" toml:"protocol"`
	Host     string `json:"host" toml:"host"`
	Port     int    `json:"port" toml:"port"`
	Username string `json:"username,omitempty" toml:"username,omitempty"`
	Password string `json:"password,omitempty" toml:"password,omitempty"`
	TLS      bool   `json:"tls" toml:"tls"`
	UDP      bool   `json:"udp" toml:"udp"`
	CAFile   string `json:"ca_file,omitempty" toml:"ca_file,omitempty"`
	Target   string `json:"target,omitempty" toml:"target,omitempty"`
}

func (p EndpointProfile) Endpoint() string {
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

func (p EndpointProfile) Validate() error {
	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	if !slices.Contains(SupportedProtocols, proto) {
		return errors.New("UNSUPPORTED")
	}
	if strings.TrimSpace(p.Host) == "" || p.Port < 1 || p.Port > 65535 {
		return errors.New("INVALID_ARGUMENT")
	}
	if (p.Username == "") != (p.Password == "") {
		return errors.New("INVALID_ARGUMENT")
	}
	if proto == ProtocolHTTPS && !p.TLS {
		return errors.New("INVALID_ARGUMENT")
	}
	if p.Target != "" {
		if _, err := NormalizeHostPort(p.Target); err != nil {
			return err
		}
	}
	return nil
}

func (p EndpointProfile) Redacted() EndpointProfile {
	out := p
	if out.Password != "" {
		out.Password = "[redacted]"
	}
	return out
}

func Import(format string, data []byte) (EndpointProfile, []string, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	text := strings.TrimSpace(string(data))
	if text == "" {
		return EndpointProfile{}, nil, errors.New("INVALID_ARGUMENT")
	}
	switch format {
	case "url":
		return importURL(text)
	case "mihomo":
		return importMihomo(text)
	case "toml":
		return importTOML(data)
	default:
		return EndpointProfile{}, nil, errors.New("UNSUPPORTED")
	}
}

func importURL(raw string) (EndpointProfile, []string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return EndpointProfile{}, nil, errors.New("INVALID_ARGUMENT")
	}
	scheme := strings.ToLower(u.Scheme)
	var p EndpointProfile
	var warnings []string
	switch scheme {
	case "http":
		p.Protocol = ProtocolHTTP
	case "https":
		p.Protocol = ProtocolHTTPS
		p.TLS = true
	case "socks5", "socks5h":
		p.Protocol = ProtocolSOCKS5
		if scheme == "socks5h" {
			warnings = append(warnings, "socks5h normalized to socks5 with remote DNS resolution")
		}
	case "tcp":
		p.Protocol = ProtocolTCP
	default:
		return EndpointProfile{}, nil, errors.New("UNSUPPORTED")
	}
	host := u.Hostname()
	portStr := u.Port()
	if host == "" || portStr == "" {
		return EndpointProfile{}, nil, errors.New("INVALID_ARGUMENT")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return EndpointProfile{}, nil, errors.New("INVALID_ARGUMENT")
	}
	p.Host = host
	p.Port = port
	if u.User != nil {
		p.Username = u.User.Username()
		p.Password, _ = u.User.Password()
		if p.Password == "" && p.Username != "" {
			return EndpointProfile{}, nil, errors.New("INVALID_ARGUMENT")
		}
	}
	if p.Name == "" {
		p.Name = p.Protocol + "-" + strconv.Itoa(p.Port)
	}
	return p, warnings, p.Validate()
}

func importMihomo(text string) (EndpointProfile, []string, error) {
	var p EndpointProfile
	var warnings []string
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || line == "proxies:" {
			continue
		}
		line = strings.TrimPrefix(line, "- ")
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.Trim(strings.TrimSpace(v), "\"'")
		switch k {
		case "name":
			p.Name = v
		case "type":
			switch strings.ToLower(v) {
			case "http":
				p.Protocol = ProtocolHTTP
			case "socks5":
				p.Protocol = ProtocolSOCKS5
			default:
				return EndpointProfile{}, nil, errors.New("UNSUPPORTED")
			}
		case "server":
			p.Host = v
		case "port":
			port, err := strconv.Atoi(v)
			if err != nil {
				return EndpointProfile{}, nil, errors.New("INVALID_ARGUMENT")
			}
			p.Port = port
		case "username":
			p.Username = v
		case "password":
			p.Password = v
		case "tls":
			p.TLS = strings.EqualFold(v, "true")
		case "udp":
			p.UDP = strings.EqualFold(v, "true")
		case "skip-cert-verify":
			if strings.EqualFold(v, "true") {
				return EndpointProfile{}, nil, errors.New("POLICY_DENIED")
			}
		default:
			warnings = append(warnings, fmt.Sprintf("unmapped mihomo field: %s", k))
		}
	}
	if p.Protocol == ProtocolHTTP && p.TLS {
		p.Protocol = ProtocolHTTPS
	}
	if p.Protocol == ProtocolSOCKS5 && p.TLS {
		return EndpointProfile{}, nil, errors.New("UNSUPPORTED")
	}
	return p, warnings, p.Validate()
}

type tomlDoc struct {
	Endpoint EndpointProfile `toml:"endpoint"`
}

func importTOML(data []byte) (EndpointProfile, []string, error) {
	var doc tomlDoc
	if err := toml.Unmarshal(data, &doc); err != nil {
		return EndpointProfile{}, nil, errors.New("INVALID_ARGUMENT")
	}
	p := doc.Endpoint
	if strings.EqualFold(p.Protocol, ProtocolHTTPS) {
		p.TLS = true
	}
	return p, nil, p.Validate()
}

func Export(format string, p EndpointProfile) (string, []string, error) {
	if err := p.Validate(); err != nil {
		return "", nil, err
	}
	format = strings.ToLower(strings.TrimSpace(format))
	var warnings []string
	if p.Password != "" {
		warnings = append(warnings, "exported config contains credentials; restrict file permissions")
	}
	switch format {
	case "url":
		u := url.URL{
			Scheme: p.Protocol,
			Host:   p.Endpoint(),
		}
		if p.Username != "" {
			u.User = url.UserPassword(p.Username, p.Password)
		}
		if p.Protocol == ProtocolSOCKS5 && p.UDP {
			warnings = append(warnings, "proxy URL format cannot express UDP ASSOCIATE capability explicitly")
		}
		if p.CAFile != "" {
			warnings = append(warnings, "proxy URL format cannot embed ca_file path; pass --proxy-cacert separately")
		}
		return u.String(), warnings, nil
	case "mihomo":
		if p.Protocol == ProtocolTCP {
			return "", nil, errors.New("UNSUPPORTED")
		}
		name := p.Name
		if name == "" {
			name = "norain-" + p.Protocol
		}
		mType := p.Protocol
		if mType == ProtocolHTTPS {
			mType = "http"
		}
		var b strings.Builder
		b.WriteString("proxies:\n")
		fmt.Fprintf(&b, "  - name: %q\n", name)
		fmt.Fprintf(&b, "    type: %s\n", mType)
		fmt.Fprintf(&b, "    server: %s\n", p.Host)
		fmt.Fprintf(&b, "    port: %d\n", p.Port)
		if p.Protocol == ProtocolHTTPS {
			b.WriteString("    tls: true\n")
			b.WriteString("    skip-cert-verify: false\n")
		}
		if p.Protocol == ProtocolSOCKS5 && p.UDP {
			b.WriteString("    udp: true\n")
		}
		if p.Username != "" {
			fmt.Fprintf(&b, "    username: %q\n", p.Username)
			fmt.Fprintf(&b, "    password: %q\n", p.Password)
		}
		if p.CAFile != "" {
			warnings = append(warnings, "mihomo snippet references external CA; configure system/custom CA separately")
		}
		return b.String(), warnings, nil
	case "toml":
		b, err := toml.Marshal(tomlDoc{Endpoint: p})
		if err != nil {
			return "", nil, err
		}
		return string(b), warnings, nil
	default:
		return "", nil, errors.New("UNSUPPORTED")
	}
}

// ExportStandalone writes a Mode D self-contained bundle that works after Norain exits.
func ExportStandalone(outDir string, p EndpointProfile, allow []string, dryRun bool) (map[string]any, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if outDir == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	urlText, urlWarn, err := Export("url", p)
	if err != nil {
		return nil, err
	}
	tomlText, _, err := Export("toml", p)
	if err != nil {
		return nil, err
	}
	files := map[string]string{
		"client.url":    urlText + "\n",
		"endpoint.toml": tomlText,
	}
	warnings := slices.Clone(urlWarn)
	if p.Protocol != ProtocolTCP {
		mihomoText, mWarn, err := Export("mihomo", p)
		if err != nil {
			return nil, err
		}
		files["mihomo.yaml"] = mihomoText
		warnings = append(warnings, mWarn...)
	}

	serverCfg := map[string]any{
		"protocol":      p.Protocol,
		"listen":        p.Endpoint(),
		"allow":         allow,
		"tls":           p.TLS,
		"udp":           p.UDP,
		"auth_required": p.Username != "",
	}
	if p.CAFile != "" {
		serverCfg["ca_file"] = p.CAFile
	}
	srvBytes, _ := json.MarshalIndent(serverCfg, "", "  ")
	files["server.json"] = string(srvBytes) + "\n"

	trustNote := "Plaintext transport; do not send unencrypted secrets over untrusted networks."
	if p.Protocol == ProtocolHTTPS {
		trustNote = "TLS 1.3 encrypted proxy hop; client verifies proxy certificate against configured CA."
	}
	curlCmd := fmt.Sprintf("curl --proxy %s http://<target>/", urlText)
	if p.Protocol == ProtocolHTTPS && p.CAFile != "" {
		curlCmd = fmt.Sprintf("curl --proxy %s --proxy-cacert %s http://<target>/", urlText, p.CAFile)
	} else if p.Protocol == ProtocolTCP {
		curlCmd = fmt.Sprintf("nc %s %d", p.Host, p.Port)
	}
	readme := fmt.Sprintf(`# Norain Mode D Standalone Bundle

- Protocol: %s
- Endpoint: %s
- Norain Runtime Required: false
- Trust Boundary: %s

## Files
- server.json: Independent server configuration
- client.url: Standard proxy URL for curl or compatible clients
- endpoint.toml: Structured endpoint configuration
- manifest.json: File checksums and dependency manifest

## Example Client Command (After Norain Exits)
%s
`, p.Protocol, p.Endpoint(), trustNote, curlCmd)
	files["README.md"] = readme

	checksums := map[string]string{}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		checksums[name] = fmt.Sprintf("%x", sha256.Sum256([]byte(files[name])))
	}
	manifest := map[string]any{
		"mode":                    "D",
		"protocol":                p.Protocol,
		"endpoint":                p.Endpoint(),
		"norain_runtime_required": false,
		"contains_credentials":    p.Password != "",
		"trust_boundary":          trustNote,
		"files":                   checksums,
		"warnings":                warnings,
	}
	mBytes, _ := json.MarshalIndent(manifest, "", "  ")
	files["manifest.json"] = string(mBytes) + "\n"
	names = append(names, "manifest.json")
	slices.Sort(names)

	result := map[string]any{
		"mode":                    "D",
		"protocol":                p.Protocol,
		"out_dir":                 outDir,
		"applied":                 !dryRun,
		"norain_runtime_required": false,
		"contains_credentials":    p.Password != "",
		"files":                   names,
		"warnings":                warnings,
	}
	if dryRun {
		return result, nil
	}
	if err := os.MkdirAll(outDir, 0700); err != nil {
		return nil, err
	}
	for _, name := range names {
		perm := os.FileMode(0644)
		if p.Password != "" && (name == "client.url" || name == "mihomo.yaml" || name == "endpoint.toml") {
			perm = 0600
		}
		if err := os.WriteFile(filepath.Join(outDir, name), []byte(files[name]), perm); err != nil {
			return nil, err
		}
	}
	return result, nil
}
