package proxy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"norain.local/norain/internal/identity"
)

const defaultACMEDirectory = "https://acme-v02.api.letsencrypt.org/directory"
const managedTLSFile = "norain:acme.key"

type TLSOptions struct {
	Host, Bind, PublicIP, Email, Directory, Challenge, DNSHook string
	DNSHookHash                                                string
	Port, HTTPS                                                uint16
	AgreeTOS                                                   bool
}

type TLSStatus struct {
	Host, Bind, Directory, Challenge, LastError, LastResult string
	Port, HTTPS                                             uint16
	Managed, Renewing, Active                               bool
	DaysLeft                                                int
	NotAfter, LastAttempt, NextRenewal                      time.Time
}

func publicAddr(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	ip = ip.Unmap()
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || identity.IsVirtualIP(ip) || ip.Zone() != "" || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return netip.Addr{}, errors.New("请用 -public-ip 指定外部可达的公网 IP，或用 -host 提供域名")
	}
	return ip, nil
}

func normalizeTLSOptions(o TLSOptions) (TLSOptions, error) {
	if !o.AgreeTOS {
		return o, errors.New("请先核对 CA 服务条款，确认后使用 -agree-tos")
	}
	if o.Port == 0 {
		o.Port = 1443
	}
	if o.HTTPS == 0 {
		o.HTTPS = 8443
	}
	bind, e := netip.ParseAddr(o.Bind)
	if e != nil || !bind.Unmap().IsGlobalUnicast() || identity.IsVirtualIP(bind) || bind.Zone() != "" || o.Port == o.HTTPS {
		return o, errors.New("请指定物理网卡 IP 和两个不同的服务端口")
	}
	if o.Directory == "" {
		o.Directory = defaultACMEDirectory
	}
	u, err := url.Parse(o.Directory)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return o, errors.New("ACME 目录必须是有效 HTTPS 地址，不能包含凭据、查询或片段")
	}
	if o.Email != "" {
		addr, e := mail.ParseAddress(o.Email)
		if e != nil || addr.Address != o.Email || strings.ContainsAny(o.Email, "?&#") {
			return o, errors.New("请填写有效的证书联系人邮件地址")
		}
	}
	if o.Host == "" {
		if o.Challenge == "dns-01" {
			return o, errors.New("DNS-01 需要可写入 TXT 记录的自有域名，请用 -host 指定")
		}
		if o.PublicIP == "" {
			o.PublicIP = o.Bind
		}
		ip, e := publicAddr(o.PublicIP)
		if e != nil {
			return o, e
		}
		o.Host = strings.NewReplacer(".", "-", ":", "-").Replace(ip.String()) + ".sslip.io"
		if ip.Is6() && strings.HasSuffix(ip.String(), "::") {
			o.Host = strings.ReplaceAll(ip.StringExpanded(), ":", "-") + ".sslip.io"
		}
	} else if ip, e := netip.ParseAddr(o.Host); e == nil {
		if _, e = publicAddr(o.Host); e != nil {
			return o, e
		}
		o.Host = ip.Unmap().String()
	} else {
		name, e := idna.Lookup.ToASCII(strings.TrimSuffix(o.Host, "."))
		if e != nil || !strings.Contains(name, ".") || len(name) > 253 || strings.ContainsAny(name, "*/:@ ") {
			return o, errors.New("请提供有效的完整域名或公网 IP")
		}
		for _, part := range strings.Split(name, ".") {
			if part == "" || len(part) > 63 {
				return o, errors.New("域名标签为空或过长")
			}
		}
		o.Host = strings.ToLower(name)
	}
	if o.Challenge == "" {
		o.Challenge = "http-01"
	}
	if o.Challenge != "dns-01" && (o.DNSHook != "" || o.DNSHookHash != "") {
		return o, errors.New("仅 DNS-01 可指定 DNS 程序")
	}
	switch o.Challenge {
	case "http-01", "tls-alpn-01":
		port := uint16(80)
		if o.Challenge == "tls-alpn-01" {
			port = 443
		}
		if o.HTTPS == port || o.Port == port {
			return o, fmt.Errorf("%s 验证需要独占 TCP %d，请更改服务端口", o.Challenge, port)
		}
	case "dns-01":
		if _, e := netip.ParseAddr(o.Host); e == nil {
			return o, errors.New("IP 证书请使用 HTTP-01 或 TLS-ALPN-01")
		}
		if !filepath.IsAbs(o.DNSHook) || (runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(o.DNSHook), ".exe")) {
			return o, errors.New("DNS-01 需要可信可执行程序的绝对路径")
		}
		if o.DNSHookHash == "" {
			o.DNSHookHash, err = hookHash(o.DNSHook)
			if err != nil {
				return o, err
			}
		}
	default:
		return o, errors.New("不支持此验证方式")
	}
	return o, nil
}

func hookHash(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode()&0111 == 0) {
		return "", errors.New("DNS 程序必须是可执行的普通文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("无法打开 DNS 程序")
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", errors.New("无法读取 DNS 程序")
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func verifyDNSHook(opt TLSOptions) error {
	digest, err := hookHash(opt.DNSHook)
	if err != nil {
		return err
	}
	if digest != opt.DNSHookHash {
		return errors.New("DNS 程序已更改，请核实后重新签发")
	}
	return nil
}
