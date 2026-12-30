package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"norain.local/norain/internal/identity"
)

// All fields except the published TLS pair are protected by Provider.mu.
// Keep account and server keys out of provider.key, control replies and logs.
type tlsRecord struct {
	Options                  TLSOptions
	Account, Chain, Key      []byte
	LastAttempt, NextRenewal time.Time
	LastResult, LastError    string
}

type certificateManager struct {
	record     tlsRecord
	loadError  error
	live       *atomic.Pointer[tls.Certificate]
	timer      *time.Timer
	cancel     context.CancelFunc
	generation uint64
	closed     bool
	work       sync.WaitGroup
}

func (o TLSOptions) public() Public {
	return Public{Bind: o.Bind, Host: o.Host, Port: o.Port, HTTPS: o.HTTPS, Cert: managedTLSFile, Key: managedTLSFile}
}
func (c Public) managed() bool { return c.Cert == managedTLSFile && c.Key == managedTLSFile }

func (p *Provider) tlsFile() string { return filepath.Join(filepath.Dir(p.file), "acme.key") }

func readTLS(dir string) (tlsRecord, error) {
	path := filepath.Join(dir, "acme.key")
	bad := errors.New("acme.key 无效，请核对证书及配置文件")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return tlsRecord{}, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		return tlsRecord{}, bad
	}
	raw, err := identity.ReadFile(path)
	var r tlsRecord
	if err != nil || !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &r) != nil {
		return tlsRecord{}, bad
	}
	if r.Options.Challenge == "dns-01" && len(r.Options.DNSHookHash) != 64 {
		return tlsRecord{}, bad
	}
	opt, err := normalizeTLSOptions(r.Options)
	if err != nil || opt != r.Options {
		return tlsRecord{}, bad
	}
	if _, err = opt.public().bindIP(); err != nil {
		return tlsRecord{}, bad
	}
	if _, err = x509.ParseECPrivateKey(r.Account); err != nil {
		return tlsRecord{}, bad
	}
	if len(r.Chain) > 0 || len(r.Key) > 0 {
		cert, err := tls.X509KeyPair(r.Chain, r.Key)
		if err != nil {
			return tlsRecord{}, bad
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil || leaf.VerifyHostname(r.Options.Host) != nil {
			return tlsRecord{}, bad
		}
	}
	return r, nil
}

// Offline validation never signs an order, invokes hooks or requires a live
// certificate. An expired but intact keypair must remain recoverable.
func ValidateTLS(dir string) error {
	_, err := readTLS(dir)
	return err
}

// publicTLSConfig is called with the provider lock held before either
// public listener starts. Both listeners read one atomic certificate slot.
func (p *Provider) publicTLSConfig(c Public) (*tls.Config, error) {
	var cert tls.Certificate
	var err error
	if c.managed() {
		r := p.certs.record
		if p.certs.loadError != nil || r.Options.public() != c {
			return nil, errors.New("托管证书与公网入口不匹配")
		}
		cert, err = tls.X509KeyPair(r.Chain, r.Key)
	} else {
		cert, err = tls.LoadX509KeyPair(c.Cert, c.Key)
	}
	if err != nil {
		return nil, err
	}
	if err = verifyServerCertificate(&cert, c.Host, p.testTLSRoots); err != nil {
		return nil, err
	}
	live := new(atomic.Pointer[tls.Certificate])
	live.Store(&cert)
	p.certs.live = live
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		current := live.Load()
		if !time.Now().Before(current.Leaf.NotAfter) {
			return nil, errors.New("公网入口证书已过期")
		}
		return current, nil
	}}, nil
}

func (p *Provider) TLSStatus() TLSStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	m := &p.certs
	r := m.record
	pub := p.cfg.Public
	s := TLSStatus{Renewing: m.cancel != nil}
	if m.loadError != nil {
		s.LastError = m.loadError.Error()
	}
	if pub.managed() || (pub.Host == "" && r.Options.Host != "") || s.Renewing {
		s.Managed = pub.managed() || s.Renewing || m.timer != nil
		pub = r.Options.public()
		s.Directory, s.Challenge = r.Options.Directory, r.Options.Challenge
		s.LastAttempt, s.LastResult, s.LastError, s.NextRenewal = r.LastAttempt, r.LastResult, r.LastError, r.NextRenewal
		if !s.Managed {
			s.NextRenewal = time.Time{}
		}
		if m.live == nil && len(r.Chain) > 0 {
			if pair, e := tls.X509KeyPair(r.Chain, r.Key); e == nil {
				if leaf, e := x509.ParseCertificate(pair.Certificate[0]); e == nil {
					s.NotAfter = leaf.NotAfter
				}
			}
		}
	}
	s.Host, s.Bind, s.Port, s.HTTPS = pub.Host, pub.Bind, pub.Port, pub.HTTPS
	if m.live != nil {
		s.NotAfter = m.live.Load().Leaf.NotAfter
		s.Active = p.stop != nil && time.Now().Before(s.NotAfter)
	}
	if s.LastResult == "申请中" && !s.Renewing {
		s.LastResult = "已中断"
	}
	if !s.NotAfter.IsZero() {
		remaining := time.Until(s.NotAfter)
		s.DaysLeft = int(remaining / (24 * time.Hour))
		if remaining < 0 && s.DaysLeft == 0 {
			s.DaysLeft = -1
		}
	}
	if !s.Active && s.LastError == "" && s.Host != "" {
		s.LastError = p.startupError
	}
	return s
}

func (p *Provider) IssueTLS(ctx context.Context, opt TLSOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// The CLI cannot choose an executable digest on behalf of the local node.
	opt.DNSHookHash = ""
	o, err := normalizeTLSOptions(opt)
	if err != nil {
		return err
	}
	ip, err := o.public().bindIP()
	if err != nil {
		return err
	}
	if !localACMEAddress(ip) {
		return errors.New("请将 -bind 设为本机物理网卡 IP，公网映射地址应使用 -public-ip")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.certs.loadError != nil {
		return p.certs.loadError
	}
	cfg, err := readProvider(p.file, p.roster)
	if err != nil {
		return err
	}
	if cfg.Port != 0 && p.cfg.Port == 0 && !cfg.Public.managed() {
		return errors.New("请先恢复已登记的本机出口，避免覆盖现有设置")
	}
	if cur := cfg.Public; cur.Host != "" && (cur.Host != o.Host || cur.Bind != o.Bind || cur.HTTPS != o.HTTPS || cur.Port != o.Port) {
		return errors.New("请先撤销原公网入口及订阅，再更改主机或端口")
	}
	return p.beginOrderLocked(o)
}

func localACMEAddress(ip netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if a, e := netip.ParsePrefix(addr.String()); e == nil && a.Addr().Unmap() == ip.Unmap() {
			return true
		}
	}
	return false
}

func (p *Provider) RenewTLS(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.certs.loadError != nil {
		return p.certs.loadError
	}
	if p.certs.record.Options.Host == "" {
		return errors.New("尚未配置托管证书")
	}
	cfg, err := readProvider(p.file, p.roster)
	if err != nil {
		return err
	}
	if !cfg.Public.managed() {
		return errors.New("当前未登记托管入口，请使用 tls issue 确认申请")
	}
	if p.cfg.Port == 0 && !p.autoStart() {
		return errors.New("已暂停的出口须先恢复或重新申请")
	}
	return p.beginOrderLocked(p.certs.record.Options)
}

func (p *Provider) cancelOrderLocked() {
	m := &p.certs
	m.generation++
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
}

func (p *Provider) scheduleRenewalLocked() {
	m := &p.certs
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	if m.closed || m.cancel != nil || m.loadError != nil || m.record.Options.Host == "" || p.ctx.Err() != nil {
		return
	}
	when := m.record.NextRenewal
	if when.IsZero() {
		when = time.Now()
	}
	var timer *time.Timer
	timer = time.AfterFunc(time.Until(when), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if m.timer != timer || m.closed || p.ctx.Err() != nil {
			return
		}
		m.timer = nil
		// An orphaned account file alone must never reopen a withdrawn exit.
		cfg, err := readProvider(p.file, p.roster)
		if err != nil || cfg.Public != m.record.Options.public() || (p.cfg.Port == 0 && !p.autoStart()) {
			return
		}
		if err = p.beginOrderLocked(m.record.Options); err != nil {
			m.record.LastError = err.Error()
			m.record.NextRenewal = time.Now().UTC().Add(time.Hour)
			p.scheduleRenewalLocked()
		}
	})
	m.timer = timer
}

func (p *Provider) beginOrderLocked(opt TLSOptions) error {
	m := &p.certs
	if m.closed || p.ctx.Err() != nil {
		return errors.New("节点已停止")
	}
	if m.cancel != nil {
		return errors.New("正在申请证书，请等待本次任务完成")
	}
	if opt.Challenge == "dns-01" {
		if err := verifyDNSHook(opt); err != nil {
			return err
		}
	}
	r := m.record
	if r.Options.Host != opt.Host {
		r.Chain = nil
		r.Key = nil
	}
	if r.Options.Directory != opt.Directory || len(r.Account) == 0 {
		key, err := generateACMEKey()
		if err != nil {
			return err
		}
		r.Account = key
	}
	r.Options = opt
	r.LastAttempt = time.Now().UTC()
	r.LastResult = "申请中"
	r.LastError = ""
	r.NextRenewal = r.LastAttempt.Add(time.Hour)
	if err := identity.Write(p.tlsFile(), r); err != nil {
		return errors.New("无法安全保存 ACME 账户")
	}
	p.cancelOrderLocked()
	m.record = r
	generation := m.generation
	ctx, cancel := context.WithTimeout(p.ctx, 8*time.Minute)
	m.cancel = cancel
	m.work.Add(1)
	go func() {
		defer m.work.Done()
		defer cancel()
		chain, key, err := requestACME(ctx, opt, r.Account, p.testTLSRoots)
		p.mu.Lock()
		defer p.mu.Unlock()
		if m.closed || generation != m.generation || p.ctx.Err() != nil {
			return
		}
		m.cancel = nil
		if err == nil {
			err = p.publishCertificateLocked(chain, key)
		}
		if err != nil {
			m.record.LastError = briefTLSError(err)
			m.record.LastResult = "失败"
			m.record.NextRenewal = time.Now().UTC().Add(time.Hour)
			if e := identity.Write(p.tlsFile(), m.record); e != nil {
				m.record.LastError += "，未能保存申请状态"
			}
		}
		if p.cfg.Public.managed() || p.certs.record.Options.public() == p.savedPublicLocked() {
			p.scheduleRenewalLocked()
		}
	}()
	return nil
}

func (p *Provider) savedPublicLocked() Public {
	cfg, _ := readProvider(p.file, p.roster)
	return cfg.Public
}

func briefTLSError(err error) string {
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len([]rune(s)) > 384 {
		s = string([]rune(s)[:384]) + "…"
	}
	return s
}

func (p *Provider) publishCertificateLocked(chain, key []byte) error {
	m := &p.certs
	r := m.record
	cert, e := tls.X509KeyPair(chain, key)
	if e != nil {
		return errors.New("ACME 返回的密钥和证书不匹配")
	}
	if e = verifyServerCertificate(&cert, r.Options.Host, p.testTLSRoots); e != nil {
		return fmt.Errorf("证书链验证失败: %w", e)
	}
	r.Chain, r.Key = chain, key
	r.LastError = ""
	r.LastResult = "已更新"
	// Renew in the final third of the lifetime, including short-lived IP certs.
	r.NextRenewal = cert.Leaf.NotAfter.Add(-cert.Leaf.NotAfter.Sub(cert.Leaf.NotBefore) / 3).UTC()
	if !r.NextRenewal.After(time.Now()) {
		r.NextRenewal = time.Now().UTC().Add(time.Hour)
	}
	next, err := readProvider(p.file, p.roster)
	if err != nil {
		return err
	}
	if next.Port != 0 && next.prune(p.me, p.roster) {
		return errors.New("成员授权已变更，请重新核对出口")
	}
	if next.Port == 0 {
		next = Config{Version: p.roster.Version, Port: 1080, Name: p.me.Name, Members: map[string]Grant{}}
	}
	if next.Public.Host != "" && (next.Public.Host != r.Options.Host || next.Public.Bind != r.Options.Bind || next.Public.HTTPS != r.Options.HTTPS || next.Public.Port != r.Options.Port) {
		return errors.New("签发期间入口配置已更改")
	}
	if next.Tickets == nil {
		next.Tickets = map[string]Ticket{}
	}
	next.Public = r.Options.public()
	if err = identity.Write(p.tlsFile(), r); err != nil {
		return errors.New("未能保存新证书，保留原入口")
	}
	m.record = r
	if p.cfg.Public == next.Public && m.live != nil {
		// No restart, no dropped tunnels or tickets; only new TLS handshakes
		// observe the new certificate.
		m.live.Store(&cert)
		return nil
	}
	return p.replaceConfigLocked(next, p.cfg)
}
