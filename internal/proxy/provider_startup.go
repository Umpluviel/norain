package proxy

import (
	"errors"
	"norain.local/norain/internal/identity"
	"os"
	"path/filepath"
)

// Keep the strict provider.key schema readable across versions.
// A pause marker is fail-closed, including unreadable or damaged markers.
func (p *Provider) pauseFile() string { return filepath.Join(filepath.Dir(p.file), "provider-paused") }
func (p *Provider) autoStart() bool   { _, e := os.Lstat(p.pauseFile()); return os.IsNotExist(e) }
func (p *Provider) Startup() (bool, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cfg, e := readProvider(p.file, p.roster)
	active := e == nil && cfg.Port != 0
	return active, active && p.autoStart()
}
func (p *Provider) StartupError() string { p.mu.RLock(); defer p.mu.RUnlock(); return p.startupError }
func (p *Provider) SetStartup(on bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg, e := readProvider(p.file, p.roster)
	if e != nil {
		return e
	}
	if cfg.Port == 0 {
		return errors.New("仅已注册的本机出口可以设置自动启动")
	}
	if !on {
		return identity.Write(p.pauseFile(), true)
	}
	if err := os.Remove(p.pauseFile()); !os.IsNotExist(err) {
		return err
	}
	return nil
}
func (p *Provider) Resume() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg, e := readProvider(p.file, p.roster)
	if e != nil {
		return e
	}
	if cfg.Port == 0 || cfg.prune(p.me, p.roster) {
		return errors.New("请重新核对出口授权")
	}
	if p.stop != nil {
		return nil
	}
	if err := p.start(cfg); err != nil {
		p.close()
		return err
	}
	p.startupError = ""
	p.syncFirewall(false)
	if cfg.Public.managed() {
		p.scheduleRenewalLocked()
	}
	return nil
}
