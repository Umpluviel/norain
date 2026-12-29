package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"norain.local/norain/internal/identity"
)

const internetSettings = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"
const manualMarker = "Norain3ProxyLease"
const manualFile = "manual-proxy-lease.json"

func notifyInternetSettings() {
	option := windows.NewLazySystemDLL("wininet.dll").NewProc("InternetSetOptionW")
	option.Call(0, 39, 0, 0)
	option.Call(0, 37, 0, 0)
}

// A profile checkpoint alone is never authority to enable the user's proxy.
// The random marker in the original user's settings, exact disabled state,
// server fingerprint and registry revision must also agree.
type manualLease struct {
	Token, Fingerprint string
	Revision           int64
}
type manualState struct {
	token, server string
	enabled       bool
	revision      int64
}
type manualStore interface {
	read() (manualState, error)
	mark(string) error
	enable(bool) error
	close()
}
type settingsKey struct{ registry.Key }

func openSettings() (manualStore, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettings, registry.QUERY_VALUE|registry.SET_VALUE)
	return settingsKey{key}, err
}
func (k settingsKey) close() { k.Close() }
func (k settingsKey) read() (manualState, error) {
	var state manualState
	info, err := k.Stat()
	if err != nil {
		return state, err
	}
	state.revision = info.ModTime().UnixNano()
	readString := func(name string) (string, error) {
		val, _, err := k.GetStringValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			return "", nil
		}
		return val, err
	}
	if state.token, err = readString(manualMarker); err != nil {
		return state, err
	}
	if state.server, err = readString("ProxyServer"); err != nil {
		return state, err
	}
	value, typ, err := k.GetIntegerValue("ProxyEnable")
	if errors.Is(err, registry.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if typ != registry.DWORD || value > 1 {
		return state, errors.New("系统手动代理状态无效")
	}
	state.enabled = value == 1
	after, err := k.Stat()
	if err != nil {
		return state, err
	}
	if after.ModTime().UnixNano() != state.revision {
		return state, errors.New("系统代理设置正在变更，请重试")
	}
	return state, nil
}
func (k settingsKey) mark(token string) error {
	if token == "" {
		return k.DeleteValue(manualMarker)
	}
	return k.SetStringValue(manualMarker, token)
}
func (k settingsKey) enable(on bool) error {
	var v uint32
	if on {
		v = 1
	}
	if err := k.SetDWordValue("ProxyEnable", v); err != nil {
		return err
	}
	notifyInternetSettings()
	return nil
}
func fingerprint(server string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(server))) }

type manualManager struct {
	path string
	open func() (manualStore, error)
}

func manualAt(dir string) manualManager {
	return manualManager{filepath.Join(dir, manualFile), openSettings}
}
func RecoverManualProxy(dir string) error               { return manualAt(dir).recover() }
func PauseManualProxy(dir string) (func() error, error) { return manualAt(dir).pause() }

func (m manualManager) recover() error {
	info, err := os.Lstat(m.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2048 {
		return errors.New("无法确认手动代理恢复记录的归属")
	}
	lease, err := identity.Read[manualLease](m.path)
	if err != nil || len(lease.Token) < 26 || len(lease.Fingerprint) != 64 || lease.Revision < 0 {
		return errors.New("手动代理恢复记录已损坏")
	}
	k, err := m.open()
	if err != nil {
		return err
	}
	defer k.close()
	cur, err := k.read()
	if err != nil {
		return err
	}
	if cur.token != "" && cur.token != lease.Token {
		return errors.New("系统代理由其他实例管理，已保留现状")
	}
	if cur.token == lease.Token {
		// Revision zero means the process disappeared before the confirmed
		// write. Never turn a possibly user-disabled proxy back on.
		if !cur.enabled && lease.Revision > 0 && cur.revision == lease.Revision && fingerprint(cur.server) == lease.Fingerprint {
			if err = k.enable(true); err != nil {
				return err
			}
		}
		if err = k.mark(""); err != nil {
			return err
		}
	}
	return os.Remove(m.path)
}

func (m manualManager) pause() (func() error, error) {
	if _, err := os.Lstat(m.path); !os.IsNotExist(err) {
		return nil, errors.New("手动代理恢复记录尚未处理")
	}
	k, err := m.open()
	if err != nil {
		return nil, err
	}
	defer k.close()
	prev, err := k.read()
	if err != nil {
		return nil, err
	}
	if prev.token != "" {
		return nil, errors.New("系统代理已有管理标记，未更改")
	}
	if !prev.enabled {
		return nil, nil
	}
	if strings.TrimSpace(prev.server) == "" {
		return nil, errors.New("系统代理地址为空，未更改")
	}
	lease := manualLease{Token: rand.Text(), Fingerprint: fingerprint(prev.server)}
	if err = identity.Write(m.path, lease); err != nil {
		return nil, err
	}
	if cur, e := k.read(); e != nil || cur != prev {
		return nil, errors.Join(errors.New("系统代理设置已变更"), e, os.Remove(m.path))
	}
	if err = k.mark(lease.Token); err != nil {
		return nil, errors.Join(err, os.Remove(m.path))
	}
	if err = k.enable(false); err != nil {
		return m.recover, err
	}
	cur, err := k.read()
	if err != nil || cur.enabled || cur.token != lease.Token || cur.server != prev.server || cur.revision <= 0 {
		return m.recover, errors.Join(errors.New("暂停系统代理后状态不一致，请核对系统设置"), err)
	}
	lease.Revision = cur.revision
	if err = identity.Write(m.path, lease); err != nil {
		// Nothing else changed since our write. Recover synchronously if
		// publishing the durable revision failed (for example, disk full).
		if current, e := k.read(); e == nil && current == cur {
			err = errors.Join(err, k.enable(true))
		}
		return m.recover, err
	}
	return m.recover, nil
}
