package platform

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

// Preserve absent values as well as disabled proxy settings. No ownership is
// claimed over PAC, bypass lists or changes made by another application.
type proxyStore interface {
	get(key string) (*string, error)
	set(key string, value *string) error
	refresh() error
	confirm(address string) error
}

var (
	ErrProxyUnconfirmed = errors.New("SYSTEM_PROXY_UNCONFIRMED")
	ErrProxyBusy        = errors.New("SYSTEM_PROXY_BUSY")
	ErrProxyConflict    = errors.New("SYSTEM_PROXY_CONFLICT")
	ErrProxyPending     = errors.New("SYSTEM_PROXY_PENDING")
	ErrProxyExternal    = errors.New("SYSTEM_PROXY_CHANGED")
	ErrProxyGuard       = errors.New("SYSTEM_PROXY_GUARD")
	ErrProxyRecovery    = errors.New("SYSTEM_PROXY_RECOVERY")
)

const journal = "NorainForwardPendingProxy"

type change struct {
	Previous *string
	Enable   *string
	Address  string
	Owner    string
}

func same(a, b *string) bool                   { return a == nil && b == nil || a != nil && b != nil && *a == *b }
func begin(s proxyStore, address string) error { return beginOwned(s, address, "") }

func localProxy(address string) bool {
	a, e := netip.ParseAddrPort(address)
	return e == nil && a.Addr().IsLoopback() && !a.Addr().Is4In6() && a.Addr().Zone() == "" && a.Port() != 0 && a.String() == address
}

func beginOwned(s proxyStore, address, owner string) error {
	if !localProxy(address) {
		return errors.New("INVALID_ADDRESS")
	}
	pending, e := s.get(journal)
	if e != nil {
		return e
	}
	if pending != nil {
		return ErrProxyPending
	}
	enabled, e := s.get("ProxyEnable")
	if e != nil {
		return e
	}
	pac, e := s.get("AutoConfigURL")
	if e != nil {
		return e
	}
	if enabled != nil && *enabled != "0" || pac != nil && *pac != "" {
		return ErrProxyConflict
	}
	old, e := s.get("ProxyServer")
	if e != nil {
		return e
	}
	data, e := json.Marshal(change{Previous: old, Enable: enabled, Address: address, Owner: owner})
	if e != nil {
		return e
	}
	saved := string(data)
	// Never install a journal that the Windows reader cannot retrieve.
	if len(saved) > 32766 {
		return ErrProxyRecovery
	}
	if e = s.set(journal, &saved); e != nil {
		return e
	}
	on := "1"
	// Check the snapshot again after journaling and before enabling. The
	// mutex excludes Norain sessions, but not Windows Settings or other apps.
	unchanged := func(expected *string) error {
		for _, kv := range []struct {
			key  string
			want *string
		}{{journal, &saved}, {"ProxyServer", expected}, {"ProxyEnable", enabled}, {"AutoConfigURL", pac}} {
			v, err := s.get(kv.key)
			if err != nil {
				return err
			}
			if !same(v, kv.want) {
				return ErrProxyExternal
			}
		}
		return nil
	}
	if e = unchanged(old); e != nil {
		if errors.Is(e, ErrProxyExternal) {
			return forgetChanged(s, &saved)
		}
		return e
	}
	if e = s.set("ProxyServer", &address); e == nil {
		if e = unchanged(&address); e == nil {
			e = s.set("ProxyEnable", &on)
		}
	}
	if e == nil {
		e = s.refresh()
	}
	if e == nil {
		e = s.confirm(address)
	}
	if e != nil {
		if err := rollbackOwned(s, owner); err != nil {
			if errors.Is(err, ErrProxyExternal) {
				return err
			}
			return ErrProxyRecovery
		}
		return e
	}
	return nil
}

// A changed proxy is no longer ours. Retire only this stale journal, so
// later deliberate activations are not blocked by unrelated external edits.
func forgetChanged(s proxyStore, record *string) error {
	current, e := s.get(journal)
	if e != nil {
		return e
	}
	if same(current, record) {
		if e = s.set(journal, nil); e != nil {
			return e
		}
	}
	return ErrProxyExternal
}

func rollback(s proxyStore) error { return rollbackOwned(s, "") }

func rollbackOwned(s proxyStore, owner string) error {
	raw, e := s.get(journal)
	if e != nil || raw == nil {
		return e
	}
	var ch change
	if json.Unmarshal([]byte(*raw), &ch) != nil {
		return errors.New("invalid proxy recovery record")
	}
	if owner != "" && ch.Owner != owner {
		return ErrProxyExternal
	}
	if !localProxy(ch.Address) || ch.Enable != nil && *ch.Enable != "0" || ch.Previous != nil && strings.ContainsRune(*ch.Previous, 0) {
		return errors.New("unsafe proxy recovery record")
	}
	current, e := s.get("ProxyServer")
	if e != nil {
		return e
	}
	enabled, e := s.get("ProxyEnable")
	if e != nil {
		return e
	}
	// Only undo our own intermediate states. A new owner must never be disabled.
	if same(current, &ch.Address) {
		if enabled != nil && *enabled == "1" {
			if e = s.set("ProxyEnable", ch.Enable); e != nil {
				return e
			}
		} else if !same(enabled, ch.Enable) {
			return forgetChanged(s, raw)
		}
		still, e := s.get("ProxyServer")
		if e != nil {
			return e
		}
		if !same(still, &ch.Address) {
			return forgetChanged(s, raw)
		}
		if e = s.set("ProxyServer", ch.Previous); e != nil {
			return e
		}
	} else if !same(current, ch.Previous) || !same(enabled, ch.Enable) {
		return forgetChanged(s, raw)
	}
	if e = s.refresh(); e != nil {
		return e
	}
	last, e := s.get(journal)
	if e != nil {
		return e
	}
	if !same(last, raw) {
		return ErrProxyExternal
	}
	return s.set(journal, nil)
}
