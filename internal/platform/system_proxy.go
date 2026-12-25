package platform

import (
	"encoding/json"
	"errors"
	"net/netip"
)

// Preserve absent values as well as disabled proxy settings. No ownership is
// claimed over PAC, bypass lists or changes made by another application.
type proxyStore interface {
	get(key string) (*string, error)
	set(key string, value *string) error
	refresh() error
}

const journal = "NorainForwardPendingProxy"

type change struct {
	Previous *string
	Enable   *string
	Address  string
}

func same(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
func begin(s proxyStore, address string) error {
	pending, e := s.get(journal)
	if e != nil {
		return e
	}
	if pending != nil {
		return errors.New("pending system proxy, run norain proxy recover --yes")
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
		return errors.New("existing proxy or PAC active, use mixed")
	}
	old, e := s.get("ProxyServer")
	if e != nil {
		return e
	}
	data, e := json.Marshal(change{old, enabled, address})
	if e != nil {
		return e
	}
	saved := string(data)
	if e = s.set(journal, &saved); e != nil {
		return e
	}
	on := "1"
	if e = s.set("ProxyServer", &address); e == nil {
		e = s.set("ProxyEnable", &on)
	}
	if e == nil {
		e = s.refresh()
	}
	if e != nil {
		return errors.Join(e, rollback(s))
	}
	return nil
}

func rollback(s proxyStore) error {
	raw, e := s.get(journal)
	if e != nil || raw == nil {
		return e
	}
	var ch change
	if json.Unmarshal([]byte(*raw), &ch) != nil {
		return errors.New("invalid proxy recovery record")
	}
	addr, e := netip.ParseAddrPort(ch.Address)
	if e != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || ch.Enable != nil && *ch.Enable != "0" {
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
			return errors.New("proxy state changed externally, left untouched")
		}
		if e = s.set("ProxyServer", ch.Previous); e != nil {
			return e
		}
	} else if !same(current, ch.Previous) || !same(enabled, ch.Enable) {
		return errors.New("proxy changed externally, left untouched")
	}
	if e = s.refresh(); e != nil {
		return e
	}
	return s.set(journal, nil)
}
