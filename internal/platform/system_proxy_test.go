package platform

import (
	"errors"
	"maps"
	"testing"
)

type fakeStore struct {
	m     map[string]string
	fail  int
	calls int
}

func (s *fakeStore) get(key string) (*string, error) {
	v, ok := s.m[key]
	if !ok {
		return nil, nil
	}
	return &v, nil
}
func (s *fakeStore) set(key string, v *string) error {
	s.calls++
	if s.calls == s.fail {
		return errors.New("fixture failure")
	}
	if v == nil {
		delete(s.m, key)
	} else {
		s.m[key] = *v
	}
	return nil
}
func (s *fakeStore) refresh() error {
	s.calls++
	if s.calls == s.fail {
		return errors.New("fixture refresh failure")
	}
	return nil
}
func TestProxyTransaction(t *testing.T) {
	for _, before := range []map[string]string{{}, {"ProxyEnable": "0", "ProxyServer": "localhost:3210", "ProxyOverride": "<local>"}} {
		for fail := 0; fail <= 8; fail++ {
			s := &fakeStore{m: maps.Clone(before), fail: fail}
			err := begin(s, "127.0.0.1:2080")
			if fail >= 1 && fail <= 4 && err == nil {
				t.Fatal("expected injected failure")
			}
			if err == nil {
				if s.m["ProxyEnable"] != "1" || s.m["ProxyServer"] != "127.0.0.1:2080" || s.m[journal] == "" {
					t.Fatal("not applied")
				}
				if begin(s, "127.0.0.1:2090") == nil {
					t.Fatal("double ownership")
				}
				_ = rollback(s)
			}
			// Restart with only the persisted values.
			s = &fakeStore{m: maps.Clone(s.m)}
			if e := rollback(s); e != nil || !maps.Equal(before, s.m) {
				t.Fatalf("failure %d left state %+v, %v", fail, s.m, e)
			}
		}
	}
}
func TestOtherOwner(t *testing.T) {
	for _, before := range []map[string]string{{"ProxyEnable": "1"}, {"AutoConfigURL": "http://pac.invalid"}} {
		s := &fakeStore{m: maps.Clone(before)}
		if begin(s, "127.0.0.1:2080") == nil || !maps.Equal(s.m, before) {
			t.Fatal("existing proxy changed")
		}
	}
	s := &fakeStore{m: map[string]string{}}
	if err := begin(s, "127.0.0.1:2080"); err != nil {
		t.Fatal(err)
	}
	s.m["ProxyServer"] = "localhost:4500"
	if rollback(s) == nil || s.m["ProxyServer"] != "localhost:4500" || s.m["ProxyEnable"] != "1" {
		t.Fatal("overrode a new proxy")
	}
}

func TestProxyAddressAndOwner(t *testing.T) {
	for _, addr := range []string{"localhost:80", "127.0.0.1:0", "0.0.0.0:80", "[::1%a]:443", "[::ffff:127.0.0.1]:80"} {
		s := &fakeStore{m: map[string]string{}}
		if begin(s, addr) == nil || s.calls != 0 {
			t.Fatal("unsafe system proxy address", addr)
		}
	}
	s := &fakeStore{m: map[string]string{"ProxyOverride": "<local>"}}
	if e := beginOwned(s, "127.0.0.1:2080", "new"); e != nil {
		t.Fatal(e)
	}
	before := maps.Clone(s.m)
	if !errors.Is(rollbackOwned(s, "old"), ErrProxyExternal) || !maps.Equal(before, s.m) {
		t.Fatal("stale rollback")
	}
	s.m["AutoConfigURL"] = "http://pac.invalid"
	if rollbackOwned(s, "new") != nil || s.m["AutoConfigURL"] == "" || s.m["ProxyOverride"] != "<local>" {
		t.Fatal("overwrote external settings")
	}
}

type editingStore struct {
	*fakeStore
	after string
}

func (s editingStore) set(k string, v *string) error {
	err := s.fakeStore.set(k, v)
	if k == s.after && v != nil {
		s.m["ProxyServer"] = "later.invalid:1234"
		s.m["ProxyEnable"] = "1"
	}
	return err
}
func TestConcurrentWindowsEdits(t *testing.T) {
	for _, key := range []string{journal, "ProxyServer"} {
		s := editingStore{&fakeStore{m: map[string]string{}}, key}
		if e := beginOwned(s, "127.0.0.1:2080", "ours"); !errors.Is(e, ErrProxyExternal) {
			t.Fatal("unnoticed change", key, e)
		}
		if !maps.Equal(s.m, map[string]string{"ProxyServer": "later.invalid:1234", "ProxyEnable": "1"}) {
			t.Fatal("changed new owner or stale journal", s.m)
		}
	}
}

func (s *fakeStore) confirm(address string) error {
	if s.m["ProxyEnable"] != "1" || s.m["ProxyServer"] != address {
		return ErrProxyUnconfirmed
	}
	return nil
}

type ignoredProxy struct{ *fakeStore }

func (ignoredProxy) confirm(string) error { return ErrProxyUnconfirmed }
func TestUnconfirmedProxyRestoresSettings(t *testing.T) {
	before := map[string]string{"ProxyServer": "old.invalid:8080", "ProxyEnable": "0", "ProxyOverride": "<local>"}
	s := ignoredProxy{&fakeStore{m: maps.Clone(before)}}
	if err := beginOwned(s, "127.0.0.1:2080", "one"); !errors.Is(err, ErrProxyUnconfirmed) || !maps.Equal(s.m, before) {
		t.Fatalf("silent activation failure %v %+v", err, s.m)
	}
}
