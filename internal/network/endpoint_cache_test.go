package network

import (
	"norain.local/norain/internal/identity"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCacheRebootsWithoutBridge(t *testing.T) {
	keys, r := group(t, 2, false)
	ck, err := identity.Generate("Client", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err = r.Invite(keys[0], ck.Request())
	if err != nil {
		t.Fatal(err)
	}
	bridge := start(t, keys[0], r, Options{Family: "4"})
	addr := address(t, false)
	for addr == keys[1].Device.Address {
		addr = address(t, false)
	}
	moved := start(t, keys[1], r, Options{Listen: addr, Family: "4"})
	opt := Options{Family: "4", CacheDir: t.TempDir()}
	client := start(t, ck, r, opt)
	waitControlRow(t, client, moved.me.IP, func(s Status) bool { return s.ControlSource == "discovered" && s.Negotiation == "negotiated" })
	bridge.Close()
	client.Close()
	client = start(t, ck, r, opt)
	waitControlRow(t, client, moved.me.IP, func(s Status) bool { return s.ControlSource == "cached" && s.Control })
	waitPath(t, client, moved, "direct", false)
	ping(t, client, moved)
	client.Close()
	path := filepath.Join(opt.CacheDir, "control-cache.json")
	items, e := identity.Read[[]cachedAddress](path)
	if e != nil || len(items) == 0 {
		t.Fatal("missing cache", e)
	}
	for i := range items {
		items[i].At = time.Now().Add(time.Hour).Unix()
	}
	if e = identity.Write(path, items); e != nil {
		t.Fatal(e)
	}
	client = start(t, ck, r, opt)
	client.Close()
	if data, e := identity.Read[[]cachedAddress](path); e != nil || len(data) != 0 {
		t.Fatal("accepted tampered cache")
	}
	if e = os.WriteFile(path, []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	start(t, ck, r, opt)
}
