package desktop

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
)

func TestDesktopAccounting(t *testing.T) {
	root := lab(t)
	f := initial(filepath.Join(root, "C1"), "")
	path := filepath.Join(f.Home, "forward-runtime.json")
	data := map[string]any{"instance": "local", "updated_at": time.Now(), "listen": "127.0.0.1:1080", "active": 1, "bytes_sent": 9999, "bytes_received": 8888, "paths": map[string]any{"nrp": map[string]any{"active": 1, "transport": "tcp", "bytes_sent": 3708, "bytes_received": 5370}}}
	if e := nrp.Save(path, data); e != nil {
		t.Fatal(e)
	}
	c := controller{}
	for _, tc := range []struct {
		action, mode string
		client, exit bool
	}{
		{"refresh", "both", true, true}, {"mode:exit", "exit", false, true}, {"mode:client", "client", true, false}, {"mode:both", "both", true, true},
	} {
		v := c.update(tc.action, f)
		if strings.Contains(v.Summary, "3708 / 5370 B") != tc.client || strings.Contains(v.Summary, "出口") != tc.exit || strings.Contains(v.Summary, "9999") || v.Mode != tc.mode {
			t.Fatalf("%s %+v", tc.action, v)
		}
		fresh := controller{}
		again := fresh.update("refresh", f)
		if again.Mode != tc.mode {
			t.Fatal("preference lost")
		}
	}
	c.update("mode:client", f)
	other := initial(filepath.Join(root, "C2"), "")
	if v := c.update("refresh", other); v.Mode != "both" || strings.Contains(v.Summary, "3708") {
		t.Fatal("mixed identities")
	}
	fixture := map[string]any{"client": map[string]any{"state": "available", "bytes_sent": 3708, "bytes_received": 5370}, "exit": map[string]any{"state": "available", "bytes_in": 3684, "bytes_out": 5370}}
	both := summary("both", fixture)
	if !strings.Contains(both, "3708 / 5370 B") || !strings.Contains(both, "3684 / 5370 B") {
		t.Fatal(both)
	}
}
