package main

import (
	"bytes"
	"encoding/json"
	"norain.local/norain/internal/app"
	"runtime"
	"testing"
)

func TestDesktopPreview(t *testing.T) {
	for _, opt := range []string{"--version", "--dry-run"} {
		var b bytes.Buffer
		if err := run([]string{opt, "--json"}, &b); err != nil {
			t.Fatal(err)
		}
		var data map[string]any
		if json.Unmarshal(b.Bytes(), &data) != nil || data["role"] != "desktop" || data["version"] != app.Version || data["os"] != runtime.GOOS || data["arch"] != runtime.GOARCH {
			t.Fatal(b.String())
		}
		if opt == "--dry-run" && (data["applied"] != false || data["network_io"] != false || data["open_browser"] != false) {
			t.Fatal(b.String())
		}
	}
}
