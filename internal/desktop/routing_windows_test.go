package desktop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"norain.local/norain/internal/config"
)

func TestDesktopRoutingEditor(t *testing.T) {
	root := t.TempDir()
	live := filepath.Join(root, "old.toml")
	v := config.Defaults()
	v["features.proxy"] = true
	v["policy.default"] = "deny"
	v["policy.routes"] = []string{"1 direct example.test 443"}
	if err := config.SaveTOML(live, v); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(live)
	f := initial(filepath.Join(lab(t), "C1"), live)
	f.Allow = "public"
	err := native(f, func(ui *widgets) {
		defer ui.w.close()
		ui.changePage("settings")
		ui.actions["routing"].onClick()
		if ui.page != "routing" || !strings.Contains(ui.inputs["routingRoutes"].text(), "example.test") {
			t.Error("routing page did not load config")
			return
		}
		sendMessage.Call(ui.inputs["routingMode"].hwnd, 0x14e, 3, 0)
		ui.inputs["routingExit"].set("S1")
		ui.inputs["routingProcesses"].set("browser 12345 browser.exe\r\ndownload 12346 download.exe")
		ui.inputs["routingDNS"].set(". udp://127.0.0.1:1")
		ui.inputs["routingRoutes"].set("1 direct example.test 443 app:browser\r\n0 block denied.test 443")
		ui.inputs["routingApp"].set("download")
		ui.actions["routingExplain"].onClick()
		if !strings.Contains(ui.notice.text(), "proxy") || !strings.Contains(ui.notice.text(), "S1") {
			t.Error("wrong route explanation", ui.notice.text())
			return
		}
		next, err := ui.editorValues()
		if err != nil {
			t.Error(err)
			return
		}
		path := filepath.Join(root, "new.toml")
		if err = saveRoutingNew(path, next); err != nil {
			t.Error(err)
			return
		}
		loaded, err := config.Load(path)
		if err != nil || len(loaded.Diff(next)) != 0 {
			t.Error("saved config mismatch", err)
		}
		if err = saveRoutingNew(live, next); !os.IsExist(err) {
			t.Error("allowed existing config overwrite", err)
		}
		ui.inputs["routingDNS"].set(". udp://resolver.test:53")
		if _, err = ui.editorValues(); err == nil {
			t.Error("accepted nonnumeric DNS upstream")
		}
		ui.actions["routingBack"].onClick()
		if ui.page != "settings" {
			t.Error("return page")
		}
	})
	after, _ := os.ReadFile(live)
	if err != nil || string(before) != string(after) {
		t.Fatal("native routing editor", err, "original configuration changed")
	}
}
