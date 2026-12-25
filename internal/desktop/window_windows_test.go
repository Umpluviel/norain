package desktop

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/nrp"
)

func TestDesktopWindowsControls(t *testing.T) {
	root := lab(t)
	f := initial(filepath.Join(root, "C1"), "")
	f.Locator = serve(t, root, "S1", nrp.ServiceOptions{})
	var pass bool
	err := native(f, func(ui *widgets) {
		w := ui.w
		fail := func(s string) { t.Error(s); w.close() }
		var area rect
		user32.NewProc("GetClientRect").Call(w.hwnd, uintptr(unsafe.Pointer(&area)))
		for _, item := range w.children {
			var r rect
			user32.NewProc("GetWindowRect").Call(item.hwnd, uintptr(unsafe.Pointer(&r)))
			user32.NewProc("MapWindowPoints").Call(0, w.hwnd, uintptr(unsafe.Pointer(&r)), 2)
			if r.left < 0 || r.right > area.right || r.top < 0 || r.bottom > area.bottom || r.right <= r.left || r.bottom <= r.top {
				fail(fmt.Sprintf("control %q outside %+v: %+v", item.text(), area, r))
				return
			}
		}
		next, _, _ := user32.NewProc("GetNextDlgTabItem").Call(w.hwnd, ui.inputs["home"].hwnd, 0)
		if next != ui.inputs["port"].hwnd {
			fail("incorrect identity to port tab order")
			return
		}
		ui.inputs["listen"].set("0")
		ui.inputs["allow"].set("127.0.0.1:18180")
		choose := func(i uintptr) {
			sendMessage.Call(ui.mode.hwnd, 0x14e, i, 0)
			sendMessage.Call(w.hwnd, 0x111, 1<<16, ui.mode.hwnd)
		}
		click := func(key string) { sendMessage.Call(ui.actions[key].hwnd, 0xf5, 0, 0) }
		stage := -2
		deadline := time.Now().Add(40 * time.Second)
		w.tick = func() {
			if time.Now().After(deadline) {
				fail(fmt.Sprintf("timeout at %d", stage))
				return
			}
			if w.busy {
				return
			}
			switch stage {
			case -2:
				if len(ui.rows) != 2 || ui.rows[1] != "S1@127.0.0.1:9101" {
					fail("saved list missing")
					return
				}
				ui.inputs["locator"].set(f.Locator)
				click("save")
			case -1:
				ui.inputs["locator"].set("")
				ui.inputs["endpoint"].set("")
				sendMessage.Call(ui.detail.hwnd, 0x186, 1, 0)
				sendMessage.Call(w.hwnd, 0x111, 1<<16, ui.detail.hwnd)
				if ui.inputs["locator"].text() != f.Locator || ui.inputs["endpoint"].text() != "S1" || len(ui.rows) != 2 {
					fail("edited node was not selected")
					return
				}
				for range 10 {
					click("connect")
				}
			case 0:
				if !strings.Contains(ui.node.text(), "S1") || !ui.owned {
					fail("registration: " + ui.node.text() + " " + ui.notice.text())
					return
				}
				if r, e := app.Execute("C1", []string{"status", "--home", f.Home}); e != nil || r["state"] != "running" {
					fail("node disagrees with CLI")
					return
				}
				choose(2)
			case 1:
				if readMode(f.Home) != "exit" || strings.Contains(ui.meter.text(), "客户端") || !strings.Contains(ui.meter.text(), "不可用") {
					fail("exit display: " + ui.meter.text())
					return
				}
				choose(1)
			case 2:
				if readMode(f.Home) != "client" || !strings.Contains(ui.meter.text(), "客户端") {
					fail("client display")
					return
				}
				choose(0)
			case 3:
				if readMode(f.Home) != "both" || !strings.Contains(ui.meter.text(), "出口") {
					fail("both display")
					return
				}
				sendMessage.Call(ui.inputs["protocol"].hwnd, 0x14e, 1, 0)
				click("plan")
			case 4:
				if !strings.Contains(ui.notice.text(), "校验通过") || !strings.Contains(ui.notice.text(), "QUIC") {
					fail("plan: " + ui.notice.text())
					return
				}
				click("proxy")
			case 5:
				if !strings.Contains(ui.forward.text(), "运行中") || ui.core.forward.address == "" {
					fail("proxy: " + ui.notice.text())
					return
				}
				click("disconnect")
			case 6:
				if ui.owned || !strings.Contains(ui.node.text(), "未启动") {
					fail("stop: " + ui.notice.text())
					return
				}
				click("start")
			case 7:
				if !ui.owned {
					fail("restart: " + ui.notice.text())
					return
				}
				pass = true
				w.close()
			}
			stage++
		}
		user32.NewProc("SetTimer").Call(w.hwnd, 1, 40, 0)
		ui.inputs["locator"].set("S1@127.0.0.1:9101")
		click("save")
	})
	if err != nil || !pass {
		t.Fatalf("native control lifecycle: %v", err)
	}
	if _, err = os.Stat(filepath.Join(f.Home, "runtime.json")); !os.IsNotExist(err) {
		t.Fatal("node still running after window close")
	}
}

func TestDesktopDPI(t *testing.T) {
	for _, dpi := range []int{96, 120, 144, 192} {
		w := window{dpi: dpi}
		for _, n := range []int{28, 351, 654, 728, 932, 960} {
			if math.Abs(float64(w.px(n))-float64(n*dpi)/96) > .5 {
				t.Fatalf("dpi=%d point=%d", dpi, n)
			}
		}
	}
}
