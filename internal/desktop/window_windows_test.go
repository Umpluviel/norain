package desktop

import (
	"fmt"
	"math"
	"net"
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

func TestThreeGoalPages(t *testing.T) {
	err := native(initial(filepath.Join(t.TempDir(), "new"), ""), func(ui *widgets) {
		defer ui.w.close()
		for _, tc := range []struct{ tab, button string }{{"devices", "create"}, {"settings", "public"}, {"files", "files:queue"}, {"home", "plan"}} {
			sendMessage.Call(ui.actions["tab:"+tc.tab].hwnd, 0xf5, 0, 0)
			style, _, _ := user32.NewProc("GetWindowLongW").Call(ui.actions[tc.button].hwnd, ^uintptr(15))
			if ui.page != tc.tab || style&0x10000000 == 0 {
				t.Errorf("missing %s on %s", tc.button, tc.tab)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDesktopTray(t *testing.T) {
	if os.Getenv("NORAIN_TRAY_TEST") != "1" {
		t.Skip("requires an interactive Windows notification area")
	}
	err := native(initial(t.TempDir(), ""), func(ui *widgets) {
		w := ui.w
		defer w.close()
		if !w.minimizeToTray() || !w.inTray {
			t.Error("could not add tray icon")
			return
		}
		sendMessage.Call(w.hwnd, trayMessage, 2, 0x202)
		if !w.inTray {
			t.Error("incorrect icon accepted")
		}
		sendMessage.Call(w.hwnd, trayMessage, 1, 0x202)
		visible, _, _ := user32.NewProc("IsWindowVisible").Call(w.hwnd)
		if w.inTray || visible == 0 || ui.core.lifetime.Err() != nil {
			t.Error("tray restore failed")
		}
		if !w.minimizeToTray() {
			t.Error("could not re-add tray icon")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDesktopRemovedLegacyBlock(t *testing.T) {
	err := native(initial(t.TempDir(), ""), func(ui *widgets) {
		defer ui.w.close()
		for _, key := range []string{"migrate", "openProfile", "pickCA"} {
			if ui.actions[key] != nil {
				t.Error("obsolete action", key)
			}
		}
		for _, key := range []string{"profilePassword", "profileCA"} {
			if ui.inputs[key] != nil {
				t.Error("obsolete field", key)
			}
		}
		count, _, _ := sendMessage.Call(ui.inputs["protocol"].hwnd, 0x146, 0, 0)
		if int(count) != len(protocols) {
			t.Error("obsolete standalone mode retained")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDesktopSystemProxyPreview(t *testing.T) {
	f := initial(filepath.Join(lab(t), "C1"), "")
	f.Allow = "public"
	err := native(f, func(ui *widgets) {
		defer ui.w.close()
		if ui.wantsSystemProxy() {
			t.Error("must be opt in")
			return
		}
		sendMessage.Call(ui.inputs["systemProxy"].hwnd, 0xf5, 0, 0)
		ui.panelInput(&f)
		if !f.systemProxy || ui.confirmPanel("proxy") || ui.confirmPanel("recoverProxy") {
			t.Error("hidden window must not confirm a system change")
			return
		}
		c := controller{}
		msg, err := c.act("plan", f)
		if err != nil || !strings.Contains(msg, "Windows 系统代理") {
			t.Error(msg, err)
			return
		}
		f.systemProxy = false
		if _, err = c.act("proxy", f); err == nil || err.Error() != "PREVIEW_CHANGED" {
			t.Error("mode change reused old preview", err)
			_ = c.close()
		}
		if c.owned() {
			t.Error("unexpected jobs")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDesktopMemberControls(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "owner")
	if _, e := nrp.CreateNetwork(home, "hub"); e != nil {
		t.Fatal(e)
	}
	if _, e := app.Execute("S1", []string{"module", "enable", "gui", "--home", home}); e != nil {
		t.Fatal(e)
	}
	if _, e := nrp.IssueDeviceWithRole(filepath.Join(home, "authority"), filepath.Join(root, "desk"), "desk", "client", nil, 30); e != nil {
		t.Fatal(e)
	}
	pass := false
	e := native(initial(home, ""), func(ui *widgets) {
		w := ui.w
		ui.changePage("devices")
		ui.actions["members"].onClick()
		enabled := func(k string) bool {
			b, _, _ := user32.NewProc("IsWindowEnabled").Call(ui.actions[k].hwnd)
			return b != 0
		}
		stage := 0
		limit := time.Now().Add(10 * time.Second)
		w.tick = func() {
			if time.Now().After(limit) {
				t.Error("timeout", stage)
				w.close()
				return
			}
			if w.busy {
				return
			}
			if len(ui.members) != 2 {
				t.Error(ui.inputs["memberInfo"].text())
				w.close()
				return
			}
			selectID := func(id string) {
				for i, m := range ui.members {
					if m.ID == id {
						h := ui.inputs["memberList"].hwnd
						sendMessage.Call(h, 0x186, uintptr(i), 0)
						ui.inputs["memberList"].onClick()
						return
					}
				}
				t.Error("missing", id)
			}
			switch stage {
			case 0:
				selectID("hub")
				if enabled("members:remove") {
					t.Error("owner removable")
				}
				selectID("desk")
				if !enabled("members:remove") || enabled("members:reinvite") {
					t.Error("unexpected actions")
				}
				ui.inputs["memberName"].set("测试台")
				ui.inputs["memberNote"].set("夜间使用")
				ui.submit("refresh")
			case 1:
				if ui.inputs["memberNote"].text() != "夜间使用" {
					t.Error("refresh lost pending edits")
				}
				ui.actions["members:save"].onClick()
			case 2:
				m := ui.selectedMember()
				if m.ID != "desk" || m.Name != "测试台" || m.Note != "夜间使用" {
					t.Error("save", ui.notice.text())
				}
				ui.actions["members:remove"].onClick()
			case 3:
				pass = ui.selectedMember().Removed && !enabled("members:save") && !enabled("members:remove") && enabled("members:reinvite")
				ui.actions["nodes"].onClick()
				if ui.page != "devices" {
					t.Error("return")
				}
				w.close()
			}
			stage++
		}
		user32.NewProc("SetTimer").Call(w.hwnd, 1, 50, 0)
	})
	if e != nil || !pass {
		t.Fatal("native member management", e)
	}
}

func TestDesktopDelegationControls(t *testing.T) {
	root := t.TempDir()
	owner, client := controller{lifetime: t.Context()}, controller{lifetime: t.Context()}
	defer owner.close()
	defer client.close()
	hub := initial(filepath.Join(root, "hub"), "")
	member := initial(filepath.Join(root, "desk"), "")
	hub.Device, hub.Bind, hub.Member = "hub", "127.0.0.1", "desk"
	act := func(c *controller, f input, a string) {
		t.Helper()
		if _, e := c.act(a, f); e != nil {
			t.Fatal(a, e)
		}
	}
	act(&owner, hub, "create")
	act(&owner, hub, "host")
	hub.Locator = "hub@" + owner.node.address
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	_, hub.InvitePort, _ = net.SplitHostPort(l.Addr().String())
	l.Close()
	hub.InviteFile = filepath.Join(root, "ticket")
	member.InviteFile = hub.InviteFile
	act(&owner, hub, "invite")
	act(&client, member, "join")
	act(&client, member, "start")
	run := func(f input, actions ...string) {
		t.Helper()
		passed := false
		err := native(f, func(ui *widgets) {
			w := ui.w
			ui.changePage("devices")
			ui.actions["permissions"].onClick()
			deadline := time.Now().Add(12 * time.Second)
			stage := 0
			w.tick = func() {
				if time.Now().After(deadline) {
					t.Error("timeout", stage)
					w.close()
					return
				}
				if w.busy {
					return
				}
				if stage == len(actions) {
					passed = true
					w.close()
					return
				}
				a := actions[stage]
				stage++
				switch a {
				case "request":
					sendMessage.Call(ui.inputs["permissionScope"].hwnd, 0x14e, 1, 0)
					ui.inputs["ttl"].set("120")
					ui.actions["permissions:request"].onClick()
				case "approve", "revoke":
					if len(ui.decisions) != 1 || !strings.Contains(ui.decisions[0].Label, "TCP 出口管理") {
						t.Error("no pending delegation", ui.inputs["decisionHint"].text())
						w.close()
						return
					}
					h := ui.inputs["decisions"].hwnd
					sendMessage.Call(h, 0x186, 0, 0)
					sendMessage.Call(w.hwnd, 0x111, 1<<16, h)
					key := ui.actions["permissions:"+a].hwnd
					if active, _, _ := user32.NewProc("IsWindowEnabled").Call(key); active == 0 {
						t.Error("action disabled", a)
						w.close()
						return
					}
					sendMessage.Call(key, 0xf5, 0, 0)
				default:
					if len(ui.mine) != 1 || !strings.Contains(ui.mine[0].Label, a) {
						t.Error("wrong state", a, ui.mine, ui.notice.text())
						w.close()
						return
					}
				}
			}
			user32.NewProc("SetTimer").Call(w.hwnd, 1, 50, 0)
		})
		if err != nil || !passed {
			t.Fatal("delegation window", err)
		}
	}
	run(member, "request", "待审批")
	run(hub, "approve")
	run(member, "生效中")
	run(hub, "revoke")
	run(member, "已撤销")
}

func TestDesktopExitPairPreview(t *testing.T) {
	f := initial(filepath.Join(lab(t), "C1"), "")
	f.Allow = "public"
	err := native(f, func(ui *widgets) {
		defer ui.w.close()
		ui.changePage("settings")
		ui.actions["failover"].onClick()
		if ui.page != "failover" {
			t.Error("failover page")
			return
		}
		ui.panelInput(&f)
		if f.useBackup {
			t.Error("backup must be opt in")
			return
		}
		sendMessage.Call(ui.inputs["useBackup"].hwnd, 0xf5, 0, 0)
		ui.inputs["backupExit"].set("S2")
		ui.panelInput(&f)
		c := controller{}
		msg, err := c.act("plan", f)
		if err != nil || !strings.Contains(msg, "S2") || !strings.Contains(msg, "30 秒") {
			t.Error(msg, err)
			return
		}
		ui.inputs["recoverAfter"].set("45")
		ui.panelInput(&f)
		if _, err = c.act("proxy", f); err == nil || err.Error() != "PREVIEW_CHANGED" {
			t.Error("changed recovery duration reused old preview", err)
			_ = c.close()
		}
		ui.actions["returnSettings"].onClick()
		if ui.page != "settings" {
			t.Error("return")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}
