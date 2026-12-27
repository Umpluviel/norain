package desktop

import (
	"context"
	"strings"
	"time"
	"unsafe"
)

const Backend = "win32"

func Run(home, config string) error { return RunWithOptions(home, config, LaunchOptions{}) }
func runDesktop(f input) error      { return native(f, nil) }

type widgets struct {
	managedPanel
	interfaces []interfaceChoice
	routingEditor
	panelState
	rows                                             []string
	detailHint                                       *control
	proxyHeading                                     *control
	nodeHeading                                      *control
	meter, mode                                      *control
	pendingMode                                      string
	lastHome, lastMode                               string
	w                                                *window
	inputs                                           map[string]*control
	actions                                          map[string]*control
	node, forward, carrier, up, down, detail, notice *control
	owned, closing, disconnect                       bool
	cancel                                           context.CancelFunc
	core                                             controller
}

func (w *window) chart(dc uintptr) {
	line := func(color int, width int, points [][2]int) {
		pen, _, _ := gdi.NewProc("CreatePen").Call(0, uintptr(w.px(width)), uintptr(color))
		selectObject := gdi.NewProc("SelectObject")
		old, _, _ := selectObject.Call(dc, pen)
		for i, p := range points {
			fn := "LineTo"
			if i == 0 {
				fn = "MoveToEx"
			}
			gdi.NewProc(fn).Call(dc, uintptr(w.px(p[0]+w.inset)), uintptr(w.px(p[1])), 0)
		}
		selectObject.Call(dc, old)
		gdi.NewProc("DeleteObject").Call(pen)
	}
	for _, y := range []int{111, 139, 167} {
		line(0xeee9e5, 1, [][2]int{{642, y}, {932, y}})
	}
	peak := 1.0
	for _, r := range w.rates {
		peak = max(peak, r[0], r[1])
	}
	for k, color := range []int{0xb36129, 0x789700} {
		var pts [][2]int
		for i, r := range w.rates {
			if r[k] < 0 {
				pts = nil
				continue
			}
			pts = append(pts, [2]int{931 - (len(w.rates)-i-1)*10, 166 - int(54*r[k]/peak)})
		}
		if len(pts) > 1 {
			line(color, 2, pts)
		}
	}
}

func native(f input, test func(*widgets)) error {
	return showWindow("Norain", "你的设备，安全相连。    私有网络 · 公网代理 · 文件传输", 728, func(w *window) {
		ui := &widgets{w: w, inputs: map[string]*control{}, actions: map[string]*control{}}
		ui.core.lifetime, ui.cancel = context.WithCancel(context.Background())
		w.hidden = test != nil
		field := func(key, value string, x, y, width int) {
			ui.inputs[key] = w.edit(value, x, y, width, false)
		}
		button := func(action, title string, x, y, width int) {
			ui.actions[action] = w.button(title, x, y, width, func() { ui.submit(action) })
		}
		ui.nodeHeading = w.section("节点状态", 28, 87, 290)
		ui.node = w.label("", 28, 115, 308, 58)
		ui.proxyHeading = w.section("本地代理", 340, 87, 270)
		ui.forward = w.label("", 340, 115, 285, 32)
		ui.carrier = w.label("", 340, 148, 280, 27)
		ui.up = w.label("", 642, 82, 144, 24)
		ui.up.color = 0xb36129
		ui.down = w.label("", 790, 82, 143, 24)
		ui.down.color = 0x789700
		ui.beginGroup()
		w.section("节点管理", 28, 202, 260)
		w.label("节点身份目录（新建时填新目录）", 28, 238, 285, 23)
		w.label("节点端口", 351, 238, 98, 23)
		field("home", f.Home, 28, 263, 232)
		field("port", f.Port, 351, 263, 98)
		browse := func(key string, x, y int) {
			b := w.button("选择", x, y, 72, func() {
				if w.busy || key == "home" && ui.owned {
					return
				}
				w.busy = true
				path := w.pick(key == "home")
				w.busy = false
				if path != "" {
					ui.inputs[key].set(path)
					if key == "home" {
						ui.submit("refresh")
					}
				}
			})
			ui.actions[key+"Pick"] = b
		}
		browse("home", 266, 260)
		w.label("服务器或静态节点     设备名@主机:端口", 28, 304, 424, 23)
		field("locator", f.Locator, 28, 330, 421)
		w.label("出站网卡（节点与 NRP/TCP 代理，断开后可更改）", 28, 369, 421, 23)
		ui.inputs["outboundInterface"] = w.add("COMBOBOX", "", 0x210003, 0, 28, 393, 321, 216, w.body)
		ui.actions["interfaces"] = w.button("刷新网卡", 359, 390, 90, func() {
			if !w.busy && !ui.owned {
				ui.refreshInterfaces(ui.selectedInterface())
			}
		})
		ui.refreshInterfaces(f.OutboundInterface)
		button("publicConnect", "公网连接", 28, 438, 78)
		button("connect", "组网注册", 114, 438, 78)
		button("start", "启动节点", 200, 438, 78)
		button("probe", "测延迟", 286, 438, 78)
		button("disconnect", "断开", 372, 438, 77)
		button("save", "保存节点", 28, 484, 130)
		button("remove", "移除地址", 173, 484, 130)
		button("peers", "查看节点", 318, 484, 131)
		ui.detail = w.add("LISTBOX", "", 0x210101, 0x200, 28, 531, 421, 46, w.body)
		ui.detailHint = w.label("节点端口填 0 可自动分配。\n连接后将在这里显示节点信息。", 40, 535, 397, 38)
		ui.detailHint.color = materialMuted
		ui.detailHint.infoSurface = true
		ui.detailHint.fieldArea = rect{int32(w.px(28 + w.inset)), int32(w.px(531)), int32(w.px(449 + w.inset)), int32(w.px(577))}
		ui.detail.onClick = func() {
			i, _, _ := sendMessage.Call(ui.detail.hwnd, 0x188, 0, 0)
			if i > 0 && i < uintptr(len(ui.rows)) {
				if a, e := validLocator(ui.rows[i]); e == nil {
					ui.inputs["locator"].set(ui.rows[i])
					ui.inputs["peer"].set(a.Device)
					if strings.HasPrefix(ui.inputs["protocol"].text(), "NRP") {
						ui.inputs["endpoint"].set(a.Device)
					}
				}
			}
		}
		ui.endGroup("nodes")
		ui.beginGroup()
		w.section("代理与网络设置", 504, 202, 391)
		w.label("出口设备 / 上游地址", 504, 234, 293, 21)
		w.label("本机端口", 824, 234, 108, 21)
		field("endpoint", f.Endpoint, 504, 261, 305)
		field("listen", f.Listen, 824, 261, 108)
		w.label("传输协议", 504, 300, 329, 21)
		combo := w.add("COMBOBOX", "", 0x210003, 0, 504, 324, 428, 258, w.body)
		for _, s := range protocols {
			sendMessage.Call(combo.hwnd, 0x143, 0, uintptr(unsafe.Pointer(wide(s))))
		}
		sendMessage.Call(combo.hwnd, 0x14e, 0, 0)
		ui.inputs["protocol"] = combo
		w.label("允许目标", 504, 366, 100, 21)
		targetHint := w.label("填 public 访问公网，或指定主机与端口", 610, 366, 322, 21)
		targetHint.color = materialMuted
		field("allow", f.Allow, 504, 393, 428)
		configLabel := w.label("分流配置（可选）", 504, 432, 428, 21)
		field("config", f.Config, 504, 459, 344)
		browse("config", 860, 457)
		configHint := func() {
			if strings.HasPrefix(combo.text(), "NRP") {
				configLabel.set("分流配置（可选）")
				ui.inputs["config"].cue("留空使用默认分流规则")
			} else {
				configLabel.set("代理配置（可选）")
				ui.inputs["config"].cue("选择文件或使用上方连接参数")
			}
		}
		combo.onClick = configHint
		configHint()
		ui.inputs["listen"].cue("0 自动分配")
		toggle := w.add("BUTTON", "设为 Windows 系统代理", 0x10003, 0, 504, 498, 264, 36, w.body)
		toggle.toggle = true
		w.styleInput(toggle, false)
		ui.inputs["systemProxy"] = toggle
		button("recoverProxy", "恢复系统代理", 780, 498, 152)
		button("plan", "预览设置", 504, 541, 132)
		button("proxy", "应用并启动", 652, 541, 132)
		button("stopProxy", "停止代理", 800, 541, 132)
		ui.endGroup("proxy")
		ui.buildPanel()
		ui.mode = w.add("COMBOBOX", "", 0x210003, 0, 28, 601, 113, 140, w.body)
		for _, mode := range modeLabels {
			sendMessage.Call(ui.mode.hwnd, 0x143, 0, uintptr(unsafe.Pointer(wide(mode))))
		}
		sendMessage.Call(ui.mode.hwnd, 0x14e, 0, 0)
		ui.mode.onClick = func() {
			i, _, _ := sendMessage.Call(ui.mode.hwnd, 0x147, 0, 0)
			if i < uintptr(len(modeIDs)) {
				ui.submit("mode:" + modeIDs[i])
			}
		}
		ui.meter = w.label("", 156, 590, 776, 46)
		w.label("按本次运行成功写入的字节计量。撤权或断流时两端可能不同，不代表应用已收到。曲线仅显示本窗口代理速率。", 28, 640, 904, 24)
		ui.notice = w.label("正在读取本地状态…", 28, 674, 780, 46)
		ui.notice.color = materialPrimary
		button("refresh", "刷新", 819, 673, 113)
		if w.err != nil {
			ui.cancel()
			return
		}
		w.onClose = func() bool {
			if ui.closing || ui.modal {
				return false
			}
			if (ui.owned || w.busy) && !w.hidden && !w.confirmExit() {
				return false
			}
			ui.closing = true
			ui.cancel()
			user32.NewProc("KillTimer").Call(w.hwnd, 1)
			if !w.busy {
				ui.finish()
			}
			return false
		}
		w.tick = func() {
			ui.refreshManaged(false)
			if !w.busy && !ui.closing {
				ui.submit("refresh")
			}
		}
		user32.NewProc("SetTimer").Call(w.hwnd, 1, 2000, 0)
		if test != nil {
			w.post(func() { test(ui) })
		} else {
			ui.submit("refresh")
		}
	})
}
func (ui *widgets) finish() {
	ui.w.busy = true
	go func() {
		err := ui.core.close()
		ui.w.post(func() {
			if err != nil {
				ui.w.err = err
			}
			user32.NewProc("DestroyWindow").Call(ui.w.hwnd)
		})
	}()
}
func (ui *widgets) submit(action string) {
	w := ui.w
	if ui.closing {
		return
	}
	if w.busy {
		if strings.HasPrefix(action, "mode:") {
			ui.pendingMode = action
		}
		if action == "disconnect" {
			ui.disconnect = true
			ui.cancel()
			ui.notice.set("正在停止本窗口的服务…")
		}
		return
	}
	if !ui.confirmPanel(action) {
		return
	}
	if (action == "remove" || action == "save") && !w.hidden && !w.ask("确认更新静态节点列表？保存会替换同名节点。") {
		return
	}
	val := func(key string) string { return strings.TrimSpace(ui.inputs[key].text()) }
	f := input{Home: val("home"), Locator: val("locator"), Port: val("port"), Endpoint: val("endpoint"), Listen: val("listen"), Allow: val("allow"), Protocol: val("protocol"), Config: val("config")}
	ui.panelInput(&f)
	w.busy = true
	if action != "refresh" {
		ui.inputs["home"].enable(false)
	}
	if action != "refresh" {
		ui.notice.set("正在处理…")
	}
	go func() {
		v := ui.core.update(action, f)
		w.post(func() {
			w.busy = false
			if ui.closing {
				ui.finish()
				return
			}
			if ui.disconnect {
				ui.disconnect = false
				ui.core.lifetime, ui.cancel = context.WithCancel(context.Background())
				ui.submit("disconnect")
				return
			}
			ui.owned = v.Owned
			ui.inputs["outboundInterface"].enable(!v.Owned)
			ui.actions["interfaces"].enable(!v.Owned)
			ui.inputs["systemProxy"].enable(!v.ForwardOwned)
			ui.actions["recoverProxy"].enable(!v.ForwardOwned)
			if v.SystemProxy {
				ui.proxyHeading.set("系统代理 · 当前用户")
			} else {
				ui.proxyHeading.set("本地代理")
			}
			ui.showRows(v, f)
			if action == "publicConnect" && strings.HasPrefix(v.Notice, "公网连接成功") {
				if a, e := validLocator(f.Locator); e == nil {
					ui.inputs["endpoint"].set(a.Device)
					ui.inputs["peer"].set(a.Device)
					ui.inputs["allow"].set("public")
				}
			}
			ui.inputs["home"].enable(!v.Owned)
			ui.actions["homePick"].enable(!v.Owned)
			if f.Home != val("home") && !v.Owned {
				ui.submit("refresh")
				return
			}
			if ui.pendingMode != "" {
				a := ui.pendingMode
				ui.pendingMode = ""
				ui.submit(a)
				return
			}
			if ui.lastHome != f.Home || ui.lastMode != v.Mode || v.UpRate < 0 {
				w.rates = nil
			}
			ui.lastHome, ui.lastMode = f.Home, v.Mode
			for i, m := range modeIDs {
				if m == v.Mode {
					sendMessage.Call(ui.mode.hwnd, 0x14e, uintptr(i), 0)
				}
			}
			ui.meter.set(strings.ReplaceAll(v.Summary, "\n", "\r\n"))
			if ui.page != "network" {
				ui.node.set(v.Node)
			}
			ui.forward.set(v.Forward)
			ui.carrier.set("实际承载   " + v.Carrier)
			ui.up.set("发  " + v.Upload)
			ui.down.set("收  " + v.Download)
			lines := v.Detail
			if lines != strings.Join(ui.rows, "\n") {
				ui.rows = nil
				if lines != "" {
					ui.rows = strings.Split(lines, "\n")
				}
				sendMessage.Call(ui.detail.hwnd, 0x184, 0, 0)
				for _, row := range ui.rows {
					sendMessage.Call(ui.detail.hwnd, 0x180, 0, uintptr(unsafe.Pointer(wide(row))))
				}
			}
			ui.showDetailVisibility()
			notice := v.Notice
			if notice == "" {
				notice = "等待操作"
			}
			ui.notice.set(time.Now().Format("15:04:05") + "     " + notice)
			w.rates = append(w.rates, [2]float64{v.UpRate, v.DownRate})
			if len(w.rates) > 30 {
				w.rates = w.rates[1:]
			}
			r := rect{int32(w.px(642 + w.inset)), int32(w.px(109)), int32(w.px(934 + w.inset)), int32(w.px(170))}
			user32.NewProc("InvalidateRect").Call(w.hwnd, uintptr(unsafe.Pointer(&r)), 1)
		})
	}()
}
