package desktop

import (
	"context"
	"strings"
	"time"
	"unsafe"
)

const Backend = "win32"

func Run(home, config string) error { return native(initial(home, config), nil) }

type widgets struct {
	rows                                             []string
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
			gdi.NewProc(fn).Call(dc, uintptr(w.px(p[0])), uintptr(w.px(p[1])), 0)
		}
		selectObject.Call(dc, old)
		gdi.NewProc("DeleteObject").Call(pen)
	}
	for _, y := range []int{111, 139, 167} {
		line(0xeee9e5, 1, [][2]int{{642, y}, {932, y}})
	}
	line(0xe9e4df, 1, [][2]int{{28, 185}, {932, 185}})
	line(0xe9e4df, 1, [][2]int{{476, 202}, {476, 577}})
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
	return showWindow("Norain   /   桌面客户端", "本机控制台     ·     只管理本窗口启动的服务，不更改系统代理、DNS 或默认路由", 728, func(w *window) {
		ui := &widgets{w: w, inputs: map[string]*control{}, actions: map[string]*control{}}
		ui.core.lifetime, ui.cancel = context.WithCancel(context.Background())
		w.hidden = test != nil
		field := func(key, value string, x, y, width int) {
			ui.inputs[key] = w.edit(value, x, y, width, false)
		}
		button := func(action, title string, x, y, width int) {
			ui.actions[action] = w.button(title, x, y, width, func() { ui.submit(action) })
		}
		w.section("节点状态", 28, 87, 290)
		ui.node = w.label("", 28, 115, 308, 58)
		w.section("本地代理", 340, 87, 270)
		ui.forward = w.label("", 340, 115, 285, 32)
		ui.carrier = w.label("", 340, 148, 280, 27)
		ui.up = w.label("", 642, 82, 144, 24)
		ui.up.color = 0xb36129
		ui.down = w.label("", 790, 82, 143, 24)
		ui.down.color = 0x789700
		w.section("节点管理", 28, 202, 260)
		w.label("节点身份目录（服务端仅读取状态）", 28, 238, 285, 23)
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
		button("connect", "连接", 28, 372, 98)
		button("start", "启动节点", 135, 372, 98)
		button("probe", "测延迟", 242, 372, 98)
		button("disconnect", "断开", 349, 372, 100)
		button("save", "保存节点", 28, 421, 130)
		button("remove", "移除节点", 173, 421, 130)
		button("peers", "查看节点", 318, 421, 131)
		ui.detail = w.add("LISTBOX", "", 0x210101, 0x200, 28, 469, 421, 108, w.body)
		ui.detail.onClick = func() {
			i, _, _ := sendMessage.Call(ui.detail.hwnd, 0x188, 0, 0)
			if i > 0 && i < uintptr(len(ui.rows)) {
				if a, e := validLocator(ui.rows[i]); e == nil {
					ui.inputs["locator"].set(ui.rows[i])
					if strings.HasPrefix(ui.inputs["protocol"].text(), "NRP") {
						ui.inputs["endpoint"].set(a.Device)
					}
				}
			}
		}
		w.section("代理与网络设置", 504, 202, 391)
		w.label("出口设备或上游地址", 504, 238, 293, 23)
		w.label("本机端口", 824, 238, 108, 23)
		field("endpoint", f.Endpoint, 504, 263, 305)
		field("listen", f.Listen, 824, 263, 108)
		w.label("传输协议", 504, 304, 329, 23)
		combo := w.add("COMBOBOX", "", 0x210003, 0, 504, 330, 428, 258, w.body)
		for _, s := range protocols {
			sendMessage.Call(combo.hwnd, 0x143, 0, uintptr(unsafe.Pointer(wide(s))))
		}
		sendMessage.Call(combo.hwnd, 0x14e, 0, 0)
		ui.inputs["protocol"] = combo
		w.label("允许的目标     主机:端口，多个目标用英文逗号分隔", 504, 369, 429, 23)
		field("allow", f.Allow, 504, 393, 428)
		w.label("NRP 分流配置文件（可选）", 504, 434, 428, 23)
		field("config", f.Config, 504, 459, 348)
		browse("config", 860, 456)
		w.label("入口限 127.0.0.1，出口授权与允许列表同时生效。", 504, 497, 428, 22)
		button("plan", "预览设置", 504, 541, 132)
		button("proxy", "应用并启动", 652, 541, 132)
		button("stopProxy", "停止代理", 800, 541, 132)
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
		ui.notice.color = 0x785209
		button("refresh", "刷新", 819, 673, 113)
		if w.err != nil {
			ui.cancel()
			return
		}
		w.onClose = func() bool {
			if ui.closing {
				return false
			}
			if ui.owned && !w.hidden && !w.ask("停止本窗口启动的服务并退出？其他进程的服务将继续运行。") {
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
	if (action == "remove" || action == "save") && !w.hidden && !w.ask("确认更新静态节点列表？保存会替换同名节点。") {
		return
	}
	val := func(key string) string { return strings.TrimSpace(ui.inputs[key].text()) }
	f := input{Home: val("home"), Locator: val("locator"), Port: val("port"), Endpoint: val("endpoint"), Listen: val("listen"), Allow: val("allow"), Protocol: val("protocol"), Config: val("config")}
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
			ui.node.set(v.Node)
			ui.forward.set(v.Forward)
			ui.carrier.set("实际承载   " + v.Carrier)
			ui.up.set("发  " + v.Upload)
			ui.down.set("收  " + v.Download)
			lines := v.Detail
			if lines == "" {
				lines = "节点端口填 0 可自动分配。\n点击查看节点后可选择、编辑或移除。"
			}
			if lines != strings.Join(ui.rows, "\n") {
				ui.rows = strings.Split(lines, "\n")
				sendMessage.Call(ui.detail.hwnd, 0x184, 0, 0)
				for _, row := range ui.rows {
					sendMessage.Call(ui.detail.hwnd, 0x180, 0, uintptr(unsafe.Pointer(wide(row))))
				}
			}
			notice := v.Notice
			if notice == "" {
				notice = "等待操作"
			}
			ui.notice.set(time.Now().Format("15:04:05") + "     " + notice)
			w.rates = append(w.rates, [2]float64{v.UpRate, v.DownRate})
			if len(w.rates) > 30 {
				w.rates = w.rates[1:]
			}
			r := rect{int32(w.px(642)), int32(w.px(109)), int32(w.px(934)), int32(w.px(170))}
			user32.NewProc("InvalidateRect").Call(w.hwnd, uintptr(unsafe.Pointer(&r)), 1)
		})
	}()
}
