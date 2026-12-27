package desktop

import (
	"fmt"
	"golang.org/x/sys/windows"
	"slices"
	"strings"
	"unsafe"
)

type panelState struct {
	members                        []memberRow
	modal                          bool
	page                           string
	groups                         map[string][]*control
	before                         map[uintptr]bool
	tasks, grants, mine, decisions []panelRow
	paths                          []string
}

func (ui *widgets) showDetailVisibility() {
	if ui.detail == nil || ui.detailHint == nil {
		return
	}
	visible := ui.page == "home" || ui.page == "devices"
	user32.NewProc("ShowWindow").Call(ui.detail.hwnd, flag(visible && len(ui.rows) > 0)*5)
	user32.NewProc("ShowWindow").Call(ui.detailHint.hwnd, flag(visible && len(ui.rows) == 0)*5)
}

func (ui *widgets) beginGroup() {
	ui.before = map[uintptr]bool{}
	for h := range ui.w.children {
		ui.before[h] = true
	}
}
func (ui *widgets) endGroup(key string) {
	if ui.groups == nil {
		ui.groups = map[string][]*control{}
	}
	for h, c := range ui.w.children {
		if !ui.before[h] {
			ui.groups[key] = append(ui.groups[key], c)
		}
	}
}
func (ui *widgets) changePage(key string) {
	ui.page = key
	for group, controls := range ui.groups {
		visible := group == key || group == "devices" && key == "members" || group == "nodes" && (key == "home" || key == "devices") || group == "proxy" && (key == "home" || key == "settings" || key == "failover")
		for _, c := range controls {
			user32.NewProc("ShowWindow").Call(c.hwnd, flag(visible)*5)
		}
	}
	for _, tab := range []string{"home", "devices", "files", "settings", "network"} {
		active := key
		if key == "members" || key == "permissions" {
			active = "devices"
		}
		if key == "failover" || key == "routing" {
			active = "settings"
		}
		ui.actions["tab:"+tab].enable(tab != active)
	}
	user32.NewProc("InvalidateRect").Call(ui.w.hwnd, 0, 1)
	ui.showDetailVisibility()
	if key != "network" {
		ui.nodeHeading.set("节点状态")
	} else if ui.managedLast.State != "" {
		ui.showManaged(ui.managedLast)
	}
	if key == "network" {
		ui.refreshManaged(true)
	}
	if (key == "files" || key == "members" || key == "permissions") && !ui.w.busy {
		ui.submit("refresh")
	}
}
func (ui *widgets) buildPanel() {
	w := ui.w
	for i, key := range []string{"home", "devices", "files", "settings", "network"} {
		ui.actions["tab:"+key] = w.navigation([]string{"连接", "设备", "传输", "设置", "组网"}[i], i, func() { ui.changePage(key) })
	}
	field := func(id, title, initial string, x, y, width int) {
		w.label(title, x, y, width, 23)
		ui.inputs[id] = w.edit(initial, x, y+24, width, false)
	}
	button := func(id, title string, x, y, width int) {
		ui.actions[id] = w.button(title, x, y, width, func() { ui.submit(id) })
	}
	ui.beginGroup()
	w.section("建网与加入", 504, 202, 382)
	field("device", "建网设备名", "hub", 504, 237, 190)
	button("create", "创建私有网络", 706, 258, 226)
	field("bind", "节点监听 IP", "127.0.0.1", 504, 301, 190)
	button("host", "启动建网节点", 706, 322, 226)
	field("member", "邀请设备名", "desk", 504, 366, 190)
	field("invitePort", "临时邀请端口", "39102", 706, 366, 226)
	field("ticket", "邀请文件路径    创建时填新文件，加入时填收到的文件", "", 504, 429, 428)
	button("invite", "邀请", 504, 496, 125)
	button("cancelInvite", "停止邀请", 638, 496, 148)
	button("join", "加入网络", 795, 496, 137)
	ui.actions["members"] = w.button("成员管理", 504, 540, 125, func() { ui.changePage("members") })
	ui.actions["permissions"] = w.button("权限委派", 638, 540, 148, func() { ui.changePage("permissions") })
	w.label("跨机监听 IP\n填 0.0.0.0", 795, 537, 137, 47)
	ui.endGroup("devices")
	ui.buildMembers()
	ui.buildPermissions()
	ui.beginGroup()
	w.section("出口与权限", 28, 202, 402)
	field("exitPolicy", "建网节点 TCP 出口策略文件（可留空）", "", 28, 238, 421)
	w.section("路由与出口", 28, 310, 416)
	ui.actions["failover"] = w.button("主备出口设置", 28, 350, 200, func() { ui.changePage("failover") })
	ui.actions["routing"] = w.button("应用与 DNS 分流", 246, 350, 203, func() { ui.openRouting() })
	ui.actions["public"] = w.button("填入公网范围", 28, 400, 200, func() { ui.inputs["allow"].set("public") })
	ui.actions["resetAllow"] = w.button("清空允许目标", 246, 400, 203, func() { ui.inputs["allow"].set("") })
	ui.endGroup("settings")
	ui.buildManaged()
	ui.beginGroup()
	w.section("NRP 主备出口", 28, 202, 251)
	ui.actions["returnSettings"] = w.button("返回设置", 308, 196, 141, func() { ui.changePage("settings") })
	ui.inputs["useBackup"] = w.add("BUTTON", "掉线后切换到备用出口（未选时阻断）", 0x10003, 0, 28, 237, 421, 32, w.body)
	field("backupExit", "备用设备名", "", 28, 281, 421)
	field("backupHome", "备用客户端身份目录（同一网络可留空）", "", 28, 347, 421)
	field("failAfter", "持续掉线秒数", "5", 28, 415, 200)
	field("recoverAfter", "稳定恢复秒数", "30", 246, 415, 203)
	w.label("右侧填写主出口，选择 NRP / TCP。两端均须授权。\n仅切换新连接，认证失败时阻断，不改为直连。", 28, 481, 421, 54)
	ui.inputs["pairStatus"] = w.label("", 28, 539, 421, 47)
	ui.endGroup("failover")
	ui.buildRouting()
	ui.beginGroup()
	w.section("发送文件或目录", 28, 202, 405)
	field("peer", "对方设备名", "", 28, 235, 227)
	field("limit", "限速 Mbps（可选）", "", 272, 235, 177)
	ui.inputs["chosen"] = w.edit("", 28, 304, 421, true)
	ui.actions["pickFiles"] = w.button("选择文件", 28, 344, 125, func() {
		if w.busy {
			return
		}
		w.busy = true
		paths := w.pickFiles()
		w.busy = false
		if len(paths) > 0 {
			ui.selectPaths(paths)
		}
	})
	button("files:queue", "加入发送队列", 166, 344, 150)
	ui.actions["clearFiles"] = w.button("清空选择", 328, 344, 121, func() { ui.selectPaths(nil) })
	w.label("可直接拖入多个文件或目录。收件保存在身份目录的 files 下。", 28, 387, 421, 46)
	w.section("向对方申请一小时权限", 28, 440, 410)
	for i, key := range []string{"file_write", "file_read", "tcp_connect", "udp_connect"} {
		button("files:"+key, []string{"申请写入", "申请读取", "申请 TCP 出口", "申请 UDP 出口"}[i], 28+217*(i%2), 477+47*(i/2), 204)
	}
	w.section("传输队列与历史", 482, 202, 450)
	ui.inputs["tasks"] = w.add("LISTBOX", "", 0x210101, 0x200, 482, 234, 450, 116, w.body)
	for i, key := range []string{"pause", "resume", "cancel", "query"} {
		button("files:"+key, []string{"暂停", "继续", "取消", "核对结果"}[i], 482+i*114, 356, 108)
	}
	w.section("收到的权限申请", 482, 407, 442)
	ui.inputs["grants"] = w.add("LISTBOX", "", 0x210101, 0x200, 482, 439, 450, 83, w.body)
	for i, key := range []string{"approve", "deny", "revoke"} {
		button("files:"+key, []string{"同意", "拒绝", "撤销"}[i], 482+i*152, 533, 145)
	}
	ui.endGroup("files")
	ui.selectPaths(nil)
	ui.changePage("home")
	shell := windows.NewLazySystemDLL("shell32.dll")
	w.onDrop = func(h uintptr) {
		defer shell.NewProc("DragFinish").Call(h)
		if ui.closing {
			return
		}
		query := shell.NewProc("DragQueryFileW")
		count, _, _ := query.Call(h, 0xffffffff, 0, 0)
		if count == 0 || count > 4096 {
			return
		}
		var paths []string
		for i := uintptr(0); i < count; i++ {
			n, _, _ := query.Call(h, i, 0, 0)
			if n == 0 || n >= 32768 {
				return
			}
			buf := make([]uint16, n+1)
			got, _, _ := query.Call(h, i, uintptr(unsafe.Pointer(&buf[0])), n+1)
			if got != n {
				return
			}
			paths = append(paths, windows.UTF16ToString(buf))
		}
		ui.selectPaths(paths)
		ui.changePage("files")
	}
	shell.NewProc("DragAcceptFiles").Call(w.hwnd, 1)
}

func (ui *widgets) selectPaths(paths []string) {
	ui.paths = paths
	label := "拖入文件或目录，或点击下方选择文件"
	if len(paths) > 0 {
		label = fmt.Sprintf("%d 项    %s", len(paths), paths[0])
	}
	ui.inputs["chosen"].set(label)
}

func (ui *widgets) selected(key string, rows []panelRow) panelRow {
	i, _, _ := sendMessage.Call(ui.inputs[key].hwnd, 0x188, 0, 0)
	if i < uintptr(len(rows)) {
		return rows[i]
	}
	return panelRow{}
}
func (ui *widgets) wantsSystemProxy() bool {
	checked, _, _ := sendMessage.Call(ui.inputs["systemProxy"].hwnd, 0xF0, 0, 0)
	return checked == 1
}
func (ui *widgets) panelInput(f *input) {
	f.OutboundInterface = ui.selectedInterface()
	f.systemProxy = ui.wantsSystemProxy()
	f.Selected = ui.selectedMember()
	if ui.page == "permissions" {
		ui.permissionInput(f)
	}
	val := func(k string) string { return strings.TrimSpace(ui.inputs[k].text()) }
	checked, _, _ := sendMessage.Call(ui.inputs["useBackup"].hwnd, 0xf0, 0, 0)
	f.useBackup = checked == 1
	f.backupExit, f.backupHome = val("backupExit"), val("backupHome")
	f.failAfter, f.recoverAfter = val("failAfter"), val("recoverAfter")
	f.MemberName, f.MemberNote = val("memberName"), val("memberNote")
	f.Page, f.Peer, f.Limit, f.Paths = ui.page, val("peer"), val("limit"), strings.Join(ui.paths, "\n")
	f.Task, f.Grant = ui.selected("tasks", ui.tasks).ID, ui.selected("grants", ui.grants).ID
	f.Device, f.Member, f.Bind = val("device"), val("member"), val("bind")
	f.InviteFile, f.InvitePort, f.ExitPolicy = val("ticket"), val("invitePort"), val("exitPolicy")
}
func (ui *widgets) showRows(v view, f input) {
	ui.inputs["routingObserved"].set(v.Routing)
	ui.inputs["pairStatus"].set(v.PairStatus)
	if f.Page == "members" {
		ui.showMembers(v)
	}
	update := func(k string, prev *[]panelRow, next []panelRow) {
		if slices.Equal(*prev, next) {
			return
		}
		id := ui.selected(k, *prev).ID
		*prev = next
		h := ui.inputs[k].hwnd
		sendMessage.Call(h, 0x184, 0, 0)
		for i, r := range next {
			sendMessage.Call(h, 0x180, 0, uintptr(unsafe.Pointer(wide(r.Label))))
			if id != "" && id == r.ID {
				sendMessage.Call(h, 0x186, uintptr(i), 0)
			}
		}
	}
	if f.Page == "permissions" {
		if ui.queueScope() != f.Queue {
			return
		}
		ui.inputs["mineHint"].set(v.MineHint)
		ui.inputs["decisionHint"].set(v.DecisionHint)
		ui.actions["permissions:request"].enable(v.ManagedClient)
		update("mine", &ui.mine, v.Mine)
		update("decisions", &ui.decisions, v.Decisions)
		ui.permissionButtons()
		return
	}
	if f.Page != "files" {
		return
	}
	update("tasks", &ui.tasks, v.Tasks)
	update("grants", &ui.grants, v.Grants)
}
func (ui *widgets) confirmPanel(action string) bool {
	w := ui.w
	if action == "proxy" && ui.wantsSystemProxy() || action == "recoverProxy" {
		if w.hidden {
			return false
		}
		ui.modal, w.busy = true, true
		defer func() { ui.modal, w.busy = false, false }()
		if action == "recoverProxy" {
			return w.ask("检查当前用户的 Norain 恢复记录并恢复仍由它管理的系统代理设置？其他程序的更改将保留。")
		}
		return w.ask("将当前用户的 Windows 系统代理指向本机 Norain？\n\n使用系统代理的应用会受出口授权、分流与允许目标限制，部分连接可能中断。停止代理时恢复原设置。\n\n已有代理或自动配置脚本时不会接管。确认启动？")
	}
	if w.hidden {
		return true
	}
	val := func(key string) string { return strings.TrimSpace(ui.inputs[key].text()) }
	if strings.HasPrefix(action, "permissions:") {
		return ui.confirmPermission(action)
	}
	switch action {
	case "members:remove", "members:reinvite":
		m := ui.selectedMember()
		if m.ID == "" || m.Owner {
			return false
		}
		ui.modal, w.busy = true, true
		defer func() { ui.modal, w.busy = false, false }()
		identity := m.Name + "  ·  " + m.ID + "\n证书指纹  " + m.FP
		if action == "members:remove" {
			return !m.Removed && w.ask("确认移出此设备？旧身份将永久停用，连接将断开。\n"+identity+"\n重新加入需重新授权。")
		}
		return m.Removed && !m.Replaced && w.ask("为此设备签发一次性邀请？新身份保留备注，需重新授权。\n"+identity+"\n监听  "+val("bind")+":"+val("invitePort")+"\n写入  "+val("ticket"))
	case "create":
		return w.ask("在新目录创建私有网络并启用本地桌面管理？\n" + val("home") + "\n设备名  " + val("device"))
	case "join":
		return w.ask("仅接受可信来源的邀请。确认使用以下文件加入网络？\n" + val("ticket") + "\n新身份目录  " + val("home"))
	case "invite":
		return w.ask("为 " + val("member") + " 生成一次性邀请？有效期十分钟。\n监听  " + val("bind") + ":" + val("invitePort") + "\n写入  " + val("ticket"))
	case "host":
		return w.ask("启动建网节点？\n监听  " + val("bind") + ":" + val("port") + "\nTCP 出口策略  " + val("exitPolicy"))
	case "connect", "start":
		return val("bind") != "0.0.0.0" || w.ask("确认在所有 IPv4 接口监听节点连接？")
	case "files:queue":
		return len(ui.paths) > 0 && w.ask("确认向 "+val("peer")+" 发送以下内容及子目录？授权后自动传送，重启后继续等待。\n"+strings.Join(ui.paths, "\n"))
	case "files:approve", "files:revoke", "files:deny":
		r := ui.selected("grants", ui.grants)
		return r.ID != "" && w.ask("确认处理此权限？文件权限适用于整个接收目录。\n"+r.Label+"\n"+r.ID)
	case "files:cancel":
		return w.ask("取消选中的传输任务？\n" + ui.selected("tasks", ui.tasks).Label)
	}
	return true
}
