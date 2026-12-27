package desktop

import (
	"strings"
	"unsafe"
)

func (ui *widgets) buildPermissions() {
	w := ui.w
	ui.beginGroup()
	w.section("申请管理权限", 28, 202, 244)
	ui.actions["returnDevices"] = w.button("返回设备", 308, 196, 141, func() { ui.changePage("devices") })
	w.label("管理范围", 28, 241, 239, 22)
	w.label("时长（1–86400 秒）", 279, 241, 170, 22)
	combo := func(key string, x, y, width int, entries []string) *control {
		c := w.add("COMBOBOX", "", 0x210003, 0, x, y, width, 210, w.body)
		for _, label := range entries {
			sendMessage.Call(c.hwnd, 0x143, 0, uintptr(unsafe.Pointer(wide(label))))
		}
		sendMessage.Call(c.hwnd, 0x14e, 0, 0)
		ui.inputs[key] = c
		return c
	}
	var scopes []string
	for _, scope := range permissionScopes {
		scopes = append(scopes, permissionLabels["manage_"+scope])
	}
	combo("permissionScope", 28, 267, 239, scopes)
	ui.inputs["ttl"] = w.edit("3600", 279, 267, 170, false)
	ui.actions["permissions:request"] = w.button("向建网端申请", 28, 311, 199, func() { ui.submit("permissions:request") })
	ui.actions["permissions:request"].enable(false)
	ui.actions["managedMembers"] = w.button("打开成员管理", 246, 311, 203, func() { ui.changePage("members") })
	w.label("管理权不含文件读写。成员管理员可改名、移出普通成员。", 28, 353, 421, 45)
	w.section("我向建网端提交的申请", 28, 399, 418)
	ui.inputs["mineHint"] = w.label("", 28, 426, 421, 25)
	ui.inputs["mine"] = w.add("LISTBOX", "", 0x310101, 0x200, 28, 452, 421, 130, w.body)
	w.section("审批与撤销", 482, 202, 447)
	scope := combo("queueScope", 482, 237, 450, []string{"本机收到的申请", "代管 TCP 出口", "代管 UDP 出口", "代管隧道", "代管测速"})
	scope.onClick = func() {
		ui.decisions = nil
		sendMessage.Call(ui.inputs["decisions"].hwnd, 0x184, 0, 0)
		ui.permissionButtons()
		ui.inputs["decisionHint"].set("正在读取…")
		ui.submit("refresh")
	}
	ui.inputs["decisionHint"] = w.label("", 482, 276, 450, 25)
	ui.inputs["decisions"] = w.add("LISTBOX", "", 0x310101, 0x200, 482, 305, 450, 166, w.body)
	ui.inputs["decisions"].onClick = ui.permissionButtons
	for _, key := range []string{"mine", "decisions"} {
		sendMessage.Call(ui.inputs[key].hwnd, 0x194, 780, 0)
	}
	w.label("撤销服务管理权会同时撤销该委派下已批准的权限。", 482, 476, 450, 47)
	for i, verb := range []string{"approve", "deny", "revoke"} {
		id := "permissions:" + verb
		ui.actions[id] = w.button([]string{"同意", "拒绝", "撤销"}[i], 482+i*152, 532, 145, func() { ui.submit(id) })
	}
	ui.permissionButtons()
	ui.endGroup("permissions")
}
func (ui *widgets) permissionButtons() {
	r := ui.selected("decisions", ui.decisions)
	pending := strings.HasPrefix(r.Label, "待审批 ")
	ui.actions["permissions:approve"].enable(pending)
	ui.actions["permissions:deny"].enable(pending)
	ui.actions["permissions:revoke"].enable(strings.HasPrefix(r.Label, "生效中 "))
}
func (ui *widgets) queueScope() string {
	i, _, _ := sendMessage.Call(ui.inputs["queueScope"].hwnd, 0x147, 0, 0)
	if i == 0 {
		return ""
	}
	if i < uintptr(len(permissionScopes)) {
		return permissionScopes[i]
	}
	return "invalid"
}
func (ui *widgets) permissionInput(f *input) {
	i, _, _ := sendMessage.Call(ui.inputs["permissionScope"].hwnd, 0x147, 0, 0)
	if i < uintptr(len(permissionScopes)) {
		f.Scope = permissionScopes[i]
	}
	f.Queue = ui.queueScope()
	f.TTL = strings.TrimSpace(ui.inputs["ttl"].text())
	f.Decision = ui.selected("decisions", ui.decisions)
}
func (ui *widgets) confirmPermission(action string) bool {
	ui.modal, ui.w.busy = true, true
	defer func() { ui.modal, ui.w.busy = false, false }()
	if action == "permissions:request" {
		return ui.w.ask("向当前网络的建网端申请" + ui.inputs["permissionScope"].text() + "？\n申请时长  " + ui.inputs["ttl"].text() + " 秒\n管理权不包含个人文件访问权。")
	}
	r := ui.selected("decisions", ui.decisions)
	if r.ID == "" {
		return false
	}
	return ui.w.ask("确认" + ui.actions[action].text() + "此项权限？\n" + ui.inputs["queueScope"].text() + "\n" + r.Label + "\n" + r.ID + "\n\n成员管理员可改名和移出普通成员。服务管理员可审批他人的对应权限。文件权限适用于整个接收目录。")
}
