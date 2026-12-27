package desktop

import (
	"slices"
	"unsafe"
)

func (ui *widgets) buildMembers() {
	w := ui.w
	ui.beginGroup()
	w.section("网络成员", 28, 202, 263)
	ui.actions["nodes"] = w.button("返回节点设置", 308, 196, 141, func() { ui.changePage("devices") })
	ui.inputs["memberList"] = w.add("LISTBOX", "", 0x210101, 0x200, 28, 240, 421, 114, w.body)
	ui.inputs["memberList"].onClick = func() { ui.fillMember("") }
	ui.inputs["memberInfo"] = w.label("", 28, 354, 421, 25)
	w.label("显示名（最多 48 字）", 28, 381, 421, 23)
	ui.inputs["memberName"] = w.edit("", 28, 405, 421, false)
	w.label("备注（仅建网端可见，最多 128 字）", 28, 441, 421, 23)
	ui.inputs["memberNote"] = w.edit("", 28, 465, 421, false)
	for i, key := range []string{"members:save", "members:remove", "members:reinvite"} {
		ui.actions[key] = w.button([]string{"保存修改", "移出网络", "重新邀请"}[i], 28+144*i, 505, 133, func() { ui.submit(key) })
	}
	w.label("重新邀请需在右侧填写新文件路径，加入后需重新授权。", 28, 550, 421, 35)
	ui.endGroup("members")
	ui.fillMember("")
}

func (ui *widgets) selectedMember() memberRow {
	i, _, _ := sendMessage.Call(ui.inputs["memberList"].hwnd, 0x188, 0, 0)
	if i < uintptr(len(ui.members)) {
		return ui.members[i]
	}
	return memberRow{}
}
func (ui *widgets) fillMember(hint string) {
	m := ui.selectedMember()
	if m.ID != "" {
		hint = "证书指纹前 16 位    " + m.FP[:16]
	} else if hint == "" {
		hint = "请选择建网设备的身份目录"
	}
	ui.inputs["memberInfo"].set(hint)
	ui.inputs["memberName"].set(m.Name)
	ui.inputs["memberNote"].set(m.Note)
	editable := m.ID != "" && !m.Removed
	ui.inputs["memberName"].enable(editable)
	ui.inputs["memberNote"].enable(editable && !m.Delegated)
	ui.actions["members:save"].enable(editable)
	ui.actions["members:remove"].enable(editable && !m.Owner)
	ui.actions["members:reinvite"].enable(m.Removed && !m.Replaced)
}
func (ui *widgets) showMembers(v view) {
	if slices.Equal(ui.members, v.Members) {
		if len(ui.members) == 0 {
			ui.fillMember(v.MemberHint)
		}
		return
	}
	old := ui.selectedMember()
	ui.members = v.Members
	h := ui.inputs["memberList"].hwnd
	sendMessage.Call(h, 0x184, 0, 0)
	for i, r := range ui.members {
		label := r.State + "    " + r.ID + "    " + r.Name
		sendMessage.Call(h, 0x180, 0, uintptr(unsafe.Pointer(wide(label))))
		if old.ID == r.ID && old.FP == r.FP {
			sendMessage.Call(h, 0x186, uintptr(i), 0)
		}
	}
	// A registration update must not discard a partially edited note.
	now := ui.selectedMember()
	old.State = now.State
	if old != now || now.ID == "" {
		ui.fillMember(v.MemberHint)
	}
}
