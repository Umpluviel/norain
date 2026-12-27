package desktop

import (
	"fmt"
	"maps"
	"os"
	"strings"
	"unsafe"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/config"
)

type routingEditor struct{ routingBase config.Values }

var routingModes = []string{"rules", "auto", "split", "global", "direct"}

func (ui *widgets) buildRouting() {
	w := ui.w
	ui.beginGroup()
	w.section("应用与 DNS 分流", 28, 202, 430)
	ui.inputs["routingObserved"] = w.label("最近连接：暂无分流记录", 482, 195, 300, 43)
	ui.actions["routingBack"] = w.button("返回设置", 790, 196, 142, func() { ui.changePage("settings") })
	w.label("未命中规则时", 28, 239, 168, 23)
	mode := w.add("COMBOBOX", "", 0x210003, 0, 28, 265, 200, 180, w.body)
	for _, s := range []string{"仅显式规则（默认阻断）", "自动（含 Steam）", "国内外分流", "全局代理", "直连"} {
		sendMessage.Call(mode.hwnd, 0x143, 0, uintptr(unsafe.Pointer(wide(s))))
	}
	sendMessage.Call(mode.hwnd, 0x14e, 0, 0)
	ui.inputs["routingMode"] = mode
	w.label("预设默认出口设备名", 247, 239, 202, 23)
	ui.inputs["routingExit"] = w.edit("", 247, 265, 202, false)
	w.label("应用标签 PID 可执行文件名（每行一项，可留空）", 28, 308, 421, 23)
	ui.inputs["routingProcesses"] = w.add("EDIT", "", 0x210044, 0x200, 28, 334, 421, 67, w.body)
	w.label("规则：优先级 动作 目标 端口 [app:标签]", 28, 411, 421, 23)
	ui.inputs["routingRoutes"] = w.add("EDIT", "", 0x210044, 0x200, 28, 437, 421, 88, w.body)
	w.label("DNS：后缀 协议://数字地址:端口 [TLS名称]", 482, 239, 450, 23)
	ui.inputs["routingDNS"] = w.add("EDIT", "", 0x210044, 0x200, 482, 265, 450, 83, w.body)
	w.label("本地 Geo 数据：geoip:cn CIDR / geosite:cn 域名", 482, 360, 450, 23)
	ui.inputs["routingDatasets"] = w.add("EDIT", "", 0x210044, 0x200, 482, 386, 450, 70, w.body)
	w.label("解释目标（主机:端口）与应用标签（多应用时必填）", 482, 466, 450, 23)
	ui.inputs["routingTarget"] = w.edit("example.test:443", 482, 495, 270, false)
	ui.inputs["routingApp"] = w.edit("", 769, 495, 163, false)
	ui.actions["routingExplain"] = w.button("校验并解释规则", 482, 540, 210, func() { ui.explainEditor() })
	ui.actions["routingSave"] = w.button("另存配置", 722, 540, 210, func() { ui.saveEditor() })
	w.label("只写入新的 NRP 配置。已有连接使用原设置；保存后回首页预览并重启代理。\n代理域名在出口解析；指定 DNS 失败不回退系统 DNS。Geo 数据须自行提供。", 28, 536, 421, 56)
	ui.endGroup("routing")
}

func (ui *widgets) openRouting() {
	if ui.w.busy {
		return
	}
	v := config.Defaults()
	if path := strings.TrimSpace(ui.inputs["config"].text()); path != "" {
		if ui.inputs["protocol"].text() == profileProtocol {
			ui.notice.set("此页用于 NRP 分流，请先切换到 NRP 协议")
			return
		}
		var err error
		v, err = config.Load(path)
		if err != nil {
			ui.notice.set(message(err))
			return
		}
	}
	ui.routingBase = v
	for i, m := range routingModes {
		if m == v["policy.preset"] {
			sendMessage.Call(ui.inputs["routingMode"].hwnd, 0x14e, uintptr(i), 0)
		}
	}
	ui.inputs["routingExit"].set(v["policy.exit"].(string))
	for key, field := range map[string]string{"routingProcesses": "policy.processes", "routingRoutes": "policy.routes", "routingDNS": "policy.dns", "routingDatasets": "policy.datasets"} {
		ui.inputs[key].set(strings.Join(v[field].([]string), "\r\n"))
	}
	ui.inputs["routingApp"].set(v["policy.application"].(string))
	ui.changePage("routing")
}

func routingLines(s string) []string {
	out := []string{}
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func (ui *widgets) editorValues() (config.Values, error) {
	v := maps.Clone(ui.routingBase)
	if v == nil {
		v = config.Defaults()
	}
	index, _, _ := sendMessage.Call(ui.inputs["routingMode"].hwnd, 0x147, 0, 0)
	if index >= uintptr(len(routingModes)) {
		return nil, fmt.Errorf("INVALID_SETTINGS")
	}
	v["features.proxy"] = true
	if v["policy.default"] == "unset" {
		v["policy.default"] = "deny"
	}
	v["policy.preset"] = routingModes[index]
	v["policy.exit"] = strings.TrimSpace(ui.inputs["routingExit"].text())
	for key, field := range map[string]string{"routingProcesses": "policy.processes", "routingRoutes": "policy.routes", "routingDNS": "policy.dns", "routingDatasets": "policy.datasets"} {
		v[field] = routingLines(ui.inputs[key].text())
	}
	if len(v["policy.processes"].([]string)) > 0 {
		v["policy.application"] = ""
		v["policy.application_pid"] = int64(0)
	}
	b, err := config.MarshalTOML(v)
	if err != nil {
		return nil, err
	}
	return config.Parse(b)
}

func (ui *widgets) explainEditor() {
	if ui.w.busy {
		return
	}
	v, err := ui.editorValues()
	if err != nil {
		ui.notice.set(message(err))
		return
	}
	out, err := app.ExplainRouting(v, strings.TrimSpace(ui.inputs["routingTarget"].text()), strings.TrimSpace(ui.inputs["routingApp"].text()))
	if out == nil {
		ui.notice.set(message(err))
		return
	}
	ui.core.notice = fmt.Sprintf("规划动作 %v  ·  出口 %v  ·  DNS %v  ·  实际出口待连接确认", out["action"], out["exit"], out["dns_source"])
	ui.notice.set(ui.core.notice)
}

// An editor save must never replace a current or historical configuration.
func saveRoutingNew(path string, v config.Values) error {
	b, err := config.MarshalTOML(v)
	if err != nil {
		return err
	}
	if _, err = config.Parse(b); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func (ui *widgets) saveEditor() {
	if ui.w.busy {
		return
	}
	v, err := ui.editorValues()
	if err != nil {
		ui.notice.set(message(err))
		return
	}
	ui.modal = true
	ui.w.busy = true
	path := ui.w.profileDialog("save")
	ui.modal = false
	ui.w.busy = false
	if path == "" {
		return
	}
	if err = saveRoutingNew(path, v); err != nil {
		ui.notice.set(message(err))
		return
	}
	ui.inputs["config"].set(path)
	ui.core.preview = nil
	ui.core.notice = "已另存分流配置。回首页核对出口与允许目标，重新预览后启动。"
	ui.notice.set(ui.core.notice)
}
