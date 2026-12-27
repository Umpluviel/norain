package desktop

import (
	"norain.local/norain/internal/app"
	"norain.local/norain/internal/nrp"
)

type memberRow struct {
	ID, FP, Name, Note, State           string
	Owner, Removed, Replaced, Delegated bool
}

func memberRows(n *nrp.Node, live bool) ([]memberRow, string) {
	if n.IsClient() && n.Coordinator != "" {
		r, err := app.Execute("C1", []string{"network", "manage", n.Coordinator, "members", "--home", n.Home})
		if err != nil {
			return nil, message(err)
		}
		list, _ := r["members"].([]any)
		rows := make([]memberRow, 0, len(list))
		for _, v := range list {
			m, _ := v.(map[string]any)
			id, _ := m["device"].(string)
			name, _ := m["display_name"].(string)
			fp, _ := m["fingerprint"].(string)
			if nrp.ValidDeviceID(id) && len(fp) == 64 {
				rows = append(rows, memberRow{ID: id, Name: name, FP: fp, State: "受托管理", Delegated: true})
			}
		}
		if len(rows) == 0 {
			return nil, "暂无可管理的其他成员"
		}
		return rows, "可改显示名或移出普通成员，备注仅建网端可见"
	}
	if !n.IsServer() || n.Coordinator == "" {
		return nil, "请在建网设备上管理成员"
	}
	args := []string{"network", "members", "--home", n.Home}
	if live {
		args = append(args, "--live")
	}
	result, err := app.Execute("S1", args)
	if live && err != nil {
		live = false
		result, err = app.Execute("S1", args[:len(args)-1])
	}
	if err != nil {
		return nil, message(err)
	}
	online := map[string]bool{}
	active, _ := result["registered"].([]any)
	for _, raw := range active {
		a, _ := raw.(map[string]any)
		id, _ := a["device"].(string)
		online[id] = true
	}
	devices, _ := result["members"].([]nrp.IssuedDevice)
	rows := make([]memberRow, 0, len(devices))
	for _, d := range devices {
		r := memberRow{ID: d.Device, FP: d.Fingerprint, Name: d.DisplayName, Note: d.Note, Owner: d.Device == n.Device, Removed: d.RemovedAt != nil, Replaced: d.ReplacedBy != "", State: "已签发"}
		switch {
		case r.Owner:
			r.State = "建网端"
		case r.Replaced:
			r.State = "已更换"
		case r.Removed:
			r.State = "已移出"
		case online[d.Device]:
			r.State = "已登记"
		case live:
			r.State = "未登记"
		}
		rows = append(rows, r)
	}
	return rows, "选择成员查看备注与证书指纹"
}
