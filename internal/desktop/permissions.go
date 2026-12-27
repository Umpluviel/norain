package desktop

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/nrp"
)

var permissionScopes = []string{"members", "tcp", "udp", "tunnel", "speedtest"}
var permissionLabels = map[string]string{
	"manage_members": "成员管理", "manage_tcp": "TCP 出口管理", "manage_udp": "UDP 出口管理", "manage_tunnel": "隧道管理", "manage_speedtest": "测速管理",
	"tcp_connect": "使用 TCP 出口", "udp_connect": "使用 UDP 出口", "speedtest": "测速", "ip_tunnel": "使用隧道", "file_read": "读取文件", "file_write": "写入文件",
}

func permissionRows(result app.Result) []panelRow {
	data, _ := result["grants"].([]any)
	rows := make([]panelRow, 0, len(data))
	for _, v := range data {
		m, _ := v.(map[string]any)
		id, _ := m["id"].(string)
		if id == "" {
			continue
		}
		state, _ := m["status"].(string)
		status := map[string]string{"approved": "生效中", "pending": "待审批", "denied": "已拒绝", "expired": "已到期", "revoked": "已撤销"}[state]
		name, _ := m["action"].(string)
		if translated := permissionLabels[name]; translated != "" {
			name = translated
		}
		duration := fmt.Sprintf("%v 秒", m["ttl_seconds"])
		if state == "approved" || state == "expired" {
			if raw, ok := m["expires_at"].(string); ok {
				if stamp, e := time.Parse(time.RFC3339Nano, raw); e == nil {
					duration = stamp.Local().Format("01-02 15:04:05") + " 到期"
				}
			}
		}
		label := fmt.Sprintf("%s   %v   %s   %s", status, m["actor"], name, duration)
		if id, ok := m["decided_by"].(string); ok && id != m["target"] {
			label += "    经办 " + id
		}
		rows = append(rows, panelRow{id, label})
	}
	return rows
}

func loadPermissions(v *view, n *nrp.Node, role string, f input) {
	v.ManagedClient = n.IsClient() && n.Coordinator != ""
	load := func(hint string, args ...string) ([]panelRow, string) {
		r, e := app.Execute(role, append(args, "--home", n.Home))
		if e != nil {
			return nil, message(e)
		}
		rows := permissionRows(r)
		if len(rows) == 0 {
			return nil, "暂无记录"
		}
		return rows, hint
	}
	if v.ManagedClient {
		v.Mine, v.MineHint = load("建网端  "+n.Coordinator, "network", "permissions", n.Coordinator)
	} else {
		v.MineHint = "请在已加入网络的成员端发起管理申请"
	}
	if f.Queue == "" {
		v.Decisions, v.DecisionHint = load("本机收到的全部申请", "client", "requests")
	} else if v.ManagedClient && slices.Contains(permissionScopes[1:], f.Queue) {
		v.Decisions, v.DecisionHint = load("仅列出其他成员对该服务的申请", "network", "manage", n.Coordinator, f.Queue)
	} else {
		v.DecisionHint = "请在受托成员端选择代管服务"
	}
}

func permissionAction(n *nrp.Node, verb string, f input, call func(...string) (app.Result, error)) (string, error) {
	invalid := errors.New("INVALID_ARGUMENT")
	if verb == "request" {
		ttl, e := strconv.Atoi(f.TTL)
		if e != nil || ttl < 1 || ttl > 86400 || !n.IsClient() || n.Coordinator == "" || !slices.Contains(permissionScopes, f.Scope) {
			return "", invalid
		}
		_, e = call("client", n.Coordinator, "request", "manage_"+f.Scope, "--ttl", f.TTL)
		return "已向 " + n.Coordinator + " 申请" + permissionLabels["manage_"+f.Scope], e
	}
	if !slices.Contains([]string{"approve", "deny", "revoke"}, verb) || f.Decision.ID == "" {
		return "", invalid
	}
	args := []string{"client", verb, f.Decision.ID}
	if f.Queue != "" {
		if !n.IsClient() || n.Coordinator == "" || !slices.Contains(permissionScopes[1:], f.Queue) {
			return "", invalid
		}
		args = []string{"network", "manage", n.Coordinator, f.Queue, verb, f.Decision.ID, "--yes"}
	}
	_, e := call(args...)
	return "已更新权限  " + f.Decision.ID, e
}
