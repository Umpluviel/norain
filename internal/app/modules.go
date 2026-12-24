package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"norain.local/norain/internal/nrp"
)

type ModuleInfo struct {
	Name        string `json:"name"`
	Essential   bool   `json:"essential"`
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

var moduleCatalog = []ModuleInfo{
	// Essential core components (cannot be disabled)
	{Name: "core.cli", Essential: true, Enabled: true, Description: "统一命令处理器与参数校验（必要组件）"},
	{Name: "core.config", Essential: true, Enabled: true, Description: "配置模型与冲突校验引擎（必要组件）"},
	{Name: "core.identity", Essential: true, Enabled: true, Description: "设备身份、TLS 1.3 mTLS 与密钥保护（必要组件）"},
	{Name: "core.audit", Essential: true, Enabled: true, Description: "脱敏审计日志记录（必要组件）"},
	// Optional toggleable components (every single one can be switched on/off)
	{Name: "proxy", Essential: false, Enabled: true, Description: "标准代理协议（HTTP CONNECT / HTTPS / SOCKS5 / TCP / UDP / Trojan / SS / VLESS）"},
	{Name: "mesh", Essential: false, Enabled: true, Description: "原生组网、目录定位与 E2E 加密中继"},
	{Name: "transfer", Essential: false, Enabled: true, Description: "受权双向断点续传文件传输"},
	{Name: "remote", Essential: false, Enabled: true, Description: "受权远程协助（桌面/终端隧道）"},
	{Name: "monitor", Essential: false, Enabled: true, Description: "连接、流量与代理状态监控"},
	{Name: "block", Essential: false, Enabled: true, Description: "策略阻断与一键隔离"},
	{Name: "speedtest", Essential: false, Enabled: true, Description: "主动测速与延迟/吞吐采样"},
	{Name: "debug", Essential: false, Enabled: true, Description: "分阶段只读故障诊断"},
	{Name: "signal", Essential: false, Enabled: true, Description: "节点间/本机任意自定义信号收发"},
	{Name: "gui", Essential: false, Enabled: true, Description: "内嵌本机 Web GUI 控制台"},
	{Name: "netplane", Essential: false, Enabled: true, Description: "操作系统网络平面（TUN/Wintun、路由、DNS、防火墙）"},
	{Name: "sdk", Essential: false, Enabled: true, Description: "协议插件 SDK 运行时与外部引擎探测"},
	{Name: "token", Essential: false, Enabled: false, Description: "模拟大模型 Token 网关（默认关闭）"},
	{Name: "scan", Essential: false, Enabled: false, Description: "内网设备发现与端口扫描（默认关闭，扫公网将触发法律风险警告）"},
	{Name: "traffic_analyze", Essential: false, Enabled: false, Description: "服务端逐流流量分析器（默认关闭，开启后记录连接元数据与收发字节）"},
	{Name: "watchdog", Essential: false, Enabled: false, Description: "监控器失联自动阻断与有上限自拉起守护（默认关闭）"},
	{Name: "nas", Essential: false, Enabled: false, Description: "原生 NAS 文件共享服务（WebDAV 磁盘挂载 + 浏览器文件管理 + 断点流媒体，默认关闭）"},
}

func modulesPath(home string) string {
	return filepath.Join(home, "modules.json")
}

func loadModuleStates(role, home string) map[string]bool {
	states := map[string]bool{}
	for _, m := range moduleCatalog {
		states[m.Name] = m.Enabled
	}
	// GUI is optional and depends on controller role: off by default on headless server (S*), on for client (C*), toggleable via `module enable/disable gui`.
	if strings.HasPrefix(role, "S") {
		states["gui"] = false
	}
	if home == "" {
		return states
	}
	b, err := os.ReadFile(modulesPath(home))
	if err != nil {
		return states
	}
	var saved map[string]bool
	if json.Unmarshal(b, &saved) != nil {
		return states
	}
	for _, m := range moduleCatalog {
		if m.Essential {
			states[m.Name] = true
			continue
		}
		if v, ok := saved[m.Name]; ok {
			states[m.Name] = v
		}
	}
	return states
}

func saveModuleStates(home string, states map[string]bool) error {
	if err := os.MkdirAll(home, 0700); err != nil {
		return err
	}
	return nrp.Save(modulesPath(home), states)
}

func findModule(name string) (ModuleInfo, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, m := range moduleCatalog {
		if m.Name == name {
			return m, true
		}
	}
	return ModuleInfo{}, false
}

func checkModuleEnabled(role, modName string, opts map[string]string) error {
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	states := loadModuleStates(role, home)
	if enabled, ok := states[modName]; ok && !enabled {
		return errors.New("MODULE_DISABLED")
	}
	return nil
}

func runModuleCmd(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	states := loadModuleStates(role, home)
	if len(words) == 2 && words[1] == "list" {
		list := make([]ModuleInfo, 0, len(moduleCatalog))
		for _, m := range moduleCatalog {
			cp := m
			cp.Enabled = states[m.Name]
			list = append(list, cp)
		}
		return Result{"home": home, "modules": list, "network_io": false}, nil
	}
	if len(words) == 3 && (words[1] == "enable" || words[1] == "disable") {
		mod, ok := findModule(words[2])
		if !ok {
			return nil, errors.New("UNSUPPORTED")
		}
		want := words[1] == "enable"
		if mod.Essential && !want {
			return nil, errors.New("POLICY_DENIED")
		}
		if flags["--dry-run"] {
			return Result{
				"module":     mod.Name,
				"essential":  mod.Essential,
				"enabled":    want,
				"applied":    false,
				"network_io": false,
			}, nil
		}
		states[mod.Name] = want
		if err := saveModuleStates(home, states); err != nil {
			return nil, err
		}
		return Result{
			"module":     mod.Name,
			"essential":  mod.Essential,
			"enabled":    want,
			"applied":    true,
			"home":       home,
			"network_io": false,
		}, nil
	}
	return nil, errors.New("INVALID_ARGUMENT")
}

func runSignalCmd(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "signal", opts); err != nil {
		return nil, err
	}
	// signal hook list | signal hook add <NAME> <ACTION> | signal hook remove <NAME>
	if len(words) >= 3 && words[1] == "hook" {
		home := opts["--home"]
		if home == "" {
			home = filepath.Join(".lab", role)
		}
		hookPath := filepath.Join(home, "signal-hooks.json")
		hooks := map[string]string{}
		if b, err := os.ReadFile(hookPath); err == nil {
			_ = json.Unmarshal(b, &hooks)
		}
		switch words[2] {
		case "list":
			return Result{"home": home, "hooks": hooks, "network_io": false}, nil
		case "add":
			if len(words) != 5 || !nrp.ValidSignalName(words[3]) {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			if flags["--dry-run"] {
				return Result{"action": "signal_hook_add", "signal": words[3], "hook": words[4], "applied": false, "network_io": false}, nil
			}
			hooks[words[3]] = words[4]
			_ = os.MkdirAll(home, 0700)
			if err := nrp.Save(hookPath, hooks); err != nil {
				return nil, err
			}
			return Result{"action": "signal_hook_add", "hooks": hooks, "applied": true, "network_io": false}, nil
		case "remove":
			if len(words) != 4 {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			if flags["--dry-run"] {
				return Result{"action": "signal_hook_remove", "signal": words[3], "applied": false, "network_io": false}, nil
			}
			delete(hooks, words[3])
			if err := nrp.Save(hookPath, hooks); err != nil {
				return nil, err
			}
			return Result{"action": "signal_hook_remove", "hooks": hooks, "applied": true, "network_io": false}, nil
		default:
			return nil, errors.New("INVALID_ARGUMENT")
		}
	}
	// signal list | signal clear
	if len(words) == 2 && (words[1] == "list" || words[1] == "clear") {
		if flags["--dry-run"] {
			return Result{"action": "signal_" + words[1], "applied": false, "network_io": false}, nil
		}
		return callLocalNode(role, opts, nrp.Object{"action": "signal_" + words[1]})
	}
	// signal send <TARGET|self> <SIGNAL_NAME> [--payload STR] [--path auto|direct|relay]
	if len(words) == 4 && words[1] == "send" {
		target := words[2]
		sigName := words[3]
		if !nrp.ValidSignalName(sigName) {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		pathMode := opts["--path"]
		if pathMode == "" {
			pathMode = "auto"
		}
		if flags["--dry-run"] {
			return Result{
				"action":     "signal_send",
				"target":     target,
				"signal":     sigName,
				"payload":    opts["--payload"],
				"path":       pathMode,
				"applied":    false,
				"network_io": false,
			}, nil
		}
		// Sending STOP/TERM/INT to self triggers graceful node stop
		if (target == "self" || target == role) && slices.Contains([]string{"STOP", "TERM", "SIGTERM", "INT", "SIGINT"}, strings.ToUpper(sigName)) {
			return callLocalNode(role, opts, nrp.Object{"action": "stop"})
		}
		return callLocalNode(role, opts, nrp.Object{
			"action":  "signal_send",
			"target":  target,
			"name":    sigName,
			"payload": opts["--payload"],
			"path":    pathMode,
		})
	}
	return nil, errors.New("INVALID_ARGUMENT")
}
