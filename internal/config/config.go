package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/pelletier/go-toml/v2"
	"io"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"norain.local/norain/internal/dnsroute"
)

type Field struct {
	Key         string `json:"key"`
	Default     any    `json:"default"`
	Type        string `json:"type"`
	Range       string `json:"range"`
	Description string `json:"description"`
	Conflict    string `json:"conflict"`
	Sensitive   bool   `json:"sensitive"`
}

var Schema = []Field{
	{"network.locators", []string{}, "string[]", "0–16 个不同域名或 IP", "按配置顺序定位服务器", "禁止凭据、URL、端口和重复项", true},
	{"network.identity_ref", "keystore:device", "string", "keystore: 加 1–64 个字母、数字、点、下划线、短横线", "本机设备身份引用", "禁止填入密钥正文", true},
	{"network.relay", "auto", "string", "auto / never / always", "自动、禁用或强制中继", "always 需要至少一个定位器", false},
	{"features.proxy", false, "bool", "true / false", "启用代理模块", "须明确选择普通流量默认动作", false},
	{"features.mesh", false, "bool", "true / false", "启用组网模块", "需要定位器", false},
	{"features.transfer", false, "bool", "true / false", "启用文件模块", "不能代替目标授权", false},
	{"access.cc_requests", true, "bool", "true / false", "允许同网络客户端申请协助", "仅开放申请", false},
	{"access.sc_management", false, "bool", "true / false", "允许设备纳管流程", "不能自行授予服务器权限", false},
	{"access.rsc_management", false, "bool", "true / false", "允许最高管理员管理流程", "须先开启 sc_management", false},
	{"access.screen_view", false, "bool", "true / false", "允许申请查看屏幕", "不包含输入权限", false},
	{"access.traffic_stats", false, "bool", "true / false", "允许申请远程统计", "不包含正文", false},
	{"policy.default", "unset", "string", "unset / deny / direct / proxy", "普通流量默认动作", "proxy 需要代理模块；显式阻断优先", false},
	{"network.listen_port", int64(0), "integer", "0 或 1024–65535，TCP 端口", "节点回环监听端口，0 为自动分配", "命令行显式端口优先", false},
	{"network.directory_ttl", int64(60), "integer", "30–3600 秒", "服务端登记有效期", "仅服务端可修改", false},
	{"policy.blocked_devices", []string{}, "string[]", "1–32 位设备 ID", "拒绝与指定设备建立业务通道", "不能阻断自身或重复列出", false},
	{"policy.dns", []string{}, "string[]", "最多 64 条后缀与上游地址，每组最多 4 项", "udp、tcp、https、tls、quic 数字地址，可附 TLS 名称", "最长标签后缀匹配，配置后不回退系统 DNS", true},
	{"policy.datasets", []string{}, "string[]", "最多 256 条 geoip:标签 CIDR 或 geosite:标签 域名", "使用本地提供的规则数据", "标签必须与规则一致", true},
	{"policy.preset", "rules", "string", "rules / auto / split / global / direct", "客户端未命中显式规则时使用的分流预设", "rules 保持未命中即阻断；其他预设需指定 policy.exit", false},
	{"policy.exit", "", "string", "空或 1–32 位设备 ID", "分流预设的默认 NRP 出口", "必须列入客户端 endpoint；不授予出口权限", true},
	{"policy.processes", []string{}, "string[]", "最多 16 条，每条为应用标签、PID、可执行文件名", "同一 TCP 入口按已核对的客户端进程分流", "未列出的进程拒绝连接，与单应用限制互斥", true},
	{"policy.application_pid", int64(0), "integer", "0 或 Windows、Linux 当前用户自有的进程 PID", "启用回环 TCP 连接所有者和可执行文件名核对", "需同时设置 application，0 表示不校验进程", true},
	{"policy.application", "", "string", "空或 1–32 位配置标识", "按入口配置匹配 app:标识", "不能作为进程身份凭证", true},
	{"policy.routes", []string{}, "string[]", "最多 256 条，每条为优先级、动作、域名或 IP 网段、端口", "按目标选择 direct、proxy:设备ID 或 block", "显式阻断优先，域名和解析后的地址均须命中同一出口", true},
}

type Values map[string]any
type Invalid struct {
	Field  string
	Reason string
}

func (e Invalid) Error() string { return "INVALID_CONFIG" }

var label = regexp.MustCompile("^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
var reference = regexp.MustCompile("^keystore:[a-zA-Z0-9_.-]{1,64}$")
var deviceIDPattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")

func host(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast()
	}
	if len(s) > 253 || strings.Trim(s, "0123456789.") == "" {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}
func Defaults() Values {
	out := Values{}
	for _, f := range Schema {
		out[f.Key] = f.Default
	}
	return out
}
func Load(path string) (Values, error) {
	if path == "" {
		return Defaults(), nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return nil, err
	}
	return Parse(b)
}
func Parse(b []byte) (Values, error) {
	if len(b) > 65536 {
		return nil, Invalid{"$", "文件超过 64 KiB"}
	}
	b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
	var raw map[string]any
	if err := toml.Unmarshal(b, &raw); err != nil {
		return nil, Invalid{"$", "TOML 语法错误或重复键"}
	}
	v := Defaults()
	for _, group := range slices.Sorted(maps.Keys(raw)) {
		r := raw[group]
		if group != "network" && group != "features" && group != "access" && group != "policy" {
			return nil, Invalid{"$", "未知配置分组"}
		}
		fields, ok := r.(map[string]any)
		if !ok {
			return nil, Invalid{group, "需要表"}
		}
		for _, k := range slices.Sorted(maps.Keys(fields)) {
			x := fields[k]
			key := group + "." + k
			def, ok := v[key]
			if !ok {
				return nil, Invalid{group, "未知字段"}
			}
			switch def.(type) {
			case int64:
				n, ok := x.(int64)
				if !ok || key == "network.listen_port" && n != 0 && (n < 1024 || n > 65535) || key == "network.directory_ttl" && (n < 30 || n > 3600) {
					return nil, Invalid{key, "需要范围内的整数"}
				}
			case bool:
				if _, ok := x.(bool); !ok {
					return nil, Invalid{key, "需要布尔值"}
				}
			case string:
				if _, ok := x.(string); !ok {
					return nil, Invalid{key, "需要字符串"}
				}
			case []string:
				list, ok := x.([]any)
				if key == "policy.processes" || key == "policy.routes" || key == "policy.datasets" || key == "policy.dns" {
					if !ok || len(list) > 256 {
						return nil, Invalid{key, "需要不超过 256 条的分流规则数组"}
					}
					lines := make([]string, len(list))
					for i, item := range list {
						line, ok := item.(string)
						if !ok {
							return nil, Invalid{fmt.Sprintf("%s[%d]", key, i), "需要规则字符串"}
						}
						lines[i] = line
					}

					v[key] = lines
					continue
				}
				if !ok || len(list) > 16 {
					return nil, Invalid{key, "需要不超过 16 个地址的数组"}
				}
				names := []string{}
				seen := map[string]bool{}
				for i, item := range list {
					value, ok := item.(string)
					if key == "policy.blocked_devices" {
						if !ok || !deviceIDPattern.MatchString(value) || seen[value] {
							return nil, Invalid{fmt.Sprintf("%s[%d]", key, i), "未知或重复的设备"}
						}
						seen[value] = true
						names = append(names, value)
						continue
					}
					value = strings.ToLower(value)
					if ip, err := netip.ParseAddr(value); err == nil {
						value = ip.Unmap().String()
					}
					if !ok || !host(value) || seen[value] {
						return nil, Invalid{fmt.Sprintf("%s[%d]", key, i), "地址无效或重复"}
					}
					seen[value] = true
					names = append(names, value)
				}
				if key == "policy.blocked_devices" {
					slices.Sort(names)
				}
				x = names
			}
			v[key] = x
		}
	}
	if !reference.MatchString(v["network.identity_ref"].(string)) {
		return nil, Invalid{"network.identity_ref", "仅允许 keystore 引用"}
	}
	switch v["network.relay"] {
	case "auto", "always", "never":
	default:
		return nil, Invalid{"network.relay", "无效中继策略"}
	}
	if len(v["network.locators"].([]string)) == 0 && (v["features.mesh"] == true || v["network.relay"] == "always") {
		return nil, Invalid{"network.locators", "需要至少一个定位器"}
	}
	if v["access.rsc_management"] == true && v["access.sc_management"] != true {
		return nil, Invalid{"access.rsc_management", "先开启设备纳管流程"}
	}
	switch v["policy.default"] {
	case "unset":
		if v["features.proxy"] == true {
			return nil, Invalid{"policy.default", "启用代理前须选择默认动作"}
		}
	case "proxy":
		if v["features.proxy"] != true {
			return nil, Invalid{"policy.default", "代理模块未启用"}
		}
	case "deny", "direct":
	default:
		return nil, Invalid{"policy.default", "无效流量策略"}
	}
	if pid := v["policy.application_pid"].(int64); pid != 0 && (pid < 2 || pid > 4194304 || v["policy.application"] == "") {
		return nil, Invalid{"policy.application_pid", "需要可执行文件名和有效 PID"}
	}
	processes, err := v.Processes()
	if err != nil {
		return nil, err
	}
	app := v["policy.application"].(string)
	if len(processes) > 0 {
		app = processes[0].Label
	}
	if _, err := v.RoutePolicy(app); err != nil {
		return nil, Invalid{"policy.routes", err.Error()}
	}
	if _, err := dnsroute.Parse(v["policy.dns"].([]string)); err != nil {
		return nil, Invalid{"policy.dns", err.Error()}
	}
	return v, nil
}
func (v Values) Public() Values {
	out := Values{}
	for _, f := range Schema {
		if f.Sensitive {
			out[f.Key] = "[redacted]"
		} else {
			out[f.Key] = v[f.Key]
		}
	}
	return out
}
func (v Values) Diff(old Values) []string {
	keys := []string{}
	for _, f := range Schema {
		a, _ := json.Marshal(v[f.Key])
		b, _ := json.Marshal(old[f.Key])
		if !bytes.Equal(a, b) {
			keys = append(keys, f.Key)
		}
	}
	return keys
}
