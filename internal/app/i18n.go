package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/version"
)

const helpZH = version.Product + ` · 跨平台安全网络工具（客户端 / 服务端 / 二合一）
================================================================================
通用参数（所有命令均支持）：
  --json         输出紧凑 JSON（适合程序解析）
  --dry-run      只读预览（不写盘、不发包、不修改系统设置）
  --home DIR     指定节点运行与配置目录（默认 .lab/<角色>）
  --help         显示当前语言的详细帮助
  --version      显示版本、Go 工具链与平台架构

1. 语言切换与基础检查
  language Chinese|English     切换帮助语言（兼容 langurage / lang zh|en）
  version | commands | help    查看版本与指令列表
  check [--config FILE]        离线校验平台环境与 TOML 配置，不发包

2. 安装（离线/在线）、环境变量（PATH）与开机自启
  install [--mode offline|online] [--url HTTPS --sha256 HEX] [--dir DIR] [--no-env] [--autostart]
                               安装程序并自动加入用户 PATH；--autostart 同步注册开机自启
  uninstall [--dir DIR] [--no-env]
                               卸载程序并清理 Norain 写入的 PATH 与开机自启项
  autostart enable|disable|status [--dir DIR] [--home DIR]
                               单独管理当前用户开机自启动

3. 组件独立开关与可选 Web GUI
  module list                  列出全部 20 个组件（4 个必要核心 + 16 个可开关模块）
  module enable|disable NAME   开启或关闭任意可选组件（必要组件受保护不可关闭）
  gui [--port PORT] [--no-open]
                               启动本机离线 Web 控制台（服务端默认关闭，客户端默认开启）

4. 全量配置修改（15 项字段）与离线事务
  config schema                查看全部 15 项配置字段规范
  config validate|show|plan --config FILE [--base FILE]
  config get KEY [--config FILE]
  config set KEY=VAL [...] --config FILE
                               原子修改任意配置字段并自动校验跨字段冲突
  config unset KEY [...] --config FILE
  config apply --config FILE [--op ID] | config current | config rollback [--op ID]
                               节点离线事务应用、幂等操作 ID 与一键回滚

5. 身份、CA、信任与密钥轮换
  lab init --home DIR --yes    初始化 48 小时隔离实验身份（S1/S2/C1/C2/C3）
  config migrate [--input cfg.toml] --dry-run | config migrate [--input cfg.toml] --out NEW.toml --yes
  proxy forward --profile FILE --pass-env NAME [--ca FILE] [--listen 127.0.0.1:PORT] [--system-proxy --yes]
  route explain HOST:PORT --profile FILE
  network create DEVICE --home NEW_DIR --yes  (server)
  network invite DEVICE --home DIR --listen IP:PORT --endpoint SERVER@HOST:NRP_PORT --out FILE [--ttl SECONDS] --yes
  network members --home DIR [--live] [--json]
  network permissions TARGET --home DIR
  client HUB request manage_members|manage_tcp|manage_udp|manage_tunnel|manage_speedtest --ttl SECONDS --home DIR
  network manage HUB members [rename|remove DEVICE --fingerprint SHA256 [--name NAME] (--dry-run|--yes)] --home DIR
  network manage HUB tcp|udp|tunnel|speedtest [approve|deny|revoke GRANT_ID (--dry-run|--yes)] --home DIR
  network annotate DEVICE --home DIR [--name LABEL] [--note TEXT | --clear-note] [--dry-run | --fingerprint SHA256 --yes]
  network remove DEVICE --home DIR [--dry-run | --fingerprint SHA256 --yes]
  network reinvite RETIRED_ID --home DIR --listen IP:PORT --endpoint SERVER@HOST:NRP_PORT --out FILE [--ttl SECONDS] [--dry-run | --yes]
  network join --home NEW_DIR --input FILE --yes  (client)
  ca init --ca-dir DIR         创建持久化生产 CA
  ca issue DEVICE --ca-dir DIR [--home DIR] [--allow IP,DOMAIN]
                               签发自定义设备证书
  key rotate --ca-dir DIR [--home DIR]
                               轮换设备密钥并自动吊销旧指纹
  identity show | trust list | trust revoke FP | security status

6. 节点运行、组网、多 S 调度与唯一管理员 R
  start [--host IP] [--port PORT] [--port-range MIN:MAX] [--bind-interface NAME] [--tcp-exit FILE] [--udp-exit FILE] [--transport tcp|quic|udp|auto] [--no-relay] | status | stop
                               服务端可用 JSON 白名单启用 TCP 出口，另需批准客户端的 tcp_connect 请求
                               --transport udp 与 quic 强制使用 QUIC，控制面仍使用 TCP。应用 UDP 另需 --udp、--udp-exit 及 udp_connect 授权，不回退 TCP
                               --no-relay 只禁用本服务端的设备间中继，保留目录和获准直连出口
  connect S1@PORT | connect DEV@HOST:PORT
  server list | client list | network peers | network connect TARGET
  admin status | admin claim --token T | admin handover DEVICE [--token T]

7. 按次授权、双向传输、原生 NAS、远程协助与内置 SSH-2.0 / SFTP / NLAN
  client TARGET request ACTION [--ttl N] | client requests | client approve|deny|revoke ID
  transfer queue TARGET FILE_OR_DIR [...] [--limit-mbps N] [--path auto|direct|relay]
  transfer inbox [--home DIR] [--live]
  transfer send TARGET SRC DST_REL [--limit-mbps N] [--path auto|direct|relay]
  transfer get  TARGET SRC_REL DST [--limit-mbps N] [--path auto|direct|relay]
  transfer status [--home DIR] [--live] [--dry-run]
                               默认离线读取持久化快照，--live 只查询本机回环节点，--dry-run 不发起连接
  transfer pause|resume|cancel|query TASK_ID [--home DIR]
  nas serve --dir SHARE_DIR --listen ADDR --user U --pass P [--tls] [--read-only]
                               把本机目录共享为原生 NAS（WebDAV 磁盘挂载 + 浏览器管理 + Range 流媒体）
  remote check|desktop|shell TARGET [--user U] [--port PORT]
  ssh keygen [--home DIR]
  ssh serve --carrier tcp|tls|nlan --listen ADDR --user U --pass P [--psk K] [--enable]
  ssh exec  ADDR CMD --carrier tcp|tls|nlan|nrp|http|https|socks5 --user U --pass P --host-fp FP

8. 标准代理协议、导入导出（Mode A/B/C/D）与网络平面
  protocol list | protocol info NAME | protocol capabilities NAME
  protocol import --format url|mihomo|toml --input FILE|STR
  protocol export --protocol http|https|socks5|tcp --format url|mihomo|toml|standalone --endpoint HOST:PORT [--out PATH]
  proxy forward --protocol nrp --endpoint DEVICE --allow TARGETS --on-failure backup --backup-exit DEVICE [--backup-home DIR] [--fail-after SEC] [--recover-after SEC]
  proxy forward --protocol nrp --endpoint DEVICE[,DEVICE] --allow public|HOST:PORT[,HOST:PORT] [--system-proxy --yes] [--transport tcp|quic|udp|auto] [--udp] [--config FILE] [--bind-interface NAME] [--listen 127.0.0.1:PORT] [--home DIR]
  proxy serve --protocol http|https|socks5|tcp --allow HOST:PORT [--listen ADDR] [--udp]
  proxy test  --protocol http|https|socks5|tcp --endpoint HOST:PORT [--target HOST:PORT] [--ca FILE] [--udp]
  proxy status | engines | route explain TARGET [--config FILE]
  tun run --home DIR --name NAME --endpoint DEVICE --addresses IP/PREFIX,... --mode MODE --allowed-ips CIDR,... [--routes CIDR,...] [--dns IP,...] [--mtu N] [--apply | --dry-run]
  tun serve --home DIR --name NAME --endpoint DEVICE --addresses IP/PREFIX,... --mode MODE --allowed-ips IP/32,... [--port PORT] [--routes CIDR,...] [--mtu N] [--apply | --dry-run]
  tun restore --home DIR --name NAME [--apply | --dry-run]
  [Linux] MODE=lan|split|global  [serve] IPv4 /32, IPv6 /128
  [Windows] MODE=lan|split  NAME=norain-INSTANCE  --apply requires --dedicated and (run/serve only) --wintun FILE --sha256 HEX
  tun plan --name NAME (--addresses IP/PREFIX[,IP/PREFIX] | --pool CIDR[,CIDR] --peer NAME) --mode lan|split|global [--routes CIDR,...] [--dns IP,...] [--mtu 1280-9000] [--dry-run]
  dns lookup --config FILE --name DOMAIN [--network ip|ip4|ip6] | dns decide --config FILE --target HOST:PORT [--application LABEL]
  dns update --config FILE --candidate FILE | dns rollback --config FILE
  dns import --config FILE --dataset geoip:LABEL|geosite:LABEL --source FILE --sha256 HEX
  hy2 serve|forward --config FILE [--home DIR] [--dry-run]
  proxy forward --protocol direct [--listen 127.0.0.1:PORT]
  proxy forward --protocol auto|hy2|trojan --endpoint HOST:PORT --pass-env NAME [--sni HOST] [--ca FILE] [--fallback-endpoint HOST:PORT] [--server-direct] [--steam-direct] [--system-proxy --yes]
  proxy recover --yes
  proxy forward --protocol hy2 --endpoint HOST:PORT --pass AUTH [--ca FILE] [--allow HOST:PORT] [--listen 127.0.0.1:PORT]
    标准 Hysteria 2 通过 QUIC 转发 TCP，旧私有 TCP/TLS 消息头已移除。UDP 请用 hy2 forward。
  netplane inspect | netplane check --cidr CIDR | netplane plan --cidr CIDR [--dns IP]

9. 流量监控、逐流分析、监控器失联阻断与自拉起守护
  monitor status               查看本机代理与 NRP 节点状态
  monitor overview             回环核对节点状态，查看代理、转发和 TCP / UDP 出口计数
  --accounting both|client|exit 适用 monitor overview、monitor status、proxy status、proxy forward，默认 both。
    客户端按本地成功写入、出口按向目标与回程通道成功写入计数，不保证应用收到。撤权立即中断，不扣固定字节。离线状态缺少出口数据时显示 unavailable。
  monitor local                查看本机全部网卡与地址（任意本机流量监控）
  monitor flows                查看服务端逐流流量分析记录（需开启 traffic_analyze）
  block status | block enable | block disable
  block monitor --target HOST:PORT [--interval 5] [--grace 15] [--auto-recover]
                               监控器失联自动触发隔离阻断（需开启 watchdog）
  watchdog start [--max-restarts 5] [--host IP] [--port PORT]
                               有上限退避自拉起守护（需开启 watchdog）
  logs                         查看脱敏审计日志

10. 诊断、测速、自定义信号、扫描与模拟 Token 网关
  debug TARGET                 分阶段只读诊断（local -> policy -> locator -> identity）
  speedtest TARGET [--profile latency|quick|standard] [--direction upload|download|both] [--limit-mbps N]
  signal send TARGET|self NAME [--payload STR] [--path auto|direct|relay] | signal list | signal clear
  scan lan --cidr CIDR [--ports LIST] [--allow-public] --yes
  scan ports HOST [--ports LIST] [--allow-public] --yes
                               设备与端口扫描（默认关闭；扫公网将触发法律风险警告）
  token status | token serve --enable [--listen ADDR] [--quota N]`

const helpEN = version.Product + ` · Cross-Platform Secure Network Tool (Client / Server / All-in-One)
================================================================================
Global Flags (supported by all commands):
  --json         Emit compact JSON for scripts and automation
  --dry-run      Read-only preview (no disk writes, no packets, no OS changes)
  --home DIR     Node state/identity directory (default .lab/<role>)
  --help         Show detailed help in the selected language
  --version      Show version, Go toolchain, OS, and architecture

1. Language & Local Health Check
  language Chinese|English     Switch help language (aliases: langurage / lang zh|en)
  version | commands | help    Show version and command reference
  check [--config FILE]        Validate platform & TOML config offline (zero packets)

2. Installation (Offline / Online), PATH & Boot Autostart
  install [--mode offline|online] [--url HTTPS --sha256 HEX] [--dir DIR] [--no-env] [--autostart]
                               Install binary and add to user PATH; --autostart registers boot start
  uninstall [--dir DIR] [--no-env]
                               Remove binary and restore user PATH & autostart entries
  autostart enable|disable|status [--dir DIR] [--home DIR]
                               Manage per-user boot autostart (Windows HKCU Run / Linux systemd --user)

3. Modular Component Switches & Optional Web GUI
  module list                  List all 20 components (4 essential core + 16 toggleable modules)
  module enable|disable NAME   Enable or disable any optional component (core cannot be disabled)
  gui [--port PORT] [--no-open]
                               Launch offline loopback Web GUI (off by default on Server, on for Client)

4. Full Configuration Control (All 15 Fields) & Offline Transactions
  config schema                Inspect all 15 configuration fields
  config validate|show|plan --config FILE [--base FILE]
  config get KEY [--config FILE]
  config set KEY=VAL [...] --config FILE
                               Atomically mutate any config fields with cross-field conflict validation
  config unset KEY [...] --config FILE
  config apply --config FILE [--op ID] | config current | config rollback [--op ID]
                               Idempotent offline config transaction with pre-apply probe & rollback

5. Identity, Persistent CA, Trust & Key Rotation
  lab init --home DIR --yes    Initialize 48h isolated lab identities (S1/S2/C1/C2/C3)
  config migrate [--input cfg.toml] --dry-run | config migrate [--input cfg.toml] --out NEW.toml --yes
  proxy forward --profile FILE --pass-env NAME [--ca FILE] [--listen 127.0.0.1:PORT] [--system-proxy --yes]
  route explain HOST:PORT --profile FILE
  network create DEVICE --home NEW_DIR --yes  (server)
  network invite DEVICE --home DIR --listen IP:PORT --endpoint SERVER@HOST:NRP_PORT --out FILE [--ttl SECONDS] --yes
  network members --home DIR [--live] [--json]
  network permissions TARGET --home DIR
  client HUB request manage_members|manage_tcp|manage_udp|manage_tunnel|manage_speedtest --ttl SECONDS --home DIR
  network manage HUB members [rename|remove DEVICE --fingerprint SHA256 [--name NAME] (--dry-run|--yes)] --home DIR
  network manage HUB tcp|udp|tunnel|speedtest [approve|deny|revoke GRANT_ID (--dry-run|--yes)] --home DIR
  network annotate DEVICE --home DIR [--name LABEL] [--note TEXT | --clear-note] [--dry-run | --fingerprint SHA256 --yes]
  network remove DEVICE --home DIR [--dry-run | --fingerprint SHA256 --yes]
  network reinvite RETIRED_ID --home DIR --listen IP:PORT --endpoint SERVER@HOST:NRP_PORT --out FILE [--ttl SECONDS] [--dry-run | --yes]
  network join --home NEW_DIR --input FILE --yes  (client)
  ca init --ca-dir DIR         Create a persistent production CA
  ca issue DEVICE --ca-dir DIR [--home DIR] [--allow IP,DOMAIN]
                               Issue certificate for any custom device ID and SANs
  key rotate --ca-dir DIR [--home DIR]
                               Rotate device keypair and auto-revoke old fingerprint
  identity show | trust list | trust revoke FP | security status

6. Node Runtime, Mesh, Multi-S Scheduling & Unique Admin R
  start [--host IP] [--port PORT] [--port-range MIN:MAX] [--bind-interface NAME] [--tcp-exit FILE] [--udp-exit FILE] [--transport tcp|quic|udp|auto] [--no-relay] | status | stop
                               Server TCP exit requires a JSON allow list and an approved tcp_connect grant
                               --transport udp or quic forces QUIC. UDP applications also require --udp, --udp-exit and udp_connect. No UDP fallback
                               --no-relay disables peer relay on this server, retaining directory and authorized TCP exit
  connect S1@PORT | connect DEV@HOST:PORT
  server list | client list | network peers | network connect TARGET
  admin status | admin claim --token T | admin handover DEVICE [--token T]

7. Per-Action Grants, Bidirectional Transfer, Native NAS, Remote & Built-in SSH-2.0 / SFTP / NLAN
  client TARGET request ACTION [--ttl N] | client requests | client approve|deny|revoke ID
  transfer queue TARGET FILE_OR_DIR [...] [--limit-mbps N] [--path auto|direct|relay]
  transfer inbox [--home DIR] [--live]
  transfer send TARGET SRC DST_REL [--limit-mbps N] [--path auto|direct|relay]
  transfer get  TARGET SRC_REL DST [--limit-mbps N] [--path auto|direct|relay]
  transfer status [--home DIR] [--live] [--dry-run]
                               Read the persisted snapshot offline. --live queries only the loopback node. --dry-run never connects.
  transfer pause|resume|cancel|query TASK_ID [--home DIR]
  nas serve --dir SHARE_DIR --listen ADDR --user U --pass P [--tls] [--read-only]
                               Turn any directory into a native NAS (WebDAV drive mount + Web UI + Range streaming)
  remote check|desktop|shell TARGET [--user U] [--port PORT]
  ssh keygen [--home DIR]
  ssh serve --carrier tcp|tls|nlan --listen ADDR --user U --pass P [--psk K] [--enable]
  ssh exec  ADDR CMD --carrier tcp|tls|nlan|nrp|http|https|socks5 --user U --pass P --host-fp FP

8. Standard Proxies, Config Import/Export (Mode A/B/C/D) & OS Netplane
  protocol list | protocol info NAME | protocol capabilities NAME
  protocol import --format url|mihomo|toml --input FILE|STR
  protocol export --protocol http|https|socks5|tcp --format url|mihomo|toml|standalone --endpoint HOST:PORT [--out PATH]
  proxy forward --protocol nrp --endpoint DEVICE --allow TARGETS --on-failure backup --backup-exit DEVICE [--backup-home DIR] [--fail-after SEC] [--recover-after SEC]
  proxy forward --protocol nrp --endpoint DEVICE[,DEVICE] --allow public|HOST:PORT[,HOST:PORT] [--system-proxy --yes] [--transport tcp|quic|udp|auto] [--udp] [--config FILE] [--bind-interface NAME] [--listen 127.0.0.1:PORT] [--home DIR]
  proxy serve --protocol http|https|socks5|tcp --allow HOST:PORT [--listen ADDR] [--udp]
  proxy test  --protocol http|https|socks5|tcp --endpoint HOST:PORT [--target HOST:PORT] [--ca FILE] [--udp]
  proxy status | engines | route explain TARGET [--config FILE]
  tun run --home DIR --name NAME --endpoint DEVICE --addresses IP/PREFIX,... --mode MODE --allowed-ips CIDR,... [--routes CIDR,...] [--dns IP,...] [--mtu N] [--apply | --dry-run]
  tun serve --home DIR --name NAME --endpoint DEVICE --addresses IP/PREFIX,... --mode MODE --allowed-ips IP/32,... [--port PORT] [--routes CIDR,...] [--mtu N] [--apply | --dry-run]
  tun restore --home DIR --name NAME [--apply | --dry-run]
  [Linux] MODE=lan|split|global  [serve] IPv4 /32, IPv6 /128
  [Windows] MODE=lan|split  NAME=norain-INSTANCE  --apply requires --dedicated and (run/serve only) --wintun FILE --sha256 HEX
  tun plan --name NAME (--addresses IP/PREFIX[,IP/PREFIX] | --pool CIDR[,CIDR] --peer NAME) --mode lan|split|global [--routes CIDR,...] [--dns IP,...] [--mtu 1280-9000] [--dry-run]
  dns lookup --config FILE --name DOMAIN [--network ip|ip4|ip6] | dns decide --config FILE --target HOST:PORT [--application LABEL]
  dns update --config FILE --candidate FILE | dns rollback --config FILE
  dns import --config FILE --dataset geoip:LABEL|geosite:LABEL --source FILE --sha256 HEX
  hy2 serve|forward --config FILE [--home DIR] [--dry-run]
  proxy forward --protocol direct [--listen 127.0.0.1:PORT]
  proxy forward --protocol auto|hy2|trojan --endpoint HOST:PORT --pass-env NAME [--sni HOST] [--ca FILE] [--fallback-endpoint HOST:PORT] [--server-direct] [--steam-direct] [--system-proxy --yes]
  proxy recover --yes
  proxy forward --protocol hy2 --endpoint HOST:PORT --pass AUTH [--ca FILE] [--allow HOST:PORT] [--listen 127.0.0.1:PORT]
    Standard Hysteria 2 over QUIC for TCP. Legacy private TCP/TLS framing removed. For UDP use hy2 forward.
  netplane inspect | netplane check --cidr CIDR | netplane plan --cidr CIDR [--dns IP]

9. Traffic Monitor, Per-Flow Analyzer, Monitor-Loss Blocker & Watchdog
  monitor status               Show proxy & NRP node runtime counters
  monitor overview             Check the loopback node and show proxy, forward and TCP / UDP exit counters
  --accounting both|client|exit for monitor overview/status and proxy status/forward. Defaults to both.
    Client and exit count successful local writes to the tunnel, target or return socket, without delivery guarantees. Revocation is immediate. No fixed deductions. Missing counters are unavailable.
  monitor local                Inspect all local host interfaces & addresses
  monitor flows                View per-flow server traffic analysis (requires traffic_analyze module)
  block status | block enable | block disable
  block monitor --target HOST:PORT [--interval 5] [--grace 15] [--auto-recover]
                               Dead-man's-switch: auto-block when monitor loses contact (requires watchdog)
  watchdog start [--max-restarts 5] [--host IP] [--port PORT]
                               Bounded self-restart supervisor with backoff (requires watchdog)
  logs                         View redacted audit log entries

10. Diagnostics, Speedtest, Arbitrary Signals, Scanner & Mock Token Gateway
  debug TARGET                 Staged read-only diagnostics (local -> policy -> locator -> identity)
  speedtest TARGET [--profile latency|quick|standard] [--direction upload|download|both] [--limit-mbps N]
  signal send TARGET|self NAME [--payload STR] [--path auto|direct|relay] | signal list | signal clear
  scan lan --cidr CIDR [--ports LIST] [--allow-public] --yes
  scan ports HOST [--ports LIST] [--allow-public] --yes
                               Host/port scanner (off by default; public targets trigger legal warning)
  token status | token serve --enable [--listen ADDR] [--quota N]`

func langFile(home string) string {
	if home != "" {
		return filepath.Join(home, "language.json")
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return filepath.Join(h, ".norain", "language.json")
	}
	return filepath.Join(".norain", "language.json")
}

func currentLanguage(home string) string {
	for _, p := range []string{langFile(home), langFile("")} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var doc struct {
			Language string `json:"language"`
		}
		if json.Unmarshal(b, &doc) == nil && (doc.Language == "en" || doc.Language == "zh") {
			return doc.Language
		}
	}
	return "zh"
}

func helpText(home string) string {
	if currentLanguage(home) == "en" {
		return helpEN
	}
	return helpZH
}

func runLanguageCmd(words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	home := opts["--home"]
	if len(words) == 1 {
		cur := currentLanguage(home)
		name := "Chinese"
		if cur == "en" {
			name = "English"
		}
		return Result{"language": name, "code": cur, "network_io": false}, nil
	}
	if len(words) != 2 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	raw := strings.ToLower(strings.TrimSpace(words[1]))
	var code, name string
	switch raw {
	case "chinese", "zh", "zh-cn", "cn", "中文":
		code, name = "zh", "Chinese"
	case "english", "en", "en-us", "英文":
		code, name = "en", "English"
	default:
		return nil, errors.New("INVALID_ARGUMENT")
	}
	path := langFile(home)
	if flags["--dry-run"] {
		return Result{"language": name, "code": code, "path": path, "applied": false, "network_io": false}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := nrp.Save(path, map[string]string{"language": code}); err != nil {
		return nil, err
	}
	return Result{"language": name, "code": code, "path": path, "applied": true, "network_io": false}, nil
}
