# dev.7 应用与 DNS 分流

此功能用于 NRP 的本地 TCP 代理入口，支持 HTTP 普通代理、CONNECT 和 SOCKS5 CONNECT。配置仅由 Norain 的入口读取，不修改系统代理、网卡、路由、系统 DNS 或旧代理服务。出口仍需单独授权。未注册进程、错误身份、授权拒绝和 DNS 失败均不触发直连兜底。

## Windows 界面

在“设置 → 应用与 DNS 分流”中可读取已选的 NRP TOML 配置，选择预设，填写默认出口、应用映射、DNS、规则和本地 Geo 数据。多行输入每行一项。编辑完成后可用“校验并解释规则”检查目标；多应用配置还需填写对应应用标签。解释不发起 DNS 查询，不连接目标，实际出口显示为待连接确认。

“另存配置”只允许创建新文件，拒绝覆盖现有文件。保存后回首页，选择 NRP 协议，核对出口设备与允许目标，重新预览并启动代理。旧窗口已经建立的连接继续使用启动时加载的配置；需要停止再启动代理才能应用新规则。关闭窗口的原有后台与退出选择保持有效。

分流页顶部显示本窗口代理最近一条有路由结果的连接：应用标签、动作、规则来源与行号、连接阶段、成功使用的出口和 DNS 解析位置。不保存域名、目标 IP、PID 或解析器地址。该记录是最近观察结果，不能代表全部并发连接或未来连接。尚未成功建连的出口保持“未确认”。未知进程在代理握手前被拒绝，不冒用其他应用的标签。

## 预设和显式规则

`policy.preset` 默认是 `rules`，兼容旧配置的未命中即阻断。`auto`、`split`、`global`、`direct` 须同时设置 `policy.exit` 为默认出口设备名；该设备必须列入启动参数 `--endpoint`。此设置不授予使用出口的权限。

| 预设 | 显式规则未命中时的动作 |
|---|---|
| `rules` | 阻断，`policy.exit` 留空 |
| `auto` | Steam 社区规则走出口，现有 Steam 下载及服务域名组直连；其余按 `split` 处理 |
| `split` | 命中本地 `geosite:cn`、`geoip:cn` 或 `.cn` 后缀的目标直连，其余走默认出口 |
| `global` | 通过默认出口 |
| `direct` | 直连，仍受入口允许范围、显式阻断和解析后地址核对限制 |

预设只用于客户端入口，不改变出口的独立允许列表。显式阻断始终优先，其余显式规则按较小优先级、再按声明顺序命中，最后才使用预设。国内外分流不包含自动下载的完整 Geo 数据；非 `.cn` 国内域名和地址需要由操作者提供本地数据，不能仅凭预设名称认定其实际地理归属。

## 在一个入口区分应用

以下是回环测试示例。两个 PID 与可执行文件名必须替换为当前用户实际运行的应用。程序重启后 PID 可能变化，需更新配置并重新启动入口。

```toml
[features]
proxy = true
[policy]
default = "deny"
preset = "global"
exit = "S1"
processes = [
  "browser 12345 browser.exe",
  "download 12346 download.exe"
]
dns = [". udp://127.0.0.1:5300"]
routes = [
  "10 direct nrp-route.test 8080 app:browser",
  "10 direct 127.0.0.1 8080 app:browser",
  "0 block denied.test 8080"
]
```

```sh
./norain config validate --config ./apps.toml --json
./norain route explain nrp-route.test:8080 --config ./apps.toml --application browser --json
./norain dns decide --config ./apps.toml --target nrp-route.test:8080 --application download --json
./norain proxy forward --home ./C1 --protocol nrp --endpoint S1 --allow nrp-route.test:8080,127.0.0.1:8080,denied.test:8080 --config ./apps.toml --listen 127.0.0.1:1080 --dry-run --json
```

去掉最后一行的 `--dry-run` 才会启动入口。示例中的 DNS 与 HTTP 目标必须由操作者在隔离环境提供，`S1` 也须已登记并批准 `tcp_connect`。S1 的独立 TCP 出口策略须允许该域名及解析后的数字地址，并配置自己的 DNS。代理域名在 S1 解析，示例 browser 直连域名在 C1 解析。

最多 16 个应用，每项为“标签 PID 可执行文件名”。PID 和标签不得重复；可执行文件名不能填路径。此数组与 `policy.application`、`policy.application_pid` 互斥。Windows 核对回环 TCP 四元组的所有者 PID、同用户身份及实际映像文件名；Linux 核对指定进程、套接字 inode 与 INET_DIAG 查询。无法核对时拒绝，不把 HTTP/SOCKS 头、目标主机名或应用自报标签当作进程证明。未启用 PID 校验的旧单应用标签仍只是入口配置标签。

当前应用进程识别用于本机 TCP 入口，不是系统全局按程序接管。它不覆盖子进程自动发现、进程重启追踪或 UDP 身份识别；带进程限制的 UDP 配置会被拒绝。多出口规则支持显式选择已列出的单个出口，出口失败时不改选其他设备。主备切换仍不能与这些分流配置组合。

## DNS 与诊断

DNS 支持系统解析（`dns=[]`）或显式 UDP、TCP、DoH、DoT、DoQ 上游。显式上游必须使用数字连接地址，并可指定受验证的 TLS 名称。按最长 DNS 标签后缀选择组，同组最多四个上游；只对允许重试的不可用结果尝试同组下一项，不使用系统 DNS 兜底。认证失败、畸形响应和明确否定应答不降低要求。详细格式见 [DNS 专项](dns.md)。

目标先匹配应用与业务规则，再选择解析位置。显式 block 不发起 DNS；direct 只在客户端解析；proxy 只把域名交给选定出口。解析出的所有地址必须通过地址规则和允许范围核对，实际连接只使用已批准的数字地址。预设自动判定的直连域名可以解析到 Geo 集合之外，但显式地址规则与客户端允许范围依然有效。显式域名覆盖规则仍需配套的同动作地址规则，不能用一个域名放宽地址限制。

`route explain` 和 `dns decide` 对 `host:port` 共用实际代理规则，返回 `decision`、`match`、`dns_source`，并将 `actual_exit` 标为 `unknown`。`proxy status --home DIR --json` 中运行状态的 `routing` 是最新连接结果，`actual_exit` 仅在成功建连后记录。DNS 来源表示选定解析位置，不是抓包证明，也不表示每次失败都已经发出 DNS 报文。

`dns lookup` 要求显式上游，即使配置含多应用规则也可以单独诊断解析器。`dns update`、`dns import`、`dns rollback` 将规则、单应用标签、数据、DNS 和预设一起校验后替换；PID 及多应用进程映射始终保留当前文件中的值，不从候选导入。一代备份保留原规则和预设，并携带验证备份所需的应用映射。重启入口后生效。

当前没有跨请求 DNS 缓存，因此不保留需清理的 Norain 查询缓存；更新规则或重新启动不清理操作系统及第三方上游缓存。本轮回环与无网卡 Linux 来宾测试不能替代跨公网 DNS、Windows 全局 TUN 或日常业务验收。

## 回归入口

```sh
go test -mod=vendor -count=1 ./internal/config ./internal/routing ./internal/dnsroute
go test -mod=vendor -count=1 -v ./internal/app -run '^Test(ApplicationDNSRouting|ApplicationRouteExplain|DNSUpdatePreservesProcessesAndPreset|ConfiguredDNSProxy|MultiExitDNS|RoutingDNSProxyLoopback)$'
go test -mod=vendor -count=1 -v ./internal/desktop -run '^TestDesktopRoutingEditor$'
```

最后一条为 Windows 原生隐藏窗口测试。Linux 的模块化无网卡来宾通过 `scripts/tunvm` 强制检查进程归属及联合应用/DNS 用例通过，不能用普通来宾跳过进程识别的结果替代。
