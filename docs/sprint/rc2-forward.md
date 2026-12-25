# RC2　应用代理、可靠流与 UDP 数据报

本页补充[第一轮 TCP 和 QUIC 上手](proxy.md)。下面的命令用于 PowerShell 7 中的隔离回环实验。测试只使用临时受信身份和精确批准的目标，不修改系统代理或路由。

## 选择传输与业务

| 客户端选项 | CONNECT 和 SOCKS5 CONNECT | SOCKS5 UDP ASSOCIATE |
|---|---|---|
| 不指定传输 | 默认 TCP | 只有另加 `--udp` 才启用，启用时默认 QUIC |
| `--transport tcp` | 强制 TCP | 与 `--udp` 互斥 |
| `--transport auto` | 优先 QUIC，允许有限回退 | 另加 `--udp`，仅 QUIC DATAGRAM |
| `--transport udp` 或 `--transport quic` | 强制 QUIC 可靠流 | 另加 `--udp`，仅 QUIC DATAGRAM |

控制面仍使用 TCP。auto 仅在已认证的出口明确未启用 QUIC 或 QUIC 建连阶段判定不可用时允许可靠流走 TCP。同一出口的可靠流与数据报可共享一条 QUIC 连接。身份不符、未授权、目标不符及已开通道发生错误时都不允许回退直连，不重放业务。恢复后由应用重新发起新请求。

可靠流多出口可使用 `--endpoint S1,S2 --config routes.toml`。必须显式列出出口，并为每个目标指定唯一的 `proxy:S1` 或 `proxy:S2` 路由，最多 16 个不同设备。列表不是故障切换顺序。未列入的出口、规则未匹配和设备离线均不会改走另一个出口。仅显式 direct 规则及精确批准的解析结果可走本地直连。多出口和按进程筛选当前均不接受 `--udp`。

## 单出口 UDP 实验

沿用上手页准备工作，在新建实验目录内准备空闲端口以及实验身份。下例假设 127.0.0.1:19884 上已有专用的临时 UDP 回显服务，19882 上 TCP、UDP 两个端口均可用。UDP 授权与 TCP 授权独立，可只启用 UDP 出口。创建新文件前确认同名文件不存在。

~~~powershell
Set-Content -LiteralPath udp-exit.json -Value '{"allow":{"C1":["127.0.0.1:19884"]},"max_sessions":4,"idle_seconds":60}' -Encoding utf8NoBOM
# 窗口 1
.\norain-server.exe start --home lab/S1 --host 127.0.0.1 --port 19882 --udp-exit udp-exit.json --transport quic --json
# 窗口 2
.\norain.exe start --home lab/C1 --host 127.0.0.1 --port 0 --json
# 窗口 3
.\norain.exe connect S1@127.0.0.1:19882 --home lab/C1 --json
$req = .\norain.exe client S1 request udp_connect --ttl 300 --home lab/C1 --json | ConvertFrom-Json
$req.grant
~~~

在窗口 3 核对来源、目标、授权动作和有效期后批准。预览可在转发命令后加 `--dry-run`，预览不验证对端可用性。撤销仅针对当前申请，实验前应确认没有其他有效授权。

~~~powershell
.\norain-server.exe client approve $req.grant.id --home lab/S1 --json
# 窗口 4
.\norain.exe proxy forward --protocol nrp --endpoint S1 --home lab/C1 --listen 127.0.0.1:19883 --allow 127.0.0.1:19884 --transport udp --udp --json
# 窗口 3
.\norain.exe proxy test --protocol socks5 --endpoint 127.0.0.1:19883 --target 127.0.0.1:19884 --udp --home lab/C1 --json
.\norain.exe monitor overview --home lab/C1 --accounting client --json
.\norain-server.exe monitor overview --home lab/S1 --accounting exit --json
.\norain-server.exe client revoke $req.grant.id --home lab/S1 --json
~~~

撤销后再次发包不能获得回显。关闭窗口 4 转发进程，再按上手页停止两个节点及临时回显服务。自动测试用随机回环端口代替固定示例端口，并自行创建回显目标。

UDP 入口通过 TCP 控制连接维持关联，校验来源 IP 和声明的端口，未声明端口时固定首个合规包的来源。每个关联最多 8 个同时活动的目标，各自最多缓存 16 个待发送包。默认空闲 60 秒回收目标流，控制连接结束则释放关联、挂起拨号和目标流。仅支持未分片的包，当前应用负载上限 1100 字节，协商结果可更低。超长、分片、越权和队列满的包会丢弃，不截短、不改投 TCP。关联成功只说明本地套接字可用，是否允许业务由出口按目标另行核验。观察 `forward.stats.udp` 中的 associations、active、packets_sent、packets_received、dropped、denied、last_error 与 max_payload。

## 计量选择与 R02

`monitor overview`、`proxy status`、`monitor status` 和 `proxy forward` 接受 `--accounting both|client|exit`。默认 both。选择影响 accounting 内的展示和汇总，原始统计字段仍保留，不改变授权或计费。每侧记录本机进程自身累计值，不跨设备或时间窗求和。

| 来源 | 上行 | 下行 |
|---|---|---|
| client | bytes_sent，向隧道成功写入 | bytes_received，向本地应用套接字成功写入 |
| exit | bytes_in，向目标套接字成功写入 | bytes_out，向回程通道成功写入 |

UDP 在各侧 udp 子项中独立列出应用负载，排除封装头。可靠流中的 TLS 字节包含握手和关闭记录。套接字写入成功不保证对端应用收到。出口统计只从本机运行中的服务获得，使用 `monitor overview` 查看。离线读取、来源缺失或过期时显示 unavailable。多出口统计分列于 `forward.stats.exits`，不把混合值归给一个出口。`transport` 是配置选择，`paths.nrp.transport` 是最近一次成功建立的实际可靠流传输，`fallbacks` 记录 auto 选择 TCP 的次数。出口状态含 `quic_sessions`、`tcp_exit` 和 `udp_exit`。

Windows 回环 C17 分段实验中，01、02 两个连接活动时双向严格一致，正常关闭时双方各增加 24 字节。04 连接撤权前双端上行均为 1753 字节，撤权后客户端 TLS 关闭通知成功写入 24 字节，出口转发增加 0 字节。05 恢复后按新增流量独立核对。该差异只描述本次采样，程序不假设通知长度，不减常数，不延迟撤权。C03 文件另列 verified_bytes 和每段加密中继字节差值，两者范围不同。

## 独立协议互通与复验

- `proxy serve` 的 HTTP / HTTPS 入口支持 CONNECT 及单请求的普通 HTTP 绝对形式。后者仅允许精确目标，不接受通配授权，不自动跟随重定向，不转发逐跳头或代理认证头。HTTPS 代理连接要求 TLS 1.3。HTTPS 目标使用 CONNECT。NRP 的 `proxy forward` HTTP 入口只支持 CONNECT。
- SOCKS5 支持 CONNECT 和显式启用的 UDP ASSOCIATE。BIND 返回 REP 0x07，不支持分片。独立报文夹具验证 RFC 字节格式，没有据此宣称兼容所有第三方实现。
- Windows 回环验证使用 Go 标准库客户端、独立 HTTP 测试代理和独立 SOCKS5 报文夹具。UDP 授权测试实测客户端、出口和目标各收到上行 1108 字节、下行 6 字节；撤销 UDP 后同一 QUIC 连接上的可靠流仍可用。未据此推断公网、跨 NAT、长时丢包或全局 VPN 表现。

~~~powershell
go test -mod=vendor ./internal/proto -run '^Test(ForwardIndependent.*|StandardAbsoluteHTTP|StandardProxyClients|ForwardUDPLifecycle)$' -count=1
go test -mod=vendor ./internal/app -run '^Test(ForwardDatagramMultiplex|ForwardDatagramPreview|ForwardTransportModes|ForwardAccountingModes|C17ProxyExitLifecycle|MultiExitDNS)$' -count=1
go test -mod=vendor -tags=norain_crosshost ./internal/app -run '^Test(C17SegmentAccounting|C03FilesLoopback)$' -count=1 -v
~~~

最后一行在同一台机器上创建隔离测试端点，复用跨机验收代码，无需连接真实远端。
