# C05、C06、C13、C15　从本地应用经指定 NRP 出口访问受控目标

2026-12-25，Windows amd64。以下流程只在同一台机器的 IPv4 回环上验证。应用选择本地代理，客户端 C1 经双向认证的 NRP TCP 连接到已登记的 S1，S1 按设备和目标授权访问临时 HTTP 服务。不会改动系统代理、DNS 或路由。未覆盖多机网络、中继、UDP 转发、VPN 或透明接管。

## 准备工作

以下命令适用于 Windows 上的 PowerShell 7.3 及以上版本。先把本次源码构建的 norain.exe 与 norain-server.exe 复制到同一个新建实验目录。若使用包含 dist/windows-amd64 的解压包，从该子目录复制这两个程序。每个窗口都切换到该实验目录。只使用受控、互信、未过期的临时身份 lab/C1 和 lab/S1。若已具备这两个身份，跳过初始化。重用身份前检查是否还存在其他有效的 tcp_connect 授权。如有其他有效授权，请改用一套隔离身份，以免单独撤销本次申请后仍能建立连接。若还没有实验身份，确认 lab 目录不存在后仅运行一次以下命令。实验身份有效 48 小时。

~~~powershell
.\norain-server.exe lab init --home lab --yes --json
~~~

确认 19881、19882、19883 可供本次实验使用。有端口冲突时停止并统一调整命令和配置中的对应数字，不要连接未知服务。将以下三个文件放到空实验目录，避免覆盖已有文件。临时目标只提供一个已知内容的文件。

~~~powershell
New-Item -ItemType Directory -Path site
Set-Content -LiteralPath site/ok.txt -Value 'norain-loopback-ok' -NoNewline -Encoding utf8NoBOM
Set-Content -LiteralPath exit.json -Value '{"allow":{"C1":["127.0.0.1:19881"]},"max_sessions":4,"idle_seconds":60}' -Encoding utf8NoBOM
Set-Content -LiteralPath routes.toml -Encoding utf8NoBOM -Value @"
[features]
proxy = true
[policy]
default = "deny"
routes = ["10 proxy:S1 127.0.0.1/32 19881"]
"@
~~~

## 启动和授权

下面三个前台进程分别占用一个窗口。先启动目标，确认仅在 127.0.0.1 上监听。再依次启动服务端和客户端。普通 start 默认关闭出口，只有服务端接受 --tcp-exit。

~~~powershell
# 窗口 1
python -m http.server 19881 --bind 127.0.0.1 --directory site
~~~

~~~powershell
# 窗口 2
.\norain-server.exe start --home lab/S1 --host 127.0.0.1 --port 19882 --tcp-exit exit.json --json
~~~

~~~powershell
# 窗口 3
.\norain.exe start --home lab/C1 --host 127.0.0.1 --port 0 --json
~~~

在窗口 4 登记出口并申请五分钟授权。命令失败时先检查两端身份和进程状态。审批前核对返回的申请 ID、来源 C1、目标 S1、动作 tcp_connect 和有效期。只批准本轮申请，后续撤销需使用同一 ID。

~~~powershell
.\norain.exe connect S1@127.0.0.1:19882 --home lab/C1 --json
$request = .\norain.exe client S1 request tcp_connect --ttl 300 --home lab/C1 --json | ConvertFrom-Json
$grantID = $request.grant.id
$request.grant
.\norain-server.exe client requests --home lab/S1 --json
~~~

~~~powershell
# 窗口 4 核对通过后执行
.\norain-server.exe client approve $grantID --home lab/S1 --json
~~~

在窗口 5 启动本地入口。启动时只创建监听，新连接到来时才会查找已登记的 S1 并请求业务通道。--dry-run 可以离线预检参数和分流配置，无法判断身份、出口在线情况和授权是否可用。

~~~powershell
.\norain.exe proxy forward --home lab/C1 --protocol nrp --endpoint S1 --listen 127.0.0.1:19883 --allow 127.0.0.1:19881 --config routes.toml --json
~~~

## 用独立客户端核对两种入口

回到窗口 4。curl 的 -q 忽略默认配置，空 --noproxy 让回环地址也必须经过代理。若使用不传递空字符串参数的旧 PowerShell，改在支持该行为的 PowerShell 版本中运行。两个请求应各返回一次 norain-loopback-ok。第一个显式走 HTTP CONNECT，第二个走 SOCKS5 CONNECT。

~~~powershell
curl.exe -q --noproxy "" --max-time 5 --fail --silent --show-error --proxy http://127.0.0.1:19883 --proxytunnel http://127.0.0.1:19881/ok.txt
curl.exe -q --noproxy "" --max-time 5 --fail --silent --show-error --proxy socks5h://127.0.0.1:19883 --proxytunnel http://127.0.0.1:19881/ok.txt
Start-Sleep -Seconds 1
.\norain.exe proxy status --home lab/C1 --json
.\norain-server.exe status --home lab/S1 --json
~~~

两个短请求结束后，当前活动数通常归零。可在第六个窗口按[状态说明](status.md)查看累计流量与路径。

在独立的新进程中核对 forward.stats.connected 为 2，active 为 0。客户端 bytes_sent、bytes_received 应分别与服务端 tcp_exit.bytes_in、bytes_out 对应。数值包含隧道中的 HTTP 请求和响应头，排除本地代理握手。实测使用 Go 1.27.5 构建的临时程序、curl 8.23.0 和 Python 3.14.6，两个请求合计发送 170 字节，接收 408 字节。不同客户端版本和响应头会改变具体字节数。

## 可选的断线恢复核对

在本轮授权仍有效时，保持目标、客户端和代理入口运行。在窗口 4 先执行下列命令。等待窗口 2 退出后再执行 curl，预期收到 HTTP 502。此时 Python 目标仍可用，客户端不能自动改走直连。

~~~powershell
.\norain-server.exe stop --home lab/S1 --json
curl.exe -q --noproxy "" --max-time 5 --fail --silent --show-error --proxy http://127.0.0.1:19883 --proxytunnel http://127.0.0.1:19881/ok.txt
~~~

在窗口 2 用原命令启动同一 S1。回到窗口 4，重新登记出口，再请求一次并查看状态。

~~~powershell
.\norain.exe connect S1@127.0.0.1:19882 --home lab/C1 --json
curl.exe -q --noproxy "" --max-time 5 --fail --silent --show-error --proxy http://127.0.0.1:19883 --proxytunnel http://127.0.0.1:19881/ok.txt
Start-Sleep -Seconds 1
.\norain.exe proxy status --home lab/C1 --json
~~~

本次 TCP 实测重启后返回原文，forward.stats.paths.nrp.connected 为 3，reconnects 为 1，累计发送 255 字节、接收 612 字节，paths.direct.connected 为 0。last_error 保留此前的 TARGET_UNAVAILABLE。服务端重启后计数重新开始，核对时应比较同一时间段的增量。

## 撤权、停止和清理

在窗口 4 撤权。以下第二条命令预期失败并报告 CONNECT 403。受控目标不应因该次尝试收到新请求。

~~~powershell
.\norain-server.exe client revoke $grantID --home lab/S1 --json
curl.exe -q --noproxy "" --max-time 5 --fail --silent --show-error --proxy http://127.0.0.1:19883 --proxytunnel http://127.0.0.1:19881/ok.txt
~~~

先在窗口 5 按 Ctrl+C 停止前台入口，等待它退出。Windows 实测通过独立进程组发送 Ctrl+Break，进程退出码 0，forward-runtime.json 消失。随后在窗口 4 验证 forward.state 为 stopped，再停止两个实验节点。两端实测退出码均为 0。最后在窗口 1 停止 Python 目标。

~~~powershell
.\norain.exe proxy status --home lab/C1 --json
.\norain.exe stop --home lab/C1 --json
.\norain-server.exe stop --home lab/S1 --json
~~~

只清理本轮新建的实验文件和一次性身份，保留原有身份。forward.lock 是文件锁载体，进程退出后操作系统释放锁，文件仍可存在。每个 Home 只允许一个运行记录写入者，约每 500 毫秒刷新一次。记录过期超过三秒、时间异常或内容无效时状态为 unknown。正常退出只清理属于当前实例的记录。

## 参数和故障判断

- NRP 入口的 --endpoint 接受一个设备 ID。--allow 指定最多 256 个精确 HOST:PORT，多项以逗号分隔。默认监听 127.0.0.1:1080，只允许回环地址。本地入口不认证应用，同机其他进程也能使用当前授权范围。
- 省略 --config 时，精确名单内的目标只交给指定出口。提供配置时，须启用 features.proxy 并设置 policy.default。入口只匹配显式 policy.routes，未匹配、block 或指向另一设备时均拒绝。代理域名在出口解析，出口规则和该设备的精确名单须覆盖域名及实际地址。
- 仅显式 direct 规则允许本机解析和直连，解析结果必须逐个命中 direct 规则和客户端精确名单。direct 不经过 S1，撤销 S1 授权不会关闭单独许可的本地直连。示例未配置 direct。
- 拒绝目标或缺少授权会收到 HTTP 403 或 SOCKS5 REP 2。节点未运行、出口未登记或拨号失败会收到 HTTP 502 或 SOCKS5 REP 5。失败不会改走直连。应用重新建连后会重新查找出口，首次恢复成功计入 reconnects，不自动重放旧请求。
- 既有标准代理上游继续使用 --endpoint HOST:PORT，未指定 --home 时不写运行记录。上游的授权和 NRP 的设备授权相互独立。
- [入口实现](../../internal/proto/forward.go)、[分流接线](../../internal/app/proxy_forward.go)、[出口授权](../../internal/nrp/tcp_exit.go)、[分流测试](../../internal/app/proxy_forward_test.go)、[跨模块回环测试](../../internal/app/c17_interop_test.go)和[独立客户端记录](interop.md)分别说明验证范围。

<a id="q01"></a>

## Q01　选择 QUIC 可靠流

使用另一套临时身份和相同的回环目标、授权与配置。默认承载为 TCP。选择 QUIC 时，用下面两条命令分别替换前文窗口 2 和窗口 5 中对应的命令。窗口 3 以及登记、审批流程不变。两端的控制面仍使用 TCP，服务端在同一端口额外监听 UDP 以承载 QUIC，保留原 TCP 出口。服务端启用 QUIC 需要 --tcp-exit 文件。

~~~powershell
# 窗口 2
.\norain-server.exe start --home lab/S1 --host 127.0.0.1 --port 19882 --tcp-exit exit.json --transport quic --json
~~~

~~~powershell
# 窗口 5
.\norain.exe proxy forward --home lab/C1 --protocol nrp --transport quic --endpoint S1 --listen 127.0.0.1:19883 --allow 127.0.0.1:19881 --config routes.toml --json
~~~

窗口 4 中将 curl 的 --max-time 调整到 12 秒，留出握手超时和本地错误响应的时间。目标仍为 TCP 应用，HTTP CONNECT 与 SOCKS5 CONNECT 通过 QUIC 双向可靠流传输。本例不提供 UDP 应用转发、QUIC DATAGRAM 或 Hysteria2 兼容性。

|观察点|含义与实测结果|
|---|---|
|客户端 forward.stats.transport|用户指定的承载。启动后即为 quic，不能仅凭此字段判断连通性|
|客户端 forward.stats.paths.nrp.transport|第一条获准的 NRP 隧道成功后才出现 quic。paths.direct 是客户端明确许可的直连，paths.upstream 是传统上游，两者与 NRP 计数分开|
|服务端 tcp_exit.quic_enabled 和 tcp_exit.transports|前者表示已启用，后者按承载统计出口载荷。实测两个 curl 请求的 quic 项记录 170 字节入、408 字节出，tcp 项两项均为 0。控制面流量不计入此表|
|退出与恢复|停止 S1 后收到 HTTP 502。以 QUIC 配置重启并重新登记后，下一次请求成功。客户端累计 255 字节发送、612 字节接收，NRP 路径重连 1 次。撤销授权后返回 403，正常退出后运行记录已移除|

[回环测试](../../internal/app/proxy_forward_quic_test.go)首轮用固定二进制载荷检查两个入口的正常双向传输。每个入口发送 63,000 字节、接收 99,000 字节，逐字节比对内容。客户端和服务端合计分别为 126,000 和 198,000 字节，TCP 出口载荷为零。对照组使用仅启用 TCP 的同角色服务端，已有有效授权，强制 QUIC 的请求失败，未建立 TCP 或本地直连通道。2026-12-25 Windows amd64 两轮及竞态检测通过。

~~~powershell
go test -mod=vendor -count=2 -timeout=100s -v ./internal/app -run '^TestForwardQUICStreams$'
~~~

### 目标先结束发送时的反向上传

首轮双向传输完成后又增加目标先关闭写方向的场景。目标先发送 99,000 字节，再调用 CloseWrite。应用必须收到完整内容和 EOF，才开始上传 63,000 字节并结束写入。出口目标必须读到完整的 63,000 字节与 EOF。HTTP CONNECT 和 SOCKS5 CONNECT 都使用该顺序。

初测旧版 QUIC 路径曾只到达 62,691 字节。入口现只关闭下载方向，继续接收上传。QUIC 双向正常结束后，客户端等待出口确认末尾数据已写入目标套接字。两端须使用相同版本的 [QUIC 出口实现](../../internal/nrp/quic.go)。使用 norain-tcp-connect/2 协商版本复测，TCP 与 QUIC 各两个入口连续三轮逐字节比对通过。首轮独立 curl 的记录早于此次半关闭修订，两种证据分别保留。

~~~powershell
go test -mod=vendor -count=3 -timeout=125s -v ./internal/app -run '^Test(ForwardTCPReverseHalfClose|ForwardQUICStreams|OverviewAuthorizedPaths)$/^(reliable-stream|tcp|quic)$'
go test -mod=vendor -count=1 ./internal/proto -run '^TestForwardStopDuringReverseHalfClose$'
~~~

半关闭后，继续上传期间仍计为活动连接。上传空闲一分钟或单次写入阻塞一分钟会终止通道。关闭入口会主动中断等待，无需等到空闲超时。客户端统计写入 NRP 的字节，服务端统计成功写入目标的字节。网络缓冲和关闭时序会造成瞬时差异。核对业务完整性时，应比较同一时间段的双端增量并检查完整应用内容。统计相等本身无法确认应用收到的内容正确。
