# C13、C14 与 Q01 的流量和状态核对

2026-12-25，Windows amd64。验证范围为本机 IPv4 回环、临时实验身份和受控 TCP 目标。现有 Web 控制台的“总览与安全状态”面板增加“本机运行状态”和“连接路径与授权”。保留原有六个面板、显式命令输出和标明为静态示意的拓扑图。

## 如何核对

总览按 `--home` 查找本机节点、代理和转发记录。请传入启动相应进程时使用的目录。普通代理和标准上游转发要在启动时显式指定 `--home` 才能写出可供总览读取的运行记录。

### Windows

按[本机代理与出口步骤](proxy.md)把解包根目录 `dist/windows-amd64` 下的两个程序复制到同一个新实验目录，建立已获准的连接。保留各进程，在撤权和停止服务前另开一个 PowerShell 窗口，进入相同的实验目录后运行。

~~~powershell
.\norain.exe monitor overview --home lab/C1 --json
.\norain-server.exe monitor overview --home lab/S1 --json
.\norain.exe gui --home lab/C1
~~~

最后一条命令尝试打开浏览器。若要自行打开，改用 `.\norain.exe gui --home lab/C1 --no-open`。

### Linux

在解包根目录打开终端。下例假定本机的实验身份分别位于 `lab/C1` 和 `lab/S1`。请将目录改为实际启动时使用的路径。若两端分属不同主机，各自在本机执行对应角色的查询。

~~~sh
bin=./dist/linux-amd64
"$bin/norain" monitor overview --home lab/C1 --json
"$bin/norain-server" monitor overview --home lab/S1 --json
"$bin/norain" gui --home lab/C1 --no-open
~~~

有桌面环境时，在本机浏览器打开终端输出的 `http://127.0.0.1:端口/`。去掉 `--no-open` 后程序会尝试用 `xdg-open` 打开浏览器。没有桌面时使用前两条命令即可。上述查询不会创建身份、启动节点或建立业务连接。若只需核对启动参数，可在最后一条命令末尾附加 `--dry-run --json`，这时不会监听端口。

### 查看状态

便携包默认启用监控和客户端 GUI，服务端 GUI 默认关闭。出口授权可直接用服务端的 `monitor overview` 核对。更换网页顶部目录只会切换本机同角色节点。关闭网页不会停止 Web 服务，在启动它的终端按 Ctrl+C 退出。短请求可能在两次刷新之间完成，此时“当前会话”为 0，请同时核对累计字节和实际路径。

|界面显示|对应的总览 JSON 字段|核对方法|
|---|---|---|
|NRP 节点 → 本机代号、隔离、累计中继|`nrp.device_alias`、`isolated`、`relay_bytes`|中继累计值不能证明当前会话使用中继|
|本机代理 → 当前连接|`proxy.active`|普通代理与代理转发分别统计|
|代理转发、TCP 出口 → 当前会话、发送、接收|`forward` 和 `tcp_exit` 下的 `active`、`bytes_sent`、`bytes_received`|比较同一时间段的双端增量|
|连接路径与授权 → 对端代号、实际路径、TCP 授权|`paths[]` 下的 `device_alias`、`path`、`transport`、`authorized`|客户端可见“NRP 出口 · TCP”“NRP 出口 · QUIC”或“NRP 出口 · 承载未知”。客户端授权显示“未知”，请在出口核对“已授权”或“无有效授权”|

- [monitor overview](../../internal/app/gui_status.go) 在监控模块开启时可用。节点运行状态由本机回环的双向认证查询确认。非回环地址不自动连接。`--dry-run` 不查询节点，节点和出口状态显示未知，仍可读取本地运行记录。
- 旧 `monitor status` 和未指定视图的 [SSE](../../internal/gui/server.go) 保持原语义。首页请求 `/api/events?view=overview` 并携带本机令牌和所选目录。不要保存或分享完整请求地址、页面源码或令牌。新视图只公开计数、允许的状态码和设备代号，不包含原始设备名、网络 ID、监听地址、对端地址、目标、凭据或错误原文。页面顶部的可编辑目录框仍显示用户选择的路径。
- [首页](../../internal/gui/index.html) 每 2 秒接收一次事件。切换目录、流中断或 6 秒没有新事件会清除旧显示。有效目录下缺少运行记录时显示未运行，无法访问目录、无法确认节点、运行记录格式错误或代理心跳超过 3 秒时显示未知。单项缺失不会当作数值 0。显示未运行仅表示该目录没有对应记录。
- `nrp.device_alias` 是根据网络与设备名生成的 12 位十六进制短代号，便于对照双方视图。它不能用于认证，也不保证不可关联。已建立的 NRP 转发在 `forward.paths` 中标识出口代号。出口的 `tcp_exit.paths` 按客户端代号分列，`authorized` 反映当前设备的 TCP 授权。具体目标仍需满足出口规则。未经批准的尝试不计为成功路径。
- 客户端只根据成功会话路径中的 `transport` 显示 TCP 或 QUIC，旧记录缺少承载时显示未知。出口的 `quic_enabled` 表示是否启用监听，`transports` 分别列出各承载的会话及字节。出口每台设备的计数是所有承载的合计。单独的监听状态不能证明某次传输实际使用了哪个承载。

## 文件传输任务列表

“当前会话”只统计连接。文件任务请用 `transfer status` 查询。以下命令沿用上面的客户端实验目录。

~~~powershell
.\norain.exe transfer status --home lab/C1 --json
.\norain.exe transfer status --live --home lab/C1 --json
.\norain.exe transfer status --live --dry-run --home lab/C1 --json
~~~

~~~sh
./dist/linux-amd64/norain transfer status --home lab/C1 --json
./dist/linux-amd64/norain transfer status --live --home lab/C1 --json
./dist/linux-amd64/norain transfer status --live --dry-run --home lab/C1 --json
~~~

|查询方式|返回字段|适用场景|
|---|---|---|
|默认离线|`source=persisted`、`network_io=false`|读取本地 `tasks.json` 最近一次成功保存的列表。写盘失败或进程中断时，记录中的 `running` 可能已经过期|
|显式 `--live`|`source=live`、`network_io=true`|调用当前身份的本机回环节点，核对任务当前状态。失败直接报错，不自动改读离线列表|
|`--live --dry-run`|`source=live`、`applied=false`、`network_io=false`|只预览查询方式，不返回任务列表，不验证节点是否在线|

两种列表都需要启用传输模块。在线列表只允许回环查询，不解析外部主机名。节点未启动时可改用默认离线列表。若需核对一项可能已提交的传输，请按[文件传输说明](files.md)使用 `transfer query TASK_ID`，该命令可能联系接收端核对回执。任务列表可能含本地文件路径，请勿直接对外分享完整输出。

## 统计口径

|观测位置|发送|接收|
|---|---|---|
|本机代理 `proxy`|原代理 `bytes_tx`|原代理 `bytes_rx`|
|代理转发 `forward`|转发器写向上游的隧道数据|转发器写回本地应用的数据|
|出口 `tcp_exit`|出口写回代理使用者的 `bytes_out`|出口向目标写入的 `bytes_in`|

每项只累计本次服务运行的数据。比较同一条连接时，客户端发送对应出口接收，客户端接收对应出口发送。不同服务或路径的计数不能重复累加。转发器排除本机代理握手，但目标 HTTPS 的 TLS 记录和 HTTP 消息仍计入隧道字节。各端按实际写入分别计数，采样存在时间差，关闭时尚未送达另一端的字节可能产生差异。核对时应在两端仍连接、业务读写已完成且心跳更新后采样。

## 验证记录

Windows 的授权、反向半关闭、计数、节点、转发及 Web 接口测试在竞态检测下连续通过三轮。另行运行的无头 Edge 测试通过。以下为[真实授权路径测试](../../internal/app/gui_status_paths_test.go)的脱敏结果。测试直接调用 CLI 的 `Execute`，另在两个独立回环 HTTP 端口通过真实令牌获取 SSE 首帧，逐字节比较该帧 `monitor` 字段与同端 CLI 结果的 JSON。两次采样之间保持应用数据不变。

|实际承载|采样时机|客户端发送 / 接收|出口发送 / 接收|双方当前会话|出口授权|两端 CLI 与 SSE|
|---|---|---|---|---|---|---|
|TCP|授权后|7 B / 5 B|5 B / 7 B|1|有效|均一致|
|TCP|撤权后|7 B / 5 B|5 B / 7 B|0|无效|均一致|
|QUIC|授权后|7 B / 5 B|5 B / 7 B|1|有效|均一致|
|QUIC|撤权后|7 B / 5 B|5 B / 7 B|0|无效|均一致|

反向半关闭另起一组连接。TCP 和 QUIC 的结果相同，每个阶段均比对客户端和出口的 CLI 与 SSE。半关闭允许另一方向继续传输，撤权则应终止整个会话。

|采样时机|客户端发送 / 接收|出口发送 / 接收|双方当前会话|出口授权|
|---|---|---|---|---|
|目标先发送 5 B 并关闭写端，客户端已读到 EOF|0 B / 5 B|5 B / 0 B|1|有效|
|客户端继续上传 7 B，目标已完整接收|7 B / 5 B|5 B / 7 B|1|有效|
|客户端主动关闭，目标读到 EOF|7 B / 5 B|5 B / 7 B|0|有效|

|检查|可复核的观测|验证边界|
|---|---|---|
|[真实授权路径](../../internal/app/gui_status_paths_test.go)|分别使用 NRP TCP 和 QUIC 可靠流，首次未授权连接被拒。批准后客户端发送 7 B、接收 5 B，出口发送 5 B、接收 7 B。两端代号对应，客户端显示 NRP 出口，出口显示直连目标。撤销后会话由 1 变为 0，授权由真变为假|同一台 Windows 主机上运行两个节点和一个受控目标，应用通过 HTTP CONNECT 接入。未覆盖跨机、丢包和中继切换|
|[本机代理与故障](../../internal/app/gui_status_test.go)|真实 HTTP 上游转发发送 4 B、接收 5 B，新旧命令计数一致。临时文件覆盖过期、非法值、缺字段和监控模块关闭。回环节点实测运行、停止和预览，不访问非回环目标|过期和异常记录为人工构造|
|[默认启动参数](../../internal/app/gui_status_test.go)|两个角色均能查询临时目录，客户端 GUI 默认预览打开浏览器，加 `--no-open` 改为不打开，服务端 GUI 默认返回 `MODULE_DISABLED`|预览不启动浏览器。Linux 桌面自动唤起浏览器仍需实机确认|
|[接口兼容](../../internal/gui/overview_test.go)|真实本机 HTTP 与 SSE 请求验证默认视图、未知视图、总览视图和缺令牌的 401 返回|此项使用替代执行器检查命令分发|
|[无头 Edge](../../internal/gui/overview_browser_windows_test.go)|核对实际 DOM 中 TCP、QUIC、承载未知、授权与未授权、26 B 和 31 B、超时提示、断流后清除旧值。指纹样本未出现在显示区|独立临时浏览器目录，页面脚本运行在真实 Edge 内。使用模拟的 fetch 和 EventSource，26 B 和 31 B 来自样本。未将此项计为实际传输或浏览器直连活跃节点的验收|

## 复现命令

本文源码链接和测试命令适用于完整源码目录。使用便携包时，先另行解压完整交付中的 `dist/norain-phase2-source.zip`，进入源码根目录。使用 Go 1.27.5 和仓库自带依赖。竞态检测需要本机 C 编译器。最后一条为 Windows 可选浏览器测试，要求已安装 Microsoft Edge。

~~~powershell
go test -mod=vendor -count=1 -run '^Test(Overview|GUIServe)' -v ./internal/app ./internal/gui
go test -mod=vendor -race -count=3 -run '^Test(Overview|GUIServe)' -v ./internal/app ./internal/gui
go test -mod=vendor -tags=norain_browser_test -count=1 -run '^TestOverviewDOM$' -v ./internal/gui
~~~
