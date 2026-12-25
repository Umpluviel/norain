# Windows 与 Linux 临时互通实测

2026-12-25 UTC，Go 1.27.5，Windows amd64 与 Linux amd64。真实跨机首轮两端退出码均为 0。两端各用本轮生成的临时身份，私钥留在各自机器。NRP 各连接执行 TLS 1.3 双向认证。测试程序仅监听本机 IPv4 回环地址与临时端口，不更改原有节点、代理、路由、防火墙、网卡、服务或 SSH 配置。

**跨机承载范围**　两端的测试程序通过独立的、校验主机密钥的 SSH 标准输入输出交换测试帧。[测试适配器](../../internal/app/c17_stdio_test.go)只把数据送到本轮创建的本机 NRP 监听器。受控业务经实际代理、NRP 授权和转发逻辑到达远端目标。此结果不覆盖直接公网建连、跨公网 UDP、NAT 穿透、VPN 虚拟网卡、系统级全局代理或实际用户业务。

## 第一组　Windows 客户端经 Linux 出口

[TestC17AndC03CrossHost](../../internal/app/c17_stdio_test.go) 的 proxy 子测试调用[两端业务代码](../../internal/app/c17_crosshost_test.go)。Windows C1 登记 Linux S1，客户端使用 Go net/http 的 HTTP CONNECT 和 SOCKS5 CONNECT，Linux 端的临时 HTTPS 服务校验路径、随机标记与长度，返回前缀 linux: 和原文。Windows 端逐字节核对响应。

| 次序 | 动作 | 观测 |
| --- | --- | --- |
| 1 | 未授权即请求 HTTP CONNECT | 403，未到达目标 |
| 2–3 | 申请并批准 tcp_connect，经两种入口分别 POST | 每次发送 32,768 B，收到 32,774 B。两条已传完响应且尚未断开的连接同时在场，Windows 发送/接收 69,318/71,162 B，Linux 接收/发送完全相等 |
| 4 | HTTP CONNECT 中升级为同一条全双工连接 | 四句原文及两端对话摘要一致，见下表 |
| 5 | SOCKS5 建立持续响应流，收到 START 后撤权 | Linux 目标检测到连接取消，Windows 客户端读到终止 |
| 6–7 | 两种入口分别重试 | HTTP 403，SOCKS5 策略拒绝，受控目标没有多收到请求 |
| 8 | 重新申请并批准，通过 SOCKS5 恢复 | 发送 32,768 B，收到 32,774 B，内容一致 |

总计 8 次接入，5 成功，3 拒绝，Linux 收到 5 个业务请求。结束时两端活动数均为 0。Windows 发送/接收 107,699/112,183 B，Linux 接收/发送 107,699/112,183 B。以上隧道计数包含内层 HTTPS 开销。三次随机上传的两端 SHA-256 按顺序如下。

| 受控路径 | 双端 SHA-256 |
| --- | --- |
| /http | 1925ba20aa67e61ff674b01729459ab51a3a1b751cbcc4b991795d0169a0c9ce |
| /socks5 | a775d9291f0666a699c86d11524df3205458ba1f20c81576242e5f1dfa205043 |
| /restored | 8555cfa86badb6a3b6d22e34a579ccdfc18dcfae388359383f31efd012a4bc97 |

计数口径调整记录　早期双 Windows 进程预演曾在响应刚完成就停止代理，最终总量比对未通过。该轮 Linux 角色由本地第二进程模拟，记录为 107,665/112,221 B，另一端失败值未单独采集，无法确定差额或归因。当前测试在两条连接仍打开时对两端字节数严格判等，关流后分别记录原值和相等与否，并核实恢复业务已纳入计数。TLS 关闭时序可能影响最终计数，测试没有设置固定差值容限。真实跨机首轮两个观测点均相等。

### 双向对话

Windows 发起连接。双方在同一条已授权的 NRP 流中各主动发送一次，并分别回复对方。每轮发起方生成独立随机标记，接收方核对原文、复用标记并确认。下面是程序生成并实测的 UTF-8 文本，均以 LF 结束。

| 消息发起端 | 接收端 | 原文 |
| --- | --- | --- |
| Windows | Linux | 你好，Linux a08b18f91439dc0f |
| Linux | Windows | 收到，Windows a08b18f91439dc0f |
| Linux | Windows | 你好，Windows 0ddb2c477a15657f |
| Windows | Linux | 收到，Linux 0ddb2c477a15657f |

双方独立记录的完整文本 SHA-256 均为 6409badb4a7e91feae0063a2b1b2acd7b41269c4ec28755db796079b56cfcbe3。第二轮消息由 Linux 主动发送，未另建反向公网连接。

## 第二组　Linux 作为客户端加入 Windows 服务端

[组网用例](../../internal/app/c03_crosshost_test.go)在 Windows 上启动 S1 和 C1，在 Linux 上启动 C2。C1、C2 各自注册成功。C1 查询 S1、C2 查询 S1、S1 反向查询 C2 时，角色与运行状态均符合预期，三个 probe 通过并核对 TLS 1.3。三者退出时各自的运行时文件均消失。

[文件用例](../../internal/app/c17_files_test.go)只在临时目录中生成随机内容。两个动作由 Windows C1 发起，通过 Windows S1 中继，与 Linux C2 交换文件。各方向先验证未授权时收到 GRANT_REQUIRED，再独立申请、批准、执行和核验。上传回执为 completed，最后撤销两项授权。中继计数增加 183,315 B。

| 动作 | 字节 | 双端 SHA-256 |
| --- | ---: | --- |
| Windows C1 上传到 Linux C2，上传 样本.bin | 65,537 | 497038d16606d3f8402effdd092f8c1917649ea474b59abbf6020abd0cf177a1 |
| Windows C1 从 Linux C2 下载，下载 样本.bin | 98,317 | 1bc089eeb8716e8e19d39cfd145f3087a77f59f8a330987cc7d45923fa6358b2 |

本轮不涉及个人文件、断点续传、大文件压力、文件夹同步或撤权后再次传输的跨机验证。

## 单机回环与版本边界

* [C17 生命周期](../../internal/app/c17_interop_test.go)在 Windows 连过 3 次，Linux 真机通过 1 次。每轮 15 次接入，5 成功，10 拒绝。覆盖无授权、客户端目标限制、出口目标限制、HTTP 活动流撤权、SOCKS5 活动流到期及有效授权期间关闭代理后重绑监听端口。Linux 记录 296,683/444,693 B，活动数、错误数和受限目标请求数均为零。
* Linux 真机 internal/proto 的 9 个顶层用例全部通过。下列命令给出精确范围。HTTP、HTTPS、SOCKS5 的独立标准库客户端另含 9 个子用例。Trojan、SOCKS5 UDP、DoT 和 DoH 使用项目自身两端，DNS 使用静态记录。ModeABCDPureGo 只覆盖部分模式，详见[验收差距](interop.md)。
* 与并行 Windows 14 项清单相比，Linux 此轮未运行 TestForwardRecoveryAndPayloadCounts、TestForwardRefusesInvalidConfiguration、TestNLANMultiplexedStreamsAndSingleStreamClose、TestSFTPRealpathSubdirectoriesAndTraversal、TestSFTPOpenAppendAndExcl。三个测试程序均直接从当时工作树构建，以下摘要用于区分迭代，不代表发布包。

## 构建与调用

在仓库根目录使用本地 Go 工具链和 vendor，CGO_ENABLED=0，GOARCH=amd64。单机验证的 GOOS 为 linux，跨机验证另以 windows 编译配对端。以下是没有机器身份和连接参数的等价命令。各阶段独立目录中的 verify 为对应编译产物。

~~~sh
go test -c -mod=vendor -trimpath -buildvcs=false -ldflags='-s -w' -o verify ./internal/app
./verify -test.v -test.count=1 -test.timeout=45s -test.run='^TestC17ProxyExitLifecycle$'

go test -c -mod=vendor -trimpath -buildvcs=false -ldflags='-s -w' -o verify ./internal/proto
./verify -test.v -test.count=1 -test.timeout=45s -test.run='^Test(TrojanTLS13AndDNSSplitDoTDoH|ServeForwardStopsPromptlyWithIdleConn|ModeABCDPureGo|HTTPConnectAndAuth|HTTPSProxyTLS13|SOCKS5TCPAndUDP|TCPForward|ImportExportAndStandalone|StandardProxyClients)$'

go test -c -tags=norain_crosshost -mod=vendor -trimpath -buildvcs=false -ldflags='-s -w' -o verify ./internal/app
./verify -test.count=1 -test.timeout=75s -test.run='^TestC17AndC03CrossHost$'
~~~

跨机命令需要配对进程，Windows 端设置 NORAIN_C17_TEST_ROLE=client，Linux 端设置 NORAIN_C17_TEST_ROLE=server，两端通过专属双向标准流互接。变量仅标识测试协调角色，第二组中 Linux 运行的是 NRP 客户端 C2。未设置角色时测试跳过，不能把跳过当作验收成功。Windows 配对二进制 SHA-256 为 b9882127ac7182f7c7c1a0e7a5bdb9449d4f995788e747a843222632b7ae9278。

## 传输及清理记录

每次远端执行使用独立 SSH 会话，启用 BatchMode、StrictHostKeyChecking 和 ClearAllForwardings，关闭代理转交、连接复用及主机密钥更新。远端 umask 077，使用 mktemp 在 /tmp 下创建唯一私有临时目录。HOME、TMPDIR 限于该目录。每个 Linux 文件先核对 SHA-256，再由 GOMAXPROCS=1、nice -n 15 和 timeout 限制执行。每轮退出仅清理本轮目录，确认目录消失后返回 CLEANED。

| 会话 | 内容 | 上传二进制 B | 远端输出 B | Linux 产物 SHA-256 |
| --- | --- | ---: | ---: | --- |
| 1 | 只读系统、架构、临时空间和命令可用性 | 0 | 约 80 | 无 |
| 2 | 应用回环 | 11,899,040 | 294 | 52a71b6cec8385ef5e3366714f4390335ee587a45be584d95de4b9edb1c49b48 |
| 3 | 协议回环 | 9,199,776 | 2,242 | 0fc1181697b721d010763e6ddb4076ed913c7de46a72e4e32461647fb888b3e6 |
| 4 | 两组跨机工作，共用一个会话 | 13,562,016 | 361,164 帧及 1,033 诊断 | 80b407d4bd84a10a2ac3adbb0d282c25d234a43e7a623a5ecf2255f499d9a7d8 |

前四个会话无远端重试。二进制共 34,660,832 B，另有 Windows 发出的 317,427 B 测试帧。已统计上行约 34,978,259 B、下行约 364,813 B，合计约 35.35 MB。代理、对话、文件和 NRP 控制数据均已计入测试帧，不重复相加。以上不含极短的命令、测试进程 PASS 尾行、SSH 握手、网络分包及重传。按双向应用字节两倍另加每会话 1 MB 预留估计，前四个会话合计约 74.69 MB。该估计为保守预算，未抓取网络流量，无法给出精确链路账单。每次上传限制为 22,000,000 B 以内，跨机测试帧每个方向限制 4 MiB。

## 冻结后复验与最终流量

2026-12-25 UTC，第 5 个 SSH 会话只上传一次两份程序，先在真实 Windows 与 Linux 间复验同一套代理、对话和组网文件流程，再由 Linux 单机运行应用与 NRP 回环测试。两个程序的 SHA-256 验证均为 OK，Windows 和远端执行均返回 0，远端确认 CLEANED。本节使用冻结后的产物，前文会话 1–4 是首轮历史记录。

| 对象 | 传至 Linux 的字节 | SHA-256 |
| --- | ---: | --- |
| Windows 配对测试程序 | 0 | f94e7e92b4175b965ce8eb420cb9fbe6c7e61857a5b043edb4601661c4094022 |
| Linux internal/app 配对及本机回环程序 | 13,602,976 | ba091be4380f5c40cd3002c89f898fc0a0fa041b6df64f2fbdc9c00630bb0c2b |
| Linux internal/nrp 本机回环程序 | 10,158,240 | 4526399c1df2e0d9c85187713951714b5245537f37d54739aaadbf51f5359d38 |

### 最终跨机数据

* **代理**　真实 Windows C1 经独立 SSH 标准流承载的 NRP TCP 到 Linux S1，HTTP 和 SOCKS5 各传一组，撤权断开活动流，两个入口再访问均拒绝，重新授权后 SOCKS5 再传一组。仍为 8 次接入、5 次成功、3 次拒绝、5 次目标请求，最终活动数为 0。每组上传 32,768 B，回传 32,774 B。
* **计数差异仍保留**　两条连接同时打开并传完响应时，双方严格匹配 69,318/71,162 B。全部关闭后 Windows 发送 107,747 B，Linux 接收 107,723 B，相差 24 B。反向两端均为 112,183 B。最后的本机预演也出现相同差异。三组业务请求、响应原文和四句对话全部核对一致。没有抓包证据可把差异确定归因于 TLS 关闭记录，不能据此宣称关流后计数完全一致。
* **程序对话**　HTTP CONNECT 同一连接上原文按顺序为“你好，Linux e2df5a9dd49977e8”“收到，Windows e2df5a9dd49977e8”“你好，Windows f99c662c74a3464d”“收到，Linux f99c662c74a3464d”。双方按首轮相同规则记录，完整文本 SHA-256 均为 093a7fa6b34e509cf6fa101e669e3b547d1fc2860e3cb4075a353d76d8f3f735。
* **组网与文件**　切换角色后 Linux C2 再次注册 Windows S1，双方状态与 probe 成功。Windows C1 经 S1 中继上传及下载，未授权读写分别被拒绝，授权后双向摘要一致，上传回执完成、授权已撤销，S1 中继计数增量 183,307 B。C1、S1、C2 三者均确认运行时文件清理完成。

| 内容 | 两端核对一致的 SHA-256 |
| --- | --- |
| HTTP 上传 | 164f38ac4cddd098c3312ebea38ddbc61ba665fcf2ef09246e4037b71c641d32 |
| SOCKS5 上传 | 1e2a7212d2a65710963df480474e9cde0fefc10d96463702bb0130de13c50cfa |
| 恢复后 SOCKS5 上传 | 961c7a82a9a3aba5bd7929438d092b94bee90868a830324e798a37d25f494979 |
| 65,537 B 文件，Windows → Linux | dba48fda3f81b96662cc88ff45276b544fc511537388db6f68ab54e5a64a5c4c |
| 98,317 B 文件，Linux → Windows | 7e7bfe41017a715503984ebaa945a831d56702619b6e4b19df461018c88190e2 |

### Linux 服务器本机回环

[QUIC 实现](../../internal/nrp/quic.go)使用 quic-go v0.67.0。客户端和服务端的回环 UDP 套接字均明确绑定回环地址。观测结果为 QUIC v1、TLS 1.3、ALPN norain-tcp-connect/2，未启用 0-RTT。服务器未协商 DATAGRAM，客户端尝试发送数据报时按预期失败。此轮只证明回环可靠流承载 TCP 业务，不覆盖跨机 QUIC、通用 UDP 业务或标准 HY2。

| Linux 用例 | 结果与限制 |
| --- | --- |
| [TestForwardQUICStreams](../../internal/app/proxy_forward_quic_test.go) | no-fallback、reliable-stream 均通过。仅 TCP 的出口无法建立 QUIC 时不会回退。启用 QUIC 后 HTTP 与 SOCKS5 各传 63,000/99,000 B，核对双端计数与撤权拒绝 |
| [TestOverviewAuthorizedPaths](../../internal/app/gui_status_paths_test.go) | TCP 和 QUIC 各发 7 B 收 5 B，授权有效时活动数为 1，撤权后为 0，双方 CLI 与 SSE 的观测一致 |
| [TestC17ProxyExitLifecycle](../../internal/app/c17_interop_test.go) | 15 次接入、5 次成功、10 次拒绝、活动数为 0，受限目标请求为 0。最终 Linux 记录收发 296,731/444,693 B，Errors=2、Reconnects=2、LastError=CHANNEL_FAILED。此用例有主动撤权、过期和停止活动流，不能把统计为零当作结论。Windows 对应复测曾记录 Errors=3、Reconnects=3，具体归因未逐次定位 |
| [TestQUICExit 系列](../../internal/nrp/quic_test.go) | 下列 10 项均通过。包含双向半关闭（262,144 和 393,216 B）、反向关闭、延迟响应、活动与空闲切换、身份与 ALPN、监听冲突、停止与端口释放 |

用上节配对程序命令构建应用测试二进制。配对结束后清除测试角色环境变量，再运行以下回环用例。实际每个程序外加 65 秒进程超时，未启动系统服务。

~~~sh
./verify -test.v -test.count=1 -test.timeout=55s -test.run='^(TestForwardQUICStreams|TestOverviewAuthorizedPaths|TestC17ProxyExitLifecycle)$'
go test -c -mod=vendor -trimpath -buildvcs=false -ldflags='-s -w' -o nrp ./internal/nrp
./nrp -test.v -test.count=1 -test.timeout=55s -test.run='^TestQUICExit(Lifecycle|ReliableHalfClose|NoFallback|IdentityAndALPN|BindConflict|DatagramNegotiation|Shutdown|OriginHalfClose|DelayedResponse|ActiveThenIdle)$'
~~~

### 前五次会话合计

第 5 个会话另有上行测试帧 317,741 B、下行测试帧 361,160 B 和下行诊断 4,499 B。五个 SSH 会话共执行两次跨机配对（首轮与冻结后复验），没有额外失败重传会话。上传二进制合计 58,422,048 B。按上文应用层口径，**累计上行约 59,057,216 B，下行约 730,472 B，合计约 59.79 MB**。按相同预留方法估计含开销的预算约 124.58 MB，低于内部 250 MB 预算与用户 10 GB 限额。没有读取系统流量、现有业务或网络账单。

## 测试适配器半关闭对照与第 6 次会话

[半关闭对照用例](../../internal/app/c17_wire_halfclose_test.go)在 Windows 同一进程中用两条管道连接两份适配器，外侧各接一个 TCP 回环端点。分别让发起端和目标端先发送 15 字节再关闭写方向。对端读到 EOF 后才反向发送 327,680 字节，最后核对完整内容和适配器登记项释放。

* 旧适配器遇到单向 EOF 即关闭两个方向。两个先后顺序均复现反向只收到 0 B 的问题。
* 修复仅涉及带 norain_crosshost 标签的[测试适配器](../../internal/app/c17_stdio_test.go)。正常 EOF 转发单方向 FIN，接收方只关闭写方向，保留另一方向直至其结束。故障发送 abort，半关闭等待限 10 秒，套接字总时限 45 秒，测试清理或标准流终止时主动释放。
* 新版两个顺序各连续通过 20 次，并各通过 4 次竞态检测。随后本机配对预演和真实跨机配对各过一次，沿用原有业务与活动期严格判等检查，没有引入容差。

~~~sh
go test -mod=vendor -tags=norain_crosshost ./internal/app -run '^TestC17WireHalfClose$' -count=20
go test -mod=vendor -tags=norain_crosshost -race ./internal/app -run '^TestC17WireHalfClose$' -count=4
~~~

### 最新跨机核验

仅重编并上传 internal/app 的 Linux 测试程序，未重新上传 internal/nrp。Windows 端 SHA-256 为 7dea3981d121d15d72471ee094699ff7b30e4169915bdc30048bb3de2a58f2c7，Linux 端为 b58342fe479bbc6d70978fc43a4a6f11b5ef1c0c7d9971801e0f686b33e240bf。两端 TestC17AndC03CrossHost 退出码均为 0，远端确认 verify: OK 和 CLEANED，本机临时构建目录也已清理。

* **代理与对话**　8 次接入，5 次成功，3 次拒绝，Linux 目标收到 5 次业务请求，最终活动数为 0。三组请求各发送 32,768 B 并核对 32,774 B 响应。双方四句对话原文为“你好，Linux 8b54361fd6d6483a”“收到，Windows 8b54361fd6d6483a”“你好，Windows e92eb3c8a93ced95”“收到，Linux e92eb3c8a93ced95”。完整对话 SHA-256 一致，为 86cbb2718def2aa59a98e25f7c111cad3372e519c83e370b1799ff2c5d3d5311。
* **组网与文件**　Linux C2 作为客户端向 Windows S1 注册，双方探测通过。C1 经 S1 与 C2 收发随机文件，先拒绝未授权读写，再授权完成，双端摘要一致。S1 中继字节增量 183,314 B，上传回执为 completed，授权已撤销，各节点 runtime 文件均已清除。
* **关流后的 24 B 差异仍在**　两条活动连接上传与下载严格匹配 69,318/71,162 B。全部关流后，Windows 上行 107,747 B，Linux 收到 107,723 B，反向一致为 112,183 B。本机双进程也观测到相同结果。不能把此差异归因于已经修复的测试适配器半关闭问题。未授权和撤权后拒绝的连接没有到达受控目标，HTTP 与 SOCKS5 入口握手不计入隧道载荷。已建立连接被主动撤权或一端关流时，各端在不同套接字的写入成功时记账，已交给本地套接字的数据未必已由对端转发至目标。缺少逐连接最终计数和报文记录，尚不能定位这 24 B 具体属于哪一条连接或哪类 TLS 记录。

| 第 6 次会话核验内容 | 双端 SHA-256 |
| --- | --- |
| HTTP 上传 | 4daf75e58899ad1d3ed0240489cb8f8ad659a4ea2c6aef31d2823c1649aafd53 |
| SOCKS5 上传 | 5087166a69038b94696900eb50278c1d33fc08a2d6dd8d4970d48ded7c809904 |
| 恢复后 SOCKS5 上传 | d3854d21018880c7a6326f3c80c512c43bf5f8b2e0d3a9517f91545a8fc3d9da |
| 65,537 B 文件，Windows → Linux | 826bb5ea5b586f2231da55b008b3c86dbb7515c1337b14e17c40fba7f5ef8784 |
| 98,317 B 文件，Linux → Windows | 1b3857f57d9d7b4a185014a4d7633fcd70c74bc50fc4eaf242200dafd538ad2b |

### 六次会话合计

第 6 次上传程序 13,623,456 B，上行测试帧 318,484 B，下行测试帧 361,485 B 和诊断 1,033 B。三次实际跨机配对共用六次 SSH 会话中的三次。全部测试程序累计上传 72,045,504 B。按前文相同应用层口径，**累计上行约 72,999,156 B，下行约 1,092,990 B，合计约 74.09 MB**。按两倍应用字节加每会话 1 MB 预留，含开销预算约 154.18 MB。未捕获实际网络链路账单。

## 关于 24 B 关流差异的 Windows 本机对照

**本机复现中，差额全部来自主动撤权的第 4 条成功连接上，内层 HTTPS 客户端发出的一次 TLS close_notify。** 这次对照没有连接服务器，也没有额外 SSH 流量。前文第 5、6 次跨机记录保留原值。它们的总量与本机复现一致，但当时没有逐连接观测，不能将本机的定位当作对历史跨机报文的直接取证。

在 Windows amd64、Go 1.27.5 下用两个独立测试进程对接相同的半关闭适配器。设置 NORAIN_C17_SAME_HOST=1，另一端仅在 Windows 上模拟 S1 与目标。使用 go test -c -tags=norain_crosshost -mod=vendor -overlay 配置临时观测副本，并运行 TestC17CrossHost。原有产品代码和验收条件未改动。副本仅额外记录方向、连接顺序、时间、长度、错误标志和是否经过 TLS 关闭函数，没有保存载荷、密钥或完整调用栈。临时副本与测试程序已删除。

先逐连接对照 12 轮，各轮两个进程均返回 0，最终相等标志均为 false。下表是各轮一致的成功连接计数，单位为 B，按建立顺序排列。C1 发送统计到向 NRP 流写入成功为止，S1 接收统计到向受控目标套接字写入成功为止。三个未授权或已撤权的拒绝响应不建立业务流。

| 顺序与业务 | C1 发送 | S1 接收 | S1 发送 | C1 接收 |
| --- | ---: | ---: | ---: | ---: |
| 1 HTTP CONNECT | 34,682 | 34,682 | 35,605 | 35,605 |
| 2 SOCKS5 | 34,684 | 34,684 | 35,605 | 35,605 |
| 3 双向对话 | 1,899 | 1,899 | 2,701 | 2,701 |
| 4 持续响应中撤权 | 1,777 | 1,753 | 2,648 | 2,648 |
| 5 重新授权后恢复 | 34,705 | 34,705 | 35,624 | 35,624 |
| 合计 | 107,747 | 107,723 | 112,183 | 112,183 |

另做 5 轮核验，从 httptrace.TLSHandshakeStart 开始计数，排除代理握手。第 4 条连接每轮均先写入 1,526、64、163 B，合计 1,753 B。S1 收到撤权命令，向目标转发的累计量停在 1,753 B。内层 HTTPS 客户端随后一次写入 24 B，计数达到 1,777 B。五轮均从这次写入的运行时调用帧确认经过 crypto/tls.(*Conn).closeNotify，写入无错误，C1 代理也成功将这 24 B 计入上行。S1 没有将它们写入目标套接字。部分事件的时间戳精度不足以分辨亚毫秒级的先后，结论依靠逐连接累计值与运行时调用位置共同确认。

本机证据可区分关闭通知与业务内容。已核对的请求、响应、对话内容均一致，主动撤权时本地写入成功仍不保证目标端收到最后的关闭通知。活动期严格判等和关流后原始统计保持不变，没有针对 24 B 设置豁免或从累计值扣减。
