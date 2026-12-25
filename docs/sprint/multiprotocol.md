# 多协议回环验证

2026-12-25。以下数字按顶层 Go 用例统计，每个用例可能覆盖多个协议或场景，不按协议数量折算完成度。Windows amd64 本机使用 Go 1.27.5 与仓库 vendor，测试只操作回环监听、内存连接和临时目录。未连接真实 SSH 端点，未启用 SSH 命令执行，未安装驱动或改变系统网络配置。

## 现有用例复核

Windows 复核时 internal/proto 的 11 个顶层用例、internal/nlan 的 1 个、internal/sshx 的 2 个全部通过。复现时从源码根目录运行以下命令。使用精确列表，以免未来新用例改变运行范围。

~~~powershell
go test -mod=vendor -count=1 -timeout=120s -v ./internal/proto ./internal/nlan ./internal/sshx -run '^Test(TrojanTLS13AndDNSSplitDoTDoH|ForwardRecoveryAndPayloadCounts|ForwardRefusesInvalidConfiguration|ServeForwardStopsPromptlyWithIdleConn|ModeABCDPureGo|HTTPConnectAndAuth|HTTPSProxyTLS13|SOCKS5TCPAndUDP|TCPForward|ImportExportAndStandalone|StandardProxyClients|NLANMultiplexedStreamsAndSingleStreamClose|SFTPRealpathSubdirectoriesAndTraversal|SFTPOpenAppendAndExcl)$'
~~~

|范围|Windows 实际检查|Linux 独立临时环境复测|
|---|---|---|
|[HTTP CONNECT、HTTPS、SOCKS5、TCP](../../internal/proto/proto_test.go)|HTTP 授权与目标拒绝、TLS 1.3 与错误信任根及 TLS 1.2 拒绝、SOCKS5 TCP CONNECT 和 UDP ASSOCIATE、TCP 定向转发、配置导入导出，共 5 项|5 项通过|
|[Trojan 与 DNS](../../internal/proto/extra_test.go)|同项目 Trojan TLS 1.3 回显，DoT 和 DoH 分别查询内网及默认静态表，核对两类命中次数。使用内存记录，未查询公共 DNS|1 项通过|
|[模式与配置往返](../../internal/proto/interop_test.go)|自有 HTTPS 代理、标准库 CONNECT、超出允许范围的拒绝、配置导出和回读|1 项通过|
|[Go 标准库代理客户端](../../internal/proto/standard_clients_test.go)|HTTP、HTTPS 和 SOCKS5 的授权、缺少认证、拒绝目标，含受控 TLS 请求和响应|1 项通过|
|[入口空闲退出](../../internal/proto/forward_test.go)|建立 CONNECT 并交换载荷，在连接仍打开时取消并检查退出时限|1 项通过|
|[入口恢复与参数](../../internal/proto/forward_recovery_test.go)|模拟未授权、拨号失败、恢复，核对初包、目标调用次数、脱敏错误与收发计数。另测空名单和非法目标|本轮 Linux 清单未包含|
|[NLAN 复用](../../internal/nlan/nlan_test.go)|内存连接上双流交错传送、单流关闭及另一流可用性|本轮 Linux 清单未包含|
|[SFTP 文件语义](../../internal/sshx/sftp_test.go)|内存 SFTP v3 会话，临时目录内路径规范化、越界拒绝、排他创建和追加|本轮 Linux 清单未包含|

Linux 列由负责 Linux 临时环境的同事报告，共 9 项通过。该列只表示同一系统内的回环测试。两个操作系统之间的端到端互通须单独记录。

## SSH 与 SFTP 文件协议握手

[新增应用层测试](../../internal/app/proxy_forward_sftp_test.go)在 Windows 分别使用原生 TCP、TLS 1.3、NLAN、HTTP CONNECT、HTTPS CONNECT、SOCKS5 CONNECT。六种承载均完成 SSH 主机指纹核对、临时身份认证、SFTP 子系统启动以及 INIT 3 / VERSION 3 交换。三个代理承载同时核对代理仅接受一次连接、实际双向流量非零和退出后活动连接为零。测试会关闭客户端并等待监听退出。

~~~powershell
go test -mod=vendor -count=1 -timeout=75s -v ./internal/app -run '^TestForwardSFTPHandshake$'
~~~

SSH 两端均使用项目内实现和 Go 的 SSH 库，未使用独立 OpenSSH 客户端。六种承载只证明文件协议握手，文件创建与追加由另两个内存用例验证。NLAN 是项目自有承载。不要据此宣称 OpenSSH 互操作、标准 VPN、远程命令或第三方隧道兼容性。

## 统计与边界

- [代理上手记录](proxy.md)包含 Windows 实际构建的两个进程角色、独立 curl 和受控 HTTP 目标。[Q01](proxy.md#q01) 另核对了 QUIC 可靠流、TCP 业务载荷为零与强制模式无回退。CLI 应用入口只接受 CONNECT，SOCKS5 UDP ASSOCIATE 是上表独立代理服务的用例。
- 统计只记录各段成功写入的隧道字节。客户端发送指写入 NRP，服务端接收计数指写入目标。对齐时刻后进行核对，同时校验业务请求和响应内容。目标主动关闭后，客户端仍可能写出尚未转交的尾部数据。
- Windows 在临时 CGO 与 LLVM-MinGW 环境中使用 -race 复测应用入口、跨模块 C17、Q01 QUIC 可靠流及强制模式无回退、NLAN 和两个 SFTP 文件用例，四包均通过。范围限下列测试路径。

~~~powershell
go test -mod=vendor -race -count=1 -timeout=160s ./internal/app ./internal/proto ./internal/nlan ./internal/sshx -run '^(TestForward.*|TestServeForwardStopsPromptlyWithIdleConn|TestC17ProxyExitLifecycle|TestNLANMultiplexedStreamsAndSingleStreamClose|TestSFTPRealpathSubdirectoriesAndTraversal|TestSFTPOpenAppendAndExcl)$'
~~~

Trojan 仅同项目实现对测，配置往返仅能证明读写。上述用例没有覆盖 Shadowsocks、VLESS、标准 Hysteria2、WireGuard、OpenVPN 或 IPsec 的独立第三方协议兼容性。其他方向见[互通记录](interop.md)。
