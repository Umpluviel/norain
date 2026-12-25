# 双传输、UDP 消息边界与虚拟网络

> 本文保留首轮 Q01 的历史测试范围。第二轮进度见[验收记录](rc2-evidence.md)。H01、H02 的标准 HY2 实现和独立 Windows 回环结果见[双向互通说明](hy2.md)。

2026-12-25 · [开发节点](../总目标.md#sprint) · [双传输约束](../未完成.md#nrp-migration) · [VPN 验收](../未完成.md#vpn-checklist)

**Q01 已验证 Windows 和 Linux 各自回环 QUIC 可靠流。** [NRP 实现](../../internal/nrp/quic.go)采用 quic-go v0.67.0（[MIT](../../vendor/github.com/quic-go/quic-go/LICENSE)）。当前 CLI 默认 TCP，可显式选择 `--transport quic`，控制面仍走 TCP。另一个 [internal/transport](../../internal/transport) 包仅验证独立协商决策与普通 UDP 消息边界，尚未被 NRP、CLI 或 GUI 调用。首轮 Q01 未覆盖 NRP 不可靠数据报、标准 HY2、完整 VPN 和系统 TUN 接管。

## Q01 实际路径

客户端和服务端按[启动与授权示例](proxy.md)显式选择 QUIC。修复反向半关闭后，两端协商 ALPN `norain-tcp-connect/2`，每条连接使用一个双向可靠业务流，另用单向流返回出口写入确认，未启用 0-RTT。应用仍通过 HTTP CONNECT 或 SOCKS5 CONNECT 发送 TCP 业务。QUIC 不可用时不改走 TCP。QUIC 的底层 UDP 包与应用 UDP 数据报是不同的验证对象。

[两个代理入口](../../internal/app/proxy_forward_quic_test.go)各发送 63,000 字节、接收 99,000 字节，双端 QUIC 业务计数合计为 126,000 字节上行和 198,000 字节下行。TCP 业务计数为 0，撤权后拒绝新请求。另见[状态与 SSE 复验](status.md)。[Linux 主机回环](remote.md)另验证了 [DATAGRAM 未协商](nrp.md)的行为。客户端提供支持，服务端未启用，发送数据报按预期失败。未验证成功收发 DATAGRAM、业务自动选路或跨机 QUIC。

## 首轮 Q01 结束时的差距

|范围|当前源码与已有验证|还需要的证据|
|---|---|---|
|NRP 可靠流|[控制面](../../internal/nrp/service.go)使用 TCP，[身份配置](../../internal/nrp/nrp.go)限定 TLS 1.3 并要求客户端证书。已核对 [C04–C05 握手与拒绝路径](../../internal/nrp/identity_sprint_test.go)|Windows 跨机 TCP 试验使用 SSH 标准输入输出通道，未验证公网直接连接|
|UDP 与 QUIC|[模块声明](../../go.mod)和[本地依赖](../../vendor/modules.txt)已包含 quic-go v0.67.0。Q01 的 `--transport quic` 使用单独的可靠双向流，控制面仍用 TCP。首轮同名私有 TCP/TLS 隧道已在第二轮替换为[标准 HY2](hy2.md)|可靠流与 DATAGRAM 分开验收，HY2 独立双向结果限 Windows 回环。普通 UDP 回环只能验证消息边界|
|Linux TUN|[OpenTUN](../../internal/netplane/netplane_linux.go)包含设备打开和 TUNSETIFF 调用。检查设备路径存在不等于具备操作权限|尚未找到生产代码接入该函数的读写循环。需验证打开、双向收发、关闭、重连、权限失败和清理|
|Windows TUN|[Windows 适配](../../internal/netplane/netplane_windows.go)检查 DLL 加载，生成防火墙和 DNS 命令预览|仍需适配器与会话生命周期、包收发、权限与驱动缺失反馈、异常退出恢复|
|三层网络|[VirtualNIC](../../internal/netplane/vnic.go)按 IPv4 目的地址投递到进程内通道。[已有测试](../../internal/netplane/netplane_test.go)覆盖并发关闭和快照，[网络计划](../../internal/netplane/netplane.go)标记为干跑|缺完整 IP 包校验、IPv6、MTU、两端封装、真实路由和 DNS 回滚证据。VPN01–VPN40、六种模式及二层帧仍单独验收|

## 独立协商接口（尚未接入 CLI）

[Select](../../internal/transport/select.go) 接收上下文、配置模式、业务类别和本地适配器提供的 `Probe`。一次探测只评估一条连接上的一项业务。适配器负责建立和释放连接、校验证书与设备身份、验证当前业务授权，并上报本地能力、对端能力和底层已确认能力。不能将对端数据直接反序列化为可信的 `Session`。

|返回状态|条件|调用方处理|
|---|---|---|
|`unavailable`|指定传输明确不可用，或要求 TCP 承载不可靠数据报|仅 `auto` 的可靠流在 UDP 明确不可用时可尝试 TCP。强制模式和数据报均停止|
|`not_negotiated`|底层、任一端或业务未确认所需能力|停止当前业务。其他已获准业务独立判断|
|`rejected`|身份或授权失败、未知或复合错误、取消或参数错误|保留原错误用于本地分类，禁止换协议重试|
|`active`|该会话身份和业务授权通过，本地、对端和底层同时确认所需能力|此时才填充 `actual`。记录实际模式及可用上限，失效后重新评估|

默认 `auto` 先试 UDP，只有探测直接返回 `ErrUnavailable` 才允许上述回退，回退原因是 `udp_unavailable`。TCP 再次失败时实际模式留空。调用方需将证书、身份、授权和不明错误原样上报，不能统一归为传输不可用。测试中 `active` 来自模拟探测，不能作为真实链路已启用的证据。

[CheckDatagram 和 UDPReader](../../internal/transport/datagram.go) 将消息长度限制为本地、对端、底层已确认净载荷和包内保守上限 65507 字节四者中的最小值。这里的上限不能直接用作路径 MTU。每条读取循环独占一个接收缓冲，调用方设置截止时间、检查来源并维护授权。一次读取返回一个独立副本。空消息有效，超限整包丢弃并返回 `ErrTooLarge`。QUIC 接入后应通过其数据报接口取完整载荷并调用长度检查，禁止把 QUIC 底层 UDP 包当成明文业务消息。

## 本轮复验

Go 1.27.5，Windows amd64，使用仓库 vendor 和现有 LLVM-MinGW。未下载依赖。下表范围仅为本包。

|命令|结果与范围|
|---|---|
|`go test -mod=vendor -count=3 -cover ./internal/transport`|通过，语句覆盖率 100%。[协商测试](../../internal/transport/select_test.go)覆盖强制模式、回退、认证或授权拒绝、取消与未协商。[边界测试](../../internal/transport/datagram_test.go)使用两个临时 IPv4 回环端口，双向核对来源、空包、1200 字节上限、1201 和 8192 字节超限、下一条消息、缓冲独立性和关闭错误|
|`go vet -mod=vendor ./internal/transport`|通过|
|`go test -mod=vendor -race -count=1 ./internal/transport`|初次因 CGO 未开启未运行。在测试进程中按[已有工具链说明](../已完成.md#windows-竞态检测)开启 CGO 并指定 clang 后通过|
|`go test -mod=vendor -c -o NUL ./internal/transport`|在 Windows 中设置 GOOS=linux、GOARCH=amd64、CGO_ENABLED=0 后交叉编译通过。未在 Linux 运行|

## 后续接入顺序

1. 先用已有获准的 TCP 会话实现本地适配器，传入已核实的业务能力。缺少 UDP 实现时明确报告不可用。旧版仅为已知的可靠流业务声明能力。认证失败后不再尝试其他路径。
2. 以 Q01 可靠流实现为基础核对许可和离线依赖，复用 NRP 设备身份。将控制与文件流同不可靠数据报分开。加入双端协商、并发流、撤权关闭、空闲回收和链路切换测试。先验证新连接再切换新业务，切换失败保留原会话。
3. 为虚拟网络定义按包读取、按包写入、查询 MTU 和关闭的设备接口。先用内存设备验证 IPv4、IPv6 长度与边界，再接入平台设备。真实路由、DNS、断开保护和驱动生命周期另在获授权的隔离环境验证。
4. 分开记录回环、Linux 实机、双系统互通及独立第三方兼容结果。对照 NRP 第 13、14、16 项和 VPN 专项逐项核对，不以单包语句覆盖率折算项目完成度。
