# C06 与 C17 协议互通记录

本页按[双向验收总表](../未完成.md#all-roles)区分 C（Norain 客户端接独立服务端）与 S（独立客户端接 Norain 服务端）。[协议清单](../../internal/app/protocols.json)中的 roles、platforms、version 是目标范围。native-lab 表示有本地实验，pending 和 research 不构成可用声明。下列 C06 和 C17 记录保留首轮范围。第二轮新增[标准 HY2 独立双向互通](hy2.md)及[验收记录](rc2-evidence.md)。受控目标均为回环服务，系统路由未改动。另见[Windows 与 Linux 跨机实测](remote.md)和[独立 curl 进程测试](proxy.md)。

## 首轮独立客户端用例

Windows amd64，Go 1.27.5，在仓库根目录运行以下离线命令。2026-12-25 UTC 首轮修正测试对 HTTP 和 SOCKS5 错误文本的区分后，连续 20 次通过。Linux amd64 服务器临时回环也已通过一次，见[协议回环用例清单和二进制摘要](remote.md#单机回环与版本边界)。

~~~powershell
$env:GOPROXY='off'
$env:GOTOOLCHAIN='local'
go test -mod=vendor ./internal/proto -run '^TestStandardProxyClients$' -count=20
~~~

[标准库客户端测试](../../internal/proto/standard_clients_test.go)只用 Go net/http 的代理实现发起请求。目标和代理均为 127.0.0.1 临时端口。客户端对受控 TLS 目标上传 80,000 字节，校验 90,000 字节不同内容的响应，检查证书链、代理认证头隔离、拒绝时目标请求计数不变、最终活动连接为零及收发字节非零。代理与目标的信任根仅存于测试进程。

| 方向 | 可核对结果 | 尚缺 |
| --- | --- | --- |
| P01-S | HTTP/1.1 CONNECT，Basic 认证，成功 200，缺认证 407，越出目标清单 403 | 普通 HTTP 正向转发、独立外部进程连接带认证的标准监听器、该监听器的撤权及重启 |
| P02-S | TLS 1.3 代理再经 CONNECT 建立目标 TLS，响应与拒绝同上 | 普通转发、独立外部进程、该监听器的撤权及重启 |
| P03-S | SOCKS5 CONNECT，用户名口令认证，缺认证与未获准目标均返回对应 SOCKS5 错误 | UDP ASSOCIATE 目前只有项目内客户端用例，独立外部进程连接带认证的标准监听器、该监听器的撤权及重启待验 |
| P01-C、P02-C、P03-C | [现有实验](../../internal/proto/interop_test.go)包括项目两端通信与配置往返 | 独立服务端、版本、实际出口与断开恢复。导出后退出 Norain 的模式 D 仍缺独立运行证据 |

## C17 与标准监听器的区别

[生命周期用例](../../internal/app/c17_interop_test.go)覆盖 HTTP CONNECT 和 SOCKS5 CONNECT 共用的本地应用入口，远端为获授权的 NRP TCP 出口。撤权与到期在出口生效。Windows 上的独立 curl 进程也通过这两个入口访问受控 HTTP 目标。跨机运行另用 net/http 访问 Linux HTTPS 目标并核对撤权、恢复及两端计数。这些实验不能替代普通 HTTP 代理、SOCKS5 UDP 或独立标准代理服务端测试。

## 兼容对象与实现边界

| 编号 | 源码或清单现状 | 缺口 |
| --- | --- | --- |
| P04 | [内置实现](../../internal/proto/shadowsocks.go)仅接受 aes-256-gcm | 不覆盖目标 AEAD 2022。C/S 各自的 TCP 和 UDP 待验 |
| P05 | [Trojan](../../internal/proto/trojan.go)有 TLS 1.3 TCP 实验 | 独立对端版本、证书与身份拒绝、UDP、恢复 |
| P06 | [VLESS](../../internal/proto/vless.go)有 v0 TLS 1.3 TCP 实验 | 独立对端版本、传输与保护组合、flow、UDP 封装 |
| P07 | 首轮私有 TCP/TLS 消息头已移除。第二轮 [H01 与 H02](hy2.md) 在 Windows 回环与 SagerNet 独立进程验证了标准 HY2 双向 TCP 流和 UDP 数据报 | Linux 独立对端和跨机路径待验 |
| P08、P09、P11、P12、P15 | 清单有 VMess、TUIC、SSH-forward、SOCKS4 的 research 项 | TUIC v4 与 v5 需拆分。SSH 配置导出不能证明三种转发方向。其余均缺独立版本与实测 |
| P10、P13、P14、P16–P20 | 清单缺 AnyTLS、SOCKS4a、Hysteria v1、NaiveProxy、Snell、SSR、Mieru、MASQUE CONNECT-UDP 的独立项 | C/S 均待验，不能复用 SOCKS4、HY2 或 HTTP CONNECT 结果 |
| V01 | NRP 目录、控制与应用代理用例 | 独立 IP 隧道和 VPN01–VPN40 需另验 |
| V02–V04 | [引擎与导出](../../internal/proto/engines.go)、[自定义 UDP 实验](../../internal/proto/wireguard.go)、[ESP 风格封装](../../internal/proto/ipsec_ovpn_ssh.go) | WireGuard v1、OpenVPN 2.6、IKEv2/IPsec 均缺标准对端双向实测，含地址、路由、恢复及各自专项 |
| V05、V06、V12 | SSTP、L2TP/IPsec、PPTP 在清单标为 research | 独立对端、历史版本边界、恢复和迁移提示待验 |
| V07–V11 | 缺 SoftEther、OpenConnect/AnyConnect、CONNECT-IP、IKEv1/IPsec、独立 L2TP 的独立项 | 均需分别登记客户端与服务端，独立 L2TP 不沿用 IPsec 结果 |

以上核对覆盖 P01–P20、V01–V12 的 64 个方向。普通转发、代理 CONNECT、UDP 关联、原生 VPN 和 NRP 通用出口分别验收。仅配置语法、可执行文件发现或单机相同项目的两端实验均不足以关闭对应方向。
