# Norain 3.0 组网 Demo 验收记录

2026-12-28，Go 1.27.5，Windows amd64 与 Linux amd64。此次验证覆盖第一阶段的系统 TUN 和后续组网原型。公网测试只用 SSH 上传程序、交换公开申请与签名成员表、管理测试进程和取回结果。没有通过 SSH 转发 Norain 流量。

## 验收结果

| 场景 | 实际观察 | 结论边界 |
| --- | --- | --- |
| Windows 独立进程 | 三个独立程序目录。B 初始只有 v2，A 与 C 已有 v3。B 同步新版后与 C 通信。停止 A 后，B、C 各新增至少两次 ICMP 回包 | 本机回环，三个进程，用户态 IP 栈 |
| Linux 系统 TUN | 网络命名空间隔离三个节点，veth 与独立网桥构成局域网。A、B、C 的 `norain3` 分别为 `10.66.0.1/2/3` 对应地址。六个方向各发 3 个 1252 字节 ICMP 载荷，设置禁止分片，均收到 3 个回复 | 三个内核网络命名空间，共用一台物理机。包长含 ICMP 和 IPv4 头共 1280 字节 |
| 建网者离线 | 关闭 A 后 B、C 系统 ping 双向仍通。重启 B、C 并指定 IPv6 数据路径，状态为 `direct/udp6/host-host`，虚拟 IPv4 双向仍通 | B、C 有彼此可达的已登记控制地址。控制连接走 IPv4 |
| 网络地址变化 | B 的底层 IPv6 从 `fd66:1::2` 换为 `fd66:1::22`，进程保持运行，B 虚拟地址仍是 `10.66.0.2`，恢复后双向各 3/3 | 检查脚本先等待恢复，再取样，未统计恢复过程中丢包。未更换真实 Wi-Fi |
| Windows ↔ Linux 公网 IPv4 | 首次仅控制连接成功。配置云主机静态一对一地址映射与共享 UDP 端口后，看到 host、srflx 和 prflx 路径。Windows 用户态收到 11 次 ICMP 回复。Linux 从系统 TUN 反向发出 5 个 1200 字节载荷，收到 5 个，平均 247.483 ms | 一条实际公网路径，云端有固定入站映射。未证明任意两台 NAT 后设备都能打洞 |
| 公网业务回包 | Windows 用户态向 Linux 系统 TUN 地址发送随机内容，TCP 65,536 字节、UDP 1,200 字节回显逐字节相同 | 一次有效载荷验证，未作吞吐或长稳测量 |
| 公网成员中继与回切 | 两个独立 Windows 用户态节点在同一台机器，共用远端 Linux TURN。禁止两端直连 socket 发包后，双向状态切至 `TURN@10.66.0.1/udp4/relay-relay`，验证 ICMP、65,536 字节 TCP 回显、1,200 字节 UDP 到达。解除故障后恢复直连 | 同一条 TCP 连接在切换前、经过中继、恢复直连后各成功收发一次。切换过程中未持续灌流，无法据此保证零丢包或任意业务无感切换 |
| 成员与故障 | 拒绝错误指纹、被改写的申请、伪造或过时成员表。A 离线时 B 将已有的、由 A 签名的撤销版本传给 C。被移除者无法用新表启动。关闭一个 STUN 监听后，探测列表剔除它并保留另一个可达地址 | 撤销到达前，分区内仍持有旧表的节点可能继续互通。默认回归中 STUN 故障使用同一成员的两个独立监听地址 |

常规回归执行 `go vet ./...`、`go mod verify` 和 `go test -count=2 -timeout 180s -v ./...`。两轮各 10 项测试通过。3 个显式公网测试按环境变量启用，已在独立实验中运行。当前 Windows 环境未启用 cgo，未运行 Go 竞态检测。临时 Linux 进程、目录、测试密钥、端口、虚拟路由和接口已清理，未修改原有服务或防火墙。

## 代码与依赖

- [设备身份和成员表](../internal/identity/identity.go)使用 Ed25519 自签名设备证书、独立的 X25519 WireGuard 密钥和建网者签名的单调版本快照。每张证书有效期 180 天。设备申请绑定公钥，初始信任由核对指纹建立。
- [控制通道](../internal/network/control.go)使用 TLS 1.3 双向证书认证和 WebSocket。节点直接交换成员表和能力，也可以经一个已认证的共同成员转交签名 ICE 消息。共同成员可见信令和地址，业务数据由 WireGuard 端到端保护。节点时钟需要基本同步，ICE 消息接受窗口为 30 秒。
- [ICE](../internal/network/ice.go)按候选出现顺序发送。Pion ICE v4.4.11 负责检查、持续收集和重新提名。[连接管理](../internal/network/node.go)为直连和可用中继分别维护会话。直连优先，有可用中继就先用，切回时观察 1 秒。多个可用中继按地址稳定排序，目前没有基于延迟和丢包的排名。
- [STUN 探测](../internal/network/stun.go)检查返回类型、事务 ID 和映射地址。Pion STUN v4.0.1 用于 Binding，实际 ICE 映射由 ICE 自己的 socket 获取。探测失败的地址从后续协商中剔除。[TURN](../internal/network/services.go)使用 Pion TURN v5.1.2。双方分别向同一成员分配中继地址，限制转发目标为本机有效分配，凭据按成员生成并在服务重启时更换。
- [WireGuard 适配器](../internal/network/tunnel/bind.go)把每个成员的虚拟地址用作稳定端点，WireGuard 每端只允许其对应的 /32。路径切换只更换承载加密数据报的连接。未引入 NRP、自制加密算法或旧版代理栈。
- [网卡](../internal/network/tunnel/tunnel.go)支持 Linux TUN、Windows Wintun 和 wireguard-go 自带的用户态 netstack。Go 依赖精确版本见 [go.mod](../go.mod)。Pion 组件和 wireguard-go 的对应模块包含 MIT 许可，gVisor 采用 Apache-2.0，Go 相关组件包含 BSD 等许可。Windows 预编译 DLL 使用[官方二进制许可](https://www.wintun.net/)。本包的传递依赖并非全部 MIT。分发包附带依赖许可文本。
- 架构参考了 [Tailscale 多路径端点](https://github.com/tailscale/tailscale/blob/main/wgengine/magicsock/endpoint.go)和 [NetBird 的 ICE 与中继协作](https://github.com/netbirdio/netbird/blob/main/client/internal/peer/conn.go)。

## 复现入口

1. [命令行操作](../README.md)和 [独立进程测试](../tests/cli_test.go)可复核建网、邀请、同步和断开建网者。运行 `go test -count=1 -v ./tests`。
2. [Linux 局域网脚本](../tests/lan.sh)在临时命名空间创建独立网桥与三个端，运行 `sudo bash tests/lan.sh ./norain`。脚本不在主机默认网络空间创建 veth 或改路由。
3. [公网测试](../internal/network/wan_test.go)只用于单独授权的实验组。建网者在 Linux 开启 TUN、STUN 和 TURN，两套 Windows 出站身份分别导入同一版成员表。Linux 在工程目录运行 `NORAIN_TEST_ECHO=1 go test -count=1 -v -run '^TestWANResponder$' ./internal/network`，只监听虚拟地址 10.66.0.1 的 TCP 和 UDP 23000。没有 Go 时可用 `go test -c` 预编译测试程序。Windows 将 `NORAIN_TEST_DIRECT` 设为第一个配置目录的绝对路径，运行 `go test -count=1 -v -run '^TestWANDirect$' ./internal/network`。
4. 测试中继时，将第一套配置目录的绝对路径赋给 `NORAIN_TEST_RELAY`，第二套配置在其 `peer` 子目录。设置 `NORAIN_TEST_LAN` 为本机物理 IPv4，再运行 `go test -count=1 -v -run '^TestWANRelay$' ./internal/network`。故障由测试 socket 丢弃直接数据报实现，不修改宿主机防火墙。实验结束后停止临时节点、移除实验密钥、核对原有网卡和路由。

## 正式版之前

1. 继续验证 Windows 管理员态 Wintun、不同物理网络的双 NAT、纯 IPv6 控制入口、IPv4/IPv6 同时可用时的择路、真实 Wi-Fi 与热点切换和长连接压力。
2. 目前只有一个固定 IPv4 网段，按完整签名快照更新，更新时重建节点会打断原连接。尚需完善增量同步、动态控制地址更新、证书续签、分区撤销策略和私钥保护。所有已知入口均不可达时，无法承诺重建路径。
3. 当前 TURN 仅支持 UDP，未覆盖完全封锁 UDP 的网络。STUN 服务限速但并未对每条标准 Binding 查询做成员认证。公网常驻前还需负载、授权细分和资源配额测试。
4. 本文记录第一阶段实验。统一端已补充退网、TUN 分流、单节点订阅、文件互传和 Linux 竞态检测，详见[使用与验收](使用与验收.md)。
