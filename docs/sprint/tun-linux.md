# Linux TUN 与原生三层传输

本轮在一台无网卡 QEMU 来宾中验证了真实 Linux TUN、NRP QUIC 的 `ip_tunnel` 授权、双栈三层报文、路由选择以及静态 DNS 的接管和恢复。两端的 NRP 会话通过来宾回环连接。没有验证跨机公网 VPN、NAT、物理网卡故障切换或 Windows 驱动。Windows 结果见[虚拟接口与双栈地址池](windows-tun.md)。

## 复验入口

Windows 上在源码根目录运行以下命令。第一条只验证分片和地址策略。第二条通过仓库内的 Go 驱动在一次性来宾中运行全部验证，输出目录须未包含已有的 `tun.json`。

```powershell
go test -mod=vendor -count=1 ./internal/netplane -run 'TestIPFragmentWindow|TestTunnelAddressPolicy'
go run -mod=vendor -trimpath ./scripts/tunvm -tools .norain/linux-test -output .norain/tun-check-01
```

工具目录需提前备好 `boot/vmlinuz-virt`、`qemu/qemu-system-x86_64.exe` 及其资源、`7zip/7z.exe` 和 `7zip/7z.dll`、`alpine-netboot-3.25.1-x86_64.tar.gz`。驱动从已核对摘要的 `boot/modloop-virt` 提取与 7.3.9-0-virt 内核匹配的模块，并校验模块摘要。工具和模块不随产品分发。运行期间使用 `-nic none`，512 MiB 内存，临时 initramfs，无宿主目录挂载。仅在来宾加载 `tun`、`inet_diag` 和 `tcp_diag`。宿主不需要创建任何网络接口。

输出的 `tun.log` 保存来宾控制台记录，`tun.json` 包含内核、模块、来宾 init、测试程序和本轮独立编译的 Linux 双角色 CLI 摘要，以及逐项检查结果。完整交付中的对应文件位于 `evidence/phase2/tun/`。独立编译的 CLI 用于验证产品入口，发行包逐文件校验另看交付报告。

## 实测路径

1. 一次性身份 C1 和 S1 从无授权开始。NRP 在来宾回环协商 QUIC。授权前 `DialIP` 返回 `GRANT_REQUIRED`，只在批准 `ip_tunnel` 后传输。各模式结束后撤权、核对两端业务通道关闭，重拨拒绝。`udp_connect` 不授予三层权限。
2. 两个独立网络命名空间各自拥有一块非持久 TUN。它们通过不同的 Unix 数据报套接字接入各自的 NRP 端点。两个命名空间之间没有绕开 NRP 的直连链路。两端分别主动发起 TCP、UDP 和 ICMP 回显，IPv4 与 IPv6 三种模式共 36 组。TCP 每组逐字节核对 8192 字节，UDP 载荷含 IP 头与 UDP 头后达到接口 MTU，额外验证向设备写入 MTU 加 1 字节会被拒绝。
3. C1 与 S1 地址由双栈池核对，重复分配幂等，释放后可复用。每个 IP 报文使用最多 1100 字节的传输帧，7 字节头保存序列号、原始长度与片序号。每个方向单独维护 64 个重组槽位，过期时间 3 秒，支持乱序，拒绝冲突重复片。按方向校验源和目标地址范围。传输层未承诺无损或自动重传。

|模式|MTU|IPv4 / IPv6 UDP 载荷|选路证据|
|---|---:|---:|---|
|虚拟局域网 `lan`|1400|1372 / 1352 B|预先创建独立默认路由，建链前、建链中和拆链后均保留其原有源地址。对端经虚拟子网到达|
|分流 `split`|1280|1252 / 1232 B|到对端的主机路由走授权隧道，独立目标通过另一块来宾内 TUN 收到来自 `192.0.2.5` 与 `2001:db8:88::5` 的报文，分别回显 11 B|
|全局 `global`|1500|1472 / 1452 B|双栈默认路由指向虚拟网关。第三命名空间目标经过 S1 的内核转发收到来自 `10.77.42.1` 与 `fd42:77::1` 的报文，分别回显 12 B|

两种模式的独立目标均为 `198.51.100.7` 和 `2001:db8:42::7`。内核转发开关仅由测试夹具在隔离的网关命名空间启用。产品 CLI 默认不启用内核转发，不管理 NAT，遇到冲突路由会失败并关闭新建接口。全局路由本身不授予访问任意地址的权限。

## Linux 产品命令

以下步骤供已有一套临时身份的**专用隔离 Linux 环境**使用。缺少 `--apply` 时只预览，不修改网络。实际创建 TUN 需要来宾内的 `/dev/net/tun` 和网络管理权限。示例使用回环控制面，在同一来宾测试命令启动和恢复。双向数据路径的独立命名空间验证由上面的自动脚本完成。

```sh
./norains server tun serve --home lab/S1 --name srv0 --mode lan --addresses 10.84.0.2/32 --endpoint C1 --allowed-ips 10.84.0.1/32 --port 24081 --apply
```

在其他终端启动 C1、登记出口、申请独立权限。审批前核对目标设备、动作和有效期。把 `GRANT_ID` 替换成实际授权编号。

```sh
./norains client start --home lab/C1
./norains client connect S1@24081 --home lab/C1
./norains client client S1 request ip_tunnel --ttl 120 --home lab/C1 --json
./norains server client requests --home lab/S1 --json
./norains server client approve GRANT_ID --home lab/S1
./norains client tun run --home lab/C1 --name cli0 --mode lan --addresses 10.84.0.1/24 --endpoint S1 --allowed-ips 10.84.0.2/32 --apply
```

`start`、`tun serve` 和 `tun run` 均为前台进程。停止时可先中断 `tun run`，再执行 `./norains server client revoke GRANT_ID --home lab/S1` 并停止两端。服务端仅监听回环并绑定一个指定客户端，按客户端精确主机地址限制来源。自动来宾测试另用 NRP API 直接控制注册和授权，实际执行双角色 CLI 的 `tun serve`、`tun run`、`tun restore`。

## 恢复与限制

- 有可用内网 DNS 时，客户端可加 `--dns 10.84.0.2`。地址须同时落在有效路由及获准目标范围内。仅支持独占管理的静态普通文件 `/etc/resolv.conf`，拒绝符号链接。未覆盖 DHCP、NetworkManager、systemd-resolved 或多管理器竞争。不要在共享主机试用。
- 切换前在 `/etc/.norain-tun-dns.json` 保存权限、原文、预期接管内容和与网络、节点、证书指纹、接口绑定的归属信息。正常退出恢复，客户端被 SIGKILL 时看护进程从管道 EOF 触发恢复。静态文件实测中，系统默认解析器经 NRP 向另一命名空间内的 `10.77.42.2` 发出请求，解析 `tun.test.` 得到 `198.51.100.88`，随后原文件逐字节一致。
- 看护进程一并退出或系统断电时不保证即时恢复。重新启动后使用原身份运行 `./norains client tun restore --home lab/C1 --name cli0 --apply`。若身份错误或文件内容和权限已发生外部变更，恢复会被拒绝并保留快照。核对实际配置与快照后再处理，不能强行覆盖外部设置。来宾实测包含外部修改保留、错误主体拒绝、匹配后显式回滚及重复恢复。
- 非持久接口在最后一个描述符关闭时由内核移除。强制结束持有接口的子进程后，在仍存活的同一命名空间核对了接口消失和默认路由恢复。客户端进程异常消失时，服务端感知断开存在延迟，实测通过显式撤权回收服务端接口。
- 同一来宾还执行 `TestProcessGuard`。需要实际通过记录，跳过不计入成功。

