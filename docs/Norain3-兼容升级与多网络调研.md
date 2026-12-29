# Norain 3 兼容升级与多网络调研

2026-12-29 · 五组 GitHub 公开源码调研 · 面向 3.0.2-dev.2

调研只参考设计、失败处理和实验方法，没有引入下列项目的代码或依赖。带发行标签的链接可复查当时实现，默认分支的内容可能随上游继续变化。实际覆盖范围见[本项目的验收规范和记录](Norain3-版本兼容与无损升级.md)。

## 1. 多网络和重复地址

[ZeroTier 1.16.0 的网络加入与退出](https://github.com/zerotier/ZeroTierOne/blob/1.16.0/node/Node.cpp#L427-L461)和[逐网络设置](https://github.com/zerotier/ZeroTierOne/blob/1.16.0/service/OneService.cpp#L1610-L1619)分别处理网络成员资格、路由和 DNS 授权。[Tailscale v1.86.0 的配置切换](https://github.com/tailscale/tailscale/blob/v1.86.0/ipn/ipnlocal/profiles.go#L118-L168)会先读取目标配置。[NetBird v0.86.1 的出口选择](https://github.com/netbirdio/netbird/blob/v0.86.1/client/internal/routemanager/manager.go#L779-L806)集中管理默认出口。

Norain 保持原配置目录为 `default`。本地别名只选择独立目录。每个目录有自己的密钥、签名成员表、授权和文件记录。不存在的别名、大小写冲突、目录链接和跨网配置硬链接会被拒绝。批量停止要核对原批次、设备、进程及控制端点。单独启动的实例继续运行。

旧版每个网络都使用 `10.66.0.0/24`。用户态独立协议栈可以处理相同 IP。系统应用仅凭目标 IPv4 无法判断应该访问哪个网络，因此整机只允许一个 Norain 系统 TUN。[Tailscale 的 MapVia](https://github.com/tailscale/tailscale/blob/v1.86.0/net/tsaddr/tsaddr.go#L284-L296)展示了用站点标识加 IPv4 生成可区分 IPv6 地址的思路。此候选版没有引入地址映射。

## 2. 混版能力与临时地址

[Tailscale 的能力版本](https://github.com/tailscale/tailscale/blob/main/tailcfg/tailcfg.go#L35-L53)独立记录协议语义变化。[libp2p 协议协商](https://github.com/libp2p/specs/blob/master/connections/README.md#multistream-select)与[签名路由记录提案](https://github.com/libp2p/specs/blob/master/RFC/0003-routing-records.md)分别讨论可用协议和带身份的地址记录。

Norain 分开管理发行版本、控制协议、桌面接口和配置格式。缺省声明的旧端使用基础协议。声明损坏或范围无交集会停止相应控制连接。临时控制地址需要设备签名、匹配当前成员记录、未过期、有直连路径证据，并在建连时重新核对 TLS 证书。引导成员只能转交符合条件的提示。没有新增永久公网登记、跨网成员目录或签发邀请的权限。

## 3. 切换、确认启动与回滚

[RAUC 的启动确认](https://github.com/rauc/rauc/blob/master/docs/basic.rst#boot-confirmation-and-fallback)将应用可用性纳入切换成功条件。[Mender 的恢复流程](https://github.com/mendersoftware/mender/blob/master/src/mender-update/standalone/standalone.cpp#L345-L380)处理回滚时再次中断的情况。

Norain 在换文件之前持久化操作阶段，记录原命令和启动状态。安装器指定 PID 时，已入网核心要连续通过身份核对并刷新心跳。新核心启动即崩溃需要回滚，外部成员掉线可以保留待验证状态。重复恢复时检查已经恢复的进程和文件，保留新的撤销记录和第三方更改。

[Syncthing 的发布验证](https://github.com/syncthing/syncthing/blob/main/lib/upgrade/upgrade_supported.go#L348-L380)与 [TUF 元数据规范](https://github.com/theupdateframework/specification/blob/master/tuf-spec.md)给出了发布者认证和更新元数据的进一步保护方法。目前支持 HTTPS 下载加独立取得的 SHA-256 和安装器内嵌载荷校验。两份从相同不可信来源取得的文件与摘要无法证明发布者身份。当前没有内置可信签名根、自动订阅更新源或 Windows 发布者签名。

## 4. 代理接管、出口故障与设置归属

[Tailscale v1.84.0 的 Linux 路由处理](https://github.com/tailscale/tailscale/blob/v1.84.0/wgengine/router/router_linux.go#L1137-L1168)和 [Windows 接口选择](https://github.com/tailscale/tailscale/blob/v1.84.0/net/netns/netns_windows.go#L119-L146)说明维护连接需要独立于隧道的路径。[DNS 恢复实现](https://github.com/tailscale/tailscale/blob/v1.84.0/net/dns/direct.go#L183-L233)会判断当前配置归属。[Mullvad 的错误状态](https://github.com/mullvad/mullvadvpn-app/blob/main/talpid-core/src/tunnel_state_machine/error_state.rs#L49-L93)分别记录故障和阻断结果。

Norain 在新建控制与探测套接字时选择物理网卡。新进程间只交换识别该网卡所需的信息，独立核对权限和网卡状态。失去出口时，要求走代理的请求应当失败，显式 DIRECT 规则仍按顺序生效。恢复系统资源时核对归属，清理失败保留可诊断的状态。程序内部的阻断测试与宿主系统防火墙实测需分别记录。

## 5. 混版与恢复的验收设计

[Headscale 的集成场景](https://github.com/juanfont/headscale/blob/v0.27.0/integration/scenario.go#L631-L699)支持为真实客户端分配不同版本。[etcd 3.6.5 的版本升级测试](https://github.com/etcd-io/etcd/blob/v3.6.5/tests/e2e/etcd_release_upgrade_test.go#L34-L158)区分逐台升级和全停后启动。[Syncthing 的部分文件复用](https://github.com/syncthing/syncthing/blob/v2.0.0/lib/model/folder_sendrecv.go#L1094-L1135)会重新判断可用的数据块。

本项目测试用两代旧二进制和候选程序实际通信。每个测试网络逐一核对签名成员、设备指纹、虚拟 IP 和授权。先验证一台升级时其他节点仍能提供业务，再令整个测试网络冷启动。文件实验分别检查用户暂停、正常停机中断、落盘字节数、恢复进度和完整文件 SHA-256。快照和安装报告分开存放，后者不得携带授权口令和私钥。
