# 公网直连与独立出口验证

公网部署需分别满足云侧入口规则、主机防火墙、监听地址与端口、两端认证、出口授权和业务目标可达。主机端口已放行不能证明云侧已放行；TCP 建连返回成功也不能替代 TLS 对端身份和业务结果检查。

## 不接管日常网络的启动方式

下面仅为临时验收配置。使用独立身份目录，保留旧服务，不更改系统代理、默认路由、DNS 或防火墙。服务端只监听 TCP，要求 NRP 双向证书认证。出口授权须单独批准。

```sh
./norain-server start --home ./isolated-S1 --host 0.0.0.0 --port 0 --port-range 39000:40000 --no-relay --tcp-exit ./public-exit.json
```

`--port-range` 只与显式 `--port 0` 合用。每个候选监听均由系统分配临时端口，仅保留处于所选范围内的真实监听，避免关闭预留端口后重新绑定的竞争。不改变系统临时端口范围或任何放行规则。范围需与操作系统的临时端口分配范围相交；1024 次候选均未命中时返回 `PORT_RANGE_UNAVAILABLE`。实际端口可从该独立身份目录的运行状态读取。

在 Windows 存在旧 TUN 或多个默认出口时，可只将新 NRP/TCP 调用绑定到明确选择的物理接口：

```powershell
norain start --home .\isolated-C1 --bind-interface WLAN
norain proxy forward --home .\isolated-C1 --protocol nrp --endpoint S1 --allow public --transport tcp --bind-interface WLAN --listen 127.0.0.1:0
```

上例还需要已签发身份、可达的 S1 数字地址及端口、静态对端或已登记出口，以及有效 `tcp_connect` 授权。不会根据设备名猜测公网地址。`--bind-interface` 作用于本次程序内的 NRP TCP 套接字，不设置系统代理，也不修改 TUN、路由、DNS、接口启停或防火墙。每次新建连接重新查询指定接口；找不到接口、接口离线、没有所需地址族或存在多个可用来源地址时明确失败，不改用默认接口。

出口位置查询优先使用当前节点已注册的服务器，其次使用本机明确配置的同名静态对端。静态地址只提供位置；每个业务连接仍核验服务器设备名、证书角色和服务端的有效授权。这样位于 NAT 后的客户端可发起单向公网出口连接，无需服务器回连客户端；不改变原有组网目录注册的回连检查，也不自动发现或绕过屏蔽、隔离状态。

回环控制调用保持本地；绑定接口后的远端对端地址要求数字 IP，以避免对端域名通过其他解析路径引导。业务目标的域名仍按既有规则在 NRP 出口解析。尚不支持将此接口选择与 QUIC、UDP 或自动传输组合，相关配置直接拒绝。Linux 使用 `SO_BINDTODEVICE`，所需权限不足时拒绝；不会尝试提权。

Windows 通过套接字选项指定出站接口，IPv4 接口索引用网络字节序，IPv6 接口索引用主机字节序，分别依据 [Microsoft IPPROTO_IP](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options) 和 [IPPROTO_IPV6](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ipv6-socket-options) 文档。不把网络接口索引持久化为稳定身份。

## 正式公网出口证据

需同时记录：

- Windows 选择的接口和实际源地址，以及 Linux 观察到的来源。
- 连接的是预期服务器，TLS 1.3、设备证书、网络身份与授权检查均有效。
- 服务器先使用无环境代理的客户端访问互联网回显目标，记录目标观察到的出口地址基线。
- Windows 的 HTTP CONNECT 和 SOCKS5 请求通过新 NRP 出口访问同一目标，回显出口与服务器基线一致。
- 拒绝和撤权后不能通过旧路径、系统代理、其他出口或直连补偿。
- SSH 仅用于部署、一次性证书公钥材料、审批控制和结果元数据，控制适配器拒绝承载任何业务流帧。
- 测试结束关闭新监听、撤销临时授权、移除临时目录和本次新增的云规则，再复核原有网络与服务。

回显验证只证明所测目标和传输的实际出口，不能代替所有互联网业务、QUIC、系统接管、换网或连续 24 小时稳定性验收。涉及云规则的新增必须在明确授权后执行，不能为通过测试改动已有安全规则或旧代理。
