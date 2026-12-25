# 第二轮 NRP 出口与会话复用

本页记录 N01–N10 的协议和验证范围。第一轮 [单流 QUIC](nrp.md) 的 `norain-tcp-connect/2` 入口保留。第二轮代理使用 `norain-exit/3`。两个协议共用服务端的 UDP 监听，继续采用双向 TLS 1.3 身份校验，禁用 0-RTT。目录、授权和本地控制仍经 TCP。

## 模式选择

|客户端设置|可靠流|应用 UDP|
|---|---|---|
|`--transport tcp`|双向 TLS over TCP|不可用|
|`--transport quic` 或 `--transport udp`|强制 QUIC 双向流|只用 QUIC DATAGRAM|
|`--transport auto`|先查询出口能力，优先 QUIC，满足下述条件时使用 TCP|只用 QUIC DATAGRAM|

`auto` 要求对端支持能力查询。在收到已认证的出口答复后，只有明确支持 TCP 且未启用 QUIC，或尚未开启业务流就遇到 QUIC 握手超时、端口或网络不可达时，才尝试 TCP。证书、角色、授权、目标、操作回执检查失败均终止本次操作。已经发出的业务请求不重放。上一版出口没有能力查询时可显式指定 TCP。

每个 `ExitClient` 对应一组本地身份、出口设备与承载模式。新业务重查已登记的设备地址，地址变化或连接关闭后重建 QUIC 会话。已断开的应用流需要由应用重新建立。这里没有承诺正在传输的字节或未送达的 UDP 包能跨中断恢复。

## 出口与授权

仅限服务端显式启用。下例沿用[第一轮回环环境](nrp.md)的临时身份和独立目录。准备一项自有 UDP 回显服务，监听 `127.0.0.1:19883`。将下列内容保存为 `udp.json`。

~~~json
{
  "allow": {"C1": ["127.0.0.1:19883"]},
  "max_sessions": 4,
  "idle_seconds": 60
}
~~~

~~~powershell
.\norain-server.exe start --home lab/S1 --host 127.0.0.1 --port 19882 --udp-exit udp.json --transport quic
~~~

在另一终端启动 C1。登记出口后，申请并核对独立授权。

~~~powershell
.\norain.exe connect S1@127.0.0.1:19882 --home lab/C1 --json
.\norain.exe client S1 request udp_connect --ttl 300 --home lab/C1 --json
.\norain-server.exe client requests --home lab/S1 --json
~~~

按[代理上手](proxy.md)批准对应申请后，在 C1 开启带 UDP 功能的入口。

~~~powershell
.\norain.exe proxy forward --home lab/C1 --protocol nrp --endpoint S1 --listen 127.0.0.1:19884 --allow 127.0.0.1:19883 --udp --transport quic
~~~

仅开启 UDP 出口时，可靠流出口不可用。若需同时提供 TCP，请另加 `--tcp-exit FILE` 并独立批准 `tcp_connect`。三层处理函数由服务端 `ServiceOptions.IPHandler` 注入，需独立的 `ip_tunnel` 授权。

## 关联、回收与计数

- 首条双向流用于交换版本和能力，随后按业务流编号返回可靠流完成确认。完成确认只在出口已写完 TCP 目标后发送，半关闭仍允许反向传输。
- 每次 UDP 申请只对应一个批准的固定目标和一个已连接 UDP 套接字。出口对域名及实际解析地址执行白名单检查。每个数据报前 8 字节为网络字节序的业务流编号，只在所属 QUIC 连接内有效。
- 单个应用数据报允许 0 到 1100 字节。超限写入返回 `DATAGRAM_TOO_LARGE`。超限回复、未知或已回收的流编号、队列已满时的额外数据报会丢弃。无排序、重传或通用 UDP 分片承诺。
- 服务端会在授权到期、撤销、隔离、关闭关联或双向空闲超时后释放资源。关闭通知和数据报可能乱序到达，接收者回收关联后才会丢弃该编号的后续数据报。
- 出口本机状态的 `tcp_exit` 与 `udp_exit` 分别记录业务活跃数、各设备和各承载的收发字节。`quic_sessions` 记录已协商的 /3 连接数。UDP 出口入向统计写入目标套接字的载荷，出向统计提交给 QUIC 的载荷，均不含关联头，不能作为对端已收包的证明。

## 回环回归

~~~powershell
go test -mod=vendor -count=1 -v ./internal/nrp -run '^TestMux'
~~~

|用例|检查内容|
|---|---|
|TestMuxDatagramAndStreams|真实 ALPN、双端 DATAGRAM、空包、1100 字节上限、拒绝越权与超额、迟到包、混合业务、撤权和 TCP 半关闭|
|TestMuxDatagramIsolationAndRecovery|跨连接相同编号的隔离、读截止时间、主动断链再建、空闲回收|
|TestMuxForcedAndAuto|强制 TCP、无 QUIC 能力时选择 TCP、强制 UDP 禁止回落|
|TestMuxAutoUnavailableAndLocatorChange|临时 TCP 回环桥透传已认证能力查询，UDP 不响应时选择 TCP，重新登记直接地址后恢复 QUIC|
|TestMuxParallelCloseAndExpiry|并发关闭唤醒阻塞读取、旧关联失效、授权到期、槽位回收|
|TestMuxIPTunnel|真实回环 QUIC、内存包设备、1400 字节 IPv4 与 IPv6 双向分片重组、三层独立授权与撤销|

本组用例只覆盖临时身份和回环网络。内存包设备验证不涉及安装驱动、更改系统路由或公网互通。