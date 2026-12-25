# NRP 受控 TCP 出口与 QUIC 可靠流

2026-12-25 · C04、C05、C09、C10、C11、Q01。本文记录本轮 Windows amd64 临时身份和回环验证。独立应用操作见[代理上手](proxy.md)，跨主机记录见[本轮证据](../已完成.md#sprint-results)。

## 选择承载

默认 `start` 保留原有 TCP 控制面和设备目录，TCP 出口、QUIC 监听均关闭。只有服务端可以通过 `--tcp-exit FILE` 启用出口。客户端收到的授权仅涵盖选定出口的 `tcp_connect` 业务。目标始终是出口到指定地址的 TCP 连接。

|服务端启动选项|客户端代理选项|实际行为|
|---|---|---|
|无出口文件|任意|未提供出口，拒绝业务连接|
|`--tcp-exit exit.json`|省略承载或 `--transport tcp`|使用双向认证的 TCP 与 TLS 1.3|
|`--tcp-exit exit.json`|强制 `--transport quic`|QUIC 未启用，连接失败，不回退|
|`--tcp-exit exit.json --transport quic`|强制 `--transport quic`|同端口额外监听 UDP，使用 QUIC 可靠流|
|`--tcp-exit exit.json --transport quic`|省略承载或 `--transport tcp`|保留原 TCP 出口|

`--no-relay` 可独立附加到服务端的 `start`。它禁止该服务器接受设备间的 `relay` 请求，保留目录查询和已授权的直连出口。客户端选择的 S1 出口只建立直达 S1 的连接。C1 经 S1 中继到另一客户端 C2 的能力另见[文件和路径测试](files.md)。本次未实现 TCP 与 QUIC 的自动切换、会话迁移或 QUIC 中继。

## 回环示例

在独立测试目录准备一套临时身份和自有的 `127.0.0.1:19881` HTTP 测试目标。完整准备和清理步骤见[代理上手](proxy.md)。以下 JSON 保存为 UTF-8 无 BOM 的 `exit.json`。

~~~json
{
  "allow": {"C1": ["127.0.0.1:19881"]},
  "max_sessions": 4,
  "idle_seconds": 60
}
~~~

在不同终端启动 S1 和 C1。预检只检查参数与策略，实际监听以第二个命令的启动结果为准。

~~~powershell
.\norain-server.exe start --home lab/S1 --port 19882 --tcp-exit exit.json --transport quic --no-relay --dry-run --json
.\norain-server.exe start --home lab/S1 --host 127.0.0.1 --port 19882 --tcp-exit exit.json --transport quic --no-relay
~~~

~~~powershell
.\norain.exe start --home lab/C1 --host 127.0.0.1 --port 0
~~~

在第三个终端登记并申请授权。根据 S1 的申请列表确认来源 C1、目标 S1、动作、时限和本轮 ID，只批准本轮对应的申请。

~~~powershell
.\norain.exe connect S1@127.0.0.1:19882 --home lab/C1 --json
$request = .\norain.exe client S1 request tcp_connect --ttl 300 --home lab/C1 --json | ConvertFrom-Json
$request.grant
.\norain-server.exe client requests --home lab/S1 --json
~~~

~~~powershell
.\norain-server.exe client approve $request.grant.id --home lab/S1 --json
~~~

在第四个终端启动本地代理。此入口允许同机应用使用已批准的目标，按实验需要开放并及时关闭。

~~~powershell
.\norain.exe proxy forward --home lab/C1 --protocol nrp --transport quic --endpoint S1 --allow 127.0.0.1:19881 --listen 127.0.0.1:19883
~~~

在第三个终端核对获准访问与撤权。以下 curl 命令使用 PowerShell 7.3+。再次执行同一 curl 请求应失败，前提是没有另外一条仍然有效的同设备授权。

~~~powershell
curl.exe -q --noproxy "" --max-time 12 --fail --proxy http://127.0.0.1:19883 --proxytunnel http://127.0.0.1:19881/ok.txt
.\norain-server.exe status --home lab/S1 --json
.\norain-server.exe client revoke $request.grant.id --home lab/S1 --json
~~~

## 出口策略与计数

- JSON 限 64 KiB。拒绝重复键、未知字段、空白名单、无效设备名、重复目标和通配目标。最多 64 个设备，按设备精确匹配规范化后的地址和端口。配置仅在启动时读取。更改策略需重启服务端。
- `max_sessions` 为 1 至 24，默认 8，两个承载共享并发预算。目标解析和拨号合计最多 5 秒。任一方向有成功写入都会刷新空闲期限，`idle_seconds` 为 1 至 3600，默认 60。撤权、到期或隔离会终止受影响连接。
- 未配置 `routes` 时只接受数字地址。域名在出口解析，设备白名单必须包含原域名及解析结果的每个地址与端口，且都通过指向本出口的分流规则。拨号固定使用首个获准数字地址。详见[分流和 DNS](routing.md)。
- S1 本机 `status` 的 `tcp_exit.clients` 显示按设备汇总的活动数、授权有效性和字节。设备授权按当前有效的批准记录、隔离与设备禁用状态判断。设备在名单内且有授权仍需逐次核对具体目标和身份。证书信任状态在建立连接时检查，运行中的会话用业务授权撤销来关闭。
- `tcp_exit.transports` 分列 TCP 和 QUIC。入向 `bytes_in` 为出口写入目标 TCP 套接字的载荷字节，出向 `bytes_out` 为写给客户端的载荷字节。两者均不包括 NRP 控制帧、QUIC 收尾确认、握手和底层重传开销。进程重启后统计归零。不同侧写入完成时间可能不同，应结合业务数据逐字节核对。

## Q01 连接模型和明确限制

[QUIC 实现](../../internal/nrp/quic.go)使用 [quic-go v0.67.0](https://github.com/quic-go/quic-go)。本轮使用完整握手、TLS 1.3 双向认证、独立 ALPN `norain-tcp-connect/2`，禁止 0-RTT。两个端点需使用一致版本。TCP 与 QUIC 的成功响应都须带正确的 `transport` 字段，不接受缺少该字段的实验版出口。

每条获准的 TCP 隧道占用一条独立 QUIC 连接。每条连接承载一条双向业务流，另保留一条由服务端发起的单向流，只传输一个完成确认字节。参考 [quic-go 流的关闭语义](https://quic-go.net/docs/quic/streams/)。本轮没有在单条连接上多路复用多个业务，也没有把节点登记、授权管理、文件、信号和远程操作改走 QUIC。

客户端或目标都可以先结束自己的发送方向，另一方向继续传输。正常双向结束时，出口在向目标套接字写完全部上传数据并关闭该写方向后发送确认。客户端读到 EOF 且自身完成半关闭后，最终关闭最多等 3 秒获取确认。确认只反映出口套接字写入成功，不代表目标应用已处理或持久化。出口按配置的空闲期限为客户端保留最后响应。撤权、取消、异常中止不依赖正常收尾。

QUIC 使用 UDP 作为传输基础，应用目标仍为 TCP。测试让客户端主动提供 DATAGRAM 能力，实测 `local=true`、`remote=false`，发送接口返回错误。当前没有 QUIC DATAGRAM 业务、UDP 应用转发或 Hysteria2 兼容性。

## 验证

在仓库根目录使用本地 Go 1.27.5 和随附依赖。下列命令中的竞态检查还需本机具备适用的 C 编译器。

~~~powershell
go test -mod=vendor -count=1 -timeout 4m -v ./internal/nrp -run '^Test(QUICExit|TCPExit|E2ERelayAndRevocation)'
go test -mod=vendor -count=1 -timeout 4m -v ./internal/app -run '^Test(ForwardQUICStreams|ForwardTCPReverseHalfClose|OverviewAuthorizedPaths|TCPExitStartupPreview|C17ProxyExitLifecycle)'
go test -mod=vendor -race -count=1 -timeout 4m -v ./internal/nrp -run '^Test(QUICExit|TCPExit)'
go vet -mod=vendor ./internal/nrp ./internal/control
~~~

|实测范围|Windows amd64 回环结果|
|---|---|
|[TCP 出口](../../internal/nrp/tcp_exit_test.go)和[白名单](../../internal/nrp/tcp_policy_test.go)|默认拒绝、角色、协议授权独立性、并发上限、撤权、过期、隔离、超时、域名混合应答拒绝及按设备计数通过|
|[中继开关](../../internal/nrp/relay_policy_test.go)|C1 直接发送、指定中继、恢复直连，核对 C2 收件次序和 S1 中继字节。禁用时指定中继被拒且中继字节为零，两侧直连和 TCP 出口仍可用|
|[QUIC 可靠流](../../internal/nrp/quic_test.go)|实测 UDP 上的 QUIC v1 与 TLS 1.3，ALPN 为 /2，未使用早期数据。上传 262,144 字节和下载 393,216 字节分别逐字节匹配|
|连接结束与恢复|目标先发 FIN 后仍完整收取 110,592 字节。15 秒空闲期限内延迟 6 秒再读响应成功。1 秒空闲期限下持续单向收发超过 2 秒，停止后回收名额，再次连接成功。验证服务结束后 TCP、UDP 监听端口均可重绑|
|传输隔离|错误 ALPN、撤销证书、出口未授权、到期、撤权、端口冲突和强制 QUIC 不回退均通过。两承载共享并发和授权，分别记录收发|

本轮 18 项 `TestTCPExit` 和 `TestQUICExit` 在 Windows 上分批通过竞态检测。停机、目标先结束发送、持续传输后空闲回收三项另做三轮竞态检查。NRP 包 Linux amd64 交叉编译成功，运行结论以对应版本的 Linux 验证记录为准。此处未验证公网、弱网、长时间运行或跨版本互通。

