# 标准 Hysteria 2 双向互通

H01 和 H02 均在 Windows amd64 回环环境完成 TCP 流、UDP 数据报和独立进程互通。Norain 使用 [Hysteria 2 核心库 v2.14.1](https://pkg.go.dev/github.com/apernet/hysteria/core/v2@v2.14.1)，独立对端使用 [SagerNet sing-quic v0.7.1](https://github.com/SagerNet/sing-quic/tree/v0.7.1/hysteria2)。客户端和服务端使用[标准 HY2 协议](https://v2.hysteria.network/docs/developers/Protocol/)，无需登记 NRP 身份。旧私有 TCP/TLS 隧道的消息头已经移除，连接失败时不会尝试该旧协议。

## 入口与配置

两个配置文件使用 UTF-8 TOML。示例中的密码仅作格式演示，使用时应替换为两端约定的独立随机值，并限制配置、证书私钥的文件权限。相对证书路径从配置文件所在目录解析。URI 内含认证信息，避免将原文放在命令行、日志和截图里。

### H01 客户端

将以下内容保存为 `forward.toml`。在本机监听单个固定目标的入口。示例要求对端正在 `127.0.0.1:24443` 上提供标准 HY2，受控目标在对端所在机器的 `127.0.0.1:18080` 上提供 TCP 服务。

```toml
listen = "127.0.0.1:18081"
network = "tcp"
target = "127.0.0.1:18080"
uri = "hy2://CHANGE-ME@127.0.0.1:24443/?sni=hy.test&insecure=0"
ca = "cert.pem"
```

- UDP 入口使用另一份配置，将 `network` 改为 `udp`，将目标指向获准的 UDP 服务。UDP 入口只接受数字地址目标，并核对回包源地址。两个入口均只监听回环。
- 可把 `uri` 换成三个独立字段 `endpoint`、`auth`、`sni`。只有一套认证字段可生效。支持 `hy2://` 和 `hysteria2://`，URI 缺省端口为 443。省略 `ca` 使用系统信任库。证书必须与服务名匹配，拒绝跳过校验、未知 URI 参数和重复选项。
- 原有 `proxy forward --protocol hy2` 现在也使用标准 HY2，面向本地 HTTP CONNECT 与 SOCKS5 的 TCP 请求。固定目标 UDP 使用独立的 `hy2 forward` 入口。

### H02 服务端

将以下内容保存为 `serve.toml`。证书必须覆盖客户端指定的服务名。只允许数字 IP 和端口的精确目标，逐次检查 TCP 连接与每个 UDP 目的地，同一名单同时适用于两类业务。

```toml
listen = "127.0.0.1:24443"
auth = "CHANGE-ME"
cert = "cert.pem"
key = "key.pem"
allow = ["127.0.0.1:18080"]
```

### 运行

在 Windows 程序目录使用两个终端。准备好测试证书、目标和配置后先做预览。参数校验会读取证书文件，预览不创建监听套接字、不连接对端，也无法判断远端密码是否正确。预览成功显示 `protocol=hy2`、`transport=quic` 和 `network_io=false`。

```powershell
.\norain-server.exe hy2 serve --config serve.toml --dry-run --json
.\norain.exe hy2 forward --config forward.toml --dry-run --json
```

实际运行去掉 `--dry-run`。两个进程以前台方式运行，使用 Ctrl+C 停止。Linux 在包含两个可执行文件的目录使用以下命令。

```sh
./norain-server hy2 serve --config serve.toml --dry-run --json
./norain hy2 forward --config forward.toml --dry-run --json
```

## 独立验收记录

2026-12-25 04:17:53 UTC，Windows amd64，Go 1.27.5，三个程序均关闭 CGO。独立对端通过标准输入接收测试随机参数，使用 SagerNet 协议实现，未导入 Norain 或 apernet 核心库。测试通过 Go 构建信息检查独立模块及版本。所有目的端均是本轮创建的本机回环监听器。

| 方向 | 进程与测试 | 实测结果 |
|---|---|---|
| H01 | Norain 客户端 → 独立服务端 | TCP、UDP 通过。真实 CLI 从 URI 读入设置，保持两个转发进程运行，同端口重启独立服务后，新连接和新 UDP 会话再次回显。接口测试另覆盖 64 与 2800 字节 UDP。 |
| H02 | 独立客户端 → Norain 服务端 | TCP、UDP 通过。两次启动同一端口的 `norain-server.exe`，每次独立客户端都回显成功。禁止的 TCP 和 UDP 目标未收到连接或数据报。 |
| 两向负例 | 错误密码、错误 CA、主机名不符 | 两向 TCP、UDP 建立前均失败。恢复正确参数后，新随机载荷逐字节一致。 |

从源码包 `scripts/hy2interop/README.md` 复建。该目录的 `peer.go.txt`、`peer.mod.txt`、`peer.sum.txt` 构成单独的测试模块，首次准备需下载标准第三方依赖或预置已校验缓存。独立程序和缓存不随产品分发。普通离线测试不启用外部进程标签，无法单独证明第三方互通。

本次从三份文本复建对端，`go mod verify` 通过。以下是实际构建和测试命令的脱敏形式，临时目录以 `$tmp` 代替。对端在独立模块目录构建，其余命令从 Norain 源码目录执行。

```powershell
go build -mod=readonly -trimpath -buildvcs=false -o "$tmp/peer-trim.exe" .
go build -mod=vendor -trimpath -buildvcs=false -o "$tmp/norain.exe" ./cmd/norain
go build -mod=vendor -trimpath -buildvcs=false -o "$tmp/norain-server.exe" ./cmd/norain-server
$env:NORAIN_HY2_TEST_PEER = "$tmp/peer-trim.exe"
$env:NORAIN_HY2_TEST_CLIENT = "$tmp/norain.exe"
$env:NORAIN_HY2_TEST_SERVER = "$tmp/norain-server.exe"
go test -mod=vendor -tags=hy2interop -count=2 -v -run '^TestHY2(CLI)?Interop$' ./internal/proto
```

| 测试程序 | 该次构建 SHA-256 |
|---|---|
| 客户端 | `3cf78a418492b6a81d2c3d84826d4ff25af06237619498b96ffc52ca96f1b2f9` |
| 服务端 | `a751dc6f11b543386f84737e59652e19d8b28cf827da6b700f762020e09be03e` |
| 独立 SagerNet 对端 | `121e17427f91bc115acc4db9805f7e744ded8f567f67136d5804c9a583ddad4b` |

上述三个构建和测试命令均退出 0。两轮 `TestHY2CLIInterop` 分别通过，用时 2.95、1.70 秒。两轮 `TestHY2Interop` 分别通过，用时 2.76、2.62 秒。摘要对应本次开发快照，最终归档完整性以随包清单为准。

## 边界

- 已验证回环下重新建立连接。中断中的 TCP 字节流不会自动续传。固定目标 UDP 按本地来源独立建立会话，空闲约 30 秒后回收。为给核心库 4096 字节缓冲保留地址和帧头空间，客户端每个 UDP 业务载荷上限为 3800 字节。
- 独立进程结果限 Windows 回环，未验证用户在用的服务器、跨机网络、Linux 独立第三方进程、混淆、端口跳跃、设备接管或完整第三方配置文件兼容。
- 单独的同源回归包括 `TestHY2Standard`、`TestHY2FixedForward`、`TestHY2URI` 和 `TestHY2Commands`。依赖来源及许可见[构建说明](dependencies.md)。

