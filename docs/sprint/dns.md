# DNS 与分流的实现和验收边界

## 调用位置

* D01 由 TUN 接口管理模块负责。以下测试只创建回环套接字和临时文件，未改动主机 DNS、网卡或代理设置。配置上游不会启动公共 DNS 服务，也不会截获系统查询。
* D02–D06 由 `internal/dnsroute` 实现 UDP、TCP、DoH、DoT、DoQ 客户端。支持 A、AAAA 和同一答复内可追踪的 CNAME 链。DoH 使用 POST、application/dns-message 和明确的数字连接地址。DoT、DoQ、DoH 使用 TLS 1.3 和受信证书验证，DoQ 要求 ALPN 为 doq，查询 ID 为零，单流单消息并校验 FIN。未实现 DNSSEC 验签、递归权威查询、自动联网下载或跨请求缓存。
* D07–D11、D14 由 `internal/routing` 编译完整域名、suffix 后缀、IP/CIDR、GeoIP、Geosite 和自定义端口规则。显式 block 优先，其余按较小数字优先，同级按声明顺序。未命中即拒绝。Geo 支持本地提供的带标签 CIDR、域名后缀和精确域名文本，下例均为回环测试数据。没有内置地理归属信息，不读取二进制 MMDB 或 DAT。
* D12 为本地入口配置标签。应用可使用不同的代理入口，规则可附加 `app:标签`。不从 HTTP、SOCKS 头读取标签。未设置进程限制时，标签本身无法证明进程身份。Linux 另可配置 `policy.application_pid` 为明确指定的同用户进程 PID，此时 `policy.application` 必须是其可执行文件名。`serveProxyForward` 加载该配置，在 `ServeForward` 读取握手前核对回环 TCP 连接所有者。只对当前连接四元组发送一次 SOCK_DIAG 查询，不转储系统 TCP 表。将内核返回的 UID 和 inode 与指定 PID 的可执行文件名及至多 4,096 个文件描述符的元数据比对。不枚举其他进程或读取其命令行。缺少 INET_DIAG、进程文件系统不可用、不同用户或无法匹配时拒绝。dev.7 的 Windows 与 Linux 回环 TCP 入口均支持进程归属核对；UDP 指定 PID 时不接受配置。多应用入口与新预设见 [dev.7 应用与 DNS 分流](routing-apps.md)。
* D13 依完整 DNS 标签由长到短选择上游组，点号表示未命中其他组的根组。每组最多四个上游，顺序重试连接失败或超时，双栈全部由同一个上游给出。单次尝试总限时三秒。无匹配、错误证书、畸形响应及权威否定应答不能触发系统 DNS 兜底。业务规则可选择不同 `proxy:设备`。同一 NRP 流入口可显式指定 `--endpoint S1,S2 --config FILE`，每条请求只选择一台已列明且获准的设备，不可达或拒绝时不尝试其他设备。多出口不启用 UDP。
* D15 入口先按域名决定 direct、proxy 或 block。直连只在入口解析，代理把域名送至 NRP 出口，在出口使用自己的策略解析。解析出的每个 IP 都要匹配相同动作、同一出口和精确许可列表，实际拨号只使用批准的数字地址。无显式 DNS 配置时保留原节点的默认解析器。
* D16 更新以一个 TOML 为单位，先校验再备份旧的四个策略字段，使用同目录临时文件替换。重启入口后生效，不热改活动连接。保留一代回退，不自动同步到远端出口。并发更新使用独占锁文件，进程异常结束可能遗留锁。配置由 TOML 编码器重新输出，不保留原注释或排版。

## 本地配置示例

以下端口仅示意，实际回环测试全部动态分配。使用自有受信加密上游时，可将 DNS 项改成 `test tls://127.0.0.1:8853 dns.test`、`test https://127.0.0.1:8443/dns-query dns.test`、`test quic://127.0.0.1:8853 dns.test`。省略 TLS 名称时校验证书中的数字 IP。仅允许明确的数字上游地址与非零端口，避免引导解析。

```toml
[features]
proxy = true
[policy]
default = "deny"
application = "chat"
dns = ["test udp://127.0.0.1:5300", "test tcp://127.0.0.1:5301"]
datasets = ["geosite:lab nrp-route.test", "geoip:lab 127.0.0.1/32"]
routes = [
  "10 proxy:S1 geosite:lab 8080",
  "10 direct client-route.test 8080 app:chat",
  "10 direct geoip:lab 8080 app:chat",
  "20 block denied.test 8080"
]
```

S1 的 `--tcp-exit FILE` 文件示例配合另一个独立的 DNS 上游，且仍需批准 C1 的 tcp_connect 授权。C1 的代理入口 `--allow` 需明确列出原始域名以及直连所需的数字地址和端口。

```json
{
  "allow": {"C1": ["nrp-route.test:8080", "127.0.0.1:8080"]},
  "dns": ["test udp://127.0.0.1:5302"],
  "datasets": ["geosite:lab nrp-route.test", "geoip:lab 127.0.0.1/32"],
  "routes": ["10 proxy:S1 geosite:lab 8080", "10 proxy:S1 geoip:lab 8080"]
}
```

诊断命令使用节点程序的以下参数。`decide` 只查第一阶段，不解析或连接目标。独立 `lookup` 必须显式指定上游，仅诊断本地 DNS，不能据此认定 NRP 业务路径。更新时 `next.toml` 应完整提供四个策略字段，未提供者取默认值。其他设置由当前配置保留。进程 PID 不从候选导入。已启用 PID 校验时不允许通过本命令变更可执行文件名。

```text
dns decide --config live.toml --target nrp-route.test:8080
dns lookup --config live.toml --name client-route.test --network ip
dns update --config live.toml --candidate next.toml
dns import --config live.toml --dataset geosite:lab --source domains.txt --sha256 HEX
dns import --config live.toml --dataset geoip:lab --source ranges.txt --sha256 HEX
dns rollback --config live.toml
```

### Geo 文本导入

`dns import` 要求手动提供完整文件的 SHA-256，将一个标签的记录整体替换，其他标签保留。支持裸 CIDR、裸域名后缀、V2Fly 文本的 `domain:` 与 `full:`，以及 Clash 常见的 `DOMAIN`、`DOMAIN-SUFFIX`、`IP-CIDR` 和 `IP-CIDR6` 行，CIDR 可带 `,no-resolve`。支持井号行注释。只接受纯文本记录，不解释 YAML 分组、策略名、正则、include、属性或网络地址。以下为格式示例，无真实地理归属含义。

```text
# domains.txt
full:nrp-route.test
DOMAIN-SUFFIX,internal.test
# ranges.txt
IP-CIDR,127.0.0.1/32,no-resolve
IP-CIDR6,::1/128
```

两个文件应分别提供，每次导入其中一个。导入文件和最终配置分别限制 64 KiB，配置内所有地理记录合计最多 256 条。摘要用于核对一致性，无法证明来源可信。导入和更新共用一份上次策略备份，任一行或摘要错误会使整次导入失败。实际数据库规模、外部自动更新、规则签名与多版本管理未验证。

## 隔离验证

```text
go test -mod=vendor -count=1 -v ./internal/dnsroute ./internal/routing ./internal/config ./internal/app -run "^Test(Transports|GroupBoundaries|CancellationStopsGroup|Framing|EncryptedDNSRejects|ConfiguredDNSProxy|DNSUpdateRollback|DNSImport|DNSLookupCommand|MultiExitDNS|DatasetRouting|PublishedConfigSchema)$"
```

Windows 上的 `TestConfiguredDNSProxy` 使用实际 TOML、出口 JSON、临时 C1 和 S1 身份，以及独立的两个回环 UDP DNS 上游。HTTP CONNECT、SOCKS5 各请求一次直连目标、一次授权出口目标、一次显式拒绝和一次解析到错误 IP 的目标。客户端累计 4 个 DNS 问题，出口 8 个，目标收到 4 次 HTTP 请求。显式拒绝不产生 DNS 问题，返回错误 IP 时没有请求抵达目标。一次记录中 S1 转发计数为 126/312 B，计数仅作为路径旁证。该实验留在同一主机，未验证公网或跨机 DNS。

`TestConfiguredDNSProxy` 先导入 Geo 文本，修改输入后确认旧摘要触发拒绝，再以原生代理调用链核对仍使用已批准的数据。`TestDNSImport` 验证错误文法、错误摘要、单标签替换、完整旧版本回退，以及精确域名不命中子域。`TestMultiExitDNS` 在同一 C1、同一入口、两个独立 DNS 上游下，观察 S1 一条连接 63/156 B、S2 两条 126/312 B。未授权、未列入设备列表的 S3 均未询问 DNS。实际停止 S1 后对应请求返回 502，S2 的 DNS 与业务请求数不变，显式选择 S2 仍成功。以上配置、更新、导入、双入口、双出口测试在 Windows 连续三轮通过。

`TestEncryptedDNSRejects` 对 DoH、DoT、DoQ 注入证书名错误，对 DoQ 再增加错误 ALPN、短帧、多余数据与非零 ID。全部七类均拒绝且备用上游没有收到请求，Windows 连续三轮通过。压力验证中曾发现一次 UDP 超时回调直接关闭连接先于 socket deadline 的竞态。修复后以提前设置 deadline 的方式唤醒阻塞读取，仅由拥有连接的协程负责关闭。`TestGroupBoundaries` 连续 60 轮通过，`TestCancellationStopsGroup` 另查外部主动取消不能触发备用解析。

Windows 本机使用既有 LLVM MinGW，在子进程中设置 CGO 后运行 `go test -mod=vendor -count=15 -race ./internal/dnsroute ./internal/routing`，两包均通过。

### Linux 隔离来宾 D01 和 D12

在具备本项目已校验工具的工作区运行 `go run -mod=vendor -trimpath ./scripts/tunvm -tools ../linux-test -output .norain/tun-d12-1`。复跑应另选未使用的输出目录。QEMU 禁用网卡，内核模块、网络命名空间、静态解析器文件均仅作用于内存来宾。

* D01 的来宾系统解析经 NRP 和虚拟接口送至测试 DNS，返回测试网段地址后逐字节恢复原解析配置。正常停止、异常退出后显式恢复、拒绝错误所有者、保留外部修改及恢复幂等均通过。此证据不覆盖 Windows 真实主机、systemd-resolved 或 NetworkManager。
* D12 加载 inet_diag 与 tcp_diag，TestProcessGuard 从本机测试程序启动一个明确指定的同用户子进程。正向核对进程名与 socket，错误名称及服务端自身 PID 均拒绝。随后由 `serveProxyForward` 读取 TOML，设置 `ForwardOptions.VerifyClient`，经真实 HTTP CONNECT 入口访问来宾内回环目标。同名父进程先尝试并被拒绝，指定子进程随后成功，计数为 denied=1、connected=1、hits=1。TestProcessGuard 1.17 秒通过，TestLinuxTUNPreview 同时通过，来宾报告 TUN_VM_PASS。第二个独立来宾也得到相同计数。一般无模块的测试来宾可能跳过此用例，专项脚本必须看到明确 PASS。上述段落是早期 Linux 专项记录；dev.7 增加 Windows 原生进程识别及双应用联合测试，详见 [应用与 DNS 分流](routing-apps.md)。UDP 进程身份仍不支持。

