# C07 与 C08 分流规则和 DNS

## 从样例开始

客户端的 [routing.toml](../../configs/routing.toml) 通过 `[features]` 中的 `proxy = true` 启用代理配置。普通流量默认拒绝。下面两条命令分别校验配置与预览 NRP 代理参数，不启动监听、不连接出口，也不查询 DNS。

```sh
norain check --config configs/routing.toml --json
norain proxy forward --protocol nrp --endpoint S1 --allow service.test:8443,127.0.0.1:8080 --config configs/routing.toml --dry-run --json
```

首条应有 `valid=true`，第二条应有 `remote_endpoint=S1`。两条均应有 `network_io=false`。预览成功只表示客户端识别了配置。实际转发还需要有效的节点身份、已授权的出口和可用目标。

样例允许在客户端直连 `127.0.0.1:8080`，将 `service.test:8443` 交给 S1。域名用作测试占位符。假设出口的测试解析器只返回 `127.0.0.1`，S1 的 TCP 出口策略可以给 C1 如下授权。此处的回环地址属于 S1。

```json
{
  "allow": {
    "C1": ["service.test:8443", "127.0.0.1:8443"]
  },
  "routes": [
    "10 proxy:S1 service.test 8443",
    "10 proxy:S1 127.0.0.1/32 8443",
    "90 block 127.0.0.2 8443"
  ]
}
```

客户端的 TOML 与出口的 JSON 分别载入。分流规则只能筛选已有权限，不能授予节点访问权限。设备身份、客户端 `--allow`、出口按来源设备配置的 `allow` 仍需独立校验。对直连域名，客户端 `--allow` 也必须包含全部解析后的数字地址及其端口。

## 匹配与拒绝

每条规则有四列，以空白分隔。配置数组最多 256 条，任何一条解析失败都会拒绝整份规则。

| 列 | 取值 |
|---|---|
| 优先级 | 0 到 65535，数字越小越优先，同优先级按文件顺序 |
| 动作 | `direct`、`proxy:设备ID`、`block`。匹配的阻断规则始终优先 |
| 目标 | 精确 ASCII 域名、单个 IP 或网络地址对齐的 CIDR。域名忽略大小写和一个末尾点，不隐含子域名 |
| 端口 | 1 到 65535 的十进制整数，禁止通配符和前导零 |

配置 `policy.routes` 时，空列表以及无匹配目标均拒绝。普通流量的 `policy.default` 不会放宽此限制。未提供客户端 `--config` 时，NRP 入口只按显式允许列表提交目标给指定出口。出口没有分流规则时只允许已登记的数字地址。已有普通策略解释器与这套逐连接规则的输入格式不同。

## 解析位置和失败行为

1. 入口将目标规范化为 `host:port`。IPv6 目标需要方括号，映射 IPv4 地址统一还原成 IPv4。目标为数字地址时直接按地址和端口匹配，不查询 DNS。
2. 客户端调用 `Policy.Decide`，此步骤完全不解析域名。命中 `direct` 时才在客户端解析。命中 `proxy:S1` 时只允许发往指定的 S1，S1 在本机以自己的设备 ID 调用 `Policy.Resolve`。出口不一致时在 DNS 前拒绝。
3. 查询采用带末尾点的绝对域名，避免追加搜索域。解析函数返回的每个 A 或 AAAA 地址都必须独立命中同一动作、同一出口及原始端口。重复地址去重。遇到任一不允许的地址，整次请求失败。
4. 拨号只使用已核对的数字地址，不再次查询域名。解析器缺失、空结果、错误、取消请求或出口不可用均不触发本地重查、改走其他出口或自动直连。

## 验证范围

```sh
go test -mod=vendor -count=1 ./internal/routing ./internal/config
go test -mod=vendor -count=1 -run '^TestRoutingDNSProxyLoopback$' -v ./internal/app
go test -mod=vendor -count=1 -run '^TestForward(DryRunAndScope|RoutesNoFallback|DirectRequiresExactResolvedAddress)$' ./internal/app
```

规则测试覆盖优先级、域名与数字地址双重检查、错误出口、混合应答、端口变化、取消和解析失败。标准库 `net.Resolver` 通过 `net.Pipe` 向进程内测试端发送 A 和 AAAA 报文，覆盖双栈成功及 NXDOMAIN。代理测试使用模拟解析器和本机回环目标。样例与 JSON 字段核对依赖源码目录，精简来宾机不含这些文件时跳过两项文件核对。

[应用回环测试](../../internal/app/routing_dns_test.go) 使用独立的客户端和出口 UDP DNS 服务，两者均绑定随机回环端口。HTTP CONNECT 和 SOCKS5 分别验证直连、经已授权 NRP 出口转发、入口阻断、出口返回未授权地址和出口 DNS 超时。Windows 本轮 10 个子测试通过。客户端收到 4 个 DNS 报文，出口收到 12 个，其中故意丢弃 4 个，形成 2 次 500 毫秒超时。超时返回 HTTP 502 或 SOCKS5 REP 5，客户端未重查。目标仅收到预期的 4 次成功请求。测试从应用的转发计划注入解析器，使用实际代理监听、临时节点及授权、NRP TCP 和 HTTP 目标。

这些测试未访问公网 DNS，未修改系统 DNS、路由或系统代理。未验证外部 DNS 服务的缓存、桌面系统 DNS 行为或真实多机链路。
