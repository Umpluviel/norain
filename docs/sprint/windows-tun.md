# Windows 虚拟接口与双栈地址池

适用于 1.0.0-rc2 源码。Windows 命令默认只提供配置预览。Windows 原生实现已在 amd64 编译，原生接口的创建、收发、路由优先级和系统 DNS 生效均未在 Windows 来宾实测。项目内未找到专用 Windows 来宾镜像。本轮未安装或启动驱动，未在宿主机修改网卡、路由或 DNS。Linux 来宾结果只代表 Linux。

## 配置预览

在源码目录运行以下命令。三条命令均可在普通用户下运行，无须提供 DLL 或接入真实节点。

~~~powershell
go run -mod=vendor ./cmd/norain tun plan --name norain0 --addresses "10.9.0.1/24,fd09::1/64" --mode lan --json
go run -mod=vendor ./cmd/norain tun plan --name norain0 --pool "10.9.0.0/24,fd09::/64" --peer C1 --mode split --routes "10.10.0.0/24,fd10::/64" --dns "10.9.0.2,fd09::2" --mtu 1420 --json
go run -mod=vendor ./cmd/norain tun plan --name norain0 --addresses "10.9.0.1/24,fd09::1/64" --mode global --json
~~~

布尔字段应为 `dry_run=true`、`applied=false`、`network_io=false`。即使省略 `--dry-run`，`tun plan` 也只输出计算结果。预览不加载驱动，也不读取本机路由。

| 模式 | 上例预期路由 |
| --- | --- |
| lan | 10.9.0.0/24 和 fd09::/64 |
| split | 上述两个直连段，加 10.10.0.0/24 和 fd10::/64 |
| global | 0.0.0.0/0 和 ::/0 |

Windows 名称允许 1–32 个字母、数字、下划线或连字符。MTU 默认 1420，允许 1280–9000。每个地址族最多一个单播地址。Windows DNS 必须位于选定路由内，地址族必须匹配。全局模式仅计算每个已配置地址族的默认路由，未验证真实出口防环路、强制断网或防止其他接口解析。

## 分配与释放

`--addresses` 和 `--pool … --peer …` 二选一。预览为每次命令新建临时池，第二个示例应得到 10.9.0.1/24 和 fd09::1/64。预览不保留租约，不能通过多次调用为多台设备分配唯一地址。

`netplane.NewAddressPool` 仅接受对齐的 IPv4 私网和 IPv6 ULA 前缀，每族最多一个。同一池内重复申请返回同一租约，释放后可以复用。双栈必须同时满足，不会只分配一个地址族。较大前缀保留网络基址和 IPv4 广播地址，点对点和单地址前缀可用全部地址。池由进程持有，设备认证、跨进程协调与持久化由调用者负责。隔离 Linux 来宾的 `scripts/tunvm` 使用同一分配器。

## 受控运行与恢复

下列 Windows 示例仍为预览，所用路径和节点是占位值。服务端用服务器程序的 `tun serve`，指定客户端标识为 endpoint，允许的地址限单个主机前缀（IPv4 /32、IPv6 /128）。只有客户端接受 DNS，只有服务端接受端口。

~~~powershell
go run -mod=vendor ./cmd/norain tun run --home C:\NorainLab\C1 --name norain-lab --endpoint S1 --mode lan --addresses "10.9.0.1/24,fd09::1/64" --allowed-ips "10.9.0.2/32,fd09::2/128" --dns 10.9.0.2 --dry-run --json
go run -mod=vendor ./cmd/norain tun restore --home C:\NorainLab\C1 --name norain-lab --dry-run --json
~~~

实际运行仅用于已专门准备的隔离 Windows 实例，要求独立节点目录、本机绝对路径、相互授权的 NRP 节点。去掉 `--dry-run` 后仍默认预览。实际执行要求同时指定 `--apply` 和 `--dedicated`，运行或服务还必须提供 `--wintun` 指向可信的本地 wintun.dll，并以 `--sha256` 指定 64 个十六进制字符。每次连接先校验对端，再创建专用接口。禁止在非可信目录提供 DLL。未对宿主机执行这些操作。

Windows 运行入口按 `norain-` 名称前缀限制新接口，实际模式仅支持 lan 与 split。拒绝公网前缀、与既有非默认路由或接口地址段重叠、已存在的同名接口、范围外的对端及 DNS。未给物理网卡写入设置。预检查与建卡之间仍可能发生并发网络变化。

同一个 Windows 登录会话内，使用相同节点目录和接口名的 `tun restore` 带 `--apply --dedicated`，会通过本地命名事件请求对应进程停止并等待最多 15 秒。只有原进程完成清理并发出确认才报告成功。Ctrl+C 也会请求退出。该机制只适用于仍在运行的进程，不能替代崩溃后的离线修复。

## Windows 原生代码与验证边界

`netplane.OpenWindowsTUN` 需要已提升权限的 amd64 调用者、已运行的驱动以及调用者提供的本地绝对 DLL 路径和 SHA-256。摘要需来自可信发布渠道。代码按 [Wintun API](https://www.wintun.net/) 创建新适配器，按 LUID 定位，配置主机地址、路由、MTU 和接口度量。DNS 使用 [GetInterfaceDnsSettings](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getinterfacednssettings) 与 [SetInterfaceDnsSettings](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setinterfacednssettings) 按地址族读取及设置名称服务器。驱动的运行状态与版本兼容性仍需独立来宾确认。

初始化失败、取消和主动关闭均按逆序撤销已完成的操作。若当前值与记录的写入值不符则报告冲突，并继续清理其余项目。回滚错误通过 Close 返回。Windows 当前使用内存记录，强制结束进程或断电后的恢复尚未验证。

~~~powershell
go test -mod=vendor -count=2 -run '^Test(WindowsTUN|AddressPool|TUNPlan|NetworkHelpAndDryRun)' ./internal/netplane ./internal/app
go vet -mod=vendor ./internal/netplane
~~~

Windows 测试用内存会话模拟接口写入、逐步故障、外部改值、回滚失败、取消、并发关闭和双栈数据帧边界。驱动摘要反例仅使用临时目录中的普通文本文件，验证摘要不符时在加载前拒绝。CLI 测试用替身代替原生启动，验证双重确认、专用命名和路由冲突。命名事件测试仅在进程内建立随机标识的请求与确认事件。地址池测试覆盖并发分配、耗尽、重复申请和回收。

## 预览与输出边界

`tun run`、`tun serve`、`tun restore` 在未指定 `--apply` 时只预览。已有的 `start` 和 `proxy forward` 是运行命令，需要显式传入 `--dry-run` 才能只预览。各组帮助可用 `--help` 查看。预览会在标准输出显示必要的公开配置，例如接口名、路由段、目标节点与允许列表。不要将预览 JSON 当成匿名日志。测试以临时目录及虚构参数验证无新增文件、未输出代理口令或节点目录，并核对 applied 和 network_io 均为 false。预览未做主机级抓包验证。
