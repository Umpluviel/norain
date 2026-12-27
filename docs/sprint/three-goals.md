# Norain 3.0.0-dev.8 使用指南

本地开发预览版，面向 Windows 和 Linux x64。可用独立身份体验私有组网、应用代理和文件互传。请保留原有网络和 2.6 配置。本版没有完成旧线路切换、全局接管、跨实机故障恢复或 24 小时验收。

dev.7 修复配置字段及 schema 核对，接通按进程选择应用规则和四种客户端预设。Windows 在“设置 → 应用与 DNS 分流”编辑，先解释规则，再另存为新的 NRP 配置。使用方法、DNS 解析位置和限制见[应用与 DNS 分流](routing-apps.md)。主备切换与多应用分流仍是互斥的运行模式。

## Windows 桌面

在“连接”页选择出站网卡，核对公网节点，再预览代理范围。“设为 Windows 系统代理”默认关闭。只想给指定应用使用时，保持关闭并在应用内填写本地代理地址。

“组网”页读取已有的 dev.8 专用部署，显示连接、设备证书和自动维护状态。该部署使用专用虚拟网卡和独立路由。断开虚拟网络会保留暂停状态，证书维护仍可继续。未部署的电脑会显示“未部署”。仅编译或打开桌面程序不会创建计划任务、安装虚拟网卡或签发证书。

解压便携包，打开 dist/windows-amd64/norain-desktop.exe。安装版在选择客户端时同时安装该程序。程序默认使用回环地址。以下步骤使用新目录，不覆盖已有身份。

1. 在“设备”中填写一个尚不存在的身份目录，填写建网设备名 hub，点击“创建私有网络”。这会在目录内创建本地签发机构和服务端身份，启用该身份的桌面管理。私钥、签发目录和 owner.token 均应保留在本机。
2. 设节点端口为 39101。只在本机试用时保留监听 IP 127.0.0.1。跨机需双方明确选择可达的测试网络，在两端“设备”中将监听 IP 填为 0.0.0.0 才会监听所有 IPv4 接口。程序不负责调整防火墙或路由。需要提供 TCP 出口时，先在“设置”中填入下方策略文件的路径。点“启动建网节点”。
3. 左侧地址填 hub@127.0.0.1:39101，跨机时用成员可达的建网节点地址替换 127.0.0.1。填入邀请设备名 desk、邀请端口 39102、一个尚不存在的邀请文件完整路径，点“邀请”。保持窗口打开。每个文件只供一个设备使用，有效期十分钟。邀请文件含临时凭据，只能经可信渠道交付。可随时停止邀请。
4. 在另一台设备或第二个窗口中，填入新身份目录和收到的邀请文件路径，确认来源后点“加入网络”，再点“启动节点”。私钥在新设备生成。重启后使用同一身份目录，节点会重新尝试向已保存的建网节点登记。跨机时须能从建网端回连成员的监听端口，当前不支持单向 NAT 穿透。
5. 在“传输”填对方设备名 hub。需要发送文件可点“申请写入”，需使用出口则点“申请 TCP 出口”。在对端“传输”选择匹配的申请，核对设备、操作、时长再同意。桌面申请有效期一小时。file_write 允许向整个接收目录新增文件，file_read 允许读取整个接收目录。使用写入即可接收对方主动发送的文件，无需开放读取。
6. 可拖入文件或目录，或用“选择文件”多选，填入可选的每任务限速，点“加入发送队列”。接收文件位于对端身份目录的 files 下。收到的文件也在传输列表中展示。队列里的暂停、继续、取消和核对结果由发起方操作。
7. 在“首页”填出口设备名 hub、允许目标 public 和本机端口 1080。点“预览设置”，核对后点“应用并启动”。应用使用 127.0.0.1:1080 作为 HTTP 或 SOCKS5 代理。点“停止代理”只关闭该代理。“断开”会停止本窗口启动的节点、邀请与代理。有自管服务运行时，关闭窗口会询问是否保留后台。选“是”可收起到系统托盘并继续传输，点击图标返回。选“否”会停止自管服务并退出。选“取消”可留在原窗口。托盘功能仅在当前登录会话中运行。不要把桌面窗口与后台进程同时指向同一个监听身份。

## 管理网络成员

在建网端打开“设备”→“成员管理”。选择设备可编辑显示名和备注，设备 ID 保持不变。备注仅保存在建网端。由本窗口启动建网节点后，列表中的“已登记”表示节点登记仍在有效期内，不能保证每项业务均可访问。“返回节点设置”中的“移除地址”仅删除本地保存的地址。

“移出网络”会永久停用所选成员的旧身份。请核对设备 ID 和证书指纹。需要重新加入时，先启动建网节点并填好可达地址，在右侧填写新的邀请文件路径，选中已移出的身份，点击“重新邀请”。收到邀请的设备在新身份目录加入。新 ID 保留显示名和备注，旧文件权限、出口策略和发往旧 ID 的队列不会自动迁移。请按新 ID 重新授权。

在建网端也可用以下命令操作。先从成员列表核对完整的 64 位十六进制指纹，再设置 FP 变量。停机时可省略 --live 读取签发记录。清空备注用 --clear-note。重新邀请等待一次兑换，须保持建网节点运行。

~~~sh
./norain-server network members --home ./hub --live --json
./norain-server network annotate desk --name 观测电脑 --note 夜间使用 --home ./hub --dry-run
./norain-server network annotate desk --name 观测电脑 --note 夜间使用 --home ./hub --fingerprint "$FP" --yes
./norain-server network remove desk --home ./hub --dry-run
./norain-server network remove desk --home ./hub --fingerprint "$FP" --yes
./norain-server network reinvite desk --home ./hub --listen 127.0.0.1:39102 --endpoint hub@127.0.0.1:39101 --out ./再次邀请.nri --yes
~~~

请同时升级建网端和全部成员。使用 network create 和 network join 的网络会在成员直连时向建网端核验身份，长连接约每秒复核一次。建网端不可达或无法确认身份时，成员直连会失败或中断。旧版本和独立 CA 实验环境未提供同样的检查。旧版程序可能忽略或覆盖移出记录，回退前应隔离网络、备份完整身份目录，并避免继续使用已移出的凭据。邀请监听使用服务器证书和一次性凭据，只在可信网络开放，不能当作要求双向证书的业务端口使用。

## 权限委派与申请进度

建网端保管签发密钥并决定管理权限。请先升级建网端和成员，启动双方节点，确认成员已经登记。在 Windows 的“设备”→“权限委派”中选择范围，填写 1 到 86400 秒的时长，点击“向建网端申请”。建网端在同一页面右侧选择“本机收到的申请”，核对申请人、范围和时长后决定是否同意。左侧显示当前设备向建网端提交的申请，右侧可切换本机审批与受托服务。普通文件和出口授权仍能在“传输”处理。

| 范围 | 受托设备可以做什么 |
|---|---|
| 成员管理 manage_members | 在“成员管理”中查看其他有效成员的 ID、显示名和指纹，改名或移出普通成员。不能操作自己、建网端或持有有效管理授权的成员。不能读取私人备注、签发证书、重新邀请或再次委派。 |
| TCP 出口管理 manage_tcp | 仅审批、拒绝或撤销其他成员对建网端的 tcp_connect 申请。出口策略仍单独生效。 |
| UDP 出口管理 manage_udp | 同样操作，仅针对 udp_connect。 |
| 隧道管理 manage_tunnel | 同样操作，仅针对 ip_tunnel。 |
| 测速管理 manage_speedtest | 同样操作，仅针对 speedtest。 |

管理权限绑定申请设备的证书，不提供文件读写、出口使用或代批自身申请的能力。服务管理员可处理该服务其他成员的权限，也可撤销由建网端批准的该服务权限。代批授权最晚在对应委派到期时失效。撤销委派同时撤销这条委派批准的有效授权，独立批准的其他授权仍有效。移出成员或更换管理员证书时，建网端启动和运行中会核对管理授权。回退旧版前先撤销全部委派并核对服务权限，旧程序无法理解全部委派关系。

命令行示例中 laptop 已加入 hub，desk 是普通成员。先在 laptop 上申请管理权。permissions 查询当前身份在指定设备的申请记录，含待审批、拒绝、到期和撤销状态。

~~~sh
./norain client hub request manage_members --ttl 3600 --home ./laptop
./norain client hub request manage_tcp --ttl 3600 --home ./laptop
./norain network permissions hub --home ./laptop --json
~~~

在 hub 上用下列命令核对申请并逐项处理。将示例变量换成对应列表中的授权 ID。审批、拒绝和撤销分别使用 approve、deny 和 revoke。

~~~sh
./norain-server client requests --home ./hub --json
./norain-server client approve "$MEMBERS_GRANT" --home ./hub
./norain-server client approve "$TCP_MANAGER_GRANT" --home ./hub
~~~

在已获批的 laptop 上查看成员和服务申请。FP 是 desk 的完整证书指纹，REQUEST 是另一名成员提交的 TCP 出口请求 ID。受托操作的 --dry-run 会连接建网端核对权限和当前状态，不保存修改。实际执行需 --yes，执行时重新校验。

~~~sh
./norain network manage hub members --home ./laptop --json
./norain network manage hub members rename desk --fingerprint "$FP" --name 观测台 --home ./laptop --dry-run
./norain network manage hub members rename desk --fingerprint "$FP" --name 观测台 --home ./laptop --yes
./norain network manage hub members remove desk --fingerprint "$FP" --home ./laptop --dry-run
./norain network manage hub tcp --home ./laptop --json
./norain network manage hub tcp approve "$REQUEST" --home ./laptop --dry-run
./norain network manage hub tcp approve "$REQUEST" --home ./laptop --yes
~~~

服务清单可以将 tcp 换为 udp、tunnel、speedtest。文件授权仅在文件所在设备办理。管理页需要建网端可达。操作结果不确定时请先刷新列表，再决定是否重试。

## 主备出口与断线阻断

默认只用所选出口。Windows 在“设置 → 主备出口设置”中勾选掉线切换，在右侧选择 NRP / TCP 并填写主设备，左侧填写备用设备。主备设备名需要不同，分流配置留空。两个私网分别用独立客户端身份加入，启动两个客户端节点，填写备用身份目录。同一客户端已登记两个出口时，备用目录可留空。两台出口都需要支持本版的授权检查，分别为对应身份启用 TCP 策略并批准 tcp_connect。勾选仅对本次配置生效。修改后先预览再启动。

```powershell
norain proxy forward --protocol nrp --home ./desk-a --endpoint mainhub --allow public --on-failure backup --backup-home ./desk-b --backup-exit sparehub --fail-after 5 --recover-after 30 --listen 127.0.0.1:1080 --dry-run
norain proxy status --home ./desk-a --json
```

第一行预览参数，不访问网络。核对后去掉 `--dry-run` 启动，再在另一窗口查询状态。省略整组切换参数或单用 `--on-failure block` 时，无法连接就阻断。两项时间均为 1 至 3600 的整数秒，默认持续故障 5 秒、恢复等待 30 秒。仅适用于单一主出口的 NRP / TCP，不能与 UDP、QUIC、多出口规则、指定分流文件或旧版迁移配置混用。

程序约每秒进行一次双向认证检查，不访问业务目标。主出口必须先通过一次授权检查。之后只有到已登记主出口的 TCP 连接持续被拒绝、主机不可达或连接超时才会计入掉线时间。等待期间阻断新连接。备用检查通过后才切换。主出口稳定恢复后回切，检查本身耗时会使实际等待更长。首次启动时主端离线、授权失败、错误证书、本机节点异常和无法确认的错误都阻断。应用正常退出或网站不可用不触发切换。每条新连接仍由所选出口独立检查授权和目标策略。已有连接不会搬迁或重放，受断线影响的应用需自行重连。

`failover.selected` 表示新连接将使用的设备，`state` 区分检查、主用、等待、备用、恢复观察和阻断，`reason` 记录当前检查失败原因。`exits` 按实际设备记录连接和流量，观察回切时仍留在备用设备上的会话。不会因出口异常自动改为直连。上述阻断仅作用于经过此代理的连接。

## Windows 系统代理与恢复

默认仅启动本地应用代理。需要让遵循 Windows 代理设置的应用共用代理时，在首页或设置页勾选“设为 Windows 系统代理”，再点“预览设置”并核对出口与允许范围。切换该选项后须重新预览。点“应用并启动”并在确认窗口同意。需要自定义 CA 的配置先选择证书。启动时会核对新建 WinINet 会话实际选择的地址，不一致时尝试恢复并提示改用应用代理。该核对不发送外部请求，也不能证明每个应用都使用此代理。启动成功后顶部显示“系统代理 · 当前用户”。托盘保留后台时系统代理也会继续运行。

开启前确认出口可用。已有手动代理或自动配置脚本时，Norain 会拒绝覆盖。只允许少量地址的策略会阻断其他使用代理的应用。原有绕过列表保持原样。此选项不接管所有应用，也不修改默认路由、DNS、TUN 或系统服务的 WinHTTP 设置。

停止代理、断开或完全退出时会尝试恢复原设置。独立恢复进程在代理进程意外退出时核对本次会话记录，其他程序后来改过的代理地址会保留。若恢复进程与主程序均被终止、系统断电或恢复失败，可在重新登录后点“恢复系统代理”，或执行下方最后一条命令。请同时核对 Windows 的代理设置。

~~~powershell
.\norain.exe proxy forward --protocol nrp --endpoint hub --allow public --home .\desk --listen 127.0.0.1:0 --system-proxy --dry-run
.\norain.exe proxy forward --protocol nrp --endpoint hub --allow public --home .\desk --listen 127.0.0.1:0 --system-proxy --yes
.\norain.exe proxy recover --yes
~~~

上述命令要求已运行并获得授权的 desk 节点。第二条在前台运行，使用 Ctrl+C 停止。第三条用于异常中断后的手动检查，拒绝恢复仍处于运行状态的会话。

## 从 Norain 2.6 迁移应用代理

旧配置迁移使用下方命令行工具。先核对出口、协议、规则数量与未迁移事项，确认后另存到新 TOML 文件。旧程序占用端口时，改用另一个本地端口或填 0 自动分配。独立代理可以在未加入设备网络时运行。

命令行在 Windows 默认检查 %APPDATA% 下的 norain/cfg.toml，Linux 默认检查用户配置目录下的 norain/cfg.toml。也可以明确指定旧文件。预览只读取本地配置。仅在 --yes 下创建新文件，拒绝覆盖任何已有文件，输出目录需存在并支持硬链接。请将配置保存在私人目录，预览中会显示服务器地址、域名与规则。不要公开分享未经检查的预览。

~~~sh
./norain config migrate --input ./cfg.toml --dry-run --json
./norain config migrate --input ./cfg.toml --out ./norain3-proxy.toml --yes
./norain route explain steamcommunity.com:443 --profile ./norain3-proxy.toml
./norain proxy forward --profile ./norain3-proxy.toml --listen 127.0.0.1:0 --dry-run
./norain proxy forward --profile ./norain3-proxy.toml --pass-env NORAIN_PROXY_PASSWORD --ca ./ca.pem --listen 127.0.0.1:1080
~~~

最后一行从启动进程的环境变量 NORAIN_PROXY_PASSWORD 获取新提供的出口凭据。使用系统信任链且旧配置没有指定自定义证书时，可省略 --ca。迁移不会读取旧凭据存储、自动信任旧证书路径或继承跳过证书校验的选项。若使用自签名证书，请独立核对证书和名称。旧系统代理、TUN、开机启动与现有配置不变。停用新代理后可继续使用原安装。

转换范围为客户端 schema 1 的单个上游、HY2 与 Trojan 端口、TLS 名称、回环端口、手动代理及直连规则、Steam 与服务器直连开关、默认动作。非回环监听收窄到本机。协议 auto 以 HY2 为主，Trojan 为备用。应用代理按服务器直连、显式代理、显式直连、Steam 分组、默认动作的顺序判定。支持域名后缀、full: 精确域名、IP 和 CIDR。route explain 仅检查传入的地址，不解析服务器别名。代理域名由出口解析，直连域名使用系统解析。旧的测速参数、学习结果、地理规则集、隔离名单、DNS 与系统接管策略不自动转换。新文件供 --profile 使用，NRP 的 --config 仍使用原有设备分流格式。

本版安装器支持对已核对摘要的 3.0.0-dev.1、3.0.0-dev.2、3.0.0-dev.3、3.0.0-dev.4 和 3.0.0-dev.5 安装包执行原位升级，发现外部修改会停止并尝试回退本次事务。先关闭旧程序并保留以前的安装包和配置备份。成功升级后若需返回旧版，用当前版本卸载受管组件，再以原包安装。请分别核对用户 PATH 和登录设置。未登记的旧安装和 2.6 仍需独立保留。

## Linux 与命令行

便携包中的程序位于 dist/linux-amd64 下。以下以本机回环为例，在程序目录分终端运行。Windows 可把 ./ 更换为 .\ 并加 .exe。跨机时将 hub 的地址和监听接口按桌面说明调整。所有目录相对于当前工作目录，服务运行期间保持工作目录不变。

建网端准备一份名为 exit.json 的文件。下方是显式允许 desk 使用公网出口的策略。只需组网或文件时可省略整个 --tcp-exit 参数。

~~~json
{"allow":{"desk":["public"]},"max_sessions":16,"idle_seconds":120}
~~~

~~~sh
./norain-server network create hub --home ./hub --yes
./norain-server start --home ./hub --host 127.0.0.1 --port 39101 --tcp-exit ./exit.json
~~~

第二个终端生成一次性邀请。等待命令返回前，在客户端使用该文件。邀请端口与节点端口必须分开。

~~~sh
./norain-server network invite desk --home ./hub --listen 127.0.0.1:39102 --endpoint hub@127.0.0.1:39101 --ttl 600 --out ./desk.nri --yes
~~~

客户端先预览，再加入和启动。原身份目录已存在时建网、加入均拒绝覆盖。

~~~sh
./norain network join --input ./desk.nri --home ./desk --dry-run
./norain network join --input ./desk.nri --home ./desk --yes
./norain start --home ./desk --host 127.0.0.1 --port 39103
~~~

客户端另开终端申请所需权限。服务端检查并逐项审批，替换下方 GRANT_ID。使用 deny 拒绝、revoke 撤销。两个方向分别授权。

~~~sh
./norain network peers --home ./desk
./norain client hub request tcp_connect --ttl 3600 --home ./desk
./norain client hub request file_write --ttl 3600 --home ./desk
./norain-server client requests --home ./hub
./norain-server client approve GRANT_ID --home ./hub
~~~

代理入口支持标准 HTTP、CONNECT、SOCKS5。服务端与客户端分别校验允许范围。public 不能与具体地址混填，拒绝私网、回环、链路本地及保留地址。域名在出口解析，任何一个 DNS 结果越界都会拒绝。目标为本机服务时，需两端都显式改为精确的主机和端口，如 127.0.0.1:8080。公网范围是地址分类，实际可达性仍由出口的路由与防火墙决定。启用自定义分流规则时，未匹配的目标仍会阻断。UDP 需要服务端 --udp-exit、独立 udp_connect 授权及客户端 --transport quic --udp。不要把不可信成员加入出口策略。

~~~sh
./norain proxy forward --protocol nrp --endpoint hub --allow public --listen 127.0.0.1:1080 --home ./desk --dry-run
./norain proxy forward --protocol nrp --endpoint hub --allow public --listen 127.0.0.1:1080 --home ./desk
~~~

独立终端运行文件命令。把示例路径改为实际文件或目录。发送端记录与接收端回执可分别查询。停止代理使用其终端的 Ctrl+C，停止节点使用同一身份的 stop 命令。

~~~sh
./norain transfer queue hub ./报告.pdf ./观测目录 --limit-mbps 8 --home ./desk --dry-run
./norain transfer queue hub ./报告.pdf ./观测目录 --limit-mbps 8 --home ./desk
./norain transfer status --home ./desk
./norain transfer pause TASK_ID --home ./desk
./norain transfer resume TASK_ID --home ./desk
./norain transfer query TASK_ID --home ./desk
./norain-server transfer inbox --live --home ./hub
~~~

每批最多 4096 个普通文件，保留顶层目录与相对路径，忽略空目录并拒绝符号链接和批内同名冲突。请勿选择身份目录、密钥或邀请文件。新任务预先记录内容摘要，等待授权时不发送文件名和内容。节点重启后继续处理排队项，手动暂停不会自动恢复。对端同名文件保留，使用 transfer send hub SOURCE NEW_NAME --home ./desk 另存。结果未知时先 query。接收端磁盘满时会尝试从本次写入的临时文件尾部腾出空间记录 DISK_FULL。释放接收端空间后，先核对任务再继续；如果连回执都无法保存且结果仍未知，请先在接收端检查目标和收件记录。单次同步命令 transfer send 和 transfer get 在中断后可按任务编号手动恢复。接收端在提交前校验摘要，发送端核对回执。进度字节数仅表示传输进展。

## 验证边界

开发测试通常使用临时身份和回环服务。Windows 系统代理专项使用隔离注册表项，不广播 WinINet 设置变更。2026-12-27 的工作区候选构建已通过 Windows WLAN → Linux 公网 NRP/TCP → 真实互联网的 HTTP CONNECT、SOCKS5 和撤权验收，详见[公网实测记录](public-result.md)；此结果不适用于先前的 dev.7 安装包。公网 QUIC/UDP、长期稳定性、断电、Windows 磁盘满、全局 TUN、系统代理恢复、跨登录后台服务、2.6 日常业务切换和全新系统安装升级仍需单独验收。旧版文档中的版本号及实测结论仅适用于旧版本。
