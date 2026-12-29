# Norain 3.2.0

[下载 3.2.0 正式版](https://github.com/Umpluviel/norain/releases/tag/3.2.0) · [SHA-256 校验文件](https://github.com/Umpluviel/norain/releases/download/3.2.0/SHA256SUMS.txt) · [使用与验收](docs/使用与验收.md) · [兼容与升级说明](docs/Norain3-版本兼容与无损升级.md)

[Windows x64 安装包](https://github.com/Umpluviel/norain/releases/download/3.2.0/Norain3-Setup.exe) · [Linux amd64 安装包](https://github.com/Umpluviel/norain/releases/download/3.2.0/Norain3-Setup-linux-amd64)

从 3.2.0 开始，Windows 主窗口会在后台查询 GitHub 最新正式版。只有正式版高于本地版本时才提示更新。跨主版本（如 3.x → 4.x）会提示强制更新，同一主版本内可以选择暂不更新。GitHub 不可用时不弹窗。也可以在「设置 → 版本与兼容性」点击「检查更新」，或在 Windows、Linux 运行 `norain3 upgrade latest`。

本版包含多网络管理、混版协商、临时地址重发现和安装器交接。使用新版程序执行 `norain3 -dir "<原配置目录>" upgrade check -live -json` 可预检运行中主网络的配置。停机后可用 `upgrade check -offline -json` 复查。安装器只交接可核实归属的单个原实例，交接期间核心会短暂重启。请先正常退出子网络及额外管理窗口。失败时保留恢复目录和最新签名成员表，不要用整份旧配置覆盖现有目录。Windows 安装包未做 Authenticode 签名，整机断电恢复和完整系统级复测尚未完成。

运行 `norain3 version` 查看版本。首次从旧架构的开发版迁移时，请保留旧配置备份并使用独立目录，按本版流程创建或加入网络。无需同时运行两套系统代理。

同一个程序处理组网、代理和文件互传。可以在 Windows 和 Linux 上建网、加入、共享出口和传文件。组网使用签名成员表、双栈 ICE、WireGuard、内置 STUN 和可选成员 TURN。文件和网内出口复用同一虚拟地址与成员身份。

## 安装

Windows x64 运行 `Norain3-Setup.exe`。安装窗口显示进度，可选择程序和设备配置目录，勾选登录自启动、加入用户 PATH、创建桌面和开始菜单快捷方式。升级时保持原程序和配置路径、登录会话及权限。若无法确认正在运行的程序、权限或参数，先核对提示并正常退出相关程序。每份配置只运行一个核心。

Linux x64 运行 `chmod +x Norain3-Setup-linux-amd64`，再运行 `./Norain3-Setup-linux-amd64`。有桌面且已安装 Zenity 时自动显示图形安装器，其余环境使用交互式命令行。可加 `--gui` 或 `--cli`，用 `--help` 查看安装选项。安装后的 Linux 节点使用命令行。

默认安装到 `~/.local/opt/norain3`，配置目录为 `~/.local/share/norain3`。可用 `--dir` 和 `--profile` 指定路径。无人值守示例为 `./Norain3-Setup-linux-amd64 --yes --startup --shortcut --path=true`。启用 PATH 会在 `~/.local/bin` 创建链接，按需追加到 `~/.profile`，重新登录生效。快捷方式在应用菜单中打开状态。自启动使用 systemd 用户服务，在已加入网络的前提下于下次登录运行用户态节点。取消已有自启动可用 `systemctl --user disable norain3.service`。升级时识别原进程及 systemd 服务归属，保持原运行或停机状态。中断后的恢复命令见[升级说明](docs/Norain3-版本兼容与无损升级.md)。

## Windows 桌面启动

解压 Windows x64 包到自己的可写目录，双击 **`Norain-Desktop.exe`**。桌面程序内置 Node.js 前端控制器、Go 核心和 Wintun，Windows Forms 负责原生窗口和文件选择器。运行环境为 Windows x64 和 .NET Framework 4.8。无需自行安装 Node.js，不启动浏览器、WebView 或终端窗口。命令行工具 `norain3.exe` 另附在包内。

桌面程序首次运行会释放内置组件到 `%LOCALAPPDATA%\Norain\runtime`，按构建版本分目录并检查 SHA-256。前端与窗口通过私有管道交换界面状态，网络核心只向带本机令牌的请求提供管理接口。默认配置位于程序旁的 `.norain`。请把程序放在自己的可信目录中。

1. 在虚拟组网页创建网络，或生成申请并导入邀请。可以在网络代理页离线预览自动分流，也可以从文件互传页选择成员和文件。
2. 默认用户态能组网、提供出口和互传文件。其他程序访问虚拟地址或要使用代理时，点网络代理页的“启用网卡”，确认后请求管理员权限重启。网卡启动后还要单独启用代理。请在可信目录中运行。
3. 点窗口右上角 × 或按 Alt+F4 收到系统托盘，组网、代理和文件传输继续运行。双击托盘图标或再次运行同目录的桌面程序即可恢复。需要停止时，在托盘菜单中选择“退出并停止节点”，也可执行 `norain3 stop`。用 `norain3 open` 管理独立启动的命令行节点时，退出管理窗口会保留独立节点。注销 Windows 或关机时桌面节点会结束。
4. 左下角“登录时自动启动”控制当前用户的开机自启动，默认关闭。开启后在 Windows 登录时以普通权限启动桌面窗口，不自动提权或接管路由。每个用户仅注册一个配置目录，移动程序前建议先关闭自启动。
5. 桌面首次启动节点时默认关闭控制通道自动重连。可在设置中开启或点击“立即重试”。仅附加到独立命令行节点时保留其原策略。控制通道、成员数据路径和出口可用性分别判断。

## 一台电脑加入多个网络

Windows 左栏点击当前网络旁的“切换”，在“我的网络”中选择已有网络，或输入本机别名后点“添加并打开”。每个网络使用自己的窗口，打开其他网络时当前网络继续运行。新窗口可创建网络或申请加入。已有 CLI 核心会直接附加管理窗口。

默认网络继续使用原目录。以下命令在同一主配置目录执行，先增加名为“校园”的空配置，再使用它生成加入申请。把申请及核对过的设备指纹交给对应建网者。收到邀请后执行加入命令，替换示例路径及指纹。

```text
norain3 networks add 校园
norain3 -network 校园 network request -name Laptop
norain3 -network 校园 network join -file invite.nri -id 建网者完整指纹
norain3 -network 校园 start
norain3 networks list -json
norain3 -network 校园 file list
norain3 -network 校园 stop
```

- 本机别名可用 1 至 32 个汉字、英文字母、数字、下划线或非首位短横线。保留 `default` 和系统设备名。使用时区分大小写。省略 `-network` 始终选择原默认网络。
- 各子网络分别保存在 `networks/<别名>`，密钥、成员名单、出口授权、文件记录和重连设置相互独立。可在各网使用相同的设备名和虚拟 IP。只交换本网络的邀请和申请。
- `networks start` 批量启动已入网、尚未运行的子网络。`networks stop` 只停止仍能核对批次归属的核心，默认网络、单独启动或后来替换的进程不会被它关闭。逐网使用 `-network 别名 stop` 可停止单独启动的子网络。
- 多个用户态网络可以同时运行。系统 TUN 和代理在同一 Windows 主机或 Linux 网络命名空间内只允许一个网络接管。普通应用通过虚拟 IPv4 访问当前系统 TUN 所属网络。显式监听地址和 UDP 端口应避开其他实例。切换网络不会修改主网络的登录自启动设置。

### 虚拟网卡名称

默认名称为 `norain3`。在“网络代理 → 虚拟网卡名称”中保存新名称，下次创建虚拟网卡时生效。已经启用网卡时，请先停止代理、退出托盘程序并重新启用网卡。设置位于当前配置目录的 `tun-name.txt`。命令行可用 `norain3 up -tun -tun-name OfficeNet` 覆盖本次启动的名称。物理出口参数 `-iface` 仍指向 WLAN 或其他实际的上网网卡。

### 查看组网状态

设备卡片显示本机名称、虚拟 IP 和当前可用的对端路径数。中心 N 表示本机，绿色实线表示直连，黄色虚线表示 TURN 中继，灰色空心点表示暂无路径。图中只展示本机可见的路径，不推断其他设备之间的通信。将鼠标停在成员上可查看地址和控制通道状态。单击选中成员，双击打开诊断。超过六个成员时，在列表中选择成员即可切换到对应的一组。

桌面窗口启用 PerMonitorV2，按显示器的缩放比例重绘文字。窄窗口中设备状态图移到本机信息下方，双栏表单改为上下排列。窗口高度不足时可滚动。

## 命令行

Windows 在程序目录运行 `.\norain3.exe -help`。Linux x64 包为命令行版本，解压后执行 `chmod +x ./norain3` 和 `./norain3 -help`。命令行未自动添加到 PATH。下文的 `norain3` 请按平台替换为实际路径。

```text
norain3 -help
norain3 network -help
norain3 proxy -help
norain3 file -help
norain3 proxy explain -target www.baidu.com
norain3 proxy explain -target steamcommunity.com
norain3 startup status
norain3 startup on
norain3 startup off
```

[代理、自动分流、文件传输与实测记录](docs/使用与验收.md) · [组网实验记录](docs/组网Demo验收.md) · [产品目标](Norain3.0开发目标.md)

## 先试一次

在仓库根目录打开 PowerShell，运行以下命令。如果使用解压后的 Windows 包，在程序所在目录运行 `.\norain3.exe demo`。

```powershell
.\build\norain3.exe demo
```

Linux 包先执行 `chmod +x ./norain3`，然后运行 `./norain3 demo`。演示创建三个临时身份和三个用户态 IP 栈，使用本机回环 UDP。预期看到六次双向 ICMP 回包，接着 A 退出，B 和 C 各收到一次新的回包。演示不持久化身份，不安装驱动，不需要管理员权限。

## 两台设备建网

以下命令用 `norain3` 代表实际的程序路径。A 的物理地址示例为 `192.168.1.10`，B 为 `192.168.1.11`。请换成真实地址。每台设备都用自己的目录，默认是当前目录下的 `.norain`。也可在子命令前加 `-dir 指定目录`。设备名支持 1 至 32 个英文字符、数字、下划线和短横线。

1. A 创建网络，记下输出的建网者指纹。
   ```text
   norain3 network create -name A -addr 192.168.1.10:40660
   ```
2. B 生成本地身份和签名申请，把 `.norain/B.request` 传给 A。无法接收入站控制连接的设备可省略 `-addr`。
   ```text
   norain3 network request -name B -addr 192.168.1.11:40660
   ```
3. A 通过可信渠道核对 B 屏幕上的完整设备指纹，用它替换命令中的占位符。签发后将新版 `.norain/network.nri` 复制给 B，B 暂存到工作目录下的 `invite.nri`。
   ```text
   norain3 network invite -file B.request -id <B的完整指纹>
   ```
4. B 独立核对 A 的指纹，导入邀请。不要手动覆盖正在使用的成员表。
   ```text
   norain3 network join -file invite.nri -id <A的完整指纹>
   norain3 network list
   ```
5. A 和 B 分别启动。在默认用户态模式下，使用内置 ping 验证，操作系统内的其他程序看不到这张网卡。
   ```text
   norain3 up -ping 10.66.0.2
   norain3 up -ping 10.66.0.1
   ```

只交换申请和邀请文件。成员表含物理地址与公钥，仅交给预期成员。**不要发送 device.key**。私钥保存在本机文件中，Windows 目录应仅允许对应用户访问。首次创建的 A 占用 `10.66.0.1`，其余地址由 A 分配，以 `network list` 为准。每个目录只运行一个实例。

### 使用系统网卡

先按 Ctrl+C 退出用户态实例。在两端用具有网卡管理权限的终端运行 `norain3 up -tun`，再用操作系统的 `ping 10.66.0.2` 或 `ping 10.66.0.1` 验证。

- Linux 需要可用的 `/dev/net/tun`、iproute2 与相应网络管理权限。
- Windows 需要管理员权限以及程序旁的官方 [Wintun 0.14.1](https://www.wintun.net/) 对应架构 DLL。Windows x64 包含原版 DLL 和许可。系统模式启动前校验 DLL 摘要。Windows 系统网卡尚待实机验证。
- 系统模式新建 `norain3`，MTU 为 1280，虚拟网段固定为 `10.66.0.0/24`。程序检查同名接口和接口地址冲突。使用前也应确认没有其他业务依赖这个网段。主动启用代理时会额外添加临时路由或路由策略，正常停用时撤回。完整接管时，Windows 和可用的 systemd-resolved 会临时使用虚拟 DNS，正常停用时还原。使用 `-capture` 时保留系统 DNS。系统 TUN 会自动配置虚拟网卡入站规则，范围限于成员服务和已授权的网内出口。仅支持 Windows 防火墙及有 iptables 的 Linux。不会打开公网入口或改动云安全组。Windows 可以勾选“暂停 Windows 手动代理，停止时恢复”，或在 `proxy use` 后加 `-pause-system-proxy`。默认不修改系统代理。此选项保留旧地址和进程，正常停止时仅在地址未变且仍为停用状态时恢复。若进程被强杀或断电，请检查 Windows 的手动代理开关。
- 只在可信测试组使用。成员之间可访问系统允许从虚拟接口访问的服务。防火墙可能限制 ICMP 或其他入站流量。

### 服务、诊断与撤销

| 操作 | 行为 |
| --- | --- |
| `norain3 status` | 在相同目录的另一终端读取本机状态，超过 5 秒视为过期 |
| `norain3 network list` | 查看本地已验证的成员版本、地址和名称 |
| `norain3 network remove -name B` | 由建网者签发新版本。运行中的节点收到新版后重建隧道 |
| `norain3 network leave` | 普通成员运行中向在线建网者申请退出，双方保存签名确认，重新加入须取得新版邀请。单纯下线用 Ctrl+C |
| `up -family 4` 或 `up -family 6` | 限制 ICE 数据路径地址族，省略时启用双栈。控制连接仍使用登记的地址 |
| `up -udp 192.168.1.10:40660` | 将直接连接的主机候选固定到一个共享 UDP socket，便于有稳定地址的主机管理端口 |
| `up -stun 192.168.1.10:40661` | 显式开启 STUN Binding 响应，支持逗号分隔的多个本机 UDP 地址 |
| `up -relay 192.168.1.10:40662` | 允许当前网络成员通过本机 TURN 中继，消耗提供方带宽，默认关闭 |
| Ctrl+C | 关闭本机实例，保留身份与已签名成员表 |

`control=true` 表示直接的双向 TLS 控制连接可用。`ready` 列出 ICE 已连通的路径，`path` 为当前选择，`stun` 为本机收到正确 Binding 回应的地址。`lastICE` 来自当前候选对最近收包时间，尚无记录时是 `-`。只有收到 ICMP 或实际业务回包，才算该业务验证通过。

### 公网一对一地址映射

云服务器如果只在网卡上看到内网地址，可用以下模式。假设 `203.0.113.10` 映射到 `172.16.0.10`，各端口保持不变。示例地址仅用于说明。准备好控制 TCP 40660 和 ICE UDP 40660。STUN UDP 40661 和 TURN UDP 40662 按需使用。应用不会自动开启安全组端口。

```text
norain3 network create -name cloud -addr 203.0.113.10:40660
norain3 up -tun -listen 172.16.0.10:40660 -public-ip 203.0.113.10 -udp 172.16.0.10:40660 -stun 172.16.0.10:40661 -relay 172.16.0.10:40662 -family 4
```

`-public-ip` 适用于已知静态映射。两台出站设备可连接同一个在线成员交换候选。需要中继时，两端须同时能访问同一个启用 TURN 的成员。普通成员无须提供服务。显式开启的 STUN 端口会回答能到达它的标准查询，内置每端口每秒 100 次响应上限。TURN 认证面向本网络全体有效成员，当前没有逐人额度或公网运营级防护。

## 构建和复测

```text
go mod verify
go vet ./...
go test -count=1 -v ./...
go build -trimpath -o build/norain3.exe ./cmd/norain
```

Linux 编译时输出名改为 `norain3`。Windows 上可用 `$env:GOOS='linux'` 跨编译。常规测试默认跳过显式授权才运行的公网实验。Windows 源码包在 PowerShell 7 中可用 `./scripts/package.ps1 -Driver <Wintun解压后的wintun目录>` 构建两个 amd64 包、源码包及 SHA-256 清单。构建使用 go.mod 对应的 Go、Node.js 26.13.0 x64 的单文件构建功能和 .NET Framework 的 csc.exe。无需 npm install。单独构建窗口前先编译 build/norain3.exe，再运行 ./scripts/desktop.ps1 指定同一 Driver 参数。

详见[组网验收记录与已知限制](docs/组网Demo验收.md)。
