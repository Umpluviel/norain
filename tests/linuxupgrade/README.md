# Linux 原位升级隔离验收

在仓库根目录用 PowerShell 7 运行。宿主只构建来宾、核对摘要和启动 QEMU。两个来宾均使用 TCG 和内存文件系统，不挂载宿主磁盘、共享目录或网卡，只启用来宾回环接口。安装、建网、故障注入、加载防火墙模块及服务启动均发生在一次性来宾内。

## 准备工具和产物

- 本地 Go 工具链与已缓存的依赖。工具目录中需有 `qemu/qemu-system-x86_64.exe`、`qemu/share` 和 Alpine 7.3.9-0-virt 的 `boot/vmlinuz-virt`。
- 两代旧产物目录各需有原始 `Norain3-Setup-linux-amd64` 和 `SHA256SUMS.txt`。候选目录需有同版安装器、Linux amd64 ZIP 和摘要清单。下面示例按本地目录布局给出，复跑时按实际位置调整。
- 防火墙验收使用 Alpine 3.25.1 的 x86_64 netboot 包和 7-Zip。下面将单独提取 `nf_tables.ko` 至新建临时目录。测试工具会核对内核与模块的固定 SHA-256。省略 `-nft` 仅跳过防火墙场景，不能据此宣称已通过防火墙验收。

```powershell
$ErrorActionPreference = 'Stop'
$tools = 'old/.norain/linux-test'
$work = (New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))).FullName
$alpine = "$tools/alpine-netboot-3.25.1-x86_64.tar.gz"
if ((Get-FileHash -LiteralPath $alpine).Hash -ne 'd5bb8a55d95e9f3afd7d69460bf4cf3ec7e53a9d5d62883a205162ecf0316221') { throw 'Alpine 摘要不符' }
tar -xzf $alpine -C $work boot/modloop-virt
if ($LASTEXITCODE) { throw '提取 modloop 失败' }
& "$tools/7zip/7z.exe" e "-o$work" "$work/boot/modloop-virt" 'modules\7.3.9-0-virt\kernel\net\netfilter\nf_tables.ko'
if ($LASTEXITCODE) { throw '提取防火墙模块失败' }

$candidate = 'build/upgrade-3.0.2-dev.2/build'
$setup = 'Norain3-Setup-linux-amd64'
$zip = 'Norain3-3.0.2-dev.2-linux-amd64.zip'
$manifest = Get-Content -LiteralPath "$candidate/SHA256SUMS.txt"
foreach ($file in $setup, $zip) {
    $hash = (Get-FileHash -LiteralPath "$candidate/$file").Hash
    if ("$hash  $file" -notin $manifest) { throw "摘要不符 $file" }
}
go run ./tests/linuxupgrade -tools $tools `
    -v300 build/publish-3.0.0-2af917/artifacts `
    -v301 build/publish-3.0.1-kF8syp/artifacts `
    -candidate "$candidate/$setup" -zip "$candidate/$zip" -nft "$work/nf_tables.ko"
if ($LASTEXITCODE) { throw 'Linux 安装验收失败' }
```

## 判断结果

两个来宾均须出现 `NORAIN_UPGRADE_OK`，且宿主命令返回 0。两路串口输出可能交错，可按旧版本号核对。

- `PREFLIGHT` 检查权限不足、剩余空间 128 KiB 时旧进程和程序文件未改变。
- `REPLAY` 在程序替换后中断安装器，在原核心重新拉起后再次中断恢复程序。第三次运行保留原核心 PID。这里模拟进程中断，未模拟虚拟机断电。
- `RECOVERED` 和 `ROLLBACK` 检查占用原监听端口、新核心刚开放控制接口就崩溃、菜单冲突时，恢复旧程序、原身份和原启动参数。崩溃只注入当前来宾内本次安装器新建的候选子进程。
- `HANDOFF` 记录从调用安装器到返回成功的来宾耗时，含预检及健康检查。另行核对唯一 PID、固定 IP、候选核心摘要、配置、授权范围、暂停任务与离线对端的待验证状态。
- `FIREWALL` 验证第三方 nftables 表中的标记规则和内核规则集代次。标记规则位于无挂钩的链中，不影响数据包。`UNRELATED` 检查同一 TCP 长连接、其他应用配置及用户服务文件。
- `PASS` 还要求离线重装保持停机，并拒绝已撤销成员名单回放。此处只检查 systemd 服务文件和参数，实际服务管理器交接由 `tests/systemdupgrade` 单独验证。

## 用同一份归档验证 TUN 与活动代理

从同一批产物取安装器和 Linux ZIP。保留已校验的旧版安装器。网络测试仅在隔离来宾内创建 TUN 和 veth。虚拟机没有外部网卡，不借用宿主路由。为每个迁移场景提供一份单独的旧版安装器，同时传入两代旧版仅用于常规 TUN 交接。需要本地已有与 `tests/tunguard` 中所列摘要匹配的 Debian iproute2 及依赖包。

```powershell
$candidate = Read-Host '本轮校验过的产物目录'
$v300 = Read-Host '3.0.0 原始 Linux 安装器路径'
$v301 = Read-Host '3.0.1 原始 Linux 安装器路径'
$iproute = Read-Host '已核验的 iproute2 及依赖包目录'
$common = @('-tools','old/.norain/linux-test','-accel','tcg',
    '-candidate',"$candidate/Norain3-3.0.2-dev.2-linux-amd64.zip",
    '-setup',"$candidate/Norain3-Setup-linux-amd64")
go run ./tests/tunguard @common -v300 $v300 -v301 $v301
if ($LASTEXITCODE) { throw 'TUN 交接未通过' }
go run ./tests/tunguard @common -iproute $iproute -v300 $v300
if ($LASTEXITCODE) { throw '3.0.0 活动代理迁移未通过' }
go run ./tests/tunguard @common -iproute $iproute -v301 $v301
if ($LASTEXITCODE) { throw '3.0.1 活动代理迁移未通过' }
foreach ($fault in 'kill','interrupt') {
    go run ./tests/tunguard @common -iproute $iproute -v301 $v301 -late $fault
    if ($LASTEXITCODE) { throw "活动策略发布后的故障恢复未通过 $fault" }
}
```

已启用 Windows Hypervisor Platform 的 Windows 宿主可将 `-accel tcg` 改为 `-accel whpx`。该参数仅改变这次来宾的执行方式。测试程序不启用系统组件。迟发故障测试须先看到 `INJECT late`、`phase=starting` 和 `policy=active`，再核对原网段、出口与规则的恢复，随后用同一包升级，并验证另一个网络的控制连接、STUN、ICE 和文件摘要。只有最终出现 `TUN_GUARD_PASS` 且命令退出码为 0 才通过。

整机断电实验见 [持久盘冷启动验收](../powerloss/README.md)。独立运行源代码单元测试见 [离线 Linux 测试](../linuxchecks/README.md)。
