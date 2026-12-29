# Windows 系统级隔离验收

本目录由宿主工具和来宾脚本组成。宿主使用 Windows x64、PowerShell 7、QEMU 与 IMAPI2 制作临时测试光盘。请勿在宿主或业务节点手工运行 `Guest.ps1`、`Install.ps1`、`Network.ps1`。来宾脚本需要专用 SMBIOS、测试机名、光盘、管理员账户及受限虚拟磁盘。没有外部网络接口、端口转发、宿主共享目录或物理直通。两块网卡分属两个独立的 QEMU 内部 hub。

只有在有权使用对应微软评估版并接受许可后，才可制作评估机的临时无人值守光盘。每次验收使用随机生成的来宾密码。引导 ISO 和系统盘仅供本次私有实验，测试结束后清理。不得将镜像、来宾密钥或密码放入源码包。每个版本在一个新建的写时复制磁盘上运行，绝不复用另一个版本的安装状态。

验收时保留串口结果，记录基线、安装器和 ZIP 摘要、虚拟机启动次数、每阶段耗时，以及命令退出状态。安装成功还需检查登录后的真实进程和系统资源。单元测试、仅提取载荷或使用临时目录进行的安装器测试不能替代这里的复测。

## 准备

从[微软评估中心](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025)取得有权使用的英文桌面体验评估介质。脚本只认可本次验证的 ISO、7-Zip、QEMU 和 qemu-img 摘要，详见 `Run.ps1` 和 `Machine.ps1`。镜像名为 `26100.32230.260111-0550.lt_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso`，索引 2。来宾无联网激活和在线更新步骤。宿主不会挂载评估 ISO。先验证微软安装程序签名，再为新建的 48 GiB 稀疏盘准备安装光盘。

安装工具目录与 [Linux 来宾](../linuxupgrade/README.md) 相同。准备随 QEMU 11.2.0 分发的 `qemu-img.exe`，无需在宿主安装驱动。所有输出目录必须是新建路径，路径不含逗号。下例使用 PowerShell 7，从源码根目录运行。变量均指向本机文件。先阅读并接受相应评估许可，只有获得授权时才可以向准备命令传入 `-AcceptEvaluation`。

```powershell
$ErrorActionPreference = 'Stop'
$lab = Read-Host '本次专用实验目录的绝对路径'
$tools = Read-Host '包含 7zip 和 qemu 子目录的工具根目录'
$img = Read-Host 'qemu-img.exe 文件路径'
$iso = Read-Host '本次验收所用的评估 ISO 路径'
$common = @{ Tools=$tools; ImageTool=$img; Accel='whpx' }
./tests/windowsguest/Run.ps1 @common -Action Probe -Output "$lab/probe"
./tests/windowsguest/Run.ps1 @common -Action Prepare -Output "$lab/base" -InstallationISO $iso -AcceptEvaluation
```

硬件加速不可用时可显式选择 `-Accel tcg`。不要在承载业务的主机上启用新的虚拟化组件。准备成功需同时有 `NORAIN_WINDOWS_READY`、来宾正常关机和 `system.sha256`。后续实验每次重新核对基础盘摘要。通过 QMP 管道记录的 `info network` 只应有两个独立的内部 hub，`info block` 列出测试磁盘和只读光盘。没有外部监控端口。

## 复测

每个产物目录放置对应的 `Norain3-Setup.exe`、`Norain3-<版本>-windows-amd64.zip` 和 `SHA256SUMS.txt`。正常安装与断电实验分别使用独立覆盖盘。下例另编译一个仅在来宾中运行的注册表单元测试，需预先缓存 Go 依赖。实际安装、程序摘要核验和系统资源测试始终使用光盘上的交付包。

```powershell
$versions = @{
    '3.0.0' = Read-Host '3.0.0 目录'
    '3.0.1' = Read-Host '3.0.1 目录'
}
$candidate = Read-Host '3.0.2-dev.2 产物目录'
./tests/windowsguest/Run.ps1 @common -Action Test -Baseline Unicode -Output "$lab/unicode" -ParentDirectory "$lab/base" -Candidate $candidate
foreach ($v in '3.0.0','3.0.1') {
    $inputs = @{ Action='Test'; Previous=$versions[$v]; Candidate=$candidate; Baseline=$v; ParentDirectory="$lab/base" }
    ./tests/windowsguest/Run.ps1 @common @inputs -Output "$lab/$v-system" -LoginUnit
    foreach ($pct in 81,96) {
        ./tests/windowsguest/Run.ps1 @common @inputs -Output "$lab/$v-cut-$pct" -CutAt $pct
    }
}
```

| 实验 | 必需证据 |
| --- | --- |
| 中文目录 | 直接使用候选包，在英文来宾内选择带中文与空格的程序目录和配置目录，复核桌面、开始菜单快捷方式，实际打开快捷方式并进行运行中覆盖安装，串口以 `NORAIN_WINDOWS_UNICODE_OK` 结束 |
| 系统级交接 | 原版和候选版安装窗口、冲突回滚、实际桌面与 CLI、重启和 HKCU Run、自启开关、子网络限制、系统资源与第三方状态均通过，串口结尾为 `NORAIN_WINDOWS_OK` |
| 81% 断电 | 原程序仍在、配置锁已取得且事务存在。冷启动后由原安装程序界面恢复，再用同一包升级 |
| 96% 断电 | 新程序和原程序备份均可核验、写入锁已释放。冷启动后校验原身份、原版本、单实例及再次升级 |

注入断电时，测试程序在未修改的安装器事务进度回调上等待，宿主仅终止自己创建的 QEMU 子进程。强制断电与正常关机分开记录。冷启动前复核原盘摘要，保留 `guest.log` 和 `cold-guest.log`。需要同时观察 `RECOVERED`、`REUPGRADED`、`NORAIN_WINDOWS_POWER_OK` 及基础盘摘要不变。系统测试的 TUN 交接调用同一安装包的事务入口，普通安装、失败回滚、重启登录和断电后恢复通过真实界面执行。

原版 3.0.1 在英文系统上把快捷方式目标设为中文路径时，可能在 95% 报错。原版升级组使用 `Program bin` 和 `设备 profile`，单独的候选包首次安装组使用 `程序 bin` 和 `设备 profile`。输入框由 Windows UI 自动化定位，再按安装器的进程号与控件类型校验窗口句柄，读取或写入原生文本框。只有首次安装由脚本填写目录。后续每次安装都要确认安装器自动识别了原路径。测试不依赖桌面焦点或屏幕坐标。

仅保留不含敏感内容的验收结果。发布前排除系统盘、密码、无人值守文件、光盘、界面转储及所有实际配置。该实验不涵盖物理存储损坏、驱动差异、其他版本 Windows 或公网环境。
