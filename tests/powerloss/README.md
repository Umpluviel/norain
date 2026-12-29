# Linux 安装器断电恢复验收

在 Windows 上从仓库根目录运行，使用已缓存的 Go 工具链、依赖和离线测试工具。每次测试创建专属的 128 MiB ext2 虚拟盘和新身份。QEMU 只连接该文件，关闭网卡、监视器和共享目录。来宾只启用回环接口。主机看到约定的串口标记后，仅终止本次创建的 QEMU 子进程，并用同一块临时盘冷启动。每次启动限时八分钟。

测试工具默认从 `old/.norain/linux-test` 读取 QEMU、`boot/vmlinuz-virt`、Alpine 3.25.1 netboot 包及 7-Zip。可用 `-tools` 指定相同布局的目录。`-v300` 和 `-v301` 接受两代 Linux 安装器的文件路径。执行前校验安装器、QEMU 主程序、内核、modloop 和解包工具的固定摘要。

## 完整矩阵

在 PowerShell 中将 `$build` 设为待验收的构建目录。摘要来自已核对的发布清单。

```powershell
$build = Read-Host '3.0.2-dev.2 产物目录'
$file = 'Norain3-Setup-linux-amd64'
$matchesForSetup = @(Get-Content -LiteralPath "$build/SHA256SUMS.txt" |
    Where-Object { $_ -match '^[0-9a-f]{64}\s+Norain3-Setup-linux-amd64$' })
if ($matchesForSetup.Count -ne 1) { throw '缺少唯一的安装器摘要' }
$digest = $matchesForSetup[0].Substring(0, 64)
foreach ($mode in 'sync','async') {
    go run ./tests/powerloss -candidate "$build/$file" -sha256 $digest -scenario all -mount $mode
    if ($LASTEXITCODE) { throw "断电验收失败 $mode" }
}
```

默认只运行 `switching`，采用 `-mount sync` 和 `-accel tcg`。可用 `-baseline 3.0.0` 或 `-baseline 3.0.1` 限定一个旧版本。宿主已具备 Windows Hypervisor Platform 时，可显式指定 `-accel whpx`。测试工具不会安装驱动或启用系统功能。

| 场景 | 断电时机 | 冷启动时的证据 |
| --- | --- | --- |
| `stopping` | 安装进度 55%，已记录原启动参数，尚未取得写入锁 | 原核心仍在原位，暂存候选与校验程序的摘要相同，旧日志的 inode 有效 |
| `locked` | 安装进度 60%，已持有核心锁和配置写入锁 | 原程序未替换，写入锁与凭据指向同一 inode，原核心可用 |
| `switching` | 安装进度 76%，新程序已替换 | 原程序备份可验，写入锁和事务凭据指向同一 inode，链接数为 2 |
| `starting` | 安装进度 90%，已释放写入锁 | 写入锁和事务凭据均消失，切断前未观察到候选核心进程 |
| `double` | 先在 76% 切断，首次恢复写入 `restoring` 日志后再次切断 | 第三次启动读到 `restoring`，新程序和旧备份仍在，恢复可重入 |

在 `starting` 场景中，来宾需要启用权限事件的 fanotify 支持。身份校验完成后，来宾仅对本次测试盘上的候选核心文件设置 `FAN_OPEN_EXEC_PERM`，等待下一次启动请求。此举避免第二个虚拟 CPU 在进度输出和读取之间抢先启动核心。仍需看到 90% 进度、`starting` 日志、两个锁名消失和进程检查通过。测试不会修改安装器、程序文件权限或启动参数。

初始身份建立后、运行旧版节点之前，来宾将基线写盘。运行旧版和安装器后，测试工具不再同步文件、修盘或删除锁。只读解析器直接检查本次测试盘上的目录项、inode、链接数、删除时间和分配位。它只适用于这里构造的单块组文件系统。主机始终启用写穿缓存。来宾分别以同步模式和内核默认的异步模式挂载 ext2，并通过 `statfs` 确认挂载标志。

异步挂载额外覆盖一种故障。目录项与 inode 已写入，分配位图仍可能把该 inode 标记为空闲。即使新文件内容与摘要可读，再次分配也会发生冲突。每次强制断电后，必须出现 `DISK_AFTER_CUT` 且 `profile_and_core_metadata_consistent=true`。内核报告文件系统错误时，工具会判定失败。运行中读取的 `RAW pre-cut` 只用于诊断，断电后的只读盘面和实际冷启动均需通过。

每种挂载模式要求进程退出码为 0，十组都有 `PASS`，末尾出现 `NORAIN_POWERLOSS_OK`。每组均须执行真实的 `--recover`，核对旧程序、配置指针、设备密钥、成员表和 README 的摘要，再用**同一安装器**重新升级并校验切换前后的候选核心摘要相同。两次启动均需核对单一实例、原参数、固定 IP 和成员版本，且无未清理的安装事务。两种模式合计 24 次非正常断电、44 次来宾启动。为避免 TCG 模拟的 IO-APIC 计时器在进入用户空间前自检失败，来宾内核使用 `noapic`。未改变宿主启动参数、虚拟磁盘或缓存方式。

## 诊断入口

- `go run ./tests/powerloss -original` 使用最初的 3.0.1 和首批候选复现 76% 断电流程。也支持显式指定候选安装器及摘要。跳过额外的来宾锁查询和再次升级。
- `go run ./tests/powerloss -probe` 在另一块全新虚拟盘上对比只同步目录、建硬链接前同步文件、建硬链接后同步文件三种情况。该实验不运行安装器，不计入验收。

覆盖范围限于虚拟机掉电及同盘恢复，不覆盖物理介质损坏、宿主断电或其他文件系统的持久性保证。
