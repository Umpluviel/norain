# 离线运行 Linux 原生 Go 测试

从源码包解压后的仓库根目录运行，工作目录应包含 `go.mod`。示例使用本机已经准备好的工具目录，可换成外部绝对路径。

```powershell
go run ./tests/linuxchecks -tools old/.norain/linux-test -out build/acceptance-r2-final/linux-checks
if ($LASTEXITCODE) { throw 'Linux 原生测试未全部通过' }
```

宿主需要本地 Go 工具链及已缓存的项目依赖。请先准备下列离线文件，脚本不会下载工具。

| 相对于 `-tools` 的路径 | 用途 |
|---|---|
| `qemu/qemu-system-x86_64.exe` | Windows 宿主的 QEMU，Linux 宿主使用同路径下无扩展名的可执行文件 |
| `qemu/share/` | QEMU 固件与数据文件 |
| `boot/vmlinuz-virt` | Alpine 3.25.1 x86_64 的 7.3.9-0-virt 内核，SHA-256 为 `e0d2b6564c86a6979191387635e362b980ae948046dc0e4c85112064245adea2` |

## 执行范围

每次运行使用空临时目录。宿主按 Linux amd64、关闭 CGO 的目标执行 `go list` 和 `go test -c`，重新生成 `cmd/norain`、`installer/linux/internal/upgrade` 和 `internal/...` 中所有含测试文件的包。Go 可复用与当前源码匹配的构建缓存。工具不加载此前生成的测试文件，也不读取测试结果缓存。宿主编译最多并行两个包。

工具启动一个 768 MiB、两个虚拟 CPU 的 QEMU TCG 来宾，使用 `-nodefaults -nic none`，不连接磁盘、共享目录和宿主网络。来宾要求只有回环接口，为每个测试包单独分配临时主目录及临时文件目录，串行执行各包。资源归属测试使用一次性来宾内的跨用户进程。涉及公网的 `TestWAN*` 全部列为 `DISABLED` 并在运行前排除，宿主环境变量和节点凭据不会传给测试进程。

安装事务包必须有 `TestPowerLoss*` 通过，日志会列出这些主测试和子测试。它们覆盖同步失败、锁持久性和重入等环节。来宾使用内存文件系统，此项测试不模拟整机掉电后持久磁盘的实际状态。独立的 `SUPPLEMENTAL identity` 检查临时身份的私有存储、邀请、权限与撤销，不计入包测试数量。

## 判定和复核

`-out` 指定日志目录，每次创建新的 UTC 时间戳日志。省略时仅向终端输出。日志包含实际包名、来宾程序和测试二进制的 SHA-256、各包结果、失败详情、禁用项和总计。`SUMMARY` 中的 `tests_passed` 为主测试数，`subtests_passed` 单独计数，`power_loss_passed` 已包含在主测试内。

每包最多运行 5 分钟，QEMU 整体上限为宿主计时 15 分钟。出现未通过的测试、未预期的跳过、测试输出缺失或来宾异常退出，宿主命令均返回非零。验收通过需同时看到 `NORAIN_CHECKS_OK`、宿主末行 `PASS` 和退出码 0。工具不自动重试，重新运行会保留原日志。
