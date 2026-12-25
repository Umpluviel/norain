# Linux 隔离回归

在仓库根目录运行，使用 Go 1.27.5 和仓库内的 vendor 依赖。Windows 和 Linux 均能生成镜像。运行来宾机还需要本地 QEMU 和指定的 Linux 内核，无需把工具安装为系统组件。默认工作目录为 `.norain/linux-test`。

## 生成镜像

仅复验 G01 安装、回退与打包逻辑时，可使用下列独立命令。它不依赖 `dist` 或原始安装包，不启动业务节点。来宾机只运行 `cmd/setup`、`internal/platform`、`cmd/package` 的测试。需要以下说明中的本地内核和 QEMU。

```powershell
go run -mod=vendor -trimpath ./scripts/linuxvm -setup-only -tools .norain/linux-test -work .norain/g01-vm -evidence .norain/g01-vm/report
```

该模式生成 `setup.cpio.gz` 和 `linux-setup.json`、`linux-setup.txt`。日志中应有 `NORAIN_VM_SETUP_ONLY`、三个测试包的完成记录和 `NORAIN_VM_PASS`。配置检查数为 0，不能用它替代完整来宾验证。加上 `-prepare` 时只生成镜像。

### 完整回归

先确认 `dist/norain-1.0.0-rc2-linux-amd64.tar.gz` 和 `dist/linux-amd64/` 来自同一次构建。需要重新生成时，依次运行 `go run -mod=vendor ./cmd/build` 和 `go run -mod=vendor ./cmd/package`。

```powershell
go test -mod=vendor ./scripts/linuxvm
go run -mod=vendor ./scripts/linuxvm -prepare
```

`-prepare` 只生成 `test.cpio.gz`，不启动虚拟机，也不写入验收报告。可用 `-work DIR` 更换工作目录。`-tools DIR` 指定包含 `boot/` 和 `qemu/` 的工具目录，默认与工作目录相同。驱动按 Linux amd64、CGO 关闭的构建条件运行 `go list`，交叉编译每个含测试的包。发现或编译失败时立即停止镜像交付。

镜像生成、来宾机执行和宿主机日志复核共用一份 `manifest.json`。镜像内程序与配置直接取自发行包。四个程序的 SHA-256 需与解包前已有的本地程序逐一相符。测试程序保留各自在模块内的相对目录，支持同名包和多层目录。

发现和编译测试包均使用 `-tags=norain_setup,norain_fixture`，包括默认构建会跳过的 `cmd/setup`。安装器测试使用临时 HOME 和测试载荷。来宾机内的四个程序来自 `dist`，与从当前源码编译的测试程序分开核对。该验证不运行下载的安装器，也不验证桌面登录。

## 运行无网卡来宾机

以下是已记录的 Windows 依赖版本，验证命令不会联网下载。工具与内核存放在工作目录内。

1. 从 [QEMU Windows 发布页](https://qemu.weilnetz.de/w64/) 获取 qemu-w64-setup-20261218.exe。核对 SHA-512 为 ce9e978ccf715a9cb987c7097ce7e99eb60567af771672eb215895943e89e3e0fa86dafa21394cd4dcfcb9b3f796515c43daa3dd1bef8983917bcc0466a6d2c8。用 7-Zip 提取到临时目录下的 qemu 子目录，保留 DLL、share 和 qemu-system-x86_64.exe。
2. 从 [Alpine 3.25 发布目录](https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/) 获取 alpine-netboot-3.25.1-x86_64.tar.gz。核对 SHA-256 为 d5bb8a55d95e9f3afd7d69460bf4cf3ec7e53a9d5d62883a205162ecf0316221。仅提取 boot/vmlinuz-virt 到临时目录，保留 boot 目录结构。
3. 运行 `go run -mod=vendor ./scripts/linuxvm`。命令重新生成镜像，检查内核 SHA-256，随后以 TCG 和两个虚拟处理器启动来宾机。完整回归分配 1536 MiB RAM，安装器专项和跨系统文件测试仍用 1024 MiB。完整回归会在启动时和 NRP 测试前记录 `/tmp` 的文件系统总容量与可用字节。详见[容量对照记录](capacity.md)。`-nodefaults -nic none` 禁用默认设备和网卡，不配置磁盘或共享目录。仅来宾机中的 PID 1 会启用来宾机回环设备、执行测试并关闭来宾机。每个测试包最多运行 5 分钟，整次 QEMU 进程最多运行 15 分钟。

## 完整交付追加的 TUN 来宾测试

`scripts/sprint-core.ps1` 另运行 `go run -mod=vendor -trimpath ./scripts/tunvm -tools .norain/linux-test -output evidence/rc2/tun`。此命令限 Windows，输出目录不得已有 `tun.json`。在与 boot 目录同级的位置保留上述 Alpine netboot 原包和 `7zip/7z.exe`、`7zip/7z.dll`。解压模块前脚本按源码中的 SHA-256 核对工具和模块镜像。仅来宾加载 TUN 模块，宿主网络保持原状。判据见 [Linux 虚拟网络](../../docs/sprint/tun-linux.md)。

## 复核结果

默认输出在 `evidence/rc2/linux-guest.txt` 和 `evidence/rc2/linux-guest.json`，可用 `-evidence DIR` 另选目录。启动前失败时不会更新旧证据。请同时核对本次命令退出码、报告中的发行包摘要与以下记录。

- 四个程序各自的 SHA-256、版本和角色。桌面程序另行核对 `--dry-run --json` 没有应用配置、访问网络或打开浏览器。客户端、服务端以及 `norains client`、`norains server` 分别检查 minimal、features、advanced、routing，共 16 次。配置规范和路由样例从 Linux 归档读取。来宾机的 `internal/app` 测试包含 `TestC17ProxyExitLifecycle`，复验两种应用入口的 HTTPS 请求和授权生命周期。
- 临时实验身份、服务端配置生效、两台客户端登记、节点互查、停止和配置回退。
- 每个已发现测试包的开始、Go 测试通过和进程正常退出记录，按清单顺序逐项匹配。缺失、重复、错序和显式失败均不能通过。总通过标记只能出现一次。

## 可选的跨系统双向文件验证

在 Windows amd64 的仓库根目录运行以下命令。需先准备上述 QEMU 和内核，以及同一次构建生成的 `dist/windows-amd64/norain.exe`、`dist/linux-amd64/norain` 和 `dist/SHA256SUMS`。

```powershell
go run -mod=vendor -trimpath ./scripts/linuxvm -cross -tools .norain/linux-test -work .norain/cross-test -evidence evidence/rc2
```

`-cross` 单独制作临时镜像，仅运行跨系统文件验证，不能与 `-prepare` 合用。两个客户端的 SHA-256 必须与清单一致。宿主机和来宾机各自生成临时身份，一次性 CA 为两端公钥签发客户端证书。私钥始终留在原系统，Windows 由当前用户的 DPAPI 保护，Linux 保存在来宾机内存文件系统。临时目录在程序退出时清理。

QEMU 保持 `-nodefaults -nic none`，额外的 virtio 串口传递测试控制消息和两端间的 NRP 加密字节流。测试进程只监听各自系统的 `127.0.0.1` 临时端口。Windows C1 和 Linux C2 轮流主动请求文件写入和读取权限。对方测试进程核对申请方、目标、动作和待审状态后逐项批准。每端主动上传 131,085 字节，再下载对端预置的 98,311 字节，使用中文路径和独立随机数据。

检查 `cross.json` 中的 `windows_initiated` 和 `linux_initiated`，并复核 `cross.txt` 的来宾串口记录。四次传输都要满足授权编号一致、任务完成、字节数准确、TLS 1.3、直接路径、双方独立 SHA-256 相同。程序还会检查两个客户端退出结果、来宾完成标志与 QEMU 退出码。

若本地 TCP 连接在收尾时复位，`*_initiator_tcp_close` 或 `*_responder_tcp_close` 会记录 Windows 的 `WSAECONNRESET` 或 Linux 的 `ECONNRESET`。仅当复位来自本次测试节点的 TCP 读取、双向都有数据、串口两端都收到正常结束帧且完整业务结果通过核对时才允许这个告警。串口复位、异常帧、缺失回执或文件不一致均会失败。

两种模式均运行真实 Linux 内核，用户空间为专用测试程序。没有桌面、服务管理器、外部网卡或普通用户会话。跨系统模式只覆盖单机内的客户端到客户端传输，不能推断真实局域网、异地设备、中继、跨机吞吐或长时间稳定性。
