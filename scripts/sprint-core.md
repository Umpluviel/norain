# Norain 1.0.0-rc3 便携包

**RC3 原生代理试用版**　请先阅读[本地代理与自动切换说明](docs/sprint/rc3-proxy.md)。使用 `norain proxy forward --protocol direct --listen 127.0.0.1:12080` 可先在本机试用 HTTP 和 SOCKS5。远端代理可选 `hy2`、`trojan` 或 `auto`。以下 RC2 验收记录及虚拟机说明仅供历史参考，本轮实测范围以 RC3 说明为准。

本包适用于 Windows x64 或 Linux x86-64。解压至新目录，在包含 `dist` 和 `configs` 的目录打开终端。程序可以直接运行。以下命令只检查配置并显示版本，不会启动服务或更改系统设置。

## Windows PowerShell

```powershell
$bin = '.\dist\windows-amd64'
& "$bin\norain.exe" --version --json
& "$bin\norain-desktop.exe" --dry-run --json | Out-String
& "$bin\norain.exe" check --config .\configs\minimal.toml --json
& "$bin\norain-server.exe" check --config .\configs\server.toml --json
& "$bin\norains.exe" client check --config .\configs\advanced.toml --json
```

## Linux

```sh
bin=./dist/linux-amd64
"$bin/norain" --version --json
"$bin/norain-desktop" --dry-run --json
"$bin/norain" check --config ./configs/minimal.toml --json
"$bin/norain-server" check --config ./configs/server.toml --json
"$bin/norains" server check --config ./configs/advanced.toml --json
```

成功时配置检查会返回 `"valid":true`。客户端使用 `norain`，服务端使用 `norain-server`。双角色程序 `norains` 可分别用 `client` 和 `server` 子命令。运行程序时添加 `--help` 查看完整用法。

## 桌面程序与安装

桌面预览命令应报告 `applied=false`。要打开独立桌面窗口，在 Windows 执行 `& "$bin\norain-desktop.exe"`，在 Linux 执行 `"$bin/norain-desktop"`。Linux 需 X11 或 XWayland 图形会话及 Tcl/Tk 8.6 的 wish，运行时不随包分发。无图形环境可继续使用命令行。

完整交付的 `dist` 还包含两个离线安装助手，仅管理三个命令行组件，Windows 另含登录设置助手。安装器未签名，未在真实系统安装或卸载。操作前核对 `dist/installer-checksums.txt`。旧版 `1.0.0-rc2` 仍由同版安装器维护，禁止直接覆盖。参阅源码包内的 `cmd/setup/README.md`。

## 从配置检查进入实验

Windows 版 [代理操作指南](docs/sprint/proxy.md) 和 [状态检查](docs/sprint/status.md) 使用 PowerShell 7.3 及以上版本。先将 `dist\windows-amd64` 下的 `norain.exe` 和 `norain-server.exe` 复制到同一新实验目录。所有实验窗口均先进入该目录，再按指南生成临时身份、限定目标并申请授权。客户端和服务端的身份目录需分开保管。

Linux 若已有临时实验身份，可在解压根目录使用以下命令。将 `lab/C1` 换成实际的客户端身份目录。最后一条命令会启动本机 Web 控制台，按 Ctrl+C 停止。

```sh
./dist/linux-amd64/norain monitor overview --home lab/C1 --json
./dist/linux-amd64/norain gui --home lab/C1 --no-open
```

## 文档索引

- [跨机计量](docs/sprint/rc2-remote.md)、[复用和数据报](docs/sprint/nrp-mux.md)、[转发](docs/sprint/rc2-forward.md)、[DNS 与分流](docs/sprint/dns.md) 和 [HY2](docs/sprint/hy2.md) 说明协议范围和对应验证。
- [Windows 虚拟网络](docs/sprint/windows-tun.md)、[Linux 虚拟网络](docs/sprint/tun-linux.md) 和 [独立桌面](docs/sprint/desktop.md) 说明运行条件和限制。
- [本轮验收与边界](docs/sprint/rc2-evidence.md) 对照 59 项目标与实测记录。

- [代理操作指南](docs/sprint/proxy.md) 与 [状态检查](docs/sprint/status.md) 说明如何启动和观察授权连接。
- [NRP 出口与 QUIC 可靠流](docs/sprint/nrp.md)、[传输](docs/sprint/transport.md) 和 [路由](docs/sprint/routing.md) 说明如何选择传输方式及配置目标限制。
- [文件](docs/sprint/files.md)、[多协议](docs/sprint/multiprotocol.md)、[互操作](docs/sprint/interop.md) 和 [跨机实验范围](docs/sprint/remote.md) 记录各项验证的条件和边界。
- [依赖与许可证](docs/sprint/dependencies.md) 说明程序使用的第三方模块及随包许可文件。

运行包中的部分相对链接指向源码文件。历史记录可能指向上一轮的 `dist` 和 `evidence`，请在相应历史版本交付中查看。请解压与平台归档同目录的 `norain-1.0.0-rc3-source.zip`，在其 `docs/sprint` 下打开同名文档查看源码链接，并在源码根目录执行 Go 测试命令。验证日志位于完整交付目录的 `evidence/rc2`。

## 核对交付文件

单个平台解压后的 `SHA256SUMS` 涵盖包内程序、文档和配置。完整交付根目录的 `SHA256SUMS` 还涵盖验证记录和归档，`dist/SHA256SUMS` 记录八个程序，`dist/rc2-checksums.txt` 记录三个归档，`dist/installer-checksums.txt` 记录两个安装器。校验归档时先进入 `dist`。在 Linux 运行 `sha256sum -c rc2-checksums.txt installer-checksums.txt`，Windows 可使用以下命令。

```powershell
Get-Content .\rc2-checksums.txt,.\installer-checksums.txt | ForEach-Object {
    $hash, $file = $_ -split '  ', 2
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $hash) {
        throw "SHA-256 mismatch: $file"
    }
}
```

完整交付的 `evidence/rc2` 目录内，先打开 `delivery.json` 查看汇总。通过计数包含子测试，跳过项单列，源码重建时重复执行的测试不重复计数。`build.json` 记录离线重建结果，`packages.json` 核对两个程序包，`e2e-go.json` 记录 Windows 解压程序的回环测试，`linux-guest.json` 记录 Linux 配置和测试结果，`cross.json` 记录通过虚拟串口进行的双向文件传输，`timings.json` 记录各阶段耗时（秒）。`inputs.sha256` 的相对路径以解压后的源码目录为准。`linux-capacity.md` 解释早期彩排中临时文件系统写满及调整来宾内存的依据。

在 `e2e-go.json` 中查看 `nrp_proxy` 和 `quic_proxy`。两组测试分别经 TCP 和 QUIC 可靠流传递 HTTP CONNECT、SOCKS5 隧道内的 HTTPS 请求。两次回显逐字节核对，连接仍活跃时比对两端流量计数，撤销后确认连接关闭且新请求得到 HTTP 403。QUIC 组还要求出口的 TCP 业务流量为零。两组控制连接均使用 TCP。

## 离线复验

解压完整交付中的 `dist/norain-1.0.0-rc3-source.zip`，从源码根目录运行。使用 Go 1.27.5 和随包的 vendor 依赖。先在 Windows PowerShell 执行 `$env:GOPROXY='off'` 和 `$env:GOTOOLCHAIN='local'`，或在 Linux 执行 `export GOPROXY=off GOTOOLCHAIN=local`。

```sh
go run -mod=vendor -trimpath ./cmd/verify
```

该命令在当前源码目录重新生成 `dist` 和 `evidence/rc2`。在 Windows 上会从新生成的归档解压并运行客户端和服务端。需要重复执行进程测试时，在构建后运行 `go run -mod=vendor -trimpath ./cmd/verify -e2e-only`。

在 Windows x64 上进行额外的 Linux 来宾及跨系统回归，需提前按源码内 `scripts/linuxvm/README.md` 准备本地内核与 QEMU。执行 `pwsh -NoProfile -File scripts/sprint-core.ps1` 即可在 `.norain/sprint-rc2` 下新建独立快照，生成程序包和验证记录。正式复验还需按 `scripts/desktopvm/README.md` 将离线测试包放在 `.norain/desktop-lab`，按 `scripts/linuxvm/README.md` 准备 TUN 来宾测试所需的 7-Zip 和 Alpine 原包。添加 `-Final` 将经过验证的文件另存至尚不存在的 `build/sprint-rc2`。回归使用回环与无网卡虚拟机，验证范围不含真实异地网络或桌面登录行为。
