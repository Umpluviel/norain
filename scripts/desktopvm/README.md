# Linux 桌面离线来宾验证

在 Windows amd64 验证机上从源码顶层运行。验证器只使用本地文件，无网卡的 Linux 来宾使用内存根目录。宿主不安装系统包、不启动本机窗口。正常使用 Linux 桌面只需要本机可用的 X11 或 XWayland 会话，以及带 Tk 8.6 的 `/usr/bin/wish8.6` 或 `/usr/bin/wish`。以下额外资源仅供测试。

## 离线输入

- `-tools` 指向项目 Linux 测试工具目录，含 `qemu/qemu-system-x86_64.exe`、`qemu/share`、`7zip/7z.exe`、`7zip/7z.dll` 和 `boot/vmlinuz-virt`。7-Zip 和内核 SHA-256 见 main.go，与 TUN 来宾一致。使用预先核验的本地 QEMU。
- `-packages` 指向独立 Debian 包缓存。运行 `go run -mod=vendor ./scripts/desktopvm -list` 可列出各缓存文件名、SHA-256 和 Debian 镜像相对路径。缓存来源为 [Debian 软件仓库](https://deb.debian.org/debian/) 的 bookworm 12.15 版 amd64 主仓，匹配 `main/binary-amd64/Packages.xz` 的 SHA-256 `9e0b5aabb2465b3d2e7a7fe27f9913846277833f7a2826e7767acccff5b588c5`。首次准备时使用 [Debian 发行密钥](https://ftp-master.debian.org/keys.html) 核对 Release.gpg 的两份归档签名与一份稳定版签名。旧版本迁出镜像时可从 [Debian 快照](https://snapshot.debian.org/) 查找相同文件并按清单验证。
- 验证器逐包复核摘要，只解析 `data.tar.xz`，不运行包安装脚本。Tk、Xvfb、文泉驿字体等存于来宾镜像。XGB 仅在临时 GOPATH 下编译 X11 取证助手。它们均不写入产品源码依赖或二进制发布包。

## 运行

~~~powershell
go run -mod=vendor ./scripts/desktopvm -tools $tools -packages $packages -output $newReport -desktop $linuxDesktop
~~~

`-output` 指向新的报告目录。若省略 `-desktop`，则离线编译当前源码的 Linux amd64 桌面程序。加上 `-screenshot $newPNG` 可在报告目录之外保留单独截图。验证器拒绝覆盖已有报告文件和截图。

1. QEMU 使用 `-nic none`、单次启动的 initramfs 和禁用 TCP 的 Xvfb。来宾只启用回环接口。Tk 探针检查窗口映射和中文字体。
2. `TestDesktopTkControls` 通过真实 Tk 事件驱动临时身份连接 S1、切换展示模式、选择 QUIC、校验设置、启停本地代理、断开及退出。同一来宾执行 TestDesktopLoopback 检查节点保存与移除、修改配置后重新预览、授权前拒绝、批准后经 TCP 与 QUIC 分别上传 6 字节及接收 5 字节。另覆盖无图形环境诊断、服务归属、界面消息以及计量。此步骤独立编译当前源码测试，不能单凭它断言指定桌面发布文件可启动。
3. 另行创建来宾内临时身份并实际运行指定桌面文件。X11 助手检查 Norain 顶层窗口已映射，读取窗口像素，发送标准 `WM_DELETE_WINDOW`。脚本核对进程退出状态、无残留节点运行记录。该实物冒烟测试覆盖启动、窗口和关闭，详细交互由上一步验证。
4. 报告包括 `desktop.log` 和 `desktop.json`。后者记录 `status`、`nic`、`external_desktop`、`checks` 和多项 SHA-256。`desktop` 是实测可执行文件的摘要。截图可含来宾时间，重复执行会产生不同的截图摘要。常规失败或成功时临时来宾文件均由验证器清理。

范围限于 Linux amd64 的 Xvfb 环境。没有实测物理显示器、其他桌面环境、原生 Wayland 或真实用户网络。