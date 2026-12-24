# Norain 1.0.0-rc1 安装助手

适用 Windows 和 Linux 的 x86-64 设备。仅安装到当前用户目录，无需管理员权限或 `sudo`。**安装器未签名，尚未运行测试。** 请先在获授权的隔离环境中使用。

|平台|安装器|默认目录|
|---|---|---|
|Windows|[norain-1.0.0-rc1-windows-amd64-setup.exe](https://github.com/Umpluviel/norain/releases/download/1.0.0-rc1/norain-1.0.0-rc1-windows-amd64-setup.exe)|`%LOCALAPPDATA%\Norain\bin`|
|Linux|[norain-1.0.0-rc1-linux-amd64.run](https://github.com/Umpluviel/norain/releases/download/1.0.0-rc1/norain-1.0.0-rc1-linux-amd64.run)|`~/.local/bin`|

同时下载 [SHA256SUMS-installers](https://github.com/Umpluviel/norain/releases/download/1.0.0-rc1/SHA256SUMS-installers)。运行前核对同名文件的 SHA-256，摘要不一致时停止。Windows 可用 PowerShell 的 `Get-FileHash -Algorithm SHA256 .\norain-1.0.0-rc1-windows-amd64-setup.exe`，Linux 可用 `sha256sum norain-1.0.0-rc1-linux-amd64.run`。

## Windows

1. 双击安装器，选择客户端 `norain`、服务端 `norain-server` 或双角色程序 `norains`，可多选。按需勾选用户 PATH 和登录自启，单击“安装”。
2. 登录自启默认打开控制台。安装后单击“启动设置”，或在已加入 PATH 的新终端运行 `norain-settings`。也可直接打开安装目录中的 `norain-settings.exe`。
3. 更改组件时重新打开同一版安装器，取消勾选会移除对应组件。全部卸载前先退出运行中的程序和设置窗口，单击“卸载全部”并确认。

高级设置保存在 `%LOCALAPPDATA%\Norain\login.json`。开启登录自启后使用当前用户的 `NorainConsole` 登录项。可选本机 HTTP 代理、组网连接和静默启动。代理仅监听回环地址，需指定一个允许的目标。组网需已有客户端身份目录，绑定和对端地址须同为回环或同为私有局域网地址，且地址族一致。服务端默认关闭 GUI。细节见[启动逻辑](launch_windows.go)。

**保留原来的控制台模式**　只勾选登录自启，取消自动代理和组网。服务端默认不开启 GUI，单装服务端时先完成安装，再在启动设置中选择已启用 GUI 的节点目录或静默代理。

**自动代理**　填写本机端口和一个允许访问的目标，例如 `example.org:443`。应用程序需要自行选择这个 HTTP CONNECT 代理。系统代理、DNS 与路由保持不变。单独使用代理且未指定节点目录时，运行记录保存在 `%LOCALAPPDATA%\Norain\proxy`。

**自动组网**　选择客户端或双角色版，填写已有客户端节点目录、本机 IP 和 `设备ID@IP:端口`。本机回环示例为 `127.0.0.1` 和 `S1@127.0.0.1:4567`。跨机请使用可被对端回连的本机私有地址以及同一地址族的私有对端。登录时尝试连接一次，若连接失败，已经启动的本机节点可能仍在运行。

**静默启动**　至少选中自动代理或组网中的一项后才能开启。登录后不打开浏览器和终端，任务管理器仍可查看进程。高级任务的上次结果保存在 `%LOCALAPPDATA%\Norain\login-result.json`，可在启动设置中查看。关闭自启只影响以后登录，当前进程需自行退出。

原有 GUI 和 CLI 仍可使用。CLI 原有的自启项独立管理，请避免为同一任务重复开启。使用安装器安装的文件也请使用安装器维护，避免混用单程序卸载命令。卸载保留高级设置、任务结果和节点身份。

## Linux

在下载目录执行以下命令，按提示确认安装三个程序。

```sh
chmod +x ./norain-1.0.0-rc1-linux-amd64.run
./norain-1.0.0-rc1-linux-amd64.run
```

首次安装按需更新用户 PATH，新开终端或重新登录后生效。再次安装默认保留已有设置。

- `--yes` 跳过确认，可用于安装或卸载。
- `--no-path` 跳过新增 PATH，并移除由该安装器添加的目录项。
- `--autostart` 只在登录图形桌面后打开控制台，`--no-autostart` 关闭此项。无桌面环境请使用 CLI。
- 卸载时运行 `./norain-1.0.0-rc1-linux-amd64.run --uninstall`。

两个平台都依据安装清单管理文件。请保留同版本安装器和安装目录中的 `install-manifest.json`。目标文件系统需支持硬链接。遇到未登记、被修改或版本不匹配的文件时，先核对归属和备份，避免直接覆盖。

## 离线复建

准备 Go 1.27.5、包含本目录和 `vendor/` 的两份干净源码副本，以及[原始 Windows ZIP](https://github.com/Umpluviel/norain/releases/download/1.0.0-rc1/norain-1.0.0-rc1-windows-amd64.zip) 和[原始 Linux tar.gz](https://github.com/Umpluviel/norain/releases/download/1.0.0-rc1/norain-1.0.0-rc1-linux-amd64.tar.gz)。按 [SHA256SUMS](https://github.com/Umpluviel/norain/releases/download/1.0.0-rc1/SHA256SUMS) 核对原包，不要解压再打包。[嵌入逻辑](payload.go) 固定了两个原包的摘要。

以下命令使用 POSIX shell，在各自源码副本的根目录执行。将对应原包放在该副本的上一级目录。生成的 `payload.bin` 和 `settings.bin` 仅供本地构建。

**Windows** 先构建设置助手，再将其嵌入安装器。

```sh
(
  set -e
  export GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
  cp ../norain-1.0.0-rc1-windows-amd64.zip cmd/setup/payload.bin
  go build -mod=vendor -trimpath -buildvcs=false -ldflags='-s -w -H=windowsgui' -tags norain_settings -o cmd/setup/settings.bin ./cmd/setup
  go build -mod=vendor -trimpath -buildvcs=false -ldflags='-s -w -H=windowsgui' -tags norain_setup -o norain-1.0.0-rc1-windows-amd64-setup.exe ./cmd/setup
)
```

**Linux** 只需构建安装器。

```sh
(
  set -e
  export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
  cp ../norain-1.0.0-rc1-linux-amd64.tar.gz cmd/setup/payload.bin
  go build -mod=vendor -trimpath -buildvcs=false -ldflags='-s -w' -tags norain_setup -o norain-1.0.0-rc1-linux-amd64.run ./cmd/setup
)
```
