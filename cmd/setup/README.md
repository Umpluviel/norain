# Norain 1.0.0-rc2 安装助手

安装助手只管理当前用户的三个命令行组件。独立桌面程序 `norain-desktop` 在便携包里，需另行解压。两个安装器均为本地离线构建，未签名，未通过真实系统安装及登录验收。先在获授权的隔离机器核对 `dist/installer-checksums.txt`，摘要不符时停止。

|平台|安装器文件|默认目录|
|---|---|---|
|Windows x64|`norain-1.0.0-rc2-windows-amd64-setup.exe`|`%LOCALAPPDATA%\Norain\bin`|
|Linux x64|`norain-1.0.0-rc2-linux-amd64.run`|`~/.local/bin`|

Windows 在 `dist` 下执行 `Get-FileHash -Algorithm SHA256 .\norain-1.0.0-rc2-windows-amd64-setup.exe` 并比对该行。Linux 在同目录执行 `sha256sum -c installer-checksums.txt` 核对两份文件。

**旧版维护**　保留 `1.0.0-rc1` 原安装器、安装清单和设置助手。旧清单没有每个旧文件的可核验摘要。新版检测到旧安装会提示并停止，避免覆盖或移除用户文件。要修改、修复或卸载旧版，请使用原安装器。需要迁移时先备份配置与身份，退出旧进程，用旧版卸载后再安装新版。仅试用新版可将便携包解压到另一目录，使用独立的临时身份。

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

在交付的 `dist` 目录执行以下命令，按提示确认安装三个程序。

```sh
chmod +x ./norain-1.0.0-rc2-linux-amd64.run
./norain-1.0.0-rc2-linux-amd64.run
```

首次安装按需更新用户 PATH，新开终端或重新登录后生效。再次安装默认保留已有设置。

- `--yes` 跳过确认，可用于安装或卸载。
- `--no-path` 跳过新增 PATH，并移除由该安装器添加的目录项。
- `--autostart` 只在登录图形桌面后打开控制台，`--no-autostart` 关闭此项。无桌面环境请使用 CLI。
- 卸载时运行 `./norain-1.0.0-rc2-linux-amd64.run --uninstall`。

两个平台都依据安装清单管理文件。请保留同版本安装器和安装目录中的 `install-manifest.json`。目标文件系统需支持硬链接。遇到未登记、被修改或版本不匹配的文件时，先核对归属和备份，避免直接覆盖。

## 当前源码新增的维护操作

本节适用于用当前源码重建的安装器。Linux 可先运行 `./norain-setup --help` 确认列出 `--components`。示例假定将本地构建输出命名为 `norain-setup`。

```sh
./norain-setup --components norain,norains
./norain-setup --components norain-server
./norain-setup --uninstall
```

每行是一次独立操作。第一行只保留客户端和双角色程序。第二行只保留服务端，会移除已经登记的客户端和双角色程序。第三行卸载全部。更改前请检查列出的移除项。

- `--components` 接受要保留的**完整列表**。使用英文逗号分隔，不加空格。空项、重复项、未知名称和与 `--uninstall` 混用都会被拒绝。省略时首次全选，之后沿用本安装器上次登记的组件。
- Linux 移除原自启程序时默认关闭该登录项。新增桌面自启须包含 `norain` 并指定 `--autostart`。Windows 保留自启勾选时，旧控制台登录项可切换到其他非服务端组件。若启动设置中指定的组件即将移除，请先更换组件或关闭自启。安装前已由用户配置的 PATH 项予以保留。
- **从当前源码另行编译的单程序 CLI** 与新版安装器共用安装目录锁。`install` 和 `uninstall` 遇到安装器清单会停止。单程序首次安装也需要支持硬链接的文件系统。请继续使用同版本安装器维护。
- 如果回退报告备份目录，请先保留这个目录和当前文件。核对清单、修改时间与内容后再决定恢复哪个版本。遇到目录锁时先确认安装器和设置窗口是否正在操作，避免直接删除锁或暂存目录。

## 不安装程序的离线回归

在仓库根目录运行以下命令。首条适用于两个平台，第二条只适用于 Windows。

```sh
go test -mod=vendor -count=1 '-tags=norain_setup,norain_fixture' ./cmd/setup
go test -mod=vendor -count=1 -tags=norain_settings ./cmd/setup
```

测试使用临时文件和模拟设置，无需下载原包。`norain_fixture` 的替身只在测试中定义，正式构建嵌入本轮归档的固定摘要。Linux 还在临时 HOME 中写入并核对 shell 配置和桌面自启文件。Windows 注册表、真实登录及图形安装器交互需单独验收。

## 离线复建

使用 Go 1.27.5，在完整源码包的独立解压目录中执行以下命令。构建器使用本地 vendor，禁用在线模块和工具链下载。

```sh
go run -mod=vendor -trimpath ./cmd/build
go run -mod=vendor -trimpath ./cmd/package
```

打包工具先生成两个平台归档，再在临时目录构建 Windows 登录设置助手和两份安装器。每份安装器嵌入对应归档、其 SHA-256 和许可清单，解析前须核对归档摘要。执行 `go run -mod=vendor -trimpath ./cmd/verify` 会从生成的源码 ZIP 再构建、比对所有产物，只运行安装器夹具测试。此流程不启动安装器。
