# Norain 1.0.0-rc3 原生代理

这一版在 Norain 3 的 `proxy forward` 中增加日常代理模式。一个回环端口接受 HTTP 明文请求、HTTPS CONNECT 和 SOCKS5 CONNECT。出站使用现有 Go 协议实现。运行时无需安装 2.6、Python 或 sing-box。2.6 提供了 Steam 域名分组和服务器直连的设计参考，许可见 [MIT 原文](../../licenses/norain-0.2.6.txt)。

## 本地试用

Windows 解压后，进入便携包根目录，用 PowerShell 运行以下命令。Linux 下将程序路径换成 `./dist/linux-amd64/norain`。

```powershell
$bin = '.\dist\windows-amd64\norain.exe'
& $bin proxy forward --protocol direct --listen 127.0.0.1:12080
```

把一个应用的 HTTP 或 SOCKS5 代理设置为 `127.0.0.1:12080`。按 Ctrl+C 停止。direct 从当前计算机连接目标，出口 IP 随本机网络。访问远端代理服务器请选下一节的模式。

默认只监听回环。能访问该端口的本机应用都可发起请求。可以加 `--allow example.org:443,example.org:80` 将访问范围限制到指定目标。明确允许的地址仍需通过分流判断。普通 HTTP 每条连接转发一个请求，单次时限两分钟。HTTPS 使用 CONNECT。SOCKS5 在这里仅接入 TCP。原有 NRP 入口仍遵循独立的授权、目标白名单及传输规则。

## 连接自己的 HY2 或 Trojan 服务

以下命令适用于 PowerShell 7。替换示例域名和端口。证书必须受信任，私有 CA 加 `--ca C:\path\ca.pem`，证书名不同可用 `--sni` 指定。auto 要求两种协议共用同一主机、凭据和证书名称，可用不同端口。单协议使用 `--protocol hy2` 或 `--protocol trojan` 并去掉 `--fallback-endpoint`。

```powershell
$env:NORAIN_PROXY_PASSWORD = Read-Host '代理口令' -MaskInput
try {
    $options = @('proxy','forward','--listen','127.0.0.1:12080',
        '--protocol','auto','--endpoint','proxy.example.org:443',
        '--fallback-endpoint','proxy.example.org:8443',
        '--pass-env','NORAIN_PROXY_PASSWORD','--sni','proxy.example.org',
        '--server-direct','--steam-direct','--home','.\rc3-session')
    & $bin @options --dry-run --json
    if ($LASTEXITCODE -eq 0) { & $bin @options }
} finally {
    Remove-Item Env:NORAIN_PROXY_PASSWORD -ErrorAction SilentlyContinue
}
```

预览只验证参数，不验证远端可达性。新连接先尝试 HY2，建连预算 2.5 秒。上游不可达时尝试 Trojan。Trojan 成功后 30 秒内优先使用它，之后由下一条新连接尝试恢复 HY2。若 Trojan 在此期间也不可达，可提前重试 HY2。已识别的证书、认证和策略拒绝会终止请求。不会重放请求内容，已断开的长连接仍需应用重连。Trojan 握手写入成功不能证明目标应用已经响应。

在同目录另开终端运行 `./dist/windows-amd64/norain.exe proxy status --home ./rc3-session --json` 查看计数。上游统计的 transport 表示最近一次成功建连的协议。fallbacks 统计 auto 下使用 Trojan 的连接数。

- `--server-direct` 在启动时解析代理服务器，发往该主机名和这些 IP 的请求从本机直连。服务器地址发生变化时请重启代理。共享相同 IP 的其他站点通过 IP 访问时也可能命中。
- `--steam-direct` 根据客户端提交的域名将 Steam 商店、下载和内容 CDN 交给本机解析并直连。社区、聊天和社区图片仍走上游。应用若提前解析为 IP，规则无法识别原域名。SOCKS5 应用可选择由代理解析域名。
- 两个直连选项默认关闭。代理不可用不会把其他流量切成直连。

## Windows 系统代理与恢复

仅在应用级测试通过后考虑使用。在上面的启动命令追加 `--system-proxy --yes`，对当前用户启用 Windows 系统代理。已有显式代理或 PAC 时会拒绝接管。该模式不修改 TUN、默认路由或系统 DNS。仅支持遵循 Windows 代理设置的应用。

正常退出会恢复之前的设置。若进程被强制结束，运行 `./dist/windows-amd64/norain.exe proxy recover --yes` 恢复上次保存的设置。若其他应用已修改代理地址，则保留新值并报告冲突。恢复逻辑通过了模拟存储测试，尚未在真实 Windows 系统代理上验收。保留当前网络连接时请先使用应用级代理。

## 验证范围

Windows 回环使用独立 sing-box 1.14.4 作为服务端，分别连接两个受控 HTTP 源站。测试覆盖三种本地入口、切断 HY2 后改用 Trojan、恢复 HY2 并切断 Trojan 后回切、服务器地址直连和计数。可选互通测试只在指定可信对端程序路径时运行。

```powershell
$env:NORAIN_TEST_SING_BOX = (Get-Command sing-box).Source
go test -mod=vendor -count=1 -run TestNativeProxyInterop -v ./internal/app
```

本轮没有使用现有生产线路或真实账户。Linux 只做交叉构建。公网稳定性、真实 Steam 下载、加速器进程共存、Windows 全局 TUN 及异常断网恢复仍待专项验收。
