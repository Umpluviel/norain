# 使用独立实现复验标准 Hysteria 2

这里有一个仅接受数字回环地址的独立测试进程。它使用 [SagerNet sing-quic v0.7.1](https://github.com/SagerNet/sing-quic/tree/v0.7.1/hysteria2) 的客户端和服务端，通过标准输入接收测试进程生成的一次性参数。测试检查可执行文件的 Go 模块信息，拒绝使用 Norain 或 apernet 核心库充当独立对端。所附三份文本是测试适配器和模块清单。SagerNet 源码、可执行文件和测试密钥均不随产品分发。

默认的 `go test -mod=vendor ./...` 不编入带 `hy2interop` 标签的外部进程测试。没有独立对端时只能验证同源回环、配置和接口。显式启用标签却未给出正确测试程序时，验收会失败。

## Windows 复验

在解包源码目录使用 PowerShell 7、Go 1.27.5。建议在独立 PowerShell 子进程运行。下面的准备步骤通过 Go 官方模块代理和校验数据库取得外部测试实现。普通产品构建只使用本地 vendor。已有可信测试模块缓存时可直接指定该缓存，将 GOPROXY 设为 off 并跳过下载。

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$src = (Get-Location).Path
$tmp = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ('hy2-check-' + [guid]::NewGuid().ToString('N')))).FullName
$peer = (New-Item -ItemType Directory -Path (Join-Path $tmp 'reference')).FullName
Copy-Item scripts/hy2interop/peer.go.txt "$peer/peer.go"
Copy-Item scripts/hy2interop/peer.mod.txt "$peer/go.mod"
Copy-Item scripts/hy2interop/peer.sum.txt "$peer/go.sum"
$env:GOENV = 'off'
$env:GOAUTH = 'off'
$env:GOWORK = 'off'
$env:GOTOOLCHAIN = 'local'
$env:CGO_ENABLED = '0'
$env:GOMODCACHE = "$tmp/cache"
$env:GOPROXY = 'https://proxy.golang.org'
$env:GOSUMDB = 'sum.golang.org'
$env:NORAIN_HY2_TEST_PEER = "$tmp/peer.exe"
$env:NORAIN_HY2_TEST_CLIENT = "$tmp/norain.exe"
$env:NORAIN_HY2_TEST_SERVER = "$tmp/norain-server.exe"
Set-Location -LiteralPath $peer
go mod download
go mod verify
$env:GOPROXY = 'off'
go build -mod=readonly -trimpath -buildvcs=false -o "$tmp/peer.exe" .
Set-Location -LiteralPath $src
go build -mod=vendor -trimpath -buildvcs=false -o "$tmp/norain.exe" ./cmd/norain
go build -mod=vendor -trimpath -buildvcs=false -o "$tmp/norain-server.exe" ./cmd/norain-server
Get-FileHash "$tmp/peer.exe","$tmp/norain.exe","$tmp/norain-server.exe" -Algorithm SHA256
go test -mod=vendor -count=1 -run '^TestHY2' ./internal/proto ./internal/app
go test -mod=vendor -tags=hy2interop -count=1 -v -run '^TestHY2(CLI)?Interop$' ./internal/proto
```

两个测试均应显示 H01、H02 通过，退出码为 0。测试产生临时证书、密码和每次独立的随机载荷，只通过回环连接临时服务，不需要管理员权限、系统代理配置、TUN 或外部代理账号。测试会结束本次启动的进程。复建程序和模块缓存保留在新建的临时目录中。

Linux 可用同样的三个环境变量和 Go 命令，路径改为临时目录下三个绝对路径。使用源码包中的测试适配器单独建模块。测试命令不会主动下载或寻找其他客户端。具体已测系统和限制见[验收说明](../../docs/sprint/hy2.md)。

