# 构建依赖与开源许可

Windows 和 Linux 的 amd64 发行程序使用 Go 1.27.5，关闭 CGO。源码包包含 `go.mod`、`go.sum`、`vendor/modules.txt` 和编译所需的第三方源码。产品离线编译使用 `-mod=vendor`。许可目录包含 Go 运行时许可、原有单独许可，以及按源码路径汇总的 [vendor 许可、声明与专利条款](../../licenses/vendor-notices.txt)。

| 来源及版本 | 用途 | 许可文本 |
|---|---|---|
| [Go 1.27.5](https://go.dev/dl/#go1.27.5) | 工具链、运行时、标准库 | [Go Authors，BSD 三条款](../../licenses/Go.txt) |
| [go-toml/v2 v2.2.4](https://github.com/pelletier/go-toml/tree/v2.2.4) | TOML 配置 | [MIT](../../licenses/go-toml.txt) |
| [quic-go v0.67.0](https://github.com/quic-go/quic-go/releases/tag/v0.67.0) | NRP 和 DoQ 的标准 QUIC 库 | [MIT](../../licenses/quic-go.txt) |
| [apernet/hysteria/core/v2 v2.14.1](https://pkg.go.dev/github.com/apernet/hysteria/core/v2@v2.14.1) | 标准 HY2 客户端与服务端 | [MIT](../../licenses/vendor-notices.txt) |
| [apernet/quic-go 2895f039137a](https://github.com/HyNetworks/quic-go/tree/2895f039137a) | HY2 专用间接依赖，完整版本 v0.65.1-0.20261109005002-2895f039137a | [MIT](../../licenses/vendor-notices.txt) |
| [golang.org/x/crypto v0.62.0](https://pkg.go.dev/golang.org/x/crypto@v0.62.0) | SSH 和密码组件 | [BSD 三条款](../../licenses/x-crypto.txt) |
| [golang.org/x/net v0.65.0](https://pkg.go.dev/golang.org/x/net@v0.65.0) | DNS 消息编解码和网络组件 | [BSD 三条款](../../licenses/x-net.txt) |
| [golang.org/x/sys v0.51.0](https://pkg.go.dev/golang.org/x/sys@v0.51.0) | 系统调用和平台适配 | [BSD 三条款](../../licenses/x-sys.txt) |

其余间接模块为 brotli v1.1.0、compress v1.20.2、qpack v0.6.0、utls v1.8.2、objx v0.5.3、testify v1.12.1、yaml/v3 v3.0.5、x/exp 6ae5c78190dc 和 x/text v0.45.0。具体导入路径和版本见源码包 `vendor/modules.txt`。许可汇总还收录 snapref、xxhash、dicttls、difflib、spew 等子目录单独提供的许可。

## 组件边界

[NRP 出口](proxy.md) 和 [标准 HY2](hy2.md) 的 QUIC 模块路径不同，未通过 replace 替换原有 quic-go。HY2 使用上游公开默认配置。没有对 vendor 应用额外补丁。独立验收使用单独编译的 SagerNet 测试进程，只提供适配器和锁定的模块清单，产品不链接该测试进程的协议库。可在源码包 `scripts/hy2interop/README.md` 查看复验方法。

## 核对依赖

在临时模块目录通过 Go 官方模块代理和校验数据库获取依赖，执行 `go mod verify` 校验模块缓存。再次在临时源码副本运行 `go mod tidy` 和 `go mod vendor`，复核模块与包列表。该过程与本地归档完整性校验分开。使用随包 SHA-256 清单核对分发内容。

已安装相应 Go 工具链时，在源码包根目录可离线执行以下检查。

```sh
go list -mod=vendor -deps ./cmd/norain ./cmd/norain-server ./cmd/norains
go test -mod=vendor -count=1 ./internal/config ./internal/routing
go test -mod=vendor -count=1 -run '^TestHY2' ./internal/proto ./internal/app
```

