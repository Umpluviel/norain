# 文件传输、断点与故障恢复

2026-12-25，Go 1.27.5，Windows amd64。使用临时实验身份、临时目录和本机 TCP 回环。覆盖 [C11、C12、C15](../未完成.md#core-18) 的文件传输场景，附带复核设备目录、角色绑定与撤销。Linux amd64 在本专项已交叉编译，运行结果单独以对应快照的虚拟机日志为准。

## 已复现并修复

- 远端文件只改尾部时，原前缀仍能通过校验。原先源端按断点发送后缀，下载端发现旧摘要不一致后从零写入，最终报 `CHANNEL_FAILED`。等长改写、加长、缩短均已复现。[下载协商](../../internal/nrp/live.go) 现在可携带旧文件的 `resume_sha256` 和 `resume_size`。新版源端遇到版本不一致时从零发送。新下载取最新内容，已有任务执行 `transfer_resume` 时仍要求原摘要和长度匹配。旧请求可只提供前缀。若旧源端在版本冲突时仍从非零偏移发送，新下载端返回 `INTEGRITY_MISMATCH` 并保留原断点。
- 首次下载被拒或协商失败时，原实现会留下空的 `.part` 和 `.meta.json`。现在仅清理本次新建、未收到元数据且无内容的暂存项。已撤权的旧断点仍保留，重新授权并恢复原文件后可继续。

## C15 写满磁盘与在线状态

在 1024 MiB 的隔离 Linux 来宾机中，完整镜像内的 40 MiB 重启续传曾超时。采样时临时文件系统共 420,560,896 字节，可用空间为零，仍有 102,506 个空闲 inode。另一轮采样确认收发工作已退出，867 次状态查询均成功，队列却停在旧的 `running` 检查点。原完整镜像仅将内存改为 1536 MiB 后全量通过，该用例耗时 19.97 秒。上述对照用于定位环境容量问题，未改变原用例的 30 秒时限、内容核验与授权条件。

[在线查询](../../internal/nrp/live.go)在读取队列期间保持活动任务集合稳定。若工作已结束、终态未能写回，旧的 `running` 显示为 `failed/PERSIST_FAILED`，可能已经提交的 `committing` 显示为 `unknown/PERSIST_FAILED`。两种状态都保留最后落盘的偏移量，不能据此认定对端已收到相同字节。若队列本身不可读，查询返回 `PERSIST_FAILED`。恢复可写并重启后，旧 `running` 按既有规则转为暂停，提交中的上传需核对原操作号的收据，下载需核对本地成品。

- `transfer status` 默认离线读取磁盘，返回 `source=persisted`。写入失败后仍可能看到上一次保存的 `running`。
- `transfer status --live` 通过本机回环查询运行中的节点，返回 `source=live`。追加 `--dry-run` 仅预览操作，不联网也不读取实时任务。
- [故障注入](../../internal/nrp/files_persist_test.go)仅使用临时目录。关闭测试文件模拟读入或同步失败，短暂阻断队列路径模拟终态写入失败。覆盖同一任务号复用相同和不同操作号、列表与单项状态、重启恢复及既有完成状态。测试不会填满宿主机磁盘。

## 验证结果

|范围|本次观测|
|---|---|
|上传中断与中继|[专项测试](../../internal/nrp/files_sprint_test.go)核对 S1 的设备目录。C1 到 C2 的直连上传在 16,384 字节断开，未发布成品，S1 中继计数为零。以相同任务 ID 显式改走 S1，从 16,384 字节续传至 122,880 字节。按不同操作 ID 核对首次失败和重试成功两张收据、成品字节与 SHA-256。|
|下载中断与重试|在回环转发 96 KiB TLS 数据后断开，C1 留下 65,536 字节完整文件块。固定直连时，失效地址返回 `TARGET_UNAVAILABLE`，未改变任务。恢复可达地址后从原偏移下载至 262,144 字节。逐字节一致，S1 中继计数仍为零。三个节点停机后，运行地址文件均已清除，运行锁均可重新获取。|
|授权与撤权|拒绝写入、仅获写权限时读取、撤权后再次操作均无成品。直连上传空文件后经获准中继下载，摘要一致。[既有授权测试](../../internal/nrp/m02_acceptance_test.go)覆盖传输中和提交前撤权。|
|队列和收据|[重启与核对](../../internal/nrp/m04_acceptance_test.go)覆盖暂停恢复、重启恢复、取消保持、确认丢失和接收端离线。[收据写入失败](../../internal/nrp/receipt_test.go)验证状态保留为未知、拒绝旧操作收据和错误摘要。部分重启测试预置了任务与断点。|
|提交时重启|[提交阶段专项](../../internal/nrp/files_restart_test.go)保留 `committing` 队列记录，C2 真实落盘并生成上传收据。重启 C1 后，未重新连接时无法取消或重发该上传。重新连接后原操作号对应的收据确认完成。下载成品匹配时标记完成，缺失时标记 `COMMIT_INTERRUPTED`，同长度但内容不同则保留文件和未知状态。此处为进程内节点停止再启动。|
|双向小文件|[三节点测试](../../internal/app/c17_files_test.go)在 Windows 回环验证 C1 经 S1 向 C2 上传 65,537 字节、下载 98,317 字节。双方独立生成随机样本，使用中文文件名，核对两端长度、SHA-256、上传收据、授权前拒绝及事后撤权。另据 C03 远程执行记录，Windows C1 经 Windows S1 中继到 Linux C2 的同项测试通过，S1 中继计数增加 183,315 字节，包含协议开销。跨机使用临时 SSH 承载，未在跨机链路执行断流续传。|

## 复现

在仓库根目录使用本地 Go 和 vendor。Windows 与 Linux 均可执行下列命令。Windows 的 transfer 全包、NRP 文件专项、CLI 离线操作与查询、三节点回环测试均通过，两个包的 vet 通过。

```sh
go test -mod=vendor -count=1 -timeout 4m ./internal/transfer
go test -mod=vendor -count=1 -timeout 2m ./internal/app -run '^TestM04TransferCLIStrictnessAndQuery$' -v
go test -mod=vendor -tags=norain_crosshost -run '^TestC03FilesLoopback$' -count=1 -timeout 1m ./internal/app -v
go test -mod=vendor -count=1 -timeout 4m ./internal/nrp -run '^Test(B06MultiHostAddressing|M03TrustedRoleBinding|Directory|E2ERelayAndRevocation|T03T04T05T06T07LiveNetworkResumeAndNoOverwrite|M01NRP|M02MidTransfer|M02PerGrant|M04|CriticTTLExpiryMidTransfer|T01T02IdleTimeout|VerificationTimeout|SprintFiles)' -v
go vet -mod=vendor ./internal/transfer ./internal/nrp
```

Windows 下使用本地 LLVM-MinGW，七项 `TestSprintFiles` 测试均通过竞态检测。另在 Windows 上编译两个 Linux 测试程序，输出丢弃。下列 PowerShell 命令在子进程中设置环境变量。

```powershell
pwsh -NoProfile -Command {
    $env:GOPROXY = 'off'
    $env:GOTOOLCHAIN = 'local'
    $env:CGO_ENABLED = '1'
    $env:CC = (Resolve-Path '.norain/race-toolchain/llvm-mingw-20261215-ucrt-x86_64/bin/clang.exe').Path
    go test -mod=vendor -race -timeout 3m -count=1 ./internal/nrp -run '^TestSprintFiles' -v
    if ($LASTEXITCODE) { throw 'race failed' }
    $env:GOOS = 'linux'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    foreach ($pkg in './internal/nrp','./internal/transfer') {
        go test -mod=vendor -c -o NUL $pkg
        if ($LASTEXITCODE) { throw "compile failed for $pkg" }
    }
}
```

本专项仅验证小文件、显式路径选择和受控故障。未覆盖自动切换策略、无 SSH 承载的跨机直连、旧版二进制互通、大文件、系统断电和长期资源占用。上传有接收端收据，下载依赖本地任务与成品核验。
