# NRP 1-lab 接口草案

回环状态查询示例见源码包 examples/reference/main.go。启动实验节点后，执行 `go run -mod=vendor ./examples/reference .lab/C1 S1 39101`，端口替换为 S1 实际端口。示例复用本机身份加载与 TLS 拨号，独立封装和核对控制帧。下列能力协商和扩展语义仍为草案。

- 通道使用 TLS 1.3 双向验证，核对 CA、有效期、设备标识和网络归属。禁止降级及重放敏感命令。控制帧使用 4 字节大端无符号长度加 UTF-8 JSON 对象，长度 1–16384 字节。长度不合法时在分配内存前拒绝。单连接读写超时，取消时关闭对应通道。
- 草案状态依次为认证、版本与能力协商、目标授权、传输、完成或取消、关闭。无共同版本返回 INCOMPATIBLE，未知可选字段忽略，未知必需能力返回 UNSUPPORTED。操作 ID 在同一网络、设备、动作范围去重，重复调用只查询原结果。
- 实验请求示例为 `{"version":1,"network":"<network-id>","action":"status"}`。参考响应为 `{"version":1,"device":"C2","capabilities":["request"]}`。帧向量 `00 00 00 0d 7b 22 76 65 72 73 69 6f 6e 22 3a 31 7d` 对应仅含 version 的对象。长度 00000000、00004001 或截断对象均失败。仅通过帧解析不授予业务权限。
- 文件通道采用不超过 65536 字节的分块和背压，独立控制通道保留取消能力。直连中断后冻结已确认偏移，获准中继重新验证对端、授权、版本和前缀，恢复相同任务。交互授权不随连接重建。未通过校验时保留原件并返回明确原因。
- sdk/sdk.go 为接口草案，Describe、Validate 对应清单与配置，Connect、Listen、Accept 描述会话，OpenStream、Send、Receive、Close 用于业务，Health 和 Metrics 返回状态，ImportConfig 与 ExportConfig 必须逐项报告语义缺失。未授权的适配器不可运行。
控制对象须为有效 UTF-8，禁止任意层的重复对象键，转义后相同的键视为重复。以顶层对象为第 0 层，值的最大深度为 32。
