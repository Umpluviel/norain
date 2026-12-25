# Norain 1.0.0-rc2 验证记录

本分支的 [1,930 份构建输入](rc2-inputs.sha256) 对应本地验证的源码版本。仓库未收录运行时身份、调试日志、测试镜像、Wintun DLL 或已编译的程序。使用方法见 [README](../README.md)。

## 冻结版结果

[验收范围](../docs/sprint/rc2-evidence.md) 中有 58 项完成，V01 在打包后单独补测。Windows 及离线源码复建各 615 项通过，Linux 虚拟机 538 项通过，数字均含子项。Tk 和进程归属在专项虚拟机补测。未运行 1 GiB、10 GiB 可选压力测试。双平台四次文件收发摘要一致，Windows 发起端收尾有两次 WSAECONNRESET 告警。

Windows 客户端和服务端与独立 SagerNet 进程在本机回环完成两轮 Hysteria 2 双向 TCP、UDP 互通。跨机测试通过独立 SSH 标准流承载 NRP TCP/TLS，不代表跨公网 QUIC 或 VPN 验收。

## V01 打包后补测

Windows amd64 已安装 Wintun 0.14，使用核验签名的 [官方 0.14.1 DLL](https://www.wintun.net/)。单独编译的测试助手先用临时接口启动空闲驱动，再调用本版 OpenWindowsTUN。独立网卡 MTU 为 1420，IPv4 和 IPv6 分别通过 48 字节 UDP 环回收发。关闭后两个临时接口及专用主机路由均已释放，IPv4、IPv6 路由与 DNS 的前后摘要一致。

补测范围不包括产品自行冷启动驱动、系统 DNS 接管、强制断电恢复和多机组网。测试期间有应用重连报告，原因未确定。前后快照一致不能证明全程没有短暂中断。

Linux TUN 交付报告的相对目录为 `evidence/rc2/tun/`。专项指南中保留了旧路径。原始机器日志仅在本地保存。
