package main

const version = "3.3.1"
const desktopAPI = 1
const profileFormat = 1
const intro = `Norain ` + version + `  |  私有组网 · 网络代理 · 文件互传

用法  norain3 [-dir 配置目录] [-network 网络名称] 命令 [子命令] [选项]
帮助  norain3 -help   ·   norain3 help proxy   ·   norain3 file send -help

  uninstall [-purge] [-apply]   默认保留配置。-purge 清除本安装所有网络和归档的本机身份、证书和授权
  repair [-package 同版ZIP] [-apply]   检查或修复程序文件。清单缺失时另加 -sha256 ZIP摘要
  reset [-apply]    恢复偏好，撤销本机出口，清除托管证书和应用代理凭据，保留身份和成员
  recover [-apply]  恢复当前配置的 DNS、路由和手动代理
  recover -force [-apply]   停止全部节点，清空全机手动 DNS 和本地规则，Windows 重置 Winsock
  以上命令均默认预览，加 -apply 才执行。强制恢复会影响其他程序的 DNS 配置。
  proxy startup-proxy -name on|off     可用时恢复已保存的代理
  proxy startup-provider -name on|off  启动时恢复已注册出口
  proxy resume-provider                恢复已暂停的本机出口
  version           显示程序版本
  upgrade latest    查询 GitHub 最新正式版，无需启动节点
  upgrade check     只读检查升级前的设备身份、成员表和本地设置
  upgrade health    检查运行核心的身份、虚拟 IP、成员和代理状态
  desktop [-tun]    Windows 桌面，关闭窗口后留在托盘，再次启动可恢复
  open              打开运行中的节点，退出管理窗口后独立节点继续运行
  demo              在本机临时运行三个节点，测试虚拟 IP 通信
  network           创建网络、申请加入、签发邀请和管理成员
  networks          管理多个独立网络，使用 -network 选择一个网络
  up                前台运行节点，按 Ctrl+C 正常停止
  start             无窗口后台运行节点，选项同 up，用 stop 停止
  status [-json]    查看当前节点的路径、最近收包时间和流量
  stop              正常停止当前目录的节点，释放网卡与临时路由
  startup status    查看当前用户的 Windows 登录自启动状态
  startup on|off    启用或关闭登录启动，使用普通权限打开桌面窗口
  proxy             提供、选择、预览或停止代理出口
  file              发送、接收和管理文件任务

安装版使用安装时选定的配置目录，便携命令行默认使用当前目录下的 .norain。
-dir 写在命令前。带空格的路径请加双引号。不要共享 .key 文件。
控制运行中节点的命令在第二个终端执行，并使用同一配置目录。
Windows 也可直接双击 Norain-Desktop.exe。Linux 使用命令行。`

const upgradeHelp = `升级检查  ·  norain3 -dir <原配置目录> upgrade <子命令>

  norain3 upgrade latest [-json]   仅查询官方最新正式版，无需配置目录
  只有更新的正式版才提示。发布者可指定必要更新，未指定时按可选更新处理。
  查询失败时保持静默，-json 返回 unavailable。此命令不下载或安装。

  check [-offline|-live] [-json] [-allow-empty]  只读预检
  -offline       额外确认核心锁与写入锁空闲，手动升级前请使用
  -live          允许节点运行时核对磁盘配置，不探测控制端口
  -json          输出版本、身份指纹、成员表版本、虚拟地址和失败原因
  -allow-empty   安装器可接受尚未初始化设备的目录

  snapshot -out <新目录绝对路径>   停机后创建并验证私有配置副本，含密钥
  health [-pid PID] [-timeout 12s] [-json]   核对运行中的节点和身份
  verify -package <本地安装包> -sha256 <可信摘要>   检查安装包
  fetch -url <HTTPS地址> -out <新文件> -sha256 <可信摘要>   校验后保存

普通检查仅探测本机旧版控制端口。实时预检不能替代停机持锁后的复查。
健康结果 pending 表示本地核心可用，外部连通或代理恢复待验证。
升级前请通过可信渠道独立核对目标平台、版本和完整 SHA-256。`

const networksHelp = `多网络  ·  norain3 [-dir 主配置目录] networks 子命令

  add 办公           创建空的独立配置目录，不复制任何密钥和授权
  list [-json]       列出默认网络和各子网络的身份、成员资格及运行状态
  status [-json]     同 list
  start [-loopback] [-family 4|6]    批量启动已入网子网络的用户态核心
  stop               只停止此前由批量启动管理、仍能核实归属的子网络
  tun -map default=1 -map 办公=2 [-apply]   启用成功后记住网段编号，范围 1 到 254
  archive <名称> [-apply]   移除已停机的本机子网络并保留归档，亦可用 remove
  archived [-json]          查看本机归档
  restore <名称> [-apply]   恢复归档，已有同名子网络时拒绝覆盖
  delete <名称> [-apply -device-id 指纹]   永久删除必须核对指纹，空归档填 none，保留用户文件

归档、恢复、删除默认仅预览。归档不会通知其他成员或撤销成员资格。
删除前请先转移仍有其他成员的网络或将其解散。主网络 default 不能这样移除。

  norain3 -network 办公 network request -name Laptop
  norain3 -network 办公 network join -file invite.nri -id <建网者指纹>
  norain3 -network 办公 start
  norain3 -network 办公 file list

未指定 -network 时使用 default 原配置。多个用户态网络可并行，即使虚拟 IP 相同。
共享网卡将各网络 10.66.0.x 映射为本机 198.19.编号.x，支持 TCP、UDP 和 Ping。
先以用户态启动各网络，核对编号后在有网卡权限的终端加 -apply，按 Ctrl+C 释放。
成员可主动连接本机服务。共享网卡不修改系统代理或 DNS，与独占网卡模式互斥。
原位升级前请先停止共享网卡及同一安装下的子网络。`

const networkHelp = `组网  ·  norain3 network 子命令

  create  -name A [-addr 192.168.1.10:40660] [-shared]  默认由建网者管理
          -shared 仅在建网时选择全员共管。任何成员可邀请、移除其他人或解散网络。
          网络指纹固定，创建者无特殊权限。加入前请确认所有设备兼容此模式。
  request -name B [-addr IP:端口]             生成本机身份及 B.request
  invite  -file B.request -id <B的指纹>       建网者签发 network.nri
  join    -file invite.nri -id <建网者或共管网络指纹> [-preview] [-sha256 摘要]
  list                                        查看成员表版本及虚拟地址
  id                                          查看本机设备名称和完整指纹
  remove  -name B                             有权限的成员撤销其他成员资格
  leave                                       运行中申请退网，须有另一名具备确认权限的在线成员

先在 A 建网、B 申请，再由 A 邀请、B 加入。只交换申请和签名邀请，
通过独立渠道核对双方完整指纹。设备名用 1 至 32 位英文、数字、- 或 _。
至少一台成员应能接收入站连接。虚拟网段固定为 10.66.0.0/24。` + "\n\n" + authorityHelp

const upHelp = `运行  ·  norain3 up [选项]、norain3 start [选项] 或 norain3 desktop [选项]

  -tun                 使用系统虚拟网卡，需管理员或相应网络管理权限
  -tun-name 名称       指定虚拟网卡名，优先于桌面设置，默认 norain3
  -listen IP:端口      本机控制监听地址，默认使用成员登记地址
  -udp IP:端口         固定 ICE UDP 端口，默认动态选择
  -public-ip IP        云主机一对一公网映射，配合 -listen 和 -udp
  -stun IP:端口,...    启用 STUN 服务，至多四个地址，默认关闭
  -relay IP:端口       为本网络成员提供 TURN 中继，默认关闭
  -family 4|6          限制数据路径地址族，默认双栈
  -ping 10.66.0.2      用户态持续测试对端，不能与 -tun 同用
  -loopback            仅使用本机回环候选，供测试使用

默认用户态可组网、提供出口和互传文件。仅启用 -tun 不会启用代理。
示例  norain3 -dir ./office up -tun
      norain3 up -ping 10.66.0.2`

const proxyHelp = `代理  ·  norain3 proxy 子命令

  provide -allow B,C [-name 名称] [-port 1080] [-iface 网卡] [-public tls.json]
          注册出口，仅授权指定成员。外部 TLS 入口默认关闭
          -allow "*" 授权整个网络，包含以后新签名加入的成员
  list    查看出口状态、可用网卡、当前策略和判定统计
  measure 测试各授权出口的 HTTPS 可达性、首字节延迟和样本吞吐
          测试地址为 speed.cloudflare.com 和 www.apple.com
  use     -exit A -iface 网卡 [-mode 模式] [-rules 文件] [-capture CIDR,...]
          -exit auto 或省略出口时测速择优，失败时重选，不回退直连
          需要本机以 -tun 运行。-family auto（默认）探测 IPv6 后选择 IPv4 或双栈
          可指定 -family 4|6|both。完整接管时配置虚拟 DNS，-capture 不改 DNS
          enhanced 省略 -rules 时读取当前配置目录的 enhanced-rules.txt
          Windows 可加 -pause-system-proxy 暂停手动系统代理，正常停用时恢复
  explain -target 域名或IP [-ip 已知解析地址] [-rules 文件]
          离线预览自动分流，不连接目标，不需要启动节点
  stop    停止使用出口并恢复路由，保留组网与本机共享
          可同时提供和使用出口。成员流量经物理网卡转发，withdraw 仅撤销共享
  rules -rules 文件  在线更新增强自动分流规则，空文件清空，已有连接保持不变
  withdraw                      注销本机提供的出口
  export  -exit A -out node.yaml 导出本机网内配置，文件含凭据
  issue   -label phone           签发本机公网 TLS 订阅
  reissue -label phone           重签并作废原订阅
  export  -label phone -out public.yaml    导出与指定公网订阅一致的配置
  tls issue -bind 本机IP [-host 域名或IP] [-public-ip 公网IP] [-email 邮箱]
      [-directory ACME目录URL] [-challenge http-01|tls-alpn-01|dns-01]
      [-dns-hook 绝对路径] [-port 1443] [-https 8443] -agree-tos
  tls status [-json]             查询证书和续签状态
  tls renew                      申请续签
  revoke  -label phone           撤销下载和新建连接权限

  auto      自动分流，国内域名与 IP 直连，其他走出口，支持优先规则
  enhanced  增强自动分流，先匹配 DIRECT 或 PROXY，未命中走自动分流
  global    全局代理，命令行省略 -mode 时使用此模式
  include   指定代理，其余直连，规则文件省略 MATCH
  exclude   指定直连，其余走出口，规则文件省略 MATCH
  custom    自定义，最后一条必须是 MATCH,动作

规则按首条匹配。支持 DOMAIN、DOMAIN-SUFFIX、IP-CIDR、IP-CIDR6。
虚拟网络和组网连接始终直连。PROXY 指代所选出口，指定设备名时固定使用该出口。
增强模式只接受 DIRECT 和 PROXY，其他规则模式还支持 REJECT、授权设备名。
示例  norain3 proxy explain -target www.baidu.com
      norain3 proxy provide -name Home -allow B -iface eth0
      norain3 proxy use -exit A -iface WLAN -mode auto
      norain3 proxy use -exit A -iface WLAN -mode enhanced -rules rules.txt
      norain3 proxy stop` + "\n\n" + appProxyHelp + "\n\n" + exitAccessHelp

const fileHelp = `文件  ·  norain3 file 子命令

  send   -to B 文件或目录...    发送多项，等待对方确认
  list                          查看任务 ID、状态、进度和校验值
  show   任务ID                 查看单个任务、完整清单和 SHA-256
  accept 任务ID 保存目录        确认接收，创建独立的任务子目录
  reject 任务ID                 拒绝尚未接受的文件
  pause  任务ID                 暂停传输
  resume 任务ID                 从已确认的位置继续
  cancel 任务ID                 取消未完成的任务

示例  norain3 file send -to B "./报告.pdf" "./照片"
      norain3 file accept <任务ID> "./收到的文件"
双方都需在线完成传输，无需开启代理。保存位置需支持硬链接。`

const usage = intro + "\n\n" + networkHelp + "\n\n" + networksHelp + "\n\n" + upHelp + "\n\n" + proxyHelp + "\n\n" + fileHelp

func helpFor(topic string) string {
	switch topic {
	case "networks":
		return networksHelp
	case "upgrade":
		return upgradeHelp
	case "network":
		return networkHelp
	case "up", "start", "desktop", "open", "status":
		return upHelp
	case "proxy":
		return proxyHelp
	case "file":
		return fileHelp
	case "startup", "stop":
		return intro
	default:
		return usage
	}
}
