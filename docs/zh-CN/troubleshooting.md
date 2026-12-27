# 故障排查指南（Troubleshooting）

> **语言**：简体中文 | [English](../en/troubleshooting.md) · [返回文档首页](./README.md)

按实际报错或异常现象快速定位并解决 SSH、远端网络拓扑、抓包、MyDesk、WireGuard、KVM/Libvirt 与串口连接中的常见问题。

## SSH 与认证

### 弹出主机密钥变更 / MITM 安全告警
- **现象**：红色高危弹窗提示远端主机指纹与 `known_hosts` 不一致。
- **可能原因**：服务器重装系统、云主机 IP 复用、负载均衡后端切换，或存在中间人劫持风险。
- **排查与解决**：
  1. 先点击主按钮 **中止连接**，通过云厂商控制台或 KVM 串口控制台带外核对主机指纹。
  2. 确认变更合法后重新连接，再点击 **信任新密钥并重连**。

### 多跳代理 / ProxyJump 连接失败且未回退直连
- **现象**：经由 `ssh://` 或 `wg://` 代理链连接时直接报错，而不是退回直连。
- **可能原因**：自 `v2.3.5-beta.2` 起，多跳代理链与 KVM 拨号器均采用 **fail-closed（失败关闭）** 策略，防止流量意外绕过隧道直出，且 SSH 跳板节点强制校验 `known_hosts`。
- **排查与解决**：
  1. 确认中间跳板机或 WireGuard 隧道在线且可达。
  2. 确认跳板机公钥已记录在 `known_hosts`。
  3. 打开 **编辑会话 -> 路由与隧道** 检查或清除当前激活的隧道胶囊。

## 远端网络拓扑与抓包

### 抓包按钮提示“不支持抓包”
- **现象**：拓扑图正常渲染，但抓包不可用或顶部显示不支持诊断提示。
- **可能原因**：远端未安装 `tcpdump`、缺少 `sudo`、账号不在 `sudoers` 中，或进程处于 `NoNewPrivs: 1` / 无 `CAP_NET_RAW` 的容器内。
- **排查与解决**：
  1. 在远端安装 `tcpdump`（`sudo apt install tcpdump` / `sudo dnf install tcpdump` / `apk add tcpdump`）。
  2. 由管理员一次性授予最小抓包能力：`sudo setcap cap_net_raw,cap_net_admin=eip $(which tcpdump)`。
  3. 若当前主机不允许提权，可在右侧 Inspector 点击 **复制命令**，到有权限的终端中手动执行。

### 远端 `setcap` 提权失败
- **现象**：选择 **授予最小权限（`setcap`）** 时报错不支持操作或只读文件系统。
- **可能原因**：OverlayFS、`nosuid` 挂载、只读 `/usr` 或非特权容器文件系统。
- **排查与解决**：MyTerm 会自动回退为 **单次 `sudo -S`** 抓包；你也可以在提权弹窗中直接选择 **单次 `sudo -S`**。

### 拓扑图中部分连接未显示进程名 / PID
- **现象**：网卡、网关和远端 IP/端口正常显示，但部分连接进程名为未知。
- **可能原因**：Linux 非 root 用户运行 `ss -tunapH` 时内核会隐藏其他用户的进程 PID。
- **排查与解决**：如需跨用户完整进程归属，请使用具备 `CAP_DAC_READ_SEARCH`/`CAP_SYS_PTRACE` 或 `root` 权限的账号连接；网卡、路由网关与 IP/端口拓扑本身无需 root。

## MyDesk 远程桌面

### Windows 上无法点击任务管理器或管理员权限窗口
- **现象**：画面刷新正常，但鼠标键盘在 UAC 弹窗或任务管理器中无响应。
- **可能原因**：Windows UIPI（用户界面特权隔离）阻止普通权限进程向管理员窗口注入输入。
- **排查与解决**：
  1. 在 MyDesk Host 面板中启用 `--mydesk-uac-agent` 提权助手，或
  2. 安装并启动内置 `myterm-mydesk-svc` `LocalSystem` 服务（同时支持 `Winlogon` 锁屏控制与 `RDP 3389` 断连自愈）。

### 关闭 Windows RDP（`3389`）后 MyDesk 黑屏（`[MRDP-505/506]`）
- **现象**：断开 RDP 后，MyDesk 远控画面变黑。
- **可能原因**：断开 RDP 会导致 Windows 会话脱离物理控制台 GPU。
- **排查与解决**：运行 `myterm-mydesk-svc` 服务，MyTerm 会在检测到断连时自动调用 `tscon.exe /dest:console` 恢复控制台画面。

### MyDesk 走了中继而未建立 P2P 直连
- **现象**：状态栏显示 `Relay` 而非 `Direct UDP P2P`。
- **可能原因**：双端均处于对称型 NAT、企业防火墙拦截 UDP，或会话显式配置了 `proxy_url` 隧道（此时会刻意禁用原始 UDP P2P 以防流量绕过隧道）。
- **排查与解决**：检查 UDP 出站策略，或在更近的节点用 `./myterm --mydesk-relay 0.0.0.0:21118 --mydesk-relay-token <secret>` 部署自建中继。

## WireGuard 与虚拟化

### Windows 系统级 TUN 启动失败（缺少 `wintun.dll`）
- **现象**：将 WireGuard 客户端从应用级用户态切换为系统级 OS TUN 时提示缺少 `wintun.dll`。
- **排查与解决**：使用内置 Wintun 引导弹窗自动下载并完成 SHA-256 + Authenticode（`WireGuard LLC`）校验后经 UAC 安装，或点击 **浏览...** 选择本地官方 `wintun.dll`。

### KVM-over-SSH Unix Socket 报错 `open failed`
- **现象**：连接 `libvirt+ssh://` 转发 `/var/run/libvirt/libvirt-sock` 失败。
- **可能原因**：远端 `sshd_config` 禁用了 `AllowStreamLocalForwarding`，或账号未加入 `libvirt` 组。
- **排查与解决**：将账号加入宿主机 `libvirt` 组。MyTerm 在直连 Unix socket 受限时会自动回退到 `nc -U` / `socat` / `python3` stdio 转发通道。

## 串口 / UART

### 打开 `/dev/ttyUSB0` 或 `/dev/ttyACM0` 提示权限不足
- **现象**：本地或远端 Linux 串口连接报 Permission Denied。
- **排查与解决**：将当前用户加入 `dialout`（Debian/Ubuntu）或 `uucp`（Arch/Fedora）用户组（`sudo usermod -aG dialout $USER`）并重新登录。
