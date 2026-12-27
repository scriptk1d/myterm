# 操作手册：主机运维、远端网络拓扑与实时抓包分析器

> **语言**：简体中文 | [English](../../en/manual/host-ops-and-network.md) · [返回文档首页](../README.md)

## 主机遥测、进程、服务与容器管理

- **主机信息监控（Host Info）**：`0.0px` 零抖动滚动保持的实时 CPU、内存、磁盘、分类网卡树与 `ethtool -p` 物理网口闪烁定位；切换到 KVM 标签页时自动展示虚拟机实时遥测。
- **进程与监听端口管理**：查看本地与远端进程、PID、监听 TCP/UDP 端口，支持快速筛选与终止。

![进程与端口管理器](../../images/manual/06_process_port_manager.png)

- **容器、虚拟机、系统服务与计划任务**：右侧统一面板异步预热 6 大分类计数，覆盖 **Docker / Podman**、**K8s Pods**、**虚拟机（Libvirt/KVM）**、**`systemd` / Windows 服务（含 UAC 弹窗） / `launchd`**、**`tmux` / WSL** 以及 **可视化 5 字段 Crontab / 计划任务**。

![Windows 服务 UAC 提权弹窗](../../images/manual/07_windows_services_uac_modal.png)

- **可视化属性与日志树（Inspector）**：层级化浏览 JSON/YAML 与结构化日志，支持实时过滤。

## SSH 远端主机实时网络拓扑（`v2.3.5+`）

从 SSH 会话工具栏、**工具 -> 网络 -> 远端网络拓扑** 或命令面板（`Ctrl+K`）启动。

- **只读探测与建模**：单次 SSH 探测解析网卡、IPv4/IPv6 路由表（最长前缀匹配）、ARP/NDP 邻居及活跃套接字/监听端口，并计算实时 RX/TX 吞吐增量。
- **ReactFlow 风格无限画布**：
  - 拖拽空白平移、自由 2D 拖拽节点，贝塞尔连线与协议标签紧跟节点（超过 6 条扇出时自动抑制冗余连线 pill）。
  - 画布内 `Ctrl+滚轮` 以光标为锚点独立缩放，支持 **适应画布** 与 **重置布局**。
  - 5 秒自动轮询保留平移、缩放、节点位置与折叠状态（右键菜单打开期间延迟 15 秒结构重绘，NIC 吞吐量独立响应式刷新）。
  - 高密主机（单网卡 `> 4` 监听端口或主机 `> 8` 网卡）自动归组，保持画布整洁。
- **节点检查器与右键菜单**：右键任意节点或空白画布可执行展开/折叠、仅看此网卡/监听端口/单 IP、抓取流量、复制地址/命令或在悬浮/独立抓包分析器中打开。

![SSH 远端主机实时网络拓扑](../../images/manual/23_remote_host_topology_live.png)

![浅色主题拓扑与节点检查器](../../images/manual/24_remote_topo_light_inspector.png)

## 实时抓包分析器（`PanelPacket`）

![日志树与实时抓包分析器](../../images/manual/08_log_tree_and_packet_analyzer.png)

已注册为五区工作台原生可停靠/可悬浮窗口（`PanelPacket`）：

- **参数无缝对接**：从远端网络拓扑一键带入 `Interface`、`Host`、`Port`、`Protocol`、`CustomBPF`、`ExcludeSSHPort` 与 `UseSudo`。
- **Wireshark 级协议解析**：支持 L2–L7 协议树（`Ethernet`、`IPv4/IPv6`、`TCP/UDP/ICMP`、`DNS`、`HTTP`、`TLS SNI/证书`、`SSH`）、Wireshark 风格显示过滤、**追踪流（Follow Stream）**、**协议层级与 IO 统计**、**端点与会话**、Hex 视图、实时暂停/清空、拖入 `.pcap` 离线分析及 `.pcap`/`.csv` 导出。
- **网络诊断工具**：内置 `tcping`、TLS 证书审计与 SSH 加密套件审计。
