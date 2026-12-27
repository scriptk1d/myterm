# 实战指南：远端网络拓扑与交互式抓包

> **语言**：简体中文 | [English](../../en/guides/remote-topology-capture.md) · [返回文档首页](../README.md)

`v2.3.5` 新增的 **远端网络拓扑（Remote Host Topology）** 可在已连接的 SSH 会话上实时自动识别远端主机的所有网卡、路由网关、监听端口与活跃外连/入站 IP，在 ReactFlow 风格无限画布上自由探索，并一键对接内置 Wireshark 级 **抓包分析器**。

## 1. 从任意活跃 SSH 会话打开实时拓扑

通过统一入口进入主视图远端拓扑：

- 点击活跃 SSH 会话工具栏的 **网络拓扑** 按钮，或
- 菜单栏 **工具 -> 网络 -> 远端网络拓扑**，或
- 按 `Ctrl+K` 打开命令面板搜索 **远端网络拓扑**。

MyTerm 通过单次**只读** SSH 探测（`ip -j -s addr`、`ip -j route show table all`、`ip -6 -j route`、`ip -j neigh`、`ss -tunapH`，并兼容 `ifconfig`/`netstat`/`arp` 回退）构建 4 级可折叠拓扑树：

`主机（Host） -> 网卡（NIC / 实时 RX·TX） -> 路由网关 / 直连跳点 / 监听端口 -> 远端 IP（端口与协议）`

自 `v2.3.5-beta.9` 起，入站连接会自动挂接到对应的监听端口节点上；在精简版 Linux 主机缺少 `ss`/`netstat` 时自动回退至纯 `/proc/net/*` 套接字与进程探测。

![SSH 远端主机实时网络拓扑](../../images/manual/23_remote_host_topology_live.png)

![监听端口入站连接聚合与双栈合并拓扑](../../images/manual/29_remote_topo_inbound_on_listener.png)

## 2. 画布交互、筛选与高密主机聚焦

- **自由平移、缩放与拖拽**：拖拽空白处平移画布，任意 2D 拖拽节点（贝塞尔连线与协议标签 120 FPS 紧跟锁定），使用 `Ctrl+滚轮` 以光标为锚点仅缩放画布；5 秒自动轮询会保留当前平移、缩放、节点偏移与折叠状态。
- **任意层级折叠与智能分组**：点击主机、网卡、网关或分组监听卡片上的 `−` / `+N` 圆点可折叠或展开任意子树。单网卡监听端口超过 4 个或主机网卡超过 8 张时自动分组，避免高密主机连线混乱。
- **筛选与单节点聚焦**：顶部工具栏支持按方向（`全部`、`对外`、`入站`、`监听`）与关键词（网卡、网关、IP、端口）过滤；点击任意节点打开右侧 **节点检查器（Inspector）**，一键切换 **仅看此网卡**、**仅看监听端口** 或 **聚焦单 IP**。
- **弹出为独立悬浮窗（`v2.3.5-beta.8+`）**：点击标签栏悬浮图标，可将拓扑图单独拖出与 SSH 终端并排对照。

![浅色主题节点检查器与匹配路由](../../images/manual/24_remote_topo_light_inspector.png)

## 3. 最小权限提权与指定节点抓包

点击任意网卡、网关、监听或远端 IP 节点（或右键节点）选择 **抓取流量**：

1. **优先无感启动**：先尝试已缓存凭据、免提权 `tcpdump`（`root`、`cap_net_raw` 或 `pcap` 组）或免密 `sudo -n`，无需时绝不弹窗打扰。
2. **需要提权时弹出引导**：提供两种方案：
   - **授予最小权限（推荐 · `setcap`）**：一次性为 `tcpdump` 授予 `cap_net_raw,cap_net_admin=eip`，后续同主机抓包免密（在 `nosuid`/只读文件系统上自动回退为 `sudo -S`）。
   - **单次 `sudo -S` 提权抓包**：密码仅通过内存 stdin 传递，不落盘、不回显。
3. **无权限/无 `tcpdump` 安全降级**：若远端缺失 `tcpdump`、无 `sudo`、不在 `sudoers` 或处于 `NoNewPrivs`，会清晰提示不支持原因并允许一键复制构造好的抓包命令。
4. **默认开启 SSH 防回环保护**：自动附加 `and not (host <ssh_client_ip> and port <ssh_port>)`，避免管理通道引发抓包风暴。

![远端抓包最小权限提权弹窗](../../images/manual/27_remote_topo_elevate_modal.png)

## 4. 在抓包分析器中实时解析

捕获的报文实时流式进入可停靠/可悬浮的 **抓包分析器（`PanelPacket`）**，自动带入 `Interface`、`Host`、`Port`、`Protocol`、`CustomBPF` 与 `ExcludeSSHPort` 参数，支持 L2–L7 协议树解析、TCP/UDP 流追踪、Wireshark 风格显示过滤与 `.pcap` 离线导出。

![悬浮抓包分析器与参数无缝对接](../../images/manual/25_remote_topo_floating_packet_zorder.png)

权限细节与排障详见 [安全与权限模型](../security-and-permissions.md) 与 [故障排查指南](../troubleshooting.md)。
