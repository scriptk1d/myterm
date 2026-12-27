# 实战指南：WireGuard 组网、多跳隧道与临时 Web 分享

> **语言**：简体中文 | [English](../../en/guides/tunnels-and-sharing.md) · [返回文档首页](../README.md)

MyTerm 内置零 CGO 网络工具箱，覆盖私有 WireGuard 网格、可组合多跳代理链、Cloudflare 穿透隧道与加固临时网页分享。

## 1. 零驱动搭建 WireGuard 私有网格

1. 打开 **工具箱 -> WireGuard**（或从工具菜单启动 **WireGuard Studio**）。
2. **服务端模式**：启动内置纯 Go 多租户 WireGuard 服务端，支持自动分配虚拟 IP、Curve25519 + PSK 密钥生成与一键导出客户端 `.conf`。
3. **客户端模式**：导入或新建 WireGuard 客户端隧道并按需选择作用域：
   - **应用级用户态 Netstack（默认）**：无需安装 OS TUN 驱动，无需管理员权限。内置 4 种零中断热切换入站策略：**仅暴露 MyTerm 服务（默认）**、**全部本机端口**、**自定义端口与四层映射**、**仅作为出站跳板**。
   - **系统级 OS TUN**：通过 `rtnetlink`（Linux）、`wintun.dll`（Windows）或 `utun`（macOS）自动下发 `AllowedIPs` 路由与 `/32` 物理网关防环旁路路由。
4. **作为通用跳板**：在任意 SSH、MyDesk、RDP、S3、Rsync 或 KVM 会话的 **路由与隧道** 中选中该 WireGuard 隧道（`?proxy_url=wg://<id>`）。

## 2. 在统一网络拓扑中全局掌控转发链

打开 **工具箱 -> 统一网络拓扑**，在 4 列交互式 DAG 中统一查看 **本机监听**、**WireGuard 网格与 MyDesk 中继**、**跳板机与多跳转发链** 以及 **远端目标**。

![统一网络拓扑与 WireGuard 节点详情](../../images/manual/28_unified_network_topology_wg.png)

## 3. 一键启用 Cloudflare 穿透隧道

![Cloudflare Named Tunnel Studio](../../images/manual/17_cloudflare_account_named_tunnel_studio.png)

打开 **工具箱 -> Cloudflare Tunnel (`cloudflared`)**，支持三种模式：

- **Quick Tunnel**：免账号秒级生成临时 `trycloudflare.com` HTTPS 穿透地址。
- **Named Tunnel（`--token`）**：使用 Cloudflare Token 运行持久化零信任隧道。
- **Access 桥接**：通过 `wss://` 连接受 Cloudflare Access 保护的 SSH/WebSocket 服务。
- 内置 `cloudflared` 二进制下载/更新/卸载，并强制校验 `.sha256` 摘要。

## 4. 加固临时网页屏幕与文件分享

- **HTTP 临时文件分享**：通过局域网或穿透地址临时分享本地目录，支持 PIN 校验、上传开关、CSP 响应头与请求限流。
- **电脑屏幕 Web 分享**：通过带 PIN 保护的临时网页链接实时共享屏幕，支持在线热更新帧率与屏幕源。

完整配置项请见 [操作手册：隧道穿透与分享](../manual/tunnels-and-sharing.md)。
