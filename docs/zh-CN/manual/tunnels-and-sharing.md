# 操作手册：WireGuard 组网、代理链、Cloudflare 隧道与 Web 分享

> **语言**：简体中文 | [English](../../en/manual/tunnels-and-sharing.md) · [返回文档首页](../README.md)

## 内置纯 Go WireGuard 网格（`pkg/wireguard`）

- **多租户服务端**：零 CGO `wireguard-go` 服务端，支持自动虚拟 IP 分配、Curve25519 + PSK 密钥生成、`.conf` 导出、纯用户态三层节点互联及实时握手/流量统计。
- **双作用域客户端**：
  - **应用级用户态 Netstack**：零驱动、零管理员权限，内置 4 种热切换入站策略：**仅暴露 MyTerm 服务（`IngressModeBuiltin`，默认）**、**全部本机端口**、**自定义端口与四层映射**（如 `22, 3389, 8080->3000, 3306->192.168.1.50:3306`）以及 **仅出站跳板**。
  - **系统级 OS TUN**：自动下发 `AllowedIPs` 路由（含 `0.0.0.0/1` + `128.0.0.0/1` 全局覆盖与 `/32` 物理网关防环旁路），覆盖 Linux `AF_NETLINK`、Windows `wintun.dll` 与 macOS `utun`。
- **通用跳板能力**：在 SSH `jump_host`、`proxy_url` 或多跳转发链中直接引用 `wg://<id>`。

## 统一网络拓扑工作台

在 4 列交互式 DAG 中统一展示 **本机监听**、**WireGuard 网格与 MyDesk 中继**、**跳板与多跳转发链** 以及 **远端目标与节点**，支持范围筛选（`全部`、`WireGuard`、`跳板`、`中继`）与右侧实时节点检查器。

## 多跳转发链与代理中间件

- 支持本地转发（`-L`）、远程转发（`-R`）、动态 SOCKS5（`-D`）、HTTP CONNECT 与 `|` 分隔的多跳串联（`wg://...,ssh://...`）。
- 强制执行 fail-closed 拨号、SSH 跳板 `known_hosts` 校验与 URI 凭据自动脱敏。

## Cloudflare 隧道（`cloudflared`）与临时 Web 分享

- **Cloudflare Tunnel**：支持免账号 Quick Tunnel、`--token` Named Tunnel 与 Cloudflare Access WebSocket 桥接（`wss://`），内置 `.sha256` 校验的 `cloudflared` 下载/更新/清理。
- **HTTP 临时文件分享与屏幕 Web 分享**：支持在线热更新分享目录/屏幕源、PIN 密码、上传开关、帧率控制、CSP 响应头与 SSRF/限流防护。
