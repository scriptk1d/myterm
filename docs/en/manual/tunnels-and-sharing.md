# Manual: WireGuard Mesh, Proxy Chains, Cloudflare Tunnel & Web Sharing

> **Language**: English | [简体中文](../../zh-CN/manual/tunnels-and-sharing.md) · [Back to Docs Home](../README.md)

## Built-In Pure-Go WireGuard Mesh (`pkg/wireguard`)

- **Multi-Tenant Server**: Built-in zero-CGO `wireguard-go` server with automatic virtual IP allocation, Curve25519 + PSK keygen, `.conf` export, pure userspace L3 peer-to-peer routing, and live peer handshake/traffic counters.
- **Dual-Scope Client**:
  - **App-Scoped Userspace Netstack**: Zero drivers, zero admin privileges. Includes 4 hot-switchable inbound policies: **MyTerm Services Only (`IngressModeBuiltin`, default)**, **All Local Ports**, **Custom Ports & L4 Mapping** (e.g., `22, 3389, 8080->3000, 3306->192.168.1.50:3306`), and **Outbound Bastion Only**.
  - **System OS TUN**: Programs OS routes for `AllowedIPs` (including split `0.0.0.0/1` + `128.0.0.0/1` and physical-gateway `/32` bypass) via `AF_NETLINK` (Linux), `wintun.dll` (Windows), or `utun` (macOS).
- **Universal Bastion**: Reference any WireGuard tunnel as `wg://<id>` in SSH `jump_host`, `proxy_url`, or Multi-Hop Forwarding Chains.

## Unified Network Topology Studio

A 4-column interactive DAG uniting **Local Host & Listeners**, **WireGuard Mesh & MyDesk Relay Fabrics**, **Bastion & Multi-Hop Forwarding Chains**, and **Remote Targets & Mesh Peers**, with scope filters (`All`, `WireGuard`, `Bastion`, `Relay`) and a live Node Inspector.

## Multi-Hop Forwarding Chains & Proxy Middlewares

- Supports local (`-L`), remote (`-R`), dynamic SOCKS5 (`-D`), HTTP CONNECT, and composable `|`-delimited proxy chains (`wg://...,ssh://...`).
- Enforces fail-closed dialing, `known_hosts` verification on SSH jump hops, and credential redaction in URI previews.

## Cloudflare Tunnel (`cloudflared`) & Temporary Web Sharing

- **Cloudflare Tunnel**: Quick Tunnel (no account), Named Tunnel (`--token`), and Cloudflare Access WebSocket bridge (`wss://`), with `.sha256`-verified binary download/update/removal.
- **HTTP Temporary File Share & Computer Screen Web Share**: Live hot-updatable directory/screen source, PIN protection, upload toggle, FPS control, CSP headers, and SSRF/rate-limit protection.
