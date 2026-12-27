# Guide: WireGuard Mesh, Multi-Hop Tunnels & Web Sharing

> **Language**: English | [简体中文](../../zh-CN/guides/tunnels-and-sharing.md) · [Back to Docs Home](../README.md)

MyTerm includes a zero-CGO networking toolkit for private WireGuard meshes, composable multi-hop proxy chains, Cloudflare Tunnels, and hardened temporary screen/file sharing.

## 1. Build a Zero-Driver WireGuard Mesh

1. Open **Toolkit -> WireGuard** (or launch **WireGuard Studio** from the Tools menu).
2. **Server Mode**: Start a built-in pure-Go multi-tenant WireGuard server with automatic virtual IP allocation, Curve25519 + PSK key generation, and 1-click `.conf` export for peer devices.
3. **Client Mode**: Import or create a WireGuard client tunnel and choose its scope:
   - **App-Scoped Userspace Netstack (Default)**: Zero OS TUN drivers and zero administrator privileges required. Supports 4 hot-switchable inbound policies (**MyTerm Services Only [Default]**, **All Local Ports**, **Custom Ports & L4 Mapping**, or **Outbound Bastion Only**).
   - **System OS TUN**: Routes OS-wide `AllowedIPs` via `rtnetlink` (Linux), `wintun.dll` (Windows), or `utun` (macOS) with automatic `/32` physical-gateway bypass routes.
4. **Use as a Universal Bastion**: Select your WireGuard tunnel under **Route & Tunnel** in any SSH, MyDesk, RDP, S3, Rsync, or KVM session (`?proxy_url=wg://<id>`).

## 2. Visualize All Fabrics in Unified Network Topology

Open **Toolkit -> Unified Network Topology** to inspect all four layers in one interactive DAG: **Local Host & Listeners**, **WireGuard Mesh & MyDesk Relays**, **Bastion & Multi-Hop Forwarding Chains**, and **Remote Targets**.

![Unified Network Topology with WireGuard Selection](../../images/manual/28_unified_network_topology_wg.png)

## 3. Launch Cloudflare Penetration Tunnels

![Cloudflare Named Tunnel Studio](../../images/manual/17_cloudflare_account_named_tunnel_studio.png)

Open **Toolkit -> Cloudflare Tunnel (`cloudflared`)** to run:

- **Quick Tunnel**: Instant temporary `trycloudflare.com` HTTPS URL with no account required.
- **Named Tunnel (`--token`)**: Run persistent Zero-Trust tunnels with your Cloudflare token.
- **Access Bridge**: Connect SSH/WebSocket endpoints protected by Cloudflare Access (`wss://`).
- Built-in `cloudflared` binary management verifies `.sha256` checksums automatically before installing or updating.

## 4. Temporary Hardened Web Screen & File Sharing

- **HTTP Temporary File Share**: Share a local folder over LAN/tunnel with optional PIN protection, upload toggle, CSP headers, and request rate limiting.
- **Computer Screen Web Share**: Stream your desktop to any browser over a PIN-protected temporary web URL with live FPS/source hot-updates.

For complete configuration fields, see [Manual: Tunnels & Sharing](../manual/tunnels-and-sharing.md).
