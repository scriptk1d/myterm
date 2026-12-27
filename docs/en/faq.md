# Frequently Asked Questions (FAQ)

> **Language**: English | [简体中文](../zh-CN/faq.md) · [Back to Docs Home](./README.md)

## General & Positioning

### How is MyTerm different from traditional SSH clients or Electron terminals?
MyTerm is compiled as a **single zero-CGO (`CGO_ENABLED=0`) native Go binary** with a GPU-accelerated UI (`MyGo`) and an in-house `vtterm` terminal engine. It requires no Electron/Chromium runtime and no external `.so`/`.dll`/`.dylib` dependencies, while integrating SSH/SFTP, S3, MyDesk E2EE remote desktop, KVM/Libvirt, WireGuard mesh, live host topology, and a Wireshark-grade packet dissector in one workspace.

### Does MyTerm work in completely offline or air-gapped networks?
Yes. Core terminal, SFTP, Serial, local/LAN MyDesk, KVM/Libvirt, CryptoLab, KeePass, Packet Analyzer, and Remote Host Topology features work with zero internet access. Online features (such as checking GitHub Releases for updates, subscribing to remote Quick Command repositories, or Cloudflare Tunnel) are strictly opt-in.

### Does MyTerm collect telemetry or send credentials to third-party servers?
No. MyTerm has no analytics telemetry. All session bookmarks, keys, and KeePass vaults remain local on your machine. When you use a MyDesk relay, traffic is end-to-end encrypted (`X25519 + ChaCha20-Poly1305`) before leaving your device.

## Features & Compatibility

### Can I keep using my existing `~/.ssh/config` and KeePass `.kdbx` database?
Yes. You can import `~/.ssh/config`, PuTTY, and MobaXterm sessions directly from **Explorer**, and open existing **KeePass 3.1 / 4.x (`.kdbx`)** databases natively in **Keyring** to bind credentials via `?keyring_id=<uuid>`.

### Why are Quick Commands not embedded inside the binary?
Since `v2.3.4-beta.1`, the 130 bilingual operational commands live in `snippets/quick-commands.json` rather than `//go:embed` inside the executable. This eliminates static heuristic antivirus false positives on Windows while still letting you subscribe to the official command repository in one click from **QuickBar**.

### Do I need root or administrator privileges to use WireGuard or Packet Capture?
- **WireGuard**: **App-Scoped Userspace Netstack** mode requires zero drivers and zero admin privileges. Only **System OS TUN** mode requires `cap_net_admin` (Linux) or `wintun.dll` (Windows).
- **Remote Host Topology**: Viewing NICs, routes, gateways, and connections is read-only and requires no root. Only live `tcpdump` packet capture requires capture capability (`root`, `cap_net_raw`, `pcap` group, or `sudo`); see [Security & Permissions](./security-and-permissions.md).

### What languages does MyTerm support?
The MyTerm desktop app supports **English (`en`)**, **Simplified Chinese (`zh-CN`)**, **Traditional Chinese (`zh-TW`)**, and **Japanese (`ja`)** with instant live switching from the bottom status bar. This documentation site maintains full parity in **English** and **Simplified Chinese**.

### Can I pop out terminals or topology views onto a second monitor or floating window?
Yes. Since `v2.3.5-beta.8`, any Main-View tab (SSH terminal, local shell, Remote Host Topology, Editor, etc.) and any tool panel (such as Packet Analyzer) can be floated into an independent draggable, resizable, maximizable window and docked back in one click without dropping the live session.
