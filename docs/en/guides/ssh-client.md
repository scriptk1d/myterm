# Guide: Replacing Your Everyday SSH Client

> **Language**: English | [简体中文](../../zh-CN/guides/ssh-client.md) · [Back to Docs Home](../README.md)

This guide walks through migrating your daily SSH workflow to MyTerm: importing bookmarks, configuring jump hosts and Vault SSH Agent, splitting panes, using OS-aware Quick Commands, and uploading files seamlessly.

## 1. Import Existing Bookmarks

1. Click **Import SSH Config** in the **Explorer** header to bring in hosts, ports, users, `IdentityFile`, and `ProxyJump` rules from `~/.ssh/config` (OpenSSH, PuTTY, and MobaXterm formats are supported).
2. Organize saved sessions into nested folders with custom color badges, or select multiple rows with `Ctrl/Cmd+Click` and `Shift+Click` to batch-open, move, pin, or export.

![Explorer Protocol Icons & Multi-Select](../../images/manual/12_explorer_protocol_icons_and_filer_multiselect.png)

## 2. Connect Through Jump Hosts, WireGuard, or Proxies

Open **New Session (`Ctrl+N`)** or edit any saved session, then switch to the **Route & Tunnel** tab:

- **SSH ProxyJump**: Select a saved bastion host or enter `bastion@1.2.3.4:22`. All jump hops enforce `known_hosts` verification and fail closed if the bastion is unreachable.
- **Built-In WireGuard (`wg://`)**: Click a saved WireGuard client pill (no OS driver needed in App-Scoped Userspace mode) to route SSH through your mesh.
- **SOCKS5 / HTTP CONNECT**: Chain multiple hops with `|` or `proxy_url` parameters; credentials are redacted automatically in URIs and route summaries.

## 3. Authenticate with Keys, Certificates, or KeePass

- **Auto Agent + Key + Password**: Uses your local `SSH_AUTH_SOCK`, MyTerm's built-in Vault SSH Agent, and saved keys seamlessly.
- **OpenSSH User Certificates**: Attach a signed `-cert.pub` alongside your private key for short-lived CA-issued access.
- **KeePass Keyring**: Bind `?keyring_id=<uuid>` from your `.kdbx` database so credentials stay centralized.

## 4. Work Faster in the Terminal

- **Split & Float Tabs**: Split any two or more tabs horizontally or vertically, or click the **Float** icon on a tab to pop an SSH session out into an independent movable window.
- **Drag-and-Drop Upload**: Drop local files or folders directly onto the terminal canvas to upload via multiplexed SFTP to the current working directory.
- **Broadcast Mode**: Toggle **Direct / Broadcast Mode** in the bottom status bar to type commands simultaneously into multiple split terminals.
- **OS-Aware QuickBar**: Subscribe to the official command repository (`snippets/quick-commands.json`) in one click. Double-click to run, or click `[Send]` to stage a command into the terminal without pressing Enter.

For exhaustive options, see [Manual: Terminal & Multi-Protocol Connections](../manual/terminal-and-protocols.md) and [Manual: Automation](../manual/automation.md).
