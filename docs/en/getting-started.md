# Getting Started

> **Language**: English | [简体中文](../zh-CN/getting-started.md) · [Back to Docs Home](./README.md)

Get MyTerm installed, secure your local configuration vault, and open your first remote session in under five minutes.

## 1. Install MyTerm

Download the package matching your operating system and CPU architecture from [GitHub Releases](https://github.com/scriptk1d/myterm/releases). All binaries are compiled with `CGO_ENABLED=0` and require no external runtime libraries.

| Platform | Architectures | Available Packages |
| :--- | :--- | :--- |
| **Linux** | `amd64`, `arm64`, `riscv64`, `loong64`, `386` | `.deb`, `.rpm`, `.tar.gz`, `PKGBUILD` |
| **Windows** | `amd64`, `arm64` | Setup installer (`.exe`), `.msi`, portable `.zip` |
| **macOS** | `amd64`, `arm64` | `.dmg`, `.app.zip` |

### Launching the Workbench

- **Desktop**: Launch **MyTerm** from your application menu or run `./myterm` from a terminal.
- **Windows**: `myterm.exe` uses the native GUI subsystem (`-H=windowsgui`) and runs background collectors without flashing console windows.
- **Check version & build metadata**:

```bash
./myterm --version
```

### In-App Updates & Release Channels

Open **Settings (`Ctrl+,`) -> General** (or **Help -> Check for Updates**) to switch between the **Stable** and **Beta / Pre-release** channels. The environment-aware updater detects `.deb`, `.rpm`, AppImage, portable archives, Windows Setup/MSI, and macOS `.app`/`.dmg` installs and verifies `SHA256SUMS.txt` before applying upgrades.

## 2. First Launch & Vault Security Setup

1. **Choose Language & Theme**: Click the language indicator or theme selector on the bottom-right status bar to switch among `English`, `简体中文`, `繁體中文`, and `日本語`, or choose from built-in dark/light themes (such as `Catppuccin Mocha` and `Catppuccin Latte`).
2. **Enable Vault Encryption (Recommended)**: Open **Settings (`Ctrl+,`) -> Security & Vault** to set a master password. MyTerm encrypts saved credentials and private keys using **Argon2id** key derivation and locks unlocked secrets out of RAM when you press `Ctrl+Shift+L`.
3. **Optional Launch at Login**: Enable cross-platform autostart in **Settings -> General** if you host MyDesk or keep persistent tunnels running.

## 3. Open Your First Connection

MyTerm offers three fast ways to connect:

### Option A: One-Line Smart Quick-Connect

Type or paste any connection string into the top search bar of **Explorer** and press `Enter`:

- SSH shorthand: `ops@10.24.8.15` or `root@192.168.1.10:2222`
- Full OpenSSH CLI command: `ssh -p 2222 ubuntu@example.com -i ~/.ssh/id_ed25519 -J bastion@1.2.3.4`
- SFTP mount: `sftp://ops@10.24.8.15/var/www`
- MyDesk / RDP / VNC: `mydesk://415-829-603`, `rdp://Administrator@10.0.0.50`, `vnc://10.0.0.60:5901`
- Serial / Raw TCP & UDP: `serial:///dev/ttyUSB0?baud=115200`, `udp://10.24.8.15:2405`

### Option B: New Multi-Protocol Session Wizard (`Ctrl+N`)

![New Multi-Protocol Session Wizard](../images/manual/02_new_connection_wizard.png)

1. Press `Ctrl+N` (or click `+` in **Explorer**).
2. Pick a protocol category: **Remote Shell**, **Desktop**, **File Transfer**, **Serial / UART**, or **Raw Packet**.
3. Fill in host, port, and authentication (`Auto Agent + Key + Password`, private key, KeePass `?keyring_id=`, or MFA/OTP).
4. Optional: switch to the **Route & Tunnel** tab to chain a WireGuard tunnel (`wg://`), SSH Jump Host, or SOCKS5/HTTP proxy.
5. Toggle **Save to Explorer Vault** and click **Connect Session**.

### Option C: Import Existing SSH Config

Click **Import SSH Config** in the **Explorer** header to import hosts, `IdentityFile`, ports, and `ProxyJump` rules directly from `~/.ssh/config` (OpenSSH, PuTTY, and MobaXterm formats supported).

## 4. Try Uploading a File

Once your SSH session is active:

- **Drag and drop** any local file or folder onto the terminal canvas to upload it directly to the shell's current working directory, or
- Switch the left-top dock to **Filer** to browse the remote filesystem side by side with upload, download, archive pack/extract, and search tools.

## Next Steps

- Daily SSH power workflow: [Replacing Your Everyday SSH Client](./guides/ssh-client.md)
- Live network topology & packet capture: [Remote Host Topology & Interactive Packet Capture](./guides/remote-topology-capture.md)
- Zero-trust remote desktop: [MyDesk Guide](./guides/mydesk.md)
