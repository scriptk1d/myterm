# Troubleshooting Guide

> **Language**: English | [简体中文](../zh-CN/troubleshooting.md) · [Back to Docs Home](./README.md)

Use this symptom-driven guide to diagnose and resolve common issues across SSH, Remote Host Topology, Packet Capture, MyDesk, WireGuard, KVM/Libvirt, and Serial connections.

## SSH & Authentication

### Host Key Changed / MITM Warning
- **Symptom**: Red security modal warns that the remote host's fingerprint differs from `known_hosts`.
- **Likely Causes**: Server OS reinstall, cloud VM IP reuse, load-balancer backend rotation, or an actual man-in-the-middle intercept.
- **Resolution**:
  1. Click **Abort Connection** (the primary button) and verify the new host key out-of-band via cloud console or KVM serial console.
  2. Only after confirming the change is legitimate, reconnect and select **Trust New Key & Reconnect**.

### Multi-Hop / ProxyJump Connection Fails Closed
- **Symptom**: Connecting through `ssh://` or `wg://` proxy chains fails instead of connecting directly.
- **Likely Causes**: Since `v2.3.5-beta.2`, multi-hop proxy chains and KVM hypervisor dialers are **fail-closed** to prevent accidental traffic leaks outside the configured tunnel, and SSH jump hops enforce `known_hosts` verification.
- **Resolution**:
  1. Verify the intermediate jump host or WireGuard tunnel is running and reachable.
  2. Confirm the jump host's key exists in `known_hosts`.
  3. Open **Edit Session -> Route & Tunnel** to inspect or clear the active tunnel pill.

## Remote Host Topology & Packet Capture

### Capture Button Reports "Unsupported"
- **Symptom**: Topology renders normally, but capture is disabled or shows an unsupported diagnostic banner.
- **Likely Causes**: `tcpdump` is not installed on the remote host, `sudo` is absent, the SSH account is not in `sudoers`, or the process runs with `NoNewPrivs: 1` / inside a container lacking `CAP_NET_RAW`.
- **Resolution**:
  1. Install `tcpdump` on the remote host (`sudo apt install tcpdump` / `sudo dnf install tcpdump` / `apk add tcpdump`).
  2. Grant least-privilege capture capability once as an admin: `sudo setcap cap_net_raw,cap_net_admin=eip $(which tcpdump)`.
  3. If you cannot elevate on that host, use **Copy Command** in the Node Inspector to run the scoped filter manually from an authorized shell.

### `setcap` Elevation Fails on Remote Host
- **Symptom**: Selecting **Least-Privilege (`setcap`)** returns an operation-not-supported or read-only filesystem error.
- **Likely Causes**: OverlayFS, `nosuid` mount, read-only `/usr`, or unprivileged container filesystem.
- **Resolution**: MyTerm automatically falls back to **One-Shot `sudo -S`** capture. You can also select **One-Shot `sudo -S`** directly in the elevation modal.

### Remote Topology Missing Some Processes or PIDs
- **Symptom**: Connections and gateways appear, but process names/PIDs show as unknown.
- **Likely Causes**: Linux hides other users' socket PIDs in `ss -tunapH` when running as a non-root user.
- **Resolution**: Connect with a user that has `CAP_DAC_READ_SEARCH`/`CAP_SYS_PTRACE` or `root` if full cross-user PID attribution is required; NIC, route-gateway, and IP/port topology still works without root.

## MyDesk Remote Desktop

### Cannot Click Task Manager or Administrator Windows on Windows
- **Symptom**: Screen updates normally, but mouse/keyboard input is ignored inside elevated UAC prompts or Task Manager.
- **Likely Causes**: Windows User Interface Privilege Isolation (UIPI) blocks standard user processes from injecting input into elevated windows.
- **Resolution**:
  1. Click the UAC remediation action in the MyDesk Host panel to launch `--mydesk-uac-agent`, or
  2. Install and start the built-in `myterm-mydesk-svc` `LocalSystem` service (which also handles `Winlogon` lock-screen control and `RDP 3389` disconnect self-healing).

### `[MRDP-505]` or `[MRDP-506]` Black Screen After Windows RDP Disconnect
- **Symptom**: Remote screen goes black after closing a Windows RDP (`3389`) session.
- **Likely Causes**: Disconnecting RDP detaches the Windows desktop session from the console GPU.
- **Resolution**: Run `myterm-mydesk-svc` so MyTerm automatically invokes `tscon.exe /dest:console` to restore console rendering.

### MyDesk Falls Back to Relay Instead of Direct P2P
- **Symptom**: Status shows `Relay` rather than `Direct UDP P2P`.
- **Likely Causes**: Symmetric NAT on both peers, corporate firewall blocking UDP, or a `proxy_url` tunnel explicitly configured on the session (which intentionally disables raw UDP P2P to prevent tunnel leaks).
- **Resolution**: Verify UDP outbound connectivity or deploy a self-hosted relay closer to both peers using `./myterm --mydesk-relay 0.0.0.0:21118 --mydesk-relay-token <secret>`.

## WireGuard & Virtualization

### Windows System TUN Fails to Start (`wintun.dll` Missing)
- **Symptom**: Switching a WireGuard client from App-Scoped Userspace to System OS TUN prompts for `wintun.dll`.
- **Resolution**: Use the built-in Wintun provisioning modal to download, SHA-256 + Authenticode (`WireGuard LLC`) verify, and install `wintun.dll` beside `myterm.exe` via UAC—or use **Browse...** to select a pre-downloaded official `wintun.dll`.

### KVM-over-SSH Unix Socket `open failed`
- **Symptom**: Connecting to `libvirt+ssh://` fails when forwarding `/var/run/libvirt/libvirt-sock`.
- **Likely Causes**: Remote `sshd_config` disables `AllowStreamLocalForwarding`, or the SSH user is not in the `libvirt` group.
- **Resolution**: Add your user to the `libvirt` group on the hypervisor. MyTerm automatically falls back from `direct-streamlocal@openssh.com` to `nc -U` / `socat` / `python3` stdio relay when needed.

## Serial / UART

### Permission Denied Opening `/dev/ttyUSB0` or `/dev/ttyACM0`
- **Symptom**: Local or remote Linux serial connection fails with permission denied.
- **Resolution**: Add your user to the `dialout` (Debian/Ubuntu) or `uucp` (Arch/Fedora) group (`sudo usermod -aG dialout $USER`) and re-login.
