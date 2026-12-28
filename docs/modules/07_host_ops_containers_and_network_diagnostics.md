# Module Guide 07: Cross-Platform OS Fallbacks, Host Operations, Containers & Packet Diagnostics

**Covered Packages**:
- `pkg/sysfallback`
- `pkg/procman` (`modules/opsmon`)
- `pkg/opsprobe` (`modules/opsmon`)
- `pkg/containerctl` (`modules/opsmon`)
- `pkg/libvirt` (`modules/kvm`)
- `pkg/nettopo` (`modules/nettopo`)
- `pkg/geoip` (`modules/nettopo`)
- `pkg/netdiag` (`modules/nettopo`, `modules/serialpkt`)
- `pkg/pathdiag` (`modules/nettopo`)

---

## 1. Universal Cross-Platform OS Fallback & Path Security Foundation (`pkg/sysfallback`)

### 1.1 Design Philosophy

`pkg/sysfallback` is the foundational portability and host-safety layer imported across `myterm`. It guarantees zero hardcoded binary paths, zero Windows console popups, zero CJK mojibake on localized Windows hosts, and uniform `CWE-22` path/command injection defenses:

1. **Multi-Tier Privilege & `$PATH` Normalization (`sysfallback.go`)**:
   - Prepends `StandardPOSIXPathExport` (`/usr/local/sbin`, `/usr/sbin`, `/sbin`, macOS Homebrew `/opt/homebrew/bin`, NixOS `/run/current-system/sw/bin`, embedded `/system/bin`) to non-login SSH commands.
   - `WrapPOSIXPrivilegeCommand` cascades automatically across **Tier 1 (`id -u == 0` direct execution) -> Tier 2 (`sudo -n` / `sudo -S`) -> Tier 3 (`doas` on Alpine/BSD) -> Tier 4 (`su root -c`)** so root containers, OpenWrt routers, and BSD servers work out of the box.
2. **Universal Windows Encoding Normalizer (`encoding.go`, `encoding_windows.go`)**:
   - Prepends UTF-8 no-BOM console encoding setup into PowerShell `-EncodedCommand` scripts and `chcp 65001` into `cmd.exe` fallbacks.
   - `NormalizeWindowsCommandOutput` handles UTF-8 BOM, UTF-16LE/BE (such as `wsl.exe -l -v`), local Win32 `GetACP()`/`GetOEMCP()` `MultiByteToWideChar`, and **line-by-line mixed UTF-8 + GB18030/GBK/Big5/Shift-JIS/Windows-1252 streams** (which occur when a UTF-8 PowerShell wrapper invokes legacy native `.exe` tools like `netstat.exe` or `schtasks.exe` on Chinese/Japanese Windows).
3. **100% Zero-Popup Windows Subprocess Execution (`proc_windows.go`, `host_exec.go`)**:
   - `HideSubprocessWindow(cmd)` applies both `SysProcAttr.HideWindow = true` and `CreationFlags |= CREATE_NO_WINDOW` (`0x08000000`) at `CreateProcessW` time, preventing transient `conhost.exe` flashes.
4. **Filesystem Confinement & Shell Anti-Injection (`pathsec.go`)**:
   - `SanitizeSingleFileName`, `ConfineLocalPathWithSymlinkCheck`, `StripUnsafeTerminalControlChars` (purging ANSI/CSI/OSC-52 clipboard escape bombs), and dash-safe `BuildSafePosixCdCommand` / `BuildSafePowerShellCdCommand`.

---

## 2. Toolless `/proc` & Win32 Native Process and Socket Manager (`pkg/procman`)

### Multi-Tier Collection Architecture

- **Local Linux Zero-Subprocess Fast Path (`linux_proc.go`)**: Reads `/proc/[pid]/{stat,status,cmdline,exe,fd}` and `/proc/net/{tcp,tcp6,udp,udp6}` directly in pure Go, correlating socket `[inode]` symlinks to owning PIDs and executable paths with zero forked shells.
- **Local Windows Zero-Subprocess Fast Path (`windows_native_windows.go`)**: Calls `CreateToolhelp32Snapshot`, `OpenProcess`, `QueryFullProcessImageNameW`, `GetProcessMemoryInfo`, `GetProcessTimes` (computing real-time `0..100%` tick deltas normalized by logical CPU count), and `GetExtendedTcpTable` / `GetExtendedUdpTable` directly via Win32 DLLs.
- **Remote SSH Multi-Tier Fallbacks (`probe.go`, `windows_probe.go`)**:
  - On POSIX SSH targets: cascades across `ps` -> pure `/proc/[0-9]*` shell loop for processes, and `ss -tulnp` -> `netstat -tulnp` -> `lsof -i -P -n` -> pure `/proc/net/{tcp,tcp6,udp,udp6}` hex decoder for listening sockets, filtering out transient `@@PROCMAN_PS@@` self-probe subshells automatically.
  - On Windows SSH targets: cascades across UTF-8 PowerShell (`Get-CimInstance Win32_Process` + `Get-NetTCPConnection`) -> `cmd.exe` (`tasklist /FO CSV` + localized `netstat -ano` supporting English `LISTENING` and localized non-English listening-state labels).

---

## 3. Multi-OS Service, Scheduled Task, WSL & Kubernetes Probes (`pkg/opsprobe`)

- **POSIX Service Cascade (`systemd_k8s.go`)**: Automatically detects and controls `systemd` (`systemctl`), `OpenRC` (`rc-service` / `rc-status` on Alpine/Gentoo), `SysVinit` / `procd` (`/etc/init.d/*` on Debian/OpenWrt), and macOS `launchd` (`launchctl list` uncapped), with log retrieval cascading across `journalctl --no-pager` -> `logread` -> `/var/log/{syslog,messages}`.
- **Kubernetes Auto-Discovery**: Cascades across `kubectl` -> `k3s kubectl` -> `microk8s kubectl`, supporting pod inspection, uncapped streaming logs, and Linux (`bash`/`sh`) + Windows container (`powershell`/`cmd`) exec shells.
- **Windows Operations (`windows_ops.go`)**: Uncapped single-pass discovery and lifecycle control for **Windows Services** (`Get-Service` + `Start/Stop/Restart/Set-Service` + `Get-WinEvent`), **Scheduled Tasks** (`Get-ScheduledTask` with Unicode/CJK path validation and zero slow per-task WMI loops), and **WSL Subsystems** (`wsl.exe -l -v` UTF-16LE decoder + 1-click distro shell launch). When protected operations return `0x80070005` (`Access is denied`), `win_uac_elevate.go` intercepts and offers 1-click `Verb RunAs` UAC elevation.

---

## 4. Multi-Runtime Container & Virtual Machine Control Plane (`pkg/containerctl`)

- **Direct Unix Socket HTTP Engine & CLI Cascade (`unix_engine.go`)**:
  - Speaks Docker/Podman REST API directly over local or SSH-tunneled Unix domain sockets (`/var/run/docker.sock`, `/run/podman/podman.sock`, rootless `$XDG_RUNTIME_DIR/podman/podman.sock`) with bounded `64 MiB` JSON body guards and cached 1-RTT `HintEndpoint` fast paths, cascading seamlessly to `docker`, `podman`, `nerdctl`, `crictl`, `incus`, and `lxc` CLIs (plus `sudo -S` socket escalation when `EACCES` is detected).
  - Supports streaming `.tar` image import/export (`docker load/import/save/export`) and concurrent KVM (`virsh`), Proxmox (`qm`), VirtualBox (`VBoxManage`), and Windows Hyper-V (`Get-VM`) discovery.

---

## 5. Live `libpcap` L2-L7 Packet Dissector (`pkg/netdiag`) & Active Security Auditor (`pkg/pathdiag`)

### 5.1 Deep L2–L7 Binary `.pcap` Streamer & Dissector (`pkg/netdiag`)

- **Cross-OS Capture Command Builder (`tcpdump.go`)**: Drives `tcpdump -nn -U -w - -s <snaplen>` on Linux/macOS (automatically injecting `not port <active_ssh_port>` to prevent recursive SSH traffic amplification) and automatically discovers Wireshark/Npcap `dumpcap.exe` or `tshark.exe` (`-F pcap -w -`) on Windows hosts and Windows SSH targets.
- **Pure-Go L2-L7 Dissector & Stream Reassembler**: Parses classic `.pcap` (microsecond/nanosecond, little/big endian) and `.pcapng` frames across **L2** (`Ethernet II`, `802.1Q VLAN`, `Linux SLL/SLL2`), **L3** (`IPv4`, `IPv6`, `ARP`), **L4** (`TCP` flags/options/seq-ack retransmission & ZeroWindow expert alerts, `UDP`, `ICMP`/`ICMPv6`), and **L7** (`DNS` QNAME/answers, `HTTP/1.x` headers, `TLS` ClientHello `SNI` + `ALPN` + version, `SSH` banner), powering multi-layer display filter expressions, byte-range tree-to-hexdump highlighting, TCP/UDP stream following, and Conversation/Hierarchy statistics.

### 5.2 Active Network Path & Cryptographic Security Auditor (`pkg/pathdiag`)

- **Multi-Probe `TCPing`**: Measures TCP 3-way handshake RTT (`Min`, `Avg`, `P95`, `Max`, `Jitter`, `Loss%`) optionally routed through `SOCKS5` or `HTTP CONNECT` proxies.
- **Concurrent Port & Banner Scanner**:Bounded worker-pool reachability probe capturing initial service banners (`SSH`, `SMTP`, `HTTP`, `Redis`).
- **TLS X.509 Chain & Expiry Inspector**: Verifies leaf + intermediate certificates, SANs, negotiated TLS version/cipher suite, and days-until-expiry warnings.
- **SSHv2 `SSH_MSG_KEXINIT` Cryptographic Grader**: Parses server key-exchange, host-key, cipher, and MAC algorithms without authenticating, grading weak/legacy algorithms (`diffie-hellman-group1-sha1`, `cbc`, `hmac-md5`, `ssh-dss`) with concrete remediation advice.

### v1.49.0 Windows OpenSSH PowerShell DefaultShell Compatibility & Sub-350ms Probes

- **PowerShell 5.1 `DefaultShell`-Safe Remote Execution (`pkg/sysfallback/sysfallback.go`)**: Eliminates top-level POSIX `||` operators when probing remote Windows SSH hosts (`ExecRemoteWindowsWithFallback`), cascading cleanly in Go across `powershell.exe -EncodedCommand`, `pwsh.exe -EncodedCommand`, and `cmd.exe /d /c "..."`.
- **Sub-250ms `.NET` Host Telemetry & Localized `netstat -ano` Process/Socket Inspector (`target_os.go`, `pkg/procman/windows_probe.go`)**: Uses `.NET` BCL (`[System.IO.DriveInfo]`, `[System.Net.NetworkInformation.NetworkInterface]`, `[System.Diagnostics.Process]`, Registry `ProcessorNameString`, and `Win32_PerfFormattedData_PerfOS_Processor`) alongside native `netstat.exe -ano` (matching English `LISTENING`, Chinese/Japanese localized listen tokens, and `:0`/`:*` foreign-port structural listen states) plus pure `cmd.exe` `wmic`/`ipconfig`/`tasklist` fallbacks.


## 7. Pure-Go Libvirt XDR RPC & KVM Hypervisor Engine (`pkg/libvirt`)

- **Zero-CGO Wire Protocol (`pkg/libvirt/xdr.go`, `pkg/libvirt/client.go`)**: Implements RFC 4506 XDR framing over `virNetMessageHeader` (`REMOTE_PROGRAM = 0x20008086`, `REMOTE_PROTOCOL_VERSION = 1`), multiplexed call/reply routing, bidirectional `VIR_NET_STREAM` (`REMOTE_PROC_DOMAIN_OPEN_CONSOLE = 201`) serial console tunneling, local Unix domain socket discovery (`/var/run/libvirt/libvirt-sock`, `/run/libvirt/virtqemud-sock`, user session sockets), SSH `direct-streamlocal@openssh.com` socket forwarding, and `sudo -S` stdio Unix-socket relay fallback.
- **Lossless Domain XML & Hot-Plug Engine (`pkg/libvirt/xml_model.go`)**: Preserves PCI topologies, CPU pinning, and custom QEMU arguments while mutating vCPU/RAM, boot devices, live CD-ROM ISO mounts (`DOMAIN_UPDATE_DEVICE_FLAGS`), virtual NIC link state, embedded loopback VNC attachments, storage pool `qcow2` volumes, snapshots, and Quick-Create KVM domain definitions.


---

## 6. Live Host & Remote SSH Network Topology (`pkg/nettopo`) and Offline MMDB GeoIP (`pkg/geoip`)

- **Local & Remote SSH Topology Collector (`pkg/nettopo`)**: Probes physical/virtual/bridge/WireGuard interfaces, CIDR subnets, default/policy routing gateways, listening TCP/UDP sockets, and active outbound/inbound peer sessions across Linux, macOS, and Windows hosts in a single bounded probe pass, rendering an interactive proportional-zoom topology graph with 1-click BPF-scoped handoff to `pkg/netdiag` (`PanelPacket`) and pure-Go Libvirt XDR RPC (`pkg/libvirt`) hypervisor bridge awareness.
- **Zero-CGO MaxMind MMDB Offline Geolocation (`pkg/geoip`)**: Memory-safe pure-Go `.mmdb` binary trie reader resolving public IPv4/IPv6 peer endpoints to country/region/ASN badges locally with zero external GeoIP API calls or telemetry leaks.
