# myterm — Architecture & API Reference

**myterm** (`v2.4.3-beta.10`) is a 100% pure-Go, zero-CGO (`CGO_ENABLED=0`), single-binary cross-platform (`linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`, `darwin/arm64`, `darwin/amd64`, `darwin/universal`) multi-protocol terminal powered by an **in-house Pure-Go Virtual Terminal Engine (`pkg/vtterm` — zero external `.so` / `.dll` / `.dylib` VT libraries)**, **Unified Interactive Sudo Password Intercept Modal**, **Rsync Incremental Sync Workbench (`pkg/rsyncctl`)**, **Remote Tmux Session Topology Parser & Direct Attach Workbench**, **Pure-Go GPU `vtterm` Asciicast `.cast` Player with Cursor Auto-Follow**, **Multi-Vendor S3 Object Storage Workbench & Bucket Manager** (with 1-click & drag-and-drop recursive folder upload & download, preserving nested prefixes and empty folder markers on Alibaba Cloud OSS / AWS S3 / Cloudflare R2 / Tencent COS / MinIO) (AWS S3, Cloudflare R2, Alibaba Cloud OSS, Tencent Cloud COS, Google Cloud Storage S3 Interop, DigitalOcean Spaces, Hetzner, Backblaze B2, Wasabi, and MinIO / Ceph RGW), SFTP / WebDAV / FTP resumable transfer & directory synchronization workbench, stateful multi-step Runbook Playbook Studio, agentless parallel multi-host Cluster Batch Runner, active Network/TLS/SSH Crypto Security Auditor, graphical remote desktop client (VNC/RDP), live computer screen Web streamer, temporary HTTP Web file share server, raw packet analyzer, multi-runtime Container/VM/`systemd`/Kubernetes/`tmux`/`crontab` manager, and modular multi-hop tunnel forwarding workbench built with **Go 1.27** and **MyGo Native GPU UI**.

- **Project**: `myterm` (`v2.4.3-beta.10`)
- **Author**: `scriptk1d`
- **GitHub**: `https://github.com/scriptk1d` (`@scriptk1d`)
- **X (Twitter)**: `https://x.com/scriptk1d` (`@scriptk1d`)
- **Copyright & License**: `Copyright © 2026 scriptk1d. All rights reserved.` (MIT AND LicenseRef-MITNC-1.0)

## Architecture & Module Design Guides

- **[AI Agent & Custom Tool Assembly Playbook (`AGENTS.md`)](../AGENTS.md)**
- **[System Architecture & 56-Package / 16-Module Composable Design Guide (`docs/ARCHITECTURE.md`)](ARCHITECTURE.md)**
- **[Illustrated Operational User Manual (`docs/USER_MANUAL.md`)](USER_MANUAL.md)**

## Core Module Directory

- **@ref app_entry** — Declarative `wb.Run(wb.AppSpec{ ... })` entrypoints for the full 16-module `myterm` workstation (`main.go`) and focused standalone tools (`cmd/quickterm`, `cmd/remotedesk`, `cmd/mydesk-app`, `cmd/filer-app`, `cmd/ciphervault`, `cmd/nettopo-app`, `cmd/kvm-studio`, `cmd/serial-analyzer`).
- **@ref wb** — Zero-coupled Composable Workbench Orchestration Kernel (`pkg/wb`), 16 pluggable `wb.Module` adapters (`modules/*`), and 5 typed cross-module capability contracts (`TerminalSinkCap`, `CredentialProviderCap`, `VFSProviderCap`, `CryptoServiceCap`, `URIOpenerCap`).
- **@ref wireguard** — Pure-Go userspace `netstack` and system TUN WireGuard Mesh Server/Client engine, `wg://` bastion proxy dialer, and Windows `Wintun` installer (`pkg/wireguard`, `modules/wireguard`).
- **@ref nettopo** — Proportional-zoom Local & SSH Remote Host NIC, Route-Gateway, and Listener Topology engine (`pkg/nettopo`, `modules/nettopo`) paired with zero-CGO MaxMind MMDB offline region resolver (`pkg/geoip`).
- **@ref qa_contracts** — Flatpak host-portal bridge (`pkg/flatpak`), zero-CGO AST dependency contract verifier (`pkg/depcontract`), and structured QA trace recorder (`pkg/qatrace`).
- **@ref vtterm** — 100% pure-Go VT100/VT220/VT520/`xterm-256color`/TrueColor virtual terminal state machine (`pkg/vtterm/internal/vt`), cross-platform pure-Go PTY & Windows ConPTY runner (`pkg/vtterm/internal/pty`), Kitty graphics & keyboard protocol engine, 500+ built-in color themes, and retained-mode MyGo GPU terminal renderer (`pkg/vtterm`) requiring zero external native shared libraries.
- **@ref workbench** — Five-zone dockable and floating sub-window IDE workbench with a streamlined, search-box-free custom title/menu bar, full-screen 2-pane center **S3 Object Storage Workbench** (`s3_workspace_view.go`) & Saved S3 Accounts Manager (`s3_manager_view.go`), terminal drag-and-drop & clipboard PNG screenshot auto-upload to remote `OSC 7` CWD, local `0600` `SSH_AUTH_SOCK` exporter, `ControlMaster` SSH connection multiplexing & Built-in Vault SSH Agent UI, `OSC 133` Semantic Command Blocks Inspector, parallel multi-host Cluster Batch Runner, stateful Runbook Playbook Studio, active Network/TLS/SSH Crypto Security Auditor, Multi-Format Session Migration Wizard, Side-by-Side Myers Text Diff Viewer, `systemd` / Kubernetes `kubectl` / `tmux` / `crontab` Ops tabs, 108 bilingual quick commands across 12 categories with dedicated full-width search bar, and 4-language live UI localization (`pkg/workbench`).
- **@ref s3vendor** — Pure-Go Multi-Vendor S3 Object Storage preset resolver, pasted URL & bucket-domain endpoint normalizer (`NormalizeEndpointInput`), AWS per-bucket region prober (`ProbeBucketRegion`), client loader, vendor-safe Bucket discovery/creation/empty-and-delete engine, and Presigned HTTPS `GET`/`PUT` URL generator powered by `github.com/aws/aws-sdk-go-v2/service/s3` across 10 S3-compatible cloud vendors (`pkg/s3vendor`).
- **@ref pathdiag** — Pure-Go multi-probe `tcping` RTT/P95/jitter/loss analyzer, concurrent service port reachability & banner scanner, TLS X.509 certificate chain expiry inspector, and SSHv2 `SSH_MSG_KEXINIT` cryptographic security grader (`pkg/pathdiag`).
- **@ref playbook** — Stateful multi-step automated Runbook Playbook Engine supporting `exec`, `upload`, `download`, `wait_tcp`, and `sleep` steps with `{{var=default}}` expansion, `abort`/`continue` policies, and Vault persistence (`pkg/playbook`).
- **@ref sshagent** — Built-in memory-safe Vault SSH Agent (`agent.ExtendedAgent`) with workspace-lock instant wipe (`PurgeAll`), `0600` local `SSH_AUTH_SOCK` Unix socket listener for local shell CLI tools, interactive remote `ForwardAgent` signature confirmation guard (`GuardedView`), FIDO2 (`sk-*`) hardware security key recognition, and zero-CGO Unix socket & Windows Named Pipe (`openssh-ssh-agent`) dialer (`pkg/sshagent`).
- **@ref cmdblock** — Streaming `OSC 7` and `OSC 133` (`A/B/C/D;exit_code`) semantic shell integration command-block tracker capturing per-command timestamps, duration, exit code, and ANSI-stripped clean output (`pkg/cmdblock`).
- **@ref batchrun** — Agentless parallel multi-host SSH batch command executor with singleflight/pooled connection reuse, `{{var=default}}` template expansion, stdout hash outlier grouping, and CSV/JSON audit export (`pkg/batchrun`).
- **@ref migration** — Auto-detecting multi-format session migration importers for OpenSSH `config`, PuTTY `.reg`, MobaXterm `.mxtsessions`, SecureCRT XML, Ansible Inventory `hosts.ini`, and CSV host sheets (`pkg/migration`).
- **@ref textdiff** — Pure-Go Eugene Myers O(ND) line diff engine generating aligned side-by-side comparison rows and `diff -u` unified patches (`pkg/textdiff`).
- **@ref opsprobe** — Injection-safe POSIX command builders and parsers for remote `systemd` unit management (`systemctl` + `journalctl`), Kubernetes (`kubectl`) Pod discovery/logs/interactive shells, `tmux` persistent session discovery/attach/kill, and 5-field validated atomic `crontab` installation (`pkg/opsprobe`).
- **@ref totp** — Pure-Go RFC 6238 / RFC 4226 TOTP generator and `otpauth://totp/...` URI parser for automated or 1-click SSH MFA authentication (`pkg/totp`).
- **@ref vfsops** — Local-to-Remote VFS directory tree diffing and incremental sync, pure-Go streaming `.tar.gz` archive packing and tar-slip-safe extraction, recursive filename/content search, and symbolic link adapters (`pkg/vfsops`).
- **@ref asciicast** — Pure-Go Asciicast v2 (`.cast`) NDJSON terminal screencast recorder with DLP redaction, parser, and seekable `0.5x ~ 4x` playback engine (`pkg/asciicast`).
- **@ref oskeychain** — Zero-CGO cross-platform OS credential store supporting Linux Secret Service (`secret-tool`), macOS Keychain (`security`), and Windows DPAPI (`ProtectedData`) for startup auto-unlock of AES-256-GCM encrypted vaults (`pkg/oskeychain`).
- **@ref xferqueue** — Concurrent SFTP/S3/WebDAV/FTP VFS file and recursive directory upload/download worker pool with pause/resume, `.mytermpart` byte-offset breakpoint continuation, and external-editor SHA-256 save watcher (`pkg/xferqueue`).
- **@ref knownhosts** — Pure-Go OpenSSH `known_hosts` TOFU, Strict, and `@cert-authority` host CA verifier supporting plain and `|1|salt|hmac-sha1` hashed records, MITM key-mismatch interception, and revocation (`pkg/knownhosts`).
- **@ref expectrule** — Rolling-window interactive prompt and boot trigger engine (`Expect -> Send`) supporting substring and regex patterns, URI glob scoping, once-per-session guards, and secret masking (`pkg/expectrule`).
- **@ref procman** — Pure-Go remote and local POSIX process table (`ps`) and listening TCP/UDP socket (`ss` / `netstat` / `lsof`) parser, allowlisted signal command builder, and 1-click SSH `-L` mapper (`pkg/procman`).
- **@ref sshkeys** — Pure-Go OpenSSH key-pair generator (Ed25519 / ECDSA / RSA), FIDO2 (`sk-*`) hardware key recognizer, `~/.ssh` scanner, and idempotent `authorized_keys` deployer (`pkg/sshkeys`).
- **@ref sshconfig** — OpenSSH `~/.ssh/config` parser supporting `Include`, wildcard Host inheritance, `IdentityFile`, `CertificateFile`, `IdentityAgent`, `ProxyJump`, `ForwardAgent`, and port-forward rules (`pkg/sshconfig`).
- **@ref termhighlight** — Stateful ANSI/CSI/OSC and Alternate-Screen-aware real-time terminal log keyword and IPv4 stream highlighter (`pkg/termhighlight`).
- **@ref netdiag** — Lightweight bounded remote `tcpdump` 96-byte protocol header diagnostic parser (`-nn -l -s 96 -c N`) and CSV/text report exporter (`pkg/netdiag`).
- **@ref transfer** — Pure-Go in-band ZMODEM (`rz` / `sz`), XModem, and YModem file transfer engines, embedded TFTP server daemon, and DLP-redacted disk session logger with per-line millisecond timestamps and size rotation (`pkg/transfer`).
- **@ref webshare** — Zero-CGO LAN computer screen live HTML5 streaming service (`pkg/webshare`) and temporary HTTP Web file download/upload/ZIP archive server (`pkg/httpfileshare`).
- **@ref relay** — Modular tunnel service ingress, multi-node load-balancing & failover `Forwarder`, multi-hop `Forwarding Chain` (`SOCKS5` / `HTTP CONNECT` / `TLS` / `WebSocket` / `SSH`), and cross-protocol bridges (`pkg/relay`).
- **@ref libvirt** — 100% pure-Go (`CGO_ENABLED=0`) Libvirt RFC 4506 XDR binary RPC client (`REMOTE_PROGRAM = 0x20008086`), bidirectional `VIR_NET_STREAM` serial console tunnel, lossless PCI-preserving Domain XML editor, live CD-ROM ISO hot-mount engine, storage pool volume provisioner, snapshot manager, and wire-level mock daemon (`pkg/libvirt`).
- **@ref cryptolab** — 82-operation pure-Go visual cryptography, encoding, hashing, KDF, JWT/X.509/OpenSSH, and compression recipe pipeline engine (`pkg/cryptolab`).
- **@ref keepass** — Pure-Go KeePass KDBX 3.1 & KDBX 4.0/4.1 reader/writer supporting Argon2d/Argon2id/AES-KDF and ChaCha20/AES-256-CBC/Twofish-256-CBC (`pkg/keepass`).
- **@ref keyring** — Unified multi-vault credential keyring with live `?keyring_id=<uuid>` protocol binding, password/passphrase/keypair generators, and TOTP (`pkg/keyring`).
- **@ref autostart** — Cross-platform Launch-at-Login manager for Linux XDG autostart, macOS LaunchAgents, and Windows Registry Run keys (`pkg/autostart`).
- **@ref updater** — Environment-aware GitHub Releases updater with SHA-256 verification across DEB, RPM, AppImage, NSIS/MSI, DMG, and portable archives (`pkg/updater`).
- **@ref containerctl** — Multi-runtime Container and VM control plane supporting Docker, Podman, containerd/`nerdctl`, CRI (`crictl`), Incus, LXC/LXD, and `virsh`/QEMU (`pkg/containerctl`).
- **@ref protocol** — Multi-protocol session transport abstractions, reference-counted `ControlMaster` SSH connection multiplexing pool, interactive SSH MFA, OpenSSH `*-cert.pub` user certificates, direct `ProxyJump`, upstream `SOCKS5` / `HTTP CONNECT` proxy dialer, Wake-on-LAN & Port Knocking hooks, Multi-Vendor S3 (`s3s://`/`s3://`, supporting bucket-scoped tokens, per-bucket AWS multi-region routing, and disk-backed streaming uploads) & RFC 4918 WebDAV (`webdav://`/`webdavs://`) Cloud VFS drivers, SFTP/FTP/FTPS/TFTP VFS drivers, Telnet, Serial UART, Raw TCP/UDP, and WebSocket (`pkg/protocol`).
- **@ref remoteagent** — Optional experimental fileless `memfd` multi-architecture (`17` OS/CPU targets) `MYAG v1` multiplexed remote UART and host telemetry client (`pkg/remoteagent`).
- **@ref serialvfs** — `MYTP-1` CRC32-framed UART multiplexer providing non-blocking graphical directory browsing and flow-controlled chunked file transfer over Serial ports (`pkg/serialvfs`).
- **@ref framer** — High-throughput Slicing-by-8 CRC16/CRC32 engines and configurable stream frame splitters (`pkg/framer`).
- **@ref dataprotect** — Zero-allocation fast-path Data Loss Prevention (DLP) credential redactor and Paste Safety Firewall (`pkg/dataprotect`).
- **@ref datasync** — End-to-end AES-256-GCM workspace synchronization client and LAN Sync Host (`:9760`) supporting Peer IP pull and AWS S3 / MinIO / Aliyun OSS cloud backup (`pkg/datasync`).
- **@ref memguard** — Anti-memory-dump cryptographic enclave using X25519 public-key RAM sealing, PBKDF2-HMAC-SHA256 + AES-256-GCM key wrapping, `mlock`/`VirtualLock` page pinning, and heap zeroization during Screen Lock (`pkg/memguard`).
- **@ref snippetsec** — Quick-command JSON bundle import/export and remote HTTPS subscription sanitizer (`pkg/snippetsec`).
- **@ref remotedesk** — Zero-CGO RFC 6143 RFB 3.8 VNC client & embedded server, plus MS-RDPBCGR / CredSSP NTLMv2 RDP graphical remote desktop with `\\tsclient\myterm` filesystem redirection and PowerShell VT channel (`pkg/remotedesk`).
- **@ref vault** — Authenticated AES-256-GCM + PBKDF2-SHA256 encrypted configuration vault, custom themes, keybindings & Playbooks persistence, Workspace Profile & Expect rule storage, and `.mytermvault` backup archives (`pkg/vault`).

## Generating Documentation & Running Verification

```bash
CGO_ENABLED=0 go vet ./...
go test -race -count=1 ./...
doxygen Doxyfile
```


## P2P Traversal & Zero-Knowledge Relay Wire Specification (`v2.4.3-beta.10`)

See `docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md` for the complete byte-level specification of `MRLY v1` challenge-response signaling (`roles 0x01..0x08`), `MUDP` STUN discovery, L2 subnet-affinity candidate ranking, simultaneous HMAC-authenticated UDP hole punching, zero-allocation 64-packet SACK `UDPStreamConn` streaming, and zero-knowledge `MRDP v1` TCP relay fallback.
