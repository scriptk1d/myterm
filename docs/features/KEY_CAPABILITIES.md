# myterm — Detailed Feature & Capability Guide

This folder preserves the comprehensive technical breakdown of all **myterm** subsystems, protocols, and capabilities. For a quick overview, see the [root README](../../README.md); for module-by-module internals, see the [Architecture Reference](../ARCHITECTURE.md) and [Illustrated User Manual](../USER_MANUAL.md).

---

## 1. Visual Cryptography & KeePass Keyring (`v2.3.0`)

- **Visual Cryptography & Encoding Pipeline Studio (`pkg/cryptolab`)**: 82-operation pure-Go (`CGO_ENABLED=0`) recipe pipeline studio (`internal/workbench/cryptolab_view.go`) covering:
  - **Encoding / Decoding**: Base64, Base32, Base58, ASCII85, Hex, Binary, URL, HTML, Unicode, Punycode.
  - **Symmetric AEAD / Block / Stream Ciphers**: AES-128/192/256 (GCM/CBC/CTR/CFB/OFB/ECB), ChaCha20-Poly1305, XChaCha20-Poly1305, 3DES, DES, Blowfish, Twofish, CAST5, XTEA, Salsa20, RC4, XOR, Caesar/ROT.
  - **Digests / MACs / Checksums**: SHA-2, SHA-3, Keccak-256, BLAKE2b/2s, RIPEMD-160, MD5, HMAC, CRC-8/16-MODBUS/16-CCITT/32-IEEE/32C/64, Adler-32.
  - **KDFs & Password Hashes**: Argon2id/i, PBKDF2, scrypt, HKDF, bcrypt.
  - **Asymmetric / JWT / X.509 / OpenSSH**: RSA, Ed25519, ECDSA, X25519 ECDH, JWT (`HS*` / `RS*` / `ES*` / `EdDSA`), X.509 & OpenSSH key inspection/signing.
  - **Compression & Utilities**: Gzip, Zlib, Deflate, Zstd (with 32 MiB bomb protection), CIDR, Entropy, Hexdump, Timestamp, Regex, Magic format auto-detection, 10 built-in presets, and 1-click reversible pipeline inversion.
- **KeePass-Compatible (`.kdbx` 3.1 / 4.x) Connection Keyring (`pkg/keepass`, `pkg/keyring`)**:
  - 100% pure-Go KDBX 3.1 & KDBX 4.0/4.1 read/write compatibility: RFC 9106 Argon2d/Argon2id and AES-KDF; ChaCha20, AES-256-CBC, and Twofish-256-CBC outer ciphers; ChaCha20 and Salsa20 inner protected streams; Master Password + KeyFile composite keys.
  - Cryptographic password, passphrase, OpenSSH-keypair, and live TOTP/HOTP generators.
  - Live in-memory `?keyring_id=<uuid>` credential binding across SSH, SFTP, MyDesk, RDP, VNC, FTP, S3, Serial-over-SSH, SOCKS5 proxy, and interactive SSH auth challenges.

---

## 2. Pure-Go Virtual Terminal Engine (`pkg/vtterm`)

- **True Single-Binary Deployment**: Complete ECMA-48 / VT100 / VT220 / VT520 / `xterm-256color` / 24-bit TrueColor state machine in Go — zero external `.so` / `.dll` / `.dylib` VT libraries and `CGO_ENABLED=0` across Linux, Windows (`ConPTY`), and macOS (`/dev/ptmx`).
- **Modern Terminal Protocols**: Dual screen buffers (`main` + `alt`), soft-wrap resize reflow, CJK/Emoji wide characters & grapheme clusters, DEC Special Graphics, Powerline/sextant GPU vector rendering, curly/double/dotted/dashed colored underlines, `OSC 7` CWD tracking, `OSC 8` clickable hyperlinks, `OSC 52` / `OSC 5522` clipboard sync, `OSC 133` semantic prompt integration, Kitty Keyboard Protocol, SGR mouse tracking, inline Kitty Graphics (`PNG`/RGBA/zlib + Unicode placeholders), and 500+ built-in color themes.
- **Asciicast `.cast` Recording & GPU Player (`pkg/asciicast`)**: Live recording and built-in `0.5x`–`4x` playback with cursor auto-follow.

---

## 3. MyDesk Zero-Trust E2EE Remote Control & `mydesk-c/` (`pkg/mydesk`, `mydesk-c/`)

- **End-to-End Encrypted `MRDP v1` (`mydesk://`)**: `X25519 ECDH + HKDF-SHA256 + Mutual HMAC-SHA256 Proof + ChaCha20-Poly1305` AEAD with per-IP brute-force rate limiting (`MRDP-429`), exclusive single-viewer busy gating (`MRDP-409`), live pre-approval progress (`MRDP-102`), and 6-byte magic preflight detection (`MRDP-426`).
- **Multi-Relay Server Registry & 4-Stage P2P NAT Traversal**:
  1. Relay IP + `HMAC-SHA256` challenge-response authentication (`MRLY v1`, `:21118` TCP + UDP).
  2. Online Device-ID discovery (`role 0x08`) & peer rendezvous (`role 0x04`).
  3. Simultaneous UDP P2P hole-punching (`MUDP` reliable framed `UDPStreamConn` with `1200 B` segments, `1.536 MB` sliding window, SACK bitmap, and single-port UDP STUN).
  4. Zero-knowledge E2EE TCP relay fallback (`0` relayed desktop bytes on P2P win).
- **60 FPS Hardware-Accelerated Zero-CGO Capture & Codec**:
  - Windows `DXGI Desktop Duplication` via COM vtable `syscall.SyscallN` (with automatic Win32 GDI fallback), macOS `CoreGraphics` via `ebitengine/purego`, and Linux X11/Wayland capture.
  - `64x64` `FNV-1a` dirty-tile delta scanning, `tileEncCopyRect` translational motion-vector prediction, `tileEncBatchDeltaZstd`, 2D merged `YCbCr 4:2:0` multi-core JPEG, stationary UI auto-sharpening, and out-of-band hardware cursor channel (`MsgCursorPos` / `MsgCursorShape`).
- **Windows RDP (`3389`) Self-Healing & UIPI / UAC Elevation**:
  - Automatic `tscon.exe <sid> /dest:console` handoff on RDP disconnect, pure-Go `LocalSystem` Windows Service supervisor (`myterm-mydesk-svc`), `OpenInputDesktop`/`SetThreadDesktop` (`Default` <-> `Winlogon`) switching, and on-demand `--mydesk-uac-agent` for Task Manager / `services.msc`.
- **Multiplexed E2EE VFS, PTY Shell & Bidirectional File Clipboard**:
  - Jailed remote file browsing & drag-and-drop upload, remote PTY shell (`mydesk-sh://`), and bidirectional file copy/paste (`CF_HDROP` / Wayland / X11 / macOS `NSPasteboard`).
- **Standalone C11 `mydeskd` Subproject (`mydesk-c/`)**: Zero-dependency C11 Relay Hub & Host Agent supporting 1-command LLVM `clang --target=<triple>` multi-architecture cross-compilation. See [mydesk-c README](../../mydesk-c/README.md) and [P2P Wire Specification](../P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md).

---

## 4. Multi-Vendor S3 Workbench, VFS Sync & File Transfer (`pkg/s3vendor`, `pkg/vfsops`, `pkg/rsyncctl`)

- **10 Built-In S3 Provider Presets**: Amazon S3, Cloudflare R2, Alibaba Cloud OSS, Tencent Cloud COS, Google Cloud Storage (S3 HMAC), DigitalOcean Spaces, Hetzner Object Storage, Backblaze B2, Wasabi, and MinIO / RustFS / Ceph RGW — with smart URL/endpoint normalization, recursive folder upload/download preserving empty folder markers, bucket-scoped token fallback, and Presigned HTTPS `GET`/`PUT` URLs.
- **Multi-Protocol Pro File Manager (`Filer`)**: SFTP, WebDAV, FTP/FTPS, S3, and MyDesk VFS with true multi-selection, cross-FS `Copy`/`Cut`/`Paste`/`Duplicate`, `.tar.gz`/`.zip` streaming pack/extract (with Zip-Slip/Tar-Slip protection), content search, directory diff/sync, Rsync workbench (`pkg/rsyncctl`) with pure-Go SFTP fallback, and streaming `SHA-256`/`MD5` checksums.

---

## 5. Multi-Hop Tunnels, Cloudflare Penetration & Hardened Web Sharing (`pkg/relay`, `pkg/cftunnel`, `pkg/webshare`, `pkg/httpfileshare`)

- **Public Raw TCP/UDP Port Penetration (`pkg/mydesk/port_tunnel.go`)**: Expose local/LAN TCP or UDP ports via `RelayServer` onto a public `RelayIP:Port`.
- **Cloudflare Penetration (`pkg/cftunnel`)**: Non-account 3-tab Cloudflare card (`Quick`, `Token`, `Access`) with `trycloudflare.com` quick links, `TUNNEL_TOKEN` env-isolated supervision, 1-click official `cloudflared` install/update/remove, and pure-Go client-side Cloudflare Access WebSocket bridge (`DialAccessWebSocket`).
- **Hardened Web & Screen Sharing**: Live Host OS Computer Screen Web Streamer (`pkg/webshare`) and Temporary HTTP File Share (`pkg/httpfileshare`) with CSP/X-Frame-Options headers, HMAC-SHA256 cookies, and PIN brute-force rate limiting (`HTTP 429`).

---

## 6. Host Ops, Containers, Packet Dissector & Automation (`pkg/netdiag`, `pkg/opsprobe`, `pkg/containerctl`, `pkg/playbook`, `pkg/batchrun`)

- **Wireshark-Grade Main-View Packet Dissector (`pkg/netdiag`)**: Live binary `.pcap` streaming over SSH (`tcpdump`) or local `dumpcap`/`tshark`, L2–L7 protocol trees (`Ethernet`, `VLAN`, `ARP`, `IPv4/6`, `TCP`, `UDP`, `ICMP`, `DNS`, `HTTP`, `TLSv1.3` SNI/ALPN, `SSH`), Hex+ASCII highlighting, display filters, TCP/UDP stream reassembly, and traffic statistics.
- **Active Path & Crypto Auditor (`pkg/pathdiag`)**: `tcping` RTT/P95/jitter/loss, concurrent port/banner matrix, TLS X.509 chain expiry, and SSHv2 `KEXINIT` grading (`A+`..`C`).
- **Per-Tab Target OS Ops Workbench (`pkg/opsprobe`, `pkg/containerctl`)**: Automatic OS detection (`linux` / `windows` / `darwin`) driving Docker/Podman/containerd/CRI/Incus/LXC/`virsh`, `systemd` / OpenRC / SysVinit / `launchd` / Windows Services, Task Scheduler, WSL, Hyper-V, Kubernetes Pods, remote `tmux` topology attach, and 5-field `crontab` management.
- **Playbook Studio, Cluster Batch Runner & 130+ Snippets**: Multi-step runbooks (`exec`, `upload`, `download`, `wait_tcp`, `sleep`), `OSC 133` Command Blocks, `1..32`-worker parallel Cluster Batch Runner with Myers diff, and 130 bilingual (`ZH/EN`) PowerShell/Linux/PEASS-ng snippets.
- **Session Migration & SSH Agent (`pkg/migration`, `pkg/sshagent`, `pkg/vault`)**: Import OpenSSH `config`, PuTTY `.reg`, MobaXterm `.mxtsessions`, SecureCRT `.xml`, Ansible `hosts.ini`, and CSV; built-in RAM-sealed `SSH_AUTH_SOCK` agent and `ControlMaster` SSH multiplexing.

---

## 7. Native Pure-Go KVM / Libvirt Virtualization Suite (`pkg/libvirt`, `libvirt://` & `libvirt+ssh://`)

- **100% Pure-Go (`CGO_ENABLED=0`) Libvirt XDR RPC Engine**: Implements `virNetMessageHeader` framing and RFC 4506 XDR encoding/decoding (`REMOTE_PROGRAM = 0x20008086`, v1) directly over local Unix domain sockets or SSH `direct-streamlocal@openssh.com` channels — requiring zero `libvirt.so` C bindings and zero `virsh` CLI scraping on the hypervisor.
- **Direct VM Access over a Single SSH Connection (Zero Public Port Exposure)**:
  - **Tunneled Embedded GPU VNC (`RFB 3.8`)**: Connects directly to hypervisor `127.0.0.1:590x` or Unix `vnc.sock` with top KVM HUD pills (`Serial Console`, `Guest SSH`, `Config & Snapshots`, `VM Power`).
  - **Out-of-Band Serial Console (`VIR_NET_STREAM`)**: Native `REMOTE_PROC_DOMAIN_OPEN_CONSOLE` (`201`) streaming directly into `pkg/vtterm`.
  - **Automated Guest SSH & SFTP ProxyJump**: Discovers guest IP via Libvirt DHCP lease, QEMU Guest Agent, or host ARP table and tunnels SSH/SFTP automatically through the hypervisor session.
- **`virt-manager`-Grade KVM Studio & Quick-Create Wizard**:
  - Lossless token-based Domain XML surgical editor preserving PCI bus/slot/function addresses, custom QEMU command-line passthrough, and NUMA/CPU pinning while mutating vCPU, RAM, boot order, virtual NICs, and display adapters.
  - Live CD-ROM ISO hot-mount and eject (`REMOTE_PROC_DOMAIN_UPDATE_DEVICE_FLAGS`), storage pool `qcow2` volume provisioning, live/offline VM snapshot management, and Myers Side-by-Side Domain XML diff preview.
  - Quick-Create KVM VM Wizard supporting `x86_64` (`q35`/`pc`, `SeaBIOS`/`UEFI`) and `aarch64` (`virt`, `UEFI`) with VirtIO disk/NIC/balloon/RNG, zero-drift `<input type="tablet" bus="usb"/>`, embedded loopback VNC, PTY serial console, and `org.qemu.guest_agent.0`.
  - Dual-Mode SPICE support: 1-click non-destructive Embedded VNC attachment alongside SPICE, or ephemeral local loopback SSH tunnel (`spice://127.0.0.1:<port>`) auto-launching local `remote-viewer` / `virt-viewer`.
