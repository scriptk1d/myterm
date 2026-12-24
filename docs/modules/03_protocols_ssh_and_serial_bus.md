# Module Guide 03: Unified Protocol Transports, SSH Cryptography & Hardware Serial Bus

**Covered Packages**:
- `pkg/protocol`
- `pkg/sshconfig`
- `pkg/sshkeys`
- `pkg/sshagent`
- `pkg/knownhosts`
- `pkg/totp`
- `pkg/framer`
- `pkg/serialvfs`
- `pkg/remoteagent` (`+ pkg/remoteagent/agent_src`, `scripts`)

---

## 1. Unified Protocol & VFS Abstraction Layer (`pkg/protocol`)

### 1.1 Polymorphic Session Contracts

Every network, serial, file-transfer, and cloud-storage connection in `myterm` implements a small set of composable interfaces defined in `pkg/protocol`, allowing the workbench UI, Filer, Transfer Queue, Hex Analyzer, and Playbook Engine to operate uniformly across 15+ URI schemes:

- **`Session`**: Core byte-stream / datagram transport (`Write`, `Resize`, `Close`, `State`, `OnData`, `OnFrame`, `OnStateChange`). Implemented by `SSHSession` (`ssh://`), `TelnetSession` (`telnet://`), `SerialSession` (`serial://` local & remote SSH), `RawPacketSession` (`tcp://`, `tcp-listen://`, `udp://`, `udp-listen://`, `unix://`), and `WebSocketSession` (`ws://`, `wss://`).
- **`VFSSession`**: Virtual filesystem abstraction (`Protocol`, `HomeDir`, `List`, `Stat`, `MkdirAll`, `Remove`, `Rename`, `Chmod`, `OpenReader` with byte offset for resume, `OpenWriter`). Implemented by `SFTPVFS` (`sftp://` & multiplexed SSH SFTP), `S3VFSSession` (`s3://`, `s3s://`), `WebDAVVFS` (`webdav://`, `webdavs://`), `FTPVFS` (`ftp://`, `ftps://`), `TFTPVFS` (`tftp://`), `MyDesk` VFS, RDP `\\tsclient` VFS, and `serialvfs`.

### 1.2 Reference-Counted `ControlMaster` SSH Multiplexing Pool

Opening separate TCP + SSHv2 handshakes for an interactive terminal, sidebar SFTP Filer, Host Info telemetry poller, Process Manager, and Cluster Batch Runner adds seconds of latency and triggers `MaxStartups` throttling on `sshd`:

- `pkg/protocol` maintains an in-memory reference-counted `ControlMaster` pool keyed by canonical `(endpoint, user, auth_fingerprint, proxy_chain)`.
- Cloned tabs, SFTP mounts, `-L/-R/-D` port forwards, and background `Ops` probes multiplex lightweight SSH channels (`session`, `direct-tcpip`, `sftp` subsystem) over the shared `*ssh.Client` connection, tearing down the underlying TCP socket only when the last reference closes or keepalives fail.
- Supports recursive multi-hop `ProxyJump` (`-J`), upstream `SOCKS5` and `HTTP CONNECT` proxy dialing, OpenSSH `*-cert.pub` user certificates, keyboard-interactive MFA/OTP prompts, Wake-on-LAN magic packets, and TCP/UDP port-knocking sequences prior to dial.

---

## 2. SSH Configuration, Key Lifecycle, Vault Agent & Host-Key Security

### 2.1 OpenSSH Config Parser (`pkg/sshconfig`)

Parses `~/.ssh/config` (including recursive `Include` globs, first-match-wins OpenSSH precedence, `*`/`?`/`!negation` `Host` patterns, `%h`/`%p`/`%r` token expansion, `Hostname`, `User`, `Port`, `IdentityFile`, `CertificateFile`, `IdentityAgent`, `ProxyJump`, `ForwardAgent`, `LocalForward`, `RemoteForward`, and `DynamicForward`) into normalized `myterm` bookmark and dial descriptors.

### 2.2 Key Generation & Authorized-Keys Deployment (`pkg/sshkeys`)

Pure-Go OpenSSH keypair generator and parser supporting **Ed25519** (recommended default), **ECDSA (`P-256`, `P-384`, `P-521`)**, and **RSA (`2048`/`4096`-bit)** in modern `OPENSSH PRIVATE KEY` PEM format with passphrase encryption, plus FIDO2/U2F hardware-backed key recognition (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) and idempotent remote `~/.ssh/authorized_keys` installation (`0700` dir, `0600` file, duplicate-key deduplication).

### 2.3 Memory-Safe Vault SSH Agent (`pkg/sshagent`)

Implements `golang.org/x/crypto/ssh/agent.ExtendedAgent` with three security boundaries:

1. **RAM-Only Key Unlocked State & Instant Lock Purge**: Private keys imported into the Vault unlock once into memory and are wiped immediately via `PurgeAll()` whenever the user locks the workbench (`Ctrl+Shift+L`) or idle auto-lock triggers.
2. **Local `0600` `SSH_AUTH_SOCK` Listener**: Exposes a `0600`-permissioned Unix domain socket inside `sysfallback.HostRuntimeDir()` injected automatically into local login shell tabs so external CLI tools (`git`, `scp`, `kubectl`, `ansible`) can authenticate using Vault-managed keys.
3. **Interactive `ForwardAgent` Signature Guard (`GuardedView`)**: When agent forwarding is enabled on a remote SSH host, remote `Sign` requests pass through a per-request approval callback displaying the requesting session and key fingerprint so a compromised jump host cannot silently abuse forwarded keys. Also dials external Unix sockets and Windows OpenSSH Named Pipes (`\\.\pipe\openssh-ssh-agent`) with zero CGO.

### 2.4 Host-Key Verification (`pkg/knownhosts`) & TOTP MFA (`pkg/totp`)

- **`pkg/knownhosts`**: Pure-Go OpenSSH `known_hosts` verifier supporting plain host patterns, `|1|salt|hmac-sha1` hashed hostnames, `@cert-authority` host CA certificates, `@revoked` markers, **TOFU (Trust On First Use)** interactive fingerprint acceptance, **Strict** mode, and prominent **MITM Host Key Changed** warning interception with atomic key-rotation replacement.
- **`pkg/totp`**: RFC 6238 / RFC 4226 HMAC-SHA1/SHA256/SHA512 Time-Based One-Time Password generator and `otpauth://totp/...` URI parser enabling automatic or 1-click SSH 2FA challenge completion without leaving the terminal.

---

## 3. Binary Stream Framing, Serial VFS & Fileless Remote UART Agent

### 3.1 High-Throughput Stream Framers & Checksums (`pkg/framer`)

Industrial, avionics (`ARINC 664` / `IEC-104` / `Modbus`), and embedded UART streams require deterministic packet boundaries over raw byte streams:

- **Configurable Frame Splitters**: Idle-gap timeout framing (e.g., `3.5 char` / `15 ms` inter-byte silence), delimiter framing (`\n`, `\r\n`, `0x00` COBS/SLIP, custom magic headers), and fixed-length / length-prefixed binary framing.
- **Slicing-by-8 Checksum Engines**: Lookup-table accelerated CRC-16 (`Modbus`, `CCITT`, `XMODEM`), CRC-32 (`IEEE`, `Castagnoli`), and XOR/LRC validators annotating every captured `protocol.Frame` in the Hex Analyzer with real-time `CRC OK` / `MISMATCH` badges and appending TX checksums automatically.

### 3.2 Multiplexed UART File System (`pkg/serialvfs`) & Remote UART Bridge (`pkg/protocol/serial_*.go`, `pkg/remoteagent`)

- **Cross-OS Local & Remote SSH Serial Discovery (`pkg/protocol/serial_enum.go`)**: Enumerates local USB-UART / RS-232 / RS-485 ports (`go.bug.st/serial` + `/sys/class/tty` VID:PID chip metadata) AND enumerates remote serial ports over SSH across both **Linux targets** (`/dev/ttyUSB*`, `/dev/ttyACM*`, `/dev/ttyS*`, `/dev/ttyAMA*`) and **Windows SSH targets** (`Get-CimInstance Win32_PnPEntity` / `HKLM\HARDWARE\DEVICEMAP\SERIALCOMM` `COM1..COM999`), bridging raw binary remote Windows COM traffic over `.NET System.IO.Ports.SerialPort` stdio or POSIX `stty raw` stdio without requiring remote software installation.
- **`MYTP-1` Multiplexed Serial VFS (`pkg/serialvfs`)**: Multiplexes interactive console bytes (`Channel 0`) alongside CRC32-verified, sliding-window directory listing and chunked file upload/download (`Channel 1`) over a single physical UART link.
- **Optional 17-Target Fileless `MYAG v1` Remote Agent (`pkg/remoteagent`, `pkg/remoteagent/agent_src`, `scripts/build_agents.go`)**: For advanced multi-UART embedded Linux gateways, compiles tiny standalone pure-Go agent payloads (`linux`/`freebsd`/`darwin` across `amd64`, `arm64`, `arm`, `mips`, `mipsle`, `riscv64`, etc.) executed filelessly via Linux `memfd_create` over SSH when opted in under Experimental settings.
