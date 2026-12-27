# Security & Permissions Model

> **Language**: English | [简体中文](../zh-CN/security-and-permissions.md) · [Back to Docs Home](./README.md)

MyTerm is designed for high-trust infrastructure work. This page documents how credentials are protected, how zero-trust remote sessions are encrypted, and how MyTerm requests—or safely degrades without—elevated OS privileges.

## 1. Credential Storage & Vault Protection

- **Argon2id Encrypted Vault**: Saved session passwords, private keys, and API tokens are encrypted at rest with Argon2id key derivation when vault protection is enabled in **Settings (`Ctrl+,`) -> Security & Vault**.
- **RAM Enclave & Instant Lock (`Ctrl+Shift+L`)**: Locking the workbench immediately purges unlocked secrets and cached sudo/TUN passwords from memory and dismisses open elevation modals.
- **KeePass `.kdbx` Keyring (`v2.3.0+`)**: Pure-Go KDBX 3.1 and 4.0/4.1 read/write support (`Argon2d`, `Argon2id`, `AES-KDF`; `ChaCha20`, `AES-256-CBC`, `Twofish-256-CBC`). Bind sessions via `?keyring_id=<uuid>` so passwords are never duplicated in plain session entries.
- **SSH MITM & Paste Guardrails**: Host-key mismatches invert button hierarchy so **Abort Connection** is the primary action and **Trust New Key & Reconnect** is styled as a destructive action (`DangerButton`). Multi-line terminal pastes pass through a confirmation firewall before execution.
- **Credential Redaction**: `FormatURI`, route summaries, and VFS `rsync://` tokens redact embedded proxy/session credentials (`cred_ref` single-use 60-second in-memory tokens).

## 2. Zero-Trust End-to-End Encryption (MyDesk & Relays)

- **Key Exchange & Cipher**: Every MyDesk session performs an ephemeral **X25519** key exchange and encrypts all video, input, terminal, and file-clipboard frames with **ChaCha20-Poly1305**.
- **Blind Public Relays**: When P2P UDP hole punching falls back to a self-hosted or public `MRLY v1` relay (`:21118`), the relay only authenticates session rendezvous via challenge-response `HMAC-SHA256` and never sees plaintext frames, clipboard files, or access passwords.
- **SSRF & Web-Share Hardening**: Remote snippet subscriptions and HTTP/Web sharing enforce DNS-rebinding and cloud-metadata SSRF transport guards, strict CSP headers, and request rate limits.

## 3. Local Least-Privilege Elevation

MyTerm avoids running the full GUI as root or Administrator. Instead, it requests minimal OS privileges only for specific features:

| Feature | Linux | Windows | macOS |
| :--- | :--- | :--- | :--- |
| **App-Scoped WireGuard Client** | Zero privileges (userspace `netstack`) | Zero privileges | Zero privileges |
| **System OS WireGuard TUN** | Prompts via `sudo` / `pkexec` for `setcap cap_net_admin+ep` on the `myterm` binary | Verifies `wintun.dll` (Authenticode `WireGuard LLC` CN/Org pin + SHA-256 + COFF arch check) and installs via UAC `--install-wintun` | Prompts via admin dialog for `utun` routing |
| **Privileged Port Binding (`< 1024`)** | Minimal capability `setcap cap_net_bind_service+ep` | UAC elevation prompt | Admin elevation prompt |
| **Windows Services & UIPI Control** | N/A | Interactive UAC modal (`--mydesk-uac-agent`) or `myterm-mydesk-svc` `LocalSystem` service with active-user token de-elevation (`WTSQueryUserToken`) for files/clipboard/ConPTY | N/A |

### WireGuard Userspace Safe-by-Default Ingress (`v2.3.5+`)

New userspace WireGuard tunnels default to **`IngressModeBuiltin`** (exposing only active MyTerm services such as MyDesk, Relay, Rsync, and Web/HTTP Share while isolating third-party localhost services like local databases or Redis). Explicitly switch to `all_local`, `custom`, or `outbound_only` in WireGuard Studio if you need broader forwarding.

## 4. Remote SSH Packet Capture: 8-Case Privilege Decision Matrix

When you open **Remote Host Topology** (`v2.3.5-beta.6+`), MyTerm runs a single **read-only** SSH probe to determine the host's capture capabilities before offering elevation:

| # | Remote Host Condition | MyTerm Behavior |
| :--- | :--- | :--- |
| 1 | `tcpdump` missing | **Capture Unsupported** — displays non-blocking diagnostic banner with install command (`apt`/`dnf`/`apk`). Topology browsing remains fully usable. |
| 2 | Connected as `root` (`uid=0`) | **Direct Capture** — starts `tcpdump` immediately with no password prompt. |
| 3 | Non-root with `cap_net_raw` (`getcap`) or `pcap`/`wireshark` group | **Direct Capture** — starts `tcpdump` without `sudo`. |
| 4 | Non-root with passwordless `sudo -n tcpdump` | **Direct `sudo -n` Capture** — runs without prompting for a password. |
| 5 | Non-root with `sudo` requiring password (and `setcap` supported) | **Elevation Modal** — offers **(Recommended) Least-Privilege `setcap cap_net_raw,cap_net_admin=eip`** (persists on host so future captures need no password) or **One-Shot `sudo -S`** (piped via memory-only stdin, never written to disk or echoed). |
| 6 | `setcap` fails on `nosuid`, read-only, or unsupported filesystem | **Automatic Fallback** — falls back cleanly to one-shot `sudo -S` capture. |
| 7 | `sudo` binary missing, user not in `sudoers`, or `NoNewPrivs: 1` | **Capture Unsupported** — degrades gracefully with clear reason and copyable command preview; never loops password prompts. |
| 8 | Container / restricted namespace without `CAP_NET_RAW` | **Capture Unsupported** — explains missing network namespace capability while keeping read-only topology active. |

![Least-Privilege Remote Capture Elevation Modal](../images/manual/27_remote_topo_elevate_modal.png)

### Mandatory Capture Safeguards

- **SSH Self-Loopback Exclusion**: Enabled by default (`and not (host <ssh_client_ip> and port <ssh_port>)`) so capturing on the management NIC does not trigger an exponential SSH packet storm.
- **Strict Input Allowlisting**: Interface names, IPv4/IPv6 addresses, CIDRs, MAC addresses, and binary paths are strictly validated before constructing any remote shell command.
- **Graceful Stream Teardown**: Stopping capture or closing the topology tab sends `SIGINT`, waits `80ms`, then sends `SIGTERM` before closing the SSH exec stream to prevent orphan `tcpdump` processes on the remote host.
