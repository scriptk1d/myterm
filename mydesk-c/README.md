# `mydesk-c` (`mydeskd` v2.4.3-beta.10) — Standalone Zero-Dependency C11 Relay Hub & Controlled Host Agent

`mydesk-c/` lives as a self-contained C11 subproject inside the `myterm` source tree (`myterm/mydesk-c/`) and compiles completely standalone without Go, OpenSSL, libsodium, libzstd, libjpeg, or any external third-party library (`-std=c11 -O2 -Wall -Wextra -Werror`).

Licensed under **MIT AND LicenseRef-MITNC-1.0**.

## 1. Architecture & 4-Stage Zero-Trust Connection Pipeline

`mydeskd` implements the exact wire protocols used by `myterm` (`pkg/mydesk`):

1. **Stage 1 — Relay IP & `HMAC-SHA256` Challenge-Response Authentication (`MRLY v1`, default `:21118` TCP + UDP)**:
   - Every connection begins with `"MRLY\x00\x01" || role(1B)` followed by a 16-byte random server challenge and `HMAC-SHA256("MRLY-TOKEN:" + token, challenge || baseRole || id)` (plus optional `0x80` 96-byte Ed25519 Host Key-Pinning extension on `role 0x01`).
   - Exhaustive wire status bytes: `0x01 OK` (`MRLY-200`), `0x02 UNAUTHORIZED` (`MRLY-401`), `0x03 HOST_OFFLINE` (`MRLY-404`), `0x04 TIMEOUT` (`MRLY-504`), `0x05 BAD_REQUEST` (`MRLY-400`), `0x06 SESSION_LIMIT` (`MRLY-503`), `0x07 DEVICE_CONFLICT` (`MRLY-409`), `0x08 SESSION_GONE` (`MRLY-410`), and `0x09 FORBIDDEN` (`MRLY-403`).
2. **Stage 2 — Device-ID Presence Discovery (`role 0x08` `MD_RELAY_ROLE_QUERY_DEVICES`) & Peer Rendezvous (`role 0x04`)**:
   - Controlled hosts maintain a persistent outbound registration (`role 0x01`) with the Relay Server under their 9-digit Device ID (`XXX-XXX-XXX`).
   - Viewers query online devices or verify peer presence via `role 0x08` (`{"ok":true,"target_online":true,"online_devices":["804-612-937"],"online_count":1}`) and initiate rendezvous via `role 0x04`.
3. **Stage 3 — Simultaneous UDP P2P NAT Hole-Punching (`UDP :21118` STUN + LAN Direct Candidates)**:
   - The Relay Server's single-port UDP STUN responder (`0x20`/`0x21`) discovers each peer's public reflexive `IP:Port`, exchanges candidate bundles over the authenticated control channel, and commits `0x01` (`MD_RELAY_P2P_COMMIT_USE_UDP`) when direct UDP P2P succeeds.
4. **Stage 4 — Automatic Zero-Knowledge E2EE TCP Relay Forwarding (`0x02` Fallback)**:
   - When symmetric NATs or UDP firewalls block direct UDP P2P, the client commits `0x02` (`MD_RELAY_P2P_COMMIT_FALLBACK_TCP`) and `mydeskd` splices the end-to-end encrypted (`X25519 + ChaCha20-Poly1305`) stream in 64 KiB full-duplex buffers without ever possessing session keys.

## 2. Standalone Build & Unit Tests

```bash
cd mydesk-c
make
make test
```

## 3. LLVM / Clang Cross-Compilation (`clang --target=<triple>`)

### Makefile 1-Command Multi-Architecture Cross-Build

```bash
# Build all 6 Linux + Windows cross-targets with LLVM Clang (-Werror):
make clang-multiarch

# Or build individual targets via LLVM Clang:
make clang-linux-x86_64     # -> build/mydeskd-linux-amd64
make clang-linux-arm64      # -> build/mydeskd-linux-arm64
make clang-linux-armv7      # -> build/mydeskd-linux-armv7
make clang-linux-riscv64    # -> build/mydeskd-linux-riscv64
make clang-linux-mipsel     # -> build/mydeskd-linux-mipsel
make clang-windows-x86_64   # -> build/mydeskd-windows-amd64.exe
make clang-darwin-arm64     # -> build/mydeskd-darwin-arm64   (with macOS SDK SYSROOT=...)
make clang-darwin-x86_64    # -> build/mydeskd-darwin-amd64   (with macOS SDK SYSROOT=...)
```

### CMake + `cmake/clang-cross.cmake` Cross-Build

```bash
cmake -B build-arm64 \
  -DCMAKE_TOOLCHAIN_FILE=cmake/clang-cross.cmake \
  -DMYDESK_TARGET_TRIPLE=aarch64-linux-gnu
cmake --build build-arm64 -j
```

## 4. Running `mydeskd` & `ssh -v` Style Verbose Protocol Diagnostics

`mydeskd` supports OpenSSH-style `-v` (`debug1:`), `-vv` (`debug2:`), and `-vvv` (`debug3:`) diagnostic tracing via CLI flags (`-v`, `-vv`, `-vvv`, `--verbose`, `--debug <0..3>`) or `MYDESK_DEBUG=1..3` (`-V` / `--version` prints the daemon version). Passwords and relay tokens are strictly redacted using SHA-256 fingerprint tags (`<set:len=N,fp=8hex>`).

```bash
# Dedicated Public NAT Relay Hub with -vv protocol state-machine diagnostics:
./build/mydeskd -vv --relay \
  --relay-bind 0.0.0.0:21118 \
  --relay-token "your-relay-secret" \
  --max-sessions 256

# Headless / Desktop Controlled Host Agent with -v handshake diagnostics:
./build/mydeskd -v --host \
  --connect-relay 203.0.113.10:21118 \
  --relay-token "your-relay-secret" \
  --device-id 804-612-937 \
  --password "Your10CharPassword" \
  --shared-dir /srv/mydesk-share

# Combined Relay Hub + Controlled Host Agent in one process:
./build/mydeskd --both --relay-bind 0.0.0.0:21118 --relay-token "your-relay-secret" --password "Your10CharPassword"
```

## Wire Protocol Specification

See `../docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md` for the complete `MRLY v1`, `MUDP v1`, and `MRDP v1` wire specification and 27-code `MRDP-*` / `MRLY-*` diagnostic status reference shared between `myterm` and `mydeskd`.
