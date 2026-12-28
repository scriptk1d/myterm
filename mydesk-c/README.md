# `mydesk-c` (`mydeskd` v2.2.0) — Standalone Zero-Dependency C11 Relay Hub & Controlled Host Agent

`mydesk-c/` lives as a self-contained C11 subproject inside the `myterm` source tree (`myterm/mydesk-c/`) and compiles completely standalone without Go, OpenSSL, libsodium, libzstd, libjpeg, or any external third-party library (`-std=c11 -O2 -Wall -Wextra -Werror`).

Licensed under the **MIT AND LicenseRef-MITNC-1.0**.

## 1. Architecture & 4-Stage RustDesk-Style Connection Pipeline

`mydeskd` implements the exact wire protocols used by `myterm` (`pkg/mydesk`):

1. **Stage 1 — Relay IP & `HMAC-SHA256` Challenge-Response Authentication (`MRLY v1`, default `:21118` TCP + UDP)**:
   - Every connection begins with `"MRLY\x00\x01" || role(1B)` followed by a 16-byte random server challenge and `HMAC-SHA256("MRLY-TOKEN:" + token, challenge || role || id)`. Unauthorized clients receive `0x02` (`MD_RELAY_STATUS_UNAUTHORIZED`) and learn zero host metadata.
2. **Stage 2 — Device-ID Presence Discovery (`role 0x08` `MD_RELAY_ROLE_QUERY_DEVICES`) & Peer Rendezvous (`role 0x04`)**:
   - Controlled hosts maintain a persistent outbound registration (`role 0x01`) with the Relay Server under their 9-digit Device ID (`XXX-XXX-XXX`).
   - Viewers query online devices or verify peer presence via `role 0x08` (`{"ok":true,"target_online":true,"online_devices":["804-612-937"],"online_count":1}`) and initiate rendezvous via `role 0x04`. If the target device is not connected to that Relay Server, the relay immediately returns `0x03` (`MD_RELAY_STATUS_HOST_OFFLINE`).
3. **Stage 3 — Simultaneous UDP P2P NAT Hole-Punching (`UDP :21118` STUN + LAN Direct Candidates)**:
   - The Relay Server's single-port UDP STUN responder (`0x20`/`0x21`) discovers each peer's public reflexive `IP:Port`, exchanges candidate bundles over the authenticated control channel, and commits `0x01` (`MD_RELAY_P2P_COMMIT_USE_UDP`) when direct UDP P2P succeeds.
4. **Stage 4 — Automatic Zero-Knowledge E2EE TCP Relay Forwarding (`0x02` Fallback)**:
   - When symmetric NATs or UDP firewalls block direct UDP P2P, the client commits `0x02` (`MD_RELAY_P2P_COMMIT_FALLBACK_TCP`) and `mydeskd` splices the end-to-end encrypted (`X25519 + ChaCha20-Poly1305`) stream in 64 KiB full-duplex buffers without ever possessing session keys.

## 2. Standalone Build & Unit Tests (LLVM Clang Default)

```bash
cd mydesk-c
make CC=clang
make CC=clang test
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

# Optional: link with LLVM lld and/or custom sysroot:
make clang-linux-arm64 USE_LLD=1
make clang-linux-riscv64 SYSROOT=/opt/riscv64-sysroot USE_LLD=1
```

### CMake + `cmake/clang-cross.cmake` Cross-Build

```bash
cmake -B build-arm64 \
  -DCMAKE_TOOLCHAIN_FILE=cmake/clang-cross.cmake \
  -DMYDESK_TARGET_TRIPLE=aarch64-linux-gnu
cmake --build build-arm64 -j

cmake -B build-win64 \
  -DCMAKE_TOOLCHAIN_FILE=cmake/clang-cross.cmake \
  -DMYDESK_TARGET_TRIPLE=x86_64-w64-mingw32
cmake --build build-win64 -j
```

## 4. Running `mydeskd`

```bash
# Dedicated Public NAT Relay Hub (TCP + UDP STUN :21118):
./build/mydeskd --relay --relay-bind 0.0.0.0:21118 --relay-token "your-relay-secret"

# Headless / Desktop Controlled Host Agent registered to a Public Relay Server:
./build/mydeskd --host \
  --relay-addr 203.0.113.10:21118 \
  --relay-token "your-relay-secret" \
  --device-id 804-612-937 \
  --password "Your10CharPassword" \
  --shared-root /srv/mydesk-share

# Combined Relay Hub + Controlled Host Agent in one process:
./build/mydeskd --both --relay-bind 0.0.0.0:21118 --relay-token "your-relay-secret" --password "Your10CharPassword"
```

## Wire Protocol Specification

See `../docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md` for the complete `MRLY v1`, `MUDP v1`, and `MRDP v1` wire specification shared between `myterm` (`v2.2.0`) and `mydeskd`.
