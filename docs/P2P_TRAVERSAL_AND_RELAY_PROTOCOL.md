# myterm P2P Traversal and Relay Protocol Specification

- **Release**: `v2.4.3-beta.10`
- **License**: `MIT AND LicenseRef-MITNC-1.0`
- **Wire Protocols**:
  - `MRLY v1 / v2` (TCP Relay, Device Discovery, NAT Signaling & Forward-Secret Encrypted/Compressed Port Tunnels)
  - `MUDP v1` (UDP STUN, Simultaneous Hole Punching & Reliable 64-SACK Stream)
  - `MRDP v1` (Inner `X25519` + Hardware `AES-256-GCM` / `ChaCha20-Poly1305` E2EE + Adaptive SIMD Zstandard Record Compression + Zero-Base64 Binary VFS/Clipboard Pipeline)

This specification defines the complete 4-stage peer-to-peer (P2P) NAT traversal, forward-secret relay signaling and port-tunnel encryption (`MRLY v2`), multi-NIC subnet-affinity candidate ranking, simultaneous HMAC-authenticated UDP hole punching, zero-allocation reliable framed UDP transport (`UDPStreamConn`), zero-knowledge TCP relay fallback, adaptive SIMD Zstandard wire compression, deterministic 27-code wire status taxonomy, and `ssh -v` (`debug1:`/`debug2:`/`debug3:`) state-machine diagnostic tracing implemented across `myterm` (`pkg/mydesk`) while maintaining 100% wire interoperability with the standalone zero-dependency C11 daemon `mydeskd` (`mydesk-c/`).

## 1. System Topology & Unified Multi-Relay Architecture

`myterm` cleanly decouples session initiation, signaling rendezvous, and encrypted media transport across three runtime roles:

| Role | Implementation | Responsibility |
| :--- | :--- | :--- |
| **Controller** | `myterm` (Pure-Go GPU Workbench) | Resolves peer Device IDs via a selected Relay Server, performs local STUN & NIC discovery, executes simultaneous UDP hole punching, and renders 60 FPS `MRDP v1` sessions. |
| **Relay Hub** | `mydeskd --relay-bind :21118` (C11) or built-in Go Relay | Verifies challenge-response `HMAC-SHA256` tokens, upgrades signaling & port-tunnel channels to forward-secret `MRLY v2` (`X25519 + AES-256-GCM/ChaCha20-Poly1305 + Zstd`), pins active Device IDs with Ed25519 host keys, answers `MUDP` STUN probes, exchanges NAT candidates in microseconds, and blindly splices encrypted TCP streams only when UDP P2P is blocked. |
| **Controlled Host** | `myterm` Host Service or `mydeskd --host` (C11) | Holds a persistent `0x01` control connection to its bound Relay Server, answers Wake-P2P invites, fires proactive early UDP punches, and serves E2EE desktop/VFS/PTY streams. |

```text
+-----------------------+    MRLY v2 AEAD+Zstd (TCP :21118)  +-----------------------+
|      Controller       |<---------------------------------->|       Relay Hub       |
|   (myterm Go GPU)     |       MUDP STUN (UDP :21118)       | (myterm Go / mydeskd) |
+-----------------------+                                    +-----------------------+
            ^                                                            ^
            |  Stage 3: Direct P2P (MUDP + MRDP v1 E2EE)                 |
            |  ~28 ms setup, 0 post-cutover relay bytes                  | MRLY v2 (0x01)
            v                                                            | Encrypted Wake/Ping
+-----------------------+                                                |
|    Controlled Host    |<-----------------------------------------------+
|  (myterm / mydeskd)   |
+-----------------------+
```

### Single-Source-of-Truth Relay Registry

All configured relay servers are stored once in the encrypted Vault (`StoredMyDeskRelayServer`: `id`, `name`, `addr`, `token`, `is_default`) and managed exclusively through the unified **MyDesk Relay Server Manager** dialog. Both subsystems share the same saved relay selector without duplicate address or token forms:

1. **MyDesk Remote Desktop**: `MRLY` roles `0x01..0x05` and `0x08` (`QueryDevices`).
2. **Public Raw TCP / UDP Port Tunnels**: `MRLY` roles `0x06` (`RegisterPortTunnel`) and `0x07` (`AcceptPortStream`), protected end-to-end across the public WAN hop between `myterm` and `RelayServer` by `RelaySecureConn` (`X25519 + AES-256-GCM/ChaCha20-Poly1305 + adaptive Zstd`).

## 2. Four-Stage Traversal Pipeline & `MRLY v2` Forward-Secret Transport

When connecting to a peer by its 9-digit Device ID (`XXX-XXX-XXX`) through a chosen Relay Server, `myterm` executes four deterministic stages:

```text
Controller                     Relay Hub                        Controlled Host
    |                              |                                   |
    |                              |<=== [Role 0x01] MRLY v2 E2E ======|
    |                              |     (X25519 + AEAD + Zstd)        |
    |--- [Stage 1] MUDP STUN ----->|                                   |
    |<-- 0x21 Reflexive IP:Port ---|                                   |
    |--- [Stage 2] TCP Role 0x04 ->|                                   |
    |<-- 16B Challenge ("MRS2"...) |                                   |
    |--- ID|0x40 + HMAC + X25519 ->|                                   |
    |<-- 0x01 + srvCaps+Pub+Proof -|  (Upgrades to RelaySecureConn)    |
    |=== Encrypted Offer JSON ====>|=== Encrypted Wake-P2P 0x14 ======>|
    |                              |                                   |--+
    |                              |<--- MUDP STUN (19B / 39B) --------|  | Proactive
    |                              |<=== TCP Role 0x05 (MRLY v2) ======|  | Early UDP
    |<=============================|==== 20B Punch (MU 0x10 0x01) =====|--+
    |                              |<=== Encrypted Answer JSON ========|
    |<== Encrypted sid + AnsJSON ==|                                   |
    |                              |                                   |
    |=== [Stage 3] Bidirectional Punch (0x10) & 2x PunchAck (0x11) ====|
    |=== Commit 0x01 (UseUDP) ====>|=== Forward 0x01 =================>|
    |--- TCP FIN ----------------->|<-- TCP FIN -----------------------|
    |                              |                                   |
    |<========== Direct MUDP + MRDP v1 E2EE (0 Relay Bytes) ==========>|
    |                                                                  |
    |--- [Stage 4] Only if 850 ms UDP punch deadline expires:          |
    |=== Commit 0x02 (Fallback) ==>|=== Forward 0x02 =================>|
    |    (Unwrap RelaySecureConn at quiescent 1B barrier: 0 double AEAD)
    |<========== Zero-Knowledge Blind TCP Splice (MRDP E2EE) =========>|
```

### Stage 1: Relay Challenge-Response & Backward-Compatible `MRLY v2` Key Agreement

Every TCP connection to port `21118` begins with mutual challenge-response verification so the relay token never crosses the wire in plaintext, and seamlessly upgrades signaling/tunnel roles (`0x01`, `0x04`, `0x05`, `0x06`, `0x07`, `0x08`) to forward-secret AEAD + Zstd whenever both endpoints speak `MRLY v2`:

1. **Client Greeting (`7 B`)**: `"MRLY\x00\x01"` (`6 B`) `|| role` (`1 B`).
2. **Server Challenge (`16 B`)**:
   - On `0x01` (`RegisterHost`): `chal[0:4] = "MHK1"` (preserving legacy Go host Ed25519 key-pinning detection), `chal[4:6] = "S2"` (`MRLY v2` capability marker), `chal[6:16] = 80-bit CSPRNG`.
   - On `0x04..0x08`: `chal[0:4] = "MRS2"` (`MRLY v2` capability marker), `chal[4:16] = 96-bit CSPRNG`.
   - Legacy `MRLY v1` and C11 `mydeskd` peers treat all 16 challenge bytes as an opaque nonce without inspecting `"S2"` / `"MRS2"`.
3. **Client Proof**:
   - `idLenFlags` (`1 B`): `idLen` (`1..63`) `| (0x80 if Ed25519 Host Key-Pinning on 0x01)` `| (0x40 if MRLY v2 X25519 upgrade requested)`.
   - `idBytes` (`idLen` ASCII bytes).
   - `mac` (`32 B`):
     - Legacy `v1` (`0x40` clear): `HMAC-SHA256(key = "MRLY-TOKEN:" + trim(token), msg = challenge || role || idBytes)`.
     - Upgraded `v2` (`0x40` set): `HMAC-SHA256(key = "MRLY-TOKEN:" + trim(token), msg = challenge || role || idBytes || "MRLY-SEC2:" || cliSecCaps(1B) || cliPub(32B))`.
   - Optional `96 B` Ed25519 Host Key-Pinning (`hostPub(32B) || hostSig(64B)`) when `0x80` is set on `0x01`.
   - Optional `33 B` `MRLY v2` ephemeral key share (`cliSecCaps(1B) || cliX25519Pub(32B)`) when `0x40` is set (`relaySecCapZstd = 0x01`, `relaySecCapAESGCM = 0x02`).
4. **Server Status & Mutual Proof**:
   - On error (`0x02..0x09`): single status byte followed by close.
   - On `0x01` (`OK`) without `0x40`: single `0x01` byte (100% compatible with legacy `v1` and C11 `mydeskd`).
   - On `0x01` (`OK`) with `0x40` (`MRLY v2`): `50 B` atomic response `[0x01 || srvSecCaps(1B) || srvX25519Pub(32B) || srvProof(16B)]`, where `srvProof = HMAC-SHA256(key = "MRLY-SRV-V2:" + trim(token), msg = challenge || role || srvSecCaps || cliPub || srvPub)[0:16]`.
   - Directional stream keys (`c2sKey`, `s2cKey`) are derived from `X25519(cliPriv, srvPub)` via `HKDF-SHA256` (`info = "myterm-mrly-transport-v2"`). Subsequent stream traffic runs inside `RelaySecureConn` (`[flags(1B) || uint24_be(cipherLen) || AEAD(chunk)]`, up to `64 KiB` plaintext per frame, `flags & 0x01` = Zstandard `[uvarint(rawLen) || zstdBytes]`, `AES-256-GCM` when both CPUs have hardware AES/CLMUL or `ChaCha20-Poly1305` otherwise).

| Role Byte | Identifier | `MRLY v2` Encrypted Stream Scope | Purpose |
| :--- | :--- | :--- | :--- |
| `0x01` | `RegisterHost` | Full lifetime (`WakeP2P` candidate offers, `WakeV2`, `Ping/Pong`) | Persistent host registration, Ed25519 key pin & encrypted wake channel |
| `0x02` | `AcceptSession` | Raw splice (inner `MRDP v1` E2EE starts immediately at byte 0) | Pure TCP relay host data channel |
| `0x03` | `ConnectClient` | Raw splice (inner `MRDP v1` E2EE starts immediately at byte 0) | Pure TCP relay viewer data channel |
| `0x04` | `ConnectP2P` | Offer/Answer + 1B commit; unwrapped at `0x02` fallback barrier | P2P-first viewer signaling & fallback channel |
| `0x05` | `AcceptP2P` | Answer + 1B commit; unwrapped at `0x02` fallback barrier | P2P-first host signaling & fallback channel |
| `0x06` | `RegisterPortTunnel` | Full lifetime (registration JSON, TCP open signals, all UDP datagrams) | Public TCP/UDP port tunnel control & compressed/encrypted UDP data plane |
| `0x07` | `AcceptPortStream` | Full lifetime (`64 KiB` Zstd + AEAD stream chunks across WAN hop) | Public TCP port tunnel compressed/encrypted per-connection stream |
| `0x08` | `QueryDevices` | Full lifetime (`RelayQueryResponse` online Device-ID list) | Authenticated, encrypted online Device-ID discovery |

### Stage 2: `MUDP` STUN Reflexive Discovery & Subnet-Affinity Candidate Ranking

Each side binds an ephemeral local UDP socket (`0.0.0.0:0`) and sends a 19-byte `MUDP` STUN request to the relay's UDP port `21118`:

```text
STUN Request (19 B):
  [0..1]   "MU" (0x4D 0x55)
  [2]      0x20 (udpPktSTUNReq)
  [3..18]  txID (16 random bytes)

STUN Response (19 B + N):
  [0..1]   "MU" (0x4D 0x55)
  [2]      0x21 (udpPktSTUNResp)
  [3..18]  txID (echoed 16 bytes)
  [19..]   ASCII reflexive "IP:Port" (e.g. 20 B "10.192.168.139:36149" -> 39 B total)
```

1. **Container Bridge Pruning**: `CollectLocalUDPCandidates` drops down interfaces, loopback, IPv4 link-local (`169.254.0.0/16`), and isolated container bridges (`docker*`, `br-*`, `veth*`, `cni*`, `virbr*`, `flannel*`, `cali*`) while retaining physical NICs, hypervisor host adapters (`vmnet*`, `vboxnet*`, `vEthernet*`), and VPNs (`tun*`, `utun*`, `wg*`, `tailscale*`).
2. **3-Tier Candidate Ranking (`RankUDPCandidatesForPeer`)**:
   - **Tier 0 (Direct L2 On-Link)**: Peer candidates inside any directly attached local IPv4 subnet (`localSubnet.Contains(peerIP)`).
   - **Tier 1 (Private / VPN)**: Other RFC 1918 or RFC 6598 (`100.64.0.0/10`) endpoints.
   - **Tier 2 (Public WAN)**: Public STUN reflexive endpoints.

### Stage 3: Simultaneous HMAC-Authenticated UDP Hole Punching (`PunchUDPP2P`)

Both peers exchange 20-byte cryptographic UDP probes authenticated with the 16-byte session nonce `sid` delivered over the encrypted relay channel:

```text
Punch / PunchAck Datagram (20 B UDP payload):
  [0..1]   "MU" (0x4D 0x55)
  [2]      0x10 (udpPktPunch) or 0x11 (udpPktPunchAck)
  [3]      isHost (0x01 = Controlled Host, 0x00 = Controller)
  [4..19]  HMAC-SHA256(key = sid, msg = domain || isHost)[0:16]
```

On P2P lock, the Controller writes `0x01` (`p2pCommitUseUDP`) over `RelaySecureConn`; the relay forwards `0x01` to the Host and closes both temporary TCP sockets.

### Stage 4: Zero-Knowledge E2EE TCP Relay Fallback (`0x02`)

If UDP hole punching does not complete within `850 ms`, the Controller writes `0x02` (`p2pCommitFallbackTCP`). Because `RelaySecureConn` reads exact length-prefixed frames without speculative buffering, Client, Relay, and Host all deterministically unwrap `RelaySecureConn` back to the raw TCP socket at the quiescent 1-byte `0x02` barrier (even in mixed `MRLY v2 Client <-> Relay <-> C11 MRLY v1 Host` topologies). Inner `MRDP v1` E2EE then runs directly end-to-end with zero double encryption on video frames.

## 3. Zero-Allocation Reliable UDP Stream (`UDPStreamConn`)

| Parameter | Value | Engineering Purpose |
| :--- | :--- | :--- |
| **Max UDP Payload** | `1200 B` (`1228 B` wire) | Fits safely inside the `1280 B` IPv6 minimum MTU with zero IP fragmentation. |
| **Sliding Window** | `1280` packets (`1.536 MiB`) | Sustains 60 FPS 1080p/4K keyframe bursts across high-RTT WAN links without window stalls. |
| **Kernel Socket Buffers** | `4 MiB` `SO_RCVBUF`/`SO_SNDBUF` | Eliminates OS kernel UDP burst drops on high-FPS keyframes. |
| **64-Bit SACK Fast Retransmit** | `gapCounts == 2` (`>= 8 ms`) | Retransmits lost datagrams immediately upon two subsequent SACKed arrivals without waiting for RTO. |

## 4. `MRDP v1` End-to-End Encryption, Hardware `AES-256-GCM`, Adaptive Zstd & Binary VFS

Inside a direct TCP socket (`:21119`), a punched `MUDP v1` stream, or a spliced `MRLY` TCP tunnel, peers execute the mutual `MRDP\x00\x01` handshake and negotiate `ProtoCaps`:

### 4.1 Capability Bitmask (`ProtoCaps`)

| Bit | Constant | Wire Behavior When Negotiated (`ServerCaps & ClientCaps`) |
| :--- | :--- | :--- |
| `1 << 0` (`0x01`) | `ProtoCapCopyRect` | Enables `tileEncCopyRect = 0x04` translational motion-vector delta bands. |
| `1 << 1` (`0x02`) | `ProtoCapOOBCursor` | Enables out-of-band `MsgCursorPos (0x0D)` & `MsgCursorShape (0x0E)`. |
| `1 << 2` (`0x04`) | `ProtoCapStatusV2` | Enables `0x10` (`MRDP-102` pending approval) and `0x05` (`MRDP-408` approval timeout). |
| `1 << 3` (`0x08`) | `ProtoCapZstdRecord` | Enables adaptive SIMD Zstandard record compression (`msgType \| 0x80` authenticated in AEAD AAD) on non-media control, clipboard, PTY, and VFS records `>= 96 B` whenever net savings `>= 8 B`. |
| `1 << 4` (`0x10`) | `ProtoCapAES256GCM` | Selects hardware-accelerated `AES-256-GCM` (`AES-NI + PCLMULQDQ` on `amd64`, `ARMv8 AES + PMULL` on `arm64`); automatically falls back to `ChaCha20-Poly1305` when either peer lacks hardware AES. |
| `1 << 5` (`0x20`) | `ProtoCapBinaryVFS` | Replaces Base64-in-JSON (`+33.3%` bloat) on `MsgVFSReq`, `MsgVFSResp`, and `MsgClipFilePullResp` with compact binary envelopes (`0x00 \|\| uint32_be(metaLen) \|\| metaJSON \|\| rawBytes`) and enables `4 x 256 KiB` (`1 MiB`) concurrent sliding read/write pipelines. |
| `1 << 6` (`0x40`) | `ProtoCapEncBanner` | Encrypts `ClientBanner` during `ClientAuth` as `"ENC1" \|\| ChaCha20-Poly1305(clientBannerJSON)` keyed via `HKDF-SHA256(authKey, srvSalt \|\| cliSalt, "MRDP-V1-CLIENT-BANNER-AEAD")`, decrypted strictly *after* `cliMAC` verification. |

### 4.2 Record Layer Framing (`EncryptedConn`)

```text
MRDP v1 AEAD Record:
  [0]       wireType = (msgType & 0x7F) | (0x80 if Zstd-compressed)
  [1..4]    uint32_be(bodyLen)   (0 .. 32 MiB)
  [5..]     AEAD_Seal(key = directionalKey, nonce = [0x00*4 || uint64_be(seq)], aad = hdr[0..4], plain = body)
            where body = rawPayload                                   (when bit 0x80 == 0)
                  body = [uvarint(uncompressedLen) || zstdCompressed] (when bit 0x80 == 1)
```

- Already-compressed media opcodes (`MsgFramePatch`, `MsgCursorShape`) and tiny high-frequency HID packets (`< 96 B`: `MsgPointer`, `MsgKey`, `MsgFrameAck`, `MsgCursorPos`, `MsgPing`, `MsgPong`) bypass record-layer Zstandard automatically.
- Incompressible payloads (e.g., encrypted archives or random binaries where Zstd saves `< 8 B`) are transmitted with bit `0x80` clear (**zero expansion**).
- Decompression validates `0 < uncompressedLen <= 32 MiB` (`maxEncryptedPayload`) *before* buffer allocation, mapping any malformed varint, unnegotiated `0x80` flag, or length mismatch deterministically to `MRDP-507` (`StatusAEADIntegrity`).

## 5. Exhaustive Diagnostic Status Taxonomy (`MRDP-*` / `MRLY-*`)

Every socket errno, DNS failure, wire status byte, AEAD tag or Zstandard record integrity check (`MRDP-507`), keepalive timeout (`MRDP-508`), and graceful teardown (`MRDP-410`) maps deterministically to a canonical `MRDP-*` or `MRLY-*` code surfaced in `ProtoTracer` (`-v` / `-vv` / `-vvv`) and localized UI recovery overlays.

## MRDP v2 Dual-Plane Real-Time Media Datagram Extension (`ProtoCapMediaDatagramV2`)

To eliminate single-stream Head-of-Line (HOL) blocking over lossy Wi-Fi links and periodic full-frame GC pauses on high-resolution (`2560×1600+`) displays, `MRDP` negotiates capability bit `ProtoCapMediaDatagramV2` (`1 << 7`, `0x80`).

### 1. Explicit-Nonce Media Datagram Wire Format (`MUDP` Packet Type `0x07`)

When `ProtoCapMediaDatagramV2` is negotiated over a direct `MUDP` UDP session, both peers derive a dedicated 32-byte `mediaS2CKey` from HKDF bytes `[112:144]` (leaving `[0:112]` unchanged for full v1 compatibility) and exchange video frame fragments independently of the reliable control/input stream:

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | 2 B | Magic | `'M', 'U'` |
| `2` | 1 B | Type | `0x07` (`udpPktMEDIA`) |
| `3` | 1 B | Flags | `bit 0`: keyframe (`mediaFlagKeyframe`) |
| `4` | 8 B | ConnID | Big-endian MUDP connection identifier |
| `12` | 4 B | FrameID | Monotonic 32-bit video frame counter |
| `16` | 2 B | FragIdx | 0-based fragment index |
| `18` | 2 B | FragTotal | Total fragments in frame (`1..4096`) |
| `20` | 4 B | SentMicros | Sender microsecond timestamp for jitter tracking |
| `24` | `<= 1180 B` | Ciphertext | AEAD-encrypted fragment (`AES-256-GCM` or `ChaCha20-Poly1305`) |
| end | 16 B | Tag | AEAD authentication tag (`hdr[12:24]` = explicit nonce, `hdr[0:24]` = AAD) |

### 2. Zero-HOL Reassembly, Replay Protection & Selective Tile Healing

- **Bounded 4-Slot Assembler**: Incomplete frames older than a newly completed frame or `14 ms` are evicted immediately so a single dropped Wi-Fi packet never blocks newer video frames, pointer events, or keepalives.
- **64-Frame Sliding Replay Window**: Replayed `frameID` values and frames older than `maxCompleted - 63` are silently dropped before decode.
- **Adaptive Micro-Burst Pacing & Non-Leaking Unreliable Window**: Multi-fragment frames (`> 16` datagrams) pace in `16`-packet micro-bursts (`<= 8 ms` ceiling), while host in-flight accounting tracks `txEncodeSeq - lastAckedTxSeq` with a `45 ms` (`max(45 ms, 2.5 * RTT)`) blackout self-recovery probe so dropped unreliable datagrams never permanently exhaust the transmit window.
- **Per-Tile Multi-Drop Selective Healing (`ackFlagNeedTileHeal = 0x02`, `frameFlagHealed = 0x04`)**: When a client detects a media frame gap, it sends a 25-byte `MsgFrameAck` (`[frameSeq(8B) || sentNano(8B) || 0x02 || lastConsistentSeq(8B)]`) and retains `lastConsistentSeq` until receiving a keyframe or a delta stamped with `frameFlagHealed`. The host atomically schedules `MarkTilesUnackedAfter(lastConsistentSeq)` on its encoder worker in the exact `txEncodeSeq` space.
- **Zero-B-Frame H.264 & Direct `NV12` GPU Rendering (`ProtoCapH264YUV = 1 << 8`, `frameFlagH264AU = 0x08`)**: When both peers negotiate `ProtoCapH264YUV` (outside `"lossless"` 4:4:4 mode), the host streams Annex-B H.264 Access Units (`VideoToolbox` on macOS, `MediaFoundation` on Windows, `VA-API` / `NVENC` / `QSV` / `V4L2` / `libavcodec` on Linux) with zero reorder delay. Any dropped P-frame triggers immediate PLI recovery (`ackFlagNeedTileHeal` -> on-demand IDR) while skipping broken inter-frame references, and the viewer decodes directly into a 3-slot `NV12` ring uploaded zero-copy via `Bitmap.UpdateYUV` (`1.5 B/px`).
