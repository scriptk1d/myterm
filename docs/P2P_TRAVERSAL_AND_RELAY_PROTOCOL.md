# myterm P2P Traversal and Relay Protocol Specification

- **Release**: `v2.2.0`
- **License**: `MIT AND LicenseRef-MITNC-1.0`
- **Wire Protocols**: `MRLY v1` (TCP Relay & Signaling), `MUDP v1` (UDP STUN, Hole Punching & Reliable SACK Stream), `MRDP v1` (Inner X25519 + ChaCha20-Poly1305 E2EE Desktop, VFS & PTY Session)

This specification defines the complete 4-stage peer-to-peer (P2P) NAT traversal, authenticated relay signaling, multi-NIC subnet-affinity candidate ranking, simultaneous HMAC-authenticated UDP hole punching, zero-allocation reliable framed UDP transport (`UDPStreamConn`), and zero-knowledge TCP relay fallback implemented identically across `myterm` (`pkg/mydesk`) and the standalone zero-dependency C11 daemon `mydeskd` (`mydesk-c/`).

## 1. System Topology & Unified Multi-Relay Architecture

`myterm v2.2.0` cleanly decouples session initiation, signaling rendezvous, and encrypted media transport across three runtime roles:

| Role | Implementation | Responsibility |
| :--- | :--- | :--- |
| **Controller** | `myterm` (Pure-Go GPU Workbench) | Resolves peer Device IDs via a selected Relay Server, performs local STUN & NIC discovery, executes simultaneous UDP hole punching, and renders 60 FPS `MRDP v1` sessions. |
| **Relay Hub** | `mydeskd --relay-bind :21118` (C11) or built-in Go Relay | Verifies challenge-response `HMAC-SHA256` tokens, maintains persistent host control channels, answers `MUDP` STUN probes, exchanges NAT candidates in microseconds, and blindly splices encrypted TCP streams only when UDP P2P is blocked. |
| **Controlled Host** | `myterm` Host Service or `mydeskd --host` (C11) | Holds a persistent `0x01` control connection to its bound Relay Server, answers Wake-P2P invites, fires proactive early UDP punches, and serves E2EE desktop/VFS/PTY streams. |

```text
+-----------------------+       MRLY v1 (TCP :21118)       +-----------------------+
|      Controller       |<-------------------------------->|       Relay Hub       |
|   (myterm Go GPU)     |       MUDP STUN (UDP :21118)     | (mydeskd C11 / Go)    |
+-----------------------+                                  +-----------------------+
            ^                                                          ^
            |  Stage 3: Direct P2P (MUDP + MRDP v1 E2EE)               |
            |  ~28 ms setup, 0 post-cutover relay bytes                | MRLY v1 (0x01)
            v                                                          | 15s Ping/Pong
+-----------------------+                                              |
|    Controlled Host    |<---------------------------------------------+
|  (myterm / mydeskd)   |
+-----------------------+
```

### Single-Source-of-Truth Relay Registry

All configured relay servers are stored once in the encrypted Vault (`StoredMyDeskRelayServer`: `id`, `name`, `addr`, `token`, `is_default`) and managed exclusively through the unified **MyDesk Relay Server Manager** dialog. Both subsystems share the same saved relay selector without duplicate address or token forms:

1. **MyDesk Remote Desktop**: `MRLY v1` roles `0x01..0x05` and `0x08` (`QueryDevices`).
2. **Public Raw TCP / UDP Port Penetration**: `MRLY v1` roles `0x06` (`RegisterPortTunnel`) and `0x07` (`AcceptPortStream`).

## 2. Four-Stage Traversal Pipeline (`DialSmartThroughRelayWithProgress`)

When connecting to a peer by its 9-digit Device ID (`XXX-XXX-XXX`) through a chosen Relay Server, `myterm` executes four deterministic stages:

```text
Controller                     Relay Hub                        Controlled Host
    |                              |                                   |
    |                              |<=== [Role 0x01] Persistent TCP ===|
    |                              |     (15s 0x10 Ping / 0x11 Pong)   |
    |--- [Stage 1] MUDP STUN ----->|                                   |
    |<-- 0x21 Reflexive IP:Port ---|                                   |
    |--- [Stage 2] TCP Role 0x04 ->|                                   |
    |<-- 16B Random Challenge -----|                                   |
    |--- 42B Device-ID + HMAC ---->|                                   |
    |<-- 1B Status (0x01 OK) ------|                                   |
    |--- 2B + Offer JSON --------->|--- Wake-P2P 0x02 (~15 us) ------->|
    |                              |                                   |--+
    |                              |<--- MUDP STUN (19B / 39B) --------|  | Proactive
    |                              |<--- TCP Role 0x05 (65B HMAC) -----|  | Early UDP
    |<=============================|==== 20B Punch (MU) =======|--+
    |                              |<--- 2B + Answer JSON -------------|
    |<-- 16B sid + 2B + AnsJSON ---|     (~43 us forward)              |
    |                              |                                   |
    |=== [Stage 3] Bidirectional Punch (MU) & 2x PunchAck (MU) |
    |--- Commit 0x01 (UseUDP) ---->|--- Forward 0x01 ----------------->|
    |--- TCP FIN ----------------->|<-- TCP FIN -----------------------|
    |                              |                                   |
    |<========== Direct MUDP + MRDP v1 E2EE (0 Relay Bytes) ==========>|
    |                                                                  |
    |--- [Stage 4] Only if 850 ms UDP punch deadline expires:          |
    |--- Commit 0x02 (Fallback) -->|--- Forward 0x02 ----------------->|
    |<========== Zero-Knowledge Blind TCP Splice (MRDP E2EE) =========>|
```

### Stage 1: Relay Challenge-Response Authentication (`MRLY\x00\x01`)

Every TCP connection to port `21118` begins with mutual challenge-response verification so the relay token never crosses the wire in plaintext:

1. **Client Greeting (`7 B`)**: `"MRLY\x00\x01"` (`6 B`) `|| role` (`1 B`).
2. **Server Challenge (`16 B`)**: Cryptographically random 16-byte per-connection nonce.
3. **Client Proof (`1 + idLen + 32 B`)**:
   - `idLen` (`1 B`, `1..64`)
   - `idBytes` (`idLen` ASCII bytes)
   - `mac` (`32 B`): `HMAC-SHA256(key = "MRLY-TOKEN:" + trim(token), msg = challenge || role || idBytes)`
4. **Server Status (`1 B`)**:
   - `0x01`: `OK`
   - `0x02`: `Unauthorized` (token HMAC mismatch)
   - `0x03`: `HostOffline` (requested Device ID is not registered on this relay)
   - `0x04`: `Timeout` (peer failed to accept tunnel within deadline)

| Role Byte | Identifier | `idBytes` Content | Total Auth Proof Size | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | `RegisterHost` | 9-digit normalized Device ID | `42 B` (`1 + 9 + 32`) | Persistent host registration & wake channel |
| `0x02` | `AcceptSession` | 32-char lowercase hex `sid` | `65 B` (`1 + 32 + 32`) | Pure TCP relay host data channel |
| `0x03` | `ConnectClient` | 9-digit normalized Device ID | `42 B` (`1 + 9 + 32`) | Pure TCP relay viewer data channel |
| `0x04` | `ConnectP2P` | 9-digit normalized Device ID | `42 B` (`1 + 9 + 32`) | P2P-first viewer signaling & fallback channel |
| `0x05` | `AcceptP2P` | 32-char lowercase hex `sid` | `65 B` (`1 + 32 + 32`) | P2P-first host signaling & fallback channel |
| `0x06` | `RegisterPortTunnel` | Tunnel binding specification | `1 + len + 32 B` | Public raw TCP/UDP port exposure control |
| `0x07` | `AcceptPortStream` | 32-char lowercase hex stream ID | `65 B` (`1 + 32 + 32`) | Public raw TCP/UDP port stream worker |
| `0x08` | `QueryDevices` | 9-digit ID or `"*"` wildcard | `34 B` or `42 B` | Authenticated online Device-ID discovery |

When `role == 0x08` succeeds (`0x01`), the relay immediately writes a `uint16` big-endian length-prefixed JSON response and closes the socket:

```json
{
  "ok": true,
  "target_online": true,
  "online_devices": ["804-612-937"],
  "online_count": 1
}
```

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

#### Virtual Bridge Pruning & 3-Tier Subnet-Affinity Ranking

Workstations frequently run multiple virtual interfaces (VMware, VirtualBox, WSL, VPNs, container bridges). To prevent multi-NIC fan-out noise and avoid locking onto a hairpinned NAT gateway (such as `vmnat`) when a direct Layer-2 path exists:

1. **Container Bridge Pruning**: `CollectLocalUDPCandidates` drops down interfaces, loopback, IPv4 link-local (`169.254.0.0/16`), and isolated container bridges (`docker*`, `br-*`, `veth*`, `cni*`, `virbr*`, `flannel*`, `cali*`) while retaining physical NICs, hypervisor host adapters (`vmnet*`, `vboxnet*`, `vEthernet*`), and VPNs (`tun*`, `utun*`, `wg*`, `tailscale*`).
2. **3-Tier Candidate Ranking (`RankUDPCandidatesForPeer`)**:
   - **Tier 0 (Direct L2 On-Link)**: Peer candidates falling inside any directly attached local IPv4 subnet (`localSubnet.Contains(peerIP)` — zero router or NAT hops).
   - **Tier 1 (Private / VPN)**: Other RFC 1918 or RFC 6598 (`100.64.0.0/10` Tailscale/CGNAT) endpoints.
   - **Tier 2 (Public WAN)**: Public STUN reflexive endpoints.

#### Candidate Signaling Frames

- **Offer / Answer JSON Payload**: `{"udp_addrs":["10.192.168.139:36149"]}` (`38 B` for a 20-char endpoint), sent prefixed by `uint16_be(len)` (`2 B`).
- **Relay -> Host Wake-P2P (`0x02`)**: `[0x02 (1 B) || sid (16 B) || uint16_be(offerLen) (2 B) || offerJSON]` (`57 B` for a single `38 B` candidate).
- **Relay -> Client Answer Forward**: `[sid (16 B) || uint16_be(ansLen) (2 B) || ansJSON]` (`56 B` for a single `38 B` candidate).

### Stage 3: Simultaneous HMAC-Authenticated UDP Hole Punching (`PunchUDPP2P`)

Both peers exchange 20-byte cryptographic UDP probes authenticated with the 16-byte session nonce `sid` delivered over the authenticated relay channel:

```text
Punch / PunchAck Datagram (20 B UDP payload, 62 B Ethernet frame):
  [0..1]   "MU" (0x4D 0x55)
  [2]      0x10 (udpPktPunch) or 0x11 (udpPktPunchAck)
  [3]      isHost (0x01 = Controlled Host, 0x00 = Controller)
  [4..19]  HMAC-SHA256(key = sid, msg = domain || isHost)[0:16]
           where domain = "MRLY-P2P-PUNCH:" or "MRLY-P2P-PUNCHACK:"
```

Key convergence mechanisms:

1. **Proactive Host Early Punch**: The Controlled Host launches `PunchUDPP2P` concurrently *before* transmitting its TCP answer JSON, piercing its outbound stateful firewall/NAT table so the first probe is already queued in the Controller's socket buffer when the answer arrives.
2. **Dual `PunchAck` Burst**: Every verified `0x10` `Punch` triggers two immediate `0x11` `PunchAck` replies to survive transient Wi-Fi or NAT drop.
3. **8 ms On-Link L2 Preference Window**: When a Tier-0 on-link candidate responds, `PunchUDPP2P` commits in `0 ms`. If an off-link hairpinned NAT candidate responds first while a Tier-0 on-link target exists, `PunchUDPP2P` allows an `8 ms` window (and late atomic `peerAddr` upgrade in `UDPStreamConn`) so direct Layer-2 transport wins deterministically.
4. **1-Byte `0x01` Commit & Relay Teardown**: On P2P lock, the Controller writes `0x01` (`p2pCommitUseUDP`) to the relay socket; the relay forwards `0x01` to the Host and closes both temporary TCP sockets (`FIN`). Zero desktop or input bytes traverse the relay thereafter.

### Stage 4: Zero-Knowledge E2EE TCP Relay Fallback (`0x02`)

If symmetric NAT or enterprise UDP firewalling blocks UDP hole punching beyond the `850 ms` budget, the Controller writes `0x02` (`p2pCommitFallbackTCP`). The Relay Hub transitions both TCP sockets into a bidirectional user-space/kernel splice (`64 KiB` buffers with `512 KiB` TCP socket windows and `TCP_NODELAY`). Because the `MRDP v1` handshake runs strictly end-to-end inside the stream (X25519 key exchange + HKDF-SHA256 + ChaCha20-Poly1305 AEAD), the Relay Hub operates with zero knowledge of session keys or plaintext frames.

## 3. Zero-Allocation Reliable UDP Stream (`UDPStreamConn`)

Once `PunchUDPP2P` succeeds, the punched UDP socket upgrades in place into `UDPStreamConn`, providing an ordered, congestion-paced `net.Conn` without TCP head-of-line RTO stalls:

```text
MUDP Reliable Stream Header (28 B):
  [0..1]    "MU" (0x4D 0x55)
  [2]       pktType:
              0x01 = SYN      0x04 = ACK
              0x02 = SYNACK   0x05 = PING
              0x03 = DATA     0x06 = FIN
  [3]       0x00 (reserved)
  [4..11]   connID (64-bit big-endian stream ID derived from sid[0:8])
  [12..15]  seq (32-bit big-endian packet sequence number)
  [16..19]  ack (32-bit big-endian cumulative next-expected sequence)
  [20..27]  sack (64-bit selective ACK bitmap covering ack+1 .. ack+64)
  [28..]    Encrypted MRDP v1 payload (0 .. 1200 B)
```

| Parameter | Value | Engineering Purpose |
| :--- | :--- | :--- |
| **Max UDP Payload** | `1200 B` (`1228 B` wire) | Fits safely inside the `1280 B` IPv6 minimum MTU with zero IP fragmentation. |
| **Sliding Window** | `1280` packets (`1.536 MiB`) | Sustains 60 FPS 1080p/4K keyframe bursts across high-RTT WAN links without window stalls. |
| **Kernel Socket Buffers** | `4 MiB` `SO_RCVBUF`/`SO_SNDBUF` | Applied in both Go (`tuneUDPSocketBuffers`) and C11 (`md_udp_bind`) to eliminate OS burst drops. |
| **64-Bit SACK Fast Retransmit** | `gapCounts == 2` (`>= 8 ms`) | Retransmits a single lost datagram immediately upon two subsequent SACKed arrivals without waiting for RTO. |
| **Zero-Allocation Hot Path** | Borrowed RX slice + `sync.Pool` | In-order RX frames write directly from the socket read buffer (`0` heap allocs); pure ACKs use a 28-byte stack array (`0` heap allocs); TX segments pool `[1228]byte` wire buffers via atomic reference counting. |


## 8. Liveness Detection, Fast Keepalive, and Instant Disconnect Teardown

### 8.1 Transport-Layer Aggressive TCP Keepalive
Both `myterm` (`CGO_ENABLED=0` Go) and `mydeskd` (C11) enable `SO_KEEPALIVE` with `5s` idle probe timers (`TCP_KEEPIDLE = 5s`, `TCP_KEEPINTVL = 2s`, `TCP_KEEPCNT = 3` on Linux; `TCP_KEEPALIVE = 5s` on macOS; `SIO_KEEPALIVE_VALS` `5000 ms / 2000 ms` on Windows) across all `MRLY v1`, `MRDP v1`, VNC, and RDP TCP sockets so silent half-open NAT drops fail fast.

### 8.2 Application-Layer Heartbeats and Graceful `MsgDisconnect` (`0x36`)
- **`MRDP v1` Encrypted Desktop Session**: Viewers transmit `MsgPing` (`0x07`) every `1.5s` and enforce a `4.5s` `lastRxNano` watchdog; stopping a Go or C11 host transmits `MsgDisconnect` (`0x36`) before closing the socket so viewers transition to the disconnected state in `< 10 ms` even over connectionless UDP P2P.
- **`MUDP v1` Reliable UDP Stream**: Idle connections emit `udpPktPING` (`0x05`) after `1.2s` and tear down unresponsive peers after `4.0s` (down from `35s`).
- **`MRLY v1` Host Registration & Port Penetration Control**: Hosts and port-tunnel clients transmit `0x10` (`PING`) every `2.5s` with a `6.5s` read deadline. Calling `md_relay_stop()` on C11 `mydeskd` actively invokes `shutdown(SHUT_RDWR)` across parked `role 0x01` host sockets, port tunnels, and active spliced TCP session pairs (`rs->splices`) for sub-millisecond `EOF` notification.
