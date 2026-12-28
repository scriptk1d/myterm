# Module Guide 06: Multi-Hop Proxy Chains, Cloudflare Penetration & Hardened Web Sharing

**Covered Packages**:
- `pkg/wireguard` (`modules/wireguard`)
- `pkg/relay` (`modules/tunnels`)
- `pkg/cftunnel` (`modules/tunnels`)
- `pkg/webshare` (`modules/tunnels`)
- `pkg/httpfileshare` (`modules/tunnels`)

---

## 0. Pure-Go Userspace & System TUN WireGuard Mesh Engine (`pkg/wireguard`)

`pkg/wireguard` (exposed via `modules/wireguard`) implements a 100% pure-Go (`CGO_ENABLED=0`) dual-mode WireGuard mesh server and client control plane:

- **Zero-Privilege Userspace `netstack` Bastion Mode (`wg://`)**: Runs a complete WireGuard Noise_IK cryptographic tunnel and TCP/UDP `gvisor/netstack` inside user space with zero root/Administrator privileges, allowing SSH, SFTP, RDP, VNC, MyDesk, and Libvirt sessions to dial directly over `?proxy_url=wg://<client-id>` without modifying host OS routing tables.
- **System Virtual NIC (`TUN` / `Wintun` / `utun`) Mode**: Provisions OS-level virtual interfaces on Linux (`ip tuntap` / `cap_net_admin`), macOS (`utun`), and Windows (`wintun.dll` via `--install-wintun` elevated helper) with fine-grained service-isolation or custom CIDR/port-mapping policies.

---

## 1. Modular Multi-Hop Proxy Chains & Stream Bridges (`pkg/relay`)

### 1.1 Design Architecture

`pkg/relay` provides a protocol-agnostic Layer-4 / Layer-7 traffic routing engine capable of replacing external proxy utilities and serial-to-network forwarders inside a single unified control plane.

```mermaid
flowchart LR
    ING["Ingress Listener (SOCKS5 / HTTP CONNECT / Raw TCP / UDP)"]
    H1["Hop 1 (SSH Tunnel / SOCKS5 / HTTP Proxy / TLS / WS)"]
    H2["Hop 2 (Bastion / Jump Proxy)"]
    POOL["Upstream Target Pool (Round-Robin / Least-Conn / Failover + Health Probe)"]

    ING --> H1 --> H2 --> POOL
```

- **Multi-Protocol Ingress Listeners**: Supports `SOCKS5` (`CONNECT` + `UDP ASSOCIATE` with optional username/password auth), `HTTP CONNECT` / transparent HTTP proxy, raw `TCP` port mapping, and stateful `UDP` NAT session forwarding (with per-client `udpNATSession` idle eviction).
- **Composable Multi-Hop Dialer Chains (`ChainService`)**: Chains `0..N` intermediate proxy hops (`ssh://` multiplexed `direct-tcpip`, `socks5://`, `http://`, `tls://`, `ws://`/`wss://`) in memory using `net.Conn` wrapping—zero intermediate local loopback ports required.
- **Load Balancing & Active Failover**: Distributes outbound connections across multi-node target groups with passive failure circuit-breaking and live atomic `TxBytes` / `RxBytes` / `ActiveConns` telemetry.
- **Live Tab-to-Tab Stream Bridge**: Cross-patches two open `myterm` sessions (for example, bridging a physical `serial:///dev/ttyUSB0` hardware UART tab bidirectionally onto a `tcp-listen://0.0.0.0:9200` or `ws://` network socket while inspecting frames live in Hex view).

---

## 2. Cloudflare Penetration Tunnels & Pure-Go Zero-Trust Access Bridge (`pkg/cftunnel`)

### 2.1 Dual-Mode Architecture

`pkg/cftunnel` decouples **server-side public tunnel exposure** from **client-side Zero-Trust connectivity**:

1. **Server-Side Quick & Zero-Trust Token Supervisor (`supervisor.go`, `binary.go`)**:
   - Locates or 1-click installs official `cloudflared` releases from GitHub into `~/.myterm/bin/` (verifying binary responsiveness with `CREATE_NO_WINDOW` on Windows).
   - **Quick Tunnels**: Supervises `cloudflared tunnel --no-autoupdate --metrics 127.0.0.1:<ephemeral> --url <local_origin>`, extracting the assigned `https://*.trycloudflare.com` URL from structured stderr logs and polling Prometheus metrics (`HA connections`, `edge_location`, `total_requests`) over localhost HTTP.
   - **Zero-Trust Token Tunnels**: Passes `TUNNEL_TOKEN` exclusively via child process environment variables (`cmd.Env`), never in CLI `argv` where `ps aux` would expose secrets to unprivileged local users.
2. **100% Pure-Go Client-Side Cloudflare Access WebSocket Bridge (`access_ws.go`)**:
   - Implements `DialAccessWebSocket` natively in Go using `github.com/coder/websocket` (`wss://<protected-host>`), injecting `Cf-Access-Client-Id` and `Cf-Access-Client-Secret` service-token headers directly—allowing `myterm` to connect `SSH`, `SFTP`, `RDP`, `VNC`, or `MyDesk` through Cloudflare Access without installing `cloudflared` on the client workstation.

---

## 3. Cross-Platform Zero-CGO Screen Capture & Live MJPEG Web Streamer (`pkg/webshare`)

### 3.1 Four-Platform Native Zero-CGO Capture Matrix

`pkg/webshare` powers both **Live Computer Screen Web Share** and **`MyDesk` Host Desktop Capture** at 30-60 FPS with `CGO_ENABLED=0`:

| Host Platform | Primary In-Process Capture Engine | Fallback Chain |
| :--- | :--- | :--- |
| **Windows 10 / 11** | `win_gdi_windows.go`: Per-Monitor V2 HiDPI `EnumDisplayMonitors` + `CreateDIBSection` + `BitBlt` + hardware cursor & hotspot compositing (`GetCursorInfo` / `DrawIconEx`) directly into pooled `*image.RGBA`. | Multi-display virtual screen coordinates (`SM_XVIRTUALSCREEN`). |
| **macOS (`arm64` / `amd64`)** | `coregraphics_darwin.go` + `coregraphics_pixel.go`: Dynamic `ebitengine/purego` FFI into `CoreGraphics.framework` (`CGGetActiveDisplayList`, `CGDisplayCreateImage`, `CGDataProviderCopyData`), unswizzling Retina `BGRA`/`ARGB` buffers into double-buffered `*image.RGBA` with `0` heap allocs. | `/usr/sbin/screencapture -x -C -t jpg` if TCC Screen Recording permission is pending. |
| **Linux X11** | `x11cap.go`: Pure-Go X11 wire-protocol socket client (`XGetGeometry`, `XGetImage` ZPixmap + `XFixesGetCursorImage` alpha-blended cursor overlay) with `xrandr` multi-monitor geometry. | `gnome-screenshot` CLI fallback. |
| **Linux Wayland** | `wayland_portal_unix.go` + `pipewire_purego_linux.go` + `gstreamer_purego_linux.go`: Pure-Go D-Bus `org.freedesktop.portal.ScreenCast` session negotiation + `purego` `libpipewire-0.3.so.0` / `libgstreamer-1.0.so.0` DMA-BUF/SHM frame pull. | `grim` wlroots stdout JPEG streamer. |

### 3.2 Hardened MJPEG Web Streamer (`streamer.go`)

- Serves a responsive zero-dependency HTML5 viewer over `/s/<128-bit-random-token>` using `multipart/x-mixed-replace` MJPEG pub/sub fan-out across concurrent browser tabs with pause/resume frame-freeze support.
- **Security Hardening**: Enforces constant-time PIN verification (`subtle.ConstantTimeCompare`), per-instance random `HMAC-SHA256` signed session cookies (`HttpOnly`, `SameSite=Lax`, never storing plaintext PINs in cookies), per-IP sliding-window brute-force rate limiting (`8` failed attempts / `60s` -> `HTTP 429 Too Many Requests`), and strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer` headers.

---

## 4. Confined HTTP Temporary File Share Server (`pkg/httpfileshare`)

### Design & Security Boundaries

Turns any chosen local directory into an instant browser and CLI (`curl` / `wget`) file server without third-party Python or Node scripts:

- **Strict Filesystem & Symlink Jail**: Every path parameter passes through `resolveConfinedPath` -> `sysfallback.ConfineLocalPathWithSymlinkCheck`, neutralizing `..`, backslash tricks, null bytes, Windows reserved device names, and symlinks pointing outside `rootDir` (`CWE-22`).
- **Streaming `8 GiB` Uploads & Instant Directory `.zip` Downloads**: Supports browser drag-and-drop multipart uploads, `curl -T file http://host:port/dir/` streaming `PUT` uploads (gated behind live-togglable `AllowUpload`), and on-the-fly streaming `.zip` directory downloads.
- **Authentication & Browser Defenses**: Supports optional PIN protection via both browser HTML login (`HMAC-SHA256` `HttpOnly` cookie with `CWE-601` protocol-relative `//evil` open-redirect sanitization) and HTTP Basic Auth (`curl -u :PIN`), guarded by per-IP `HTTP 429` PIN brute-force rate limiting and strict `CSP` / `X-Frame-Options: DENY` / `nosniff` headers.
