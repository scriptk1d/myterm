# Module Guide 05: Multi-Vendor S3 Object Storage, VFS Sync & Resumable File Transfer Engines

**Covered Packages**:
- `pkg/s3vendor`
- `pkg/xferqueue`
- `pkg/vfsops`
- `pkg/rsyncctl`
- `pkg/transfer`

---

## 1. Multi-Vendor S3 Object Storage Engine (`pkg/s3vendor` & `pkg/protocol/s3_vfs.go`)

### 1.1 Design Rationale

S3-compatible cloud storage providers vary subtly in endpoint URL syntax, virtual-hosted vs. path-style addressing, region signing rules (`SigV4`), `CreateBucketConfiguration` XML constraints, and bucket-scoped IAM permissions. `pkg/s3vendor` encapsulates vendor quirks across 10 cloud providers (**Amazon S3**, **Cloudflare R2**, **Alibaba Cloud OSS**, **Tencent Cloud COS**, **Google Cloud Storage S3 HMAC**, **DigitalOcean Spaces**, **Hetzner Object Storage**, **Backblaze B2**, **Wasabi**, and **MinIO / Ceph RGW**) behind a deterministic normalization pipeline.

### 1.2 Key Architectural Mechanisms

- **Pasted Endpoint & Console Domain Normalizer (`NormalizeEndpointInput`)**:
  - Accepts raw hostnames, `https://...` URLs, `:port` custom endpoints, Cloudflare `<account_id>.r2.cloudflarestorage.com` domains, or console-pasted bucket hostnames (`my-bucket.oss-ap-southeast-1.aliyuncs.com`, `my-bucket-125000.cos.ap-guangzhou.myqcloud.com`), automatically extracting any embedded pinned bucket name, region slug, TLS flag, and virtual-hosted vs. path-style addressing policy.
- **Bucket-Scoped Token Resilience**:
  - Production least-privilege tokens (such as Cloudflare R2 single-bucket API tokens or AWS IAM policies without `s3:ListAllMyBuckets`) return `403 AccessDenied` at root `/`. Instead of failing session startup, `myterm` transitions cleanly into **Pinned-Bucket Mode**, mounting the configured default bucket directly (or prompting inline to pin a bucket name).
- **Per-Bucket AWS Region Probing (`ProbeBucketRegion`)**:
  - Resolves `301` / `x-amz-bucket-region` headers per bucket so a single AWS S3 session seamlessly browses buckets across `us-east-1`, `ap-southeast-1`, and `eu-central-1`.
- **Recursive Prefix Upload/Download & Presigned URLs**:
  - Preserves nested folder hierarchies and zero-byte `/` directory markers during drag-and-drop uploads/downloads, streams large uploads from temporary disk backing rather than full-file RAM buffers, and generates `15m`..`7d` presigned HTTPS `GET` and `PUT` URLs.

---

## 2. Concurrent Resumable Transfer Queue & External Editor Watcher (`pkg/xferqueue`)

### 2.1 Worker-Pool Transfer Queue

```mermaid
flowchart LR
    UI["Filer / S3 / Drag-Drop Enqueue"]
    Q["pkg/xferqueue Manager (Priority & Concurrency Pool)"]
    PART["Local .mytermpart or Remote Offset Stream"]
    VFS["protocol.VFSSession (SFTP / S3 / FTP / WebDAV / MyDesk)"]
    WATCH["SHA-256 External Editor Watcher (64 MiB Guard)"]

    UI --> Q --> PART <--> VFS
    WATCH <--> VFS
```

- **Pause, Resume & `.mytermpart` Breakpoint Continuation**: Downloads write into `<dest>.mytermpart` inside a `CWE-22`-validated destination directory (`sysfallback.ConfineLocalPathWithSymlinkCheck`); if interrupted by network loss or manual pause, resuming inspects the `.mytermpart` byte length and calls `vfs.OpenReader(ctx, remotePath, offset)` to continue from the exact byte offset before atomically renaming into place.
- **Recursive Directory Expansion**: Expands remote or local folder trees breadth-first while rejecting traversal names, reserved Windows DOS device names, and escaping symlinks.
- **External Editor Save Watcher**: Downloads remote text/config files (bounded to `64 MiB` to prevent memory exhaustion) into a `0700` per-session workspace, computes a baseline `SHA-256` digest, polls `mtime` + `SHA-256` changes while open in VS Code / Vim / Sublime, and automatically uploads saved modifications back to the remote VFS.

---

## 3. Directory Tree Delta Sync & Constant-RAM `.tar.gz` Engine (`pkg/vfsops`)

- **Three-Mode Directory Diff & Incremental Sync**: Compares local and remote `VFSSession` directory trees by relative path, byte size, and modification timestamp across `SyncBidirectional`, `SyncPushLocalToRemote`, and `SyncPullRemoteToLocal`, previewing planned create/update/skip actions before execution.
- **Constant-RAM `O(1)` Streaming `.tar.gz` Packing & Tar-Slip-Safe Extraction**:
  - When packing files with known sizes (`info.Size > 0`), writes `tar.Header{Size: info.Size}` upfront and streams bytes directly via `io.CopyN(tw, rc, info.Size)` using constant `32 KiB` buffer memory (capping unknown-size virtual streams at `512 MiB`).
  - Extraction validates every archive entry path against `..`, leading slashes, hardlink/symlink escapes (`tar.TypeSymlink`, `tar.TypeLink`), and decompression bomb thresholds before writing to disk.
- **Recursive Filename Glob & Content Grep**: Walks VFS trees concurrently with context cancellation, matching glob patterns and bounded line-by-line text snippets.

---

## 4. Rsync Incremental Sync Controller (`pkg/rsyncctl`)

- Wraps local `rsync` (`--archive`, `--compress`, `--checksum`, `--delete`, `--bwlimit`, `--dry-run`, `--exclude`, custom `-e "ssh -p ... -i ... -o ProxyJump=..."`) with hidden Windows subprocess attributes (`sysfallback.HideSubprocessWindow`) and real-time `--info=progress2` percentage/throughput parsing.
- When `rsync.exe` is unavailable on a Windows host or Windows OpenSSH target, surfaces structured detection so the UI offers a 1-click switch to `pkg/vfsops` pure-Go SFTP Incremental Directory Sync.

---

## 5. Legacy Serial/Modem File Transfers, Sandboxed TFTP & DLP Session Logger (`pkg/transfer`)

- **Pure-Go ZMODEM (`rz` / `sz`), XModem-CRC/1K, and YModem Batch**: Full state-machine implementations of `ZRQINIT`, `ZRINIT`, `ZFILE`, `ZDATA`, `ZEOF`, `ZFIN` (with 16-bit and 32-bit CRC subpackets and ZDLE escaping) enabling in-band `rz`/`sz` file transfers directly inside SSH, Telnet, and UART terminal sessions without external `lrzsz` binaries on the client.
- **Confined TFTP Client & Embedded Server (`github.com/pin/tftp/v3`)**: Serves and fetches firmware images for network switches and U-Boot boards while confining every read/write request strictly inside the configured root directory (`sysfallback.ConfineLocalPathWithSymlinkCheck`).
- **Rotating DLP Session Logger**: Appends per-line millisecond timestamps, strips raw terminal redraw noise when configured, redacts sensitive credentials via `pkg/dataprotect`, and rotates log files atomically by size cap.
