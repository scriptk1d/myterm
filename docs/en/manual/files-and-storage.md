# Manual: Files, SFTP, Multi-Vendor S3 & Pure-Go Rsync

> **Language**: English | [简体中文](../../zh-CN/manual/files-and-storage.md) · [Back to Docs Home](../README.md)

## Unified File Manager (`Filer`)

`Filer` binds automatically to the active SSH, SFTP, FTP/FTPS, WebDAV, TFTP, Rsync, or MyDesk tab's virtual filesystem (VFS):

- **Navigation**: Clickable breadcrumb path bar, quick bookmarks (**Home**, **Desktop**, **Downloads**, **Root**), dotfile toggle, and **Sync Terminal Directory** (`OSC 7`).
- **Transfers & Queue**: Concurrent resumable upload/download queue with `context.Context` cancel controls and interactive file conflict dialog.
- **Archive & Inspection Tools**: Constant-memory (`32 KiB` streaming) remote `.tar.gz` and `.zip` pack/extract, file hashing, deep recursive search, **Directory Diff Sync** (localized sync modes), and built-in bounded (`32 MiB`) text/code editor or external editor handoff.

## Two-Pane Multi-Vendor S3 Object Storage Workbench

Connect via `Ctrl+N -> File Transfer -> S3 Object Storage` or `s3://` / `s3s://` URIs:

- **10 Built-In Presets**: AWS S3, Cloudflare R2, Alibaba Cloud OSS, Tencent Cloud COS, Google Cloud Storage, Backblaze B2, MinIO, Wasabi, DigitalOcean Spaces, and Custom S3-Compatible endpoints.
- **Operations**: Two-pane bucket/local browsing, recursive folder upload/download/sync, Presigned URL generator, object metadata inspection, and interruptible batch operations.

## Pure-Go Rsync v27 Engine (`rsync://` & `rsync+ssh://`)

Zero-CGO native Rsync protocol v27 implementation using rolling Adler-32 + MD4 delta transfers (with automatic host `rsync` binary fallback when desired):

- **Client**: Browse and delta-sync over `rsync://` or `rsync+ssh://` directly inside `Filer` with live progress and stop/cancel support.
- **Built-In Rsync Daemon (`Toolkit -> Rsync Server`)**: Select listen NIC or `0.0.0.0:8873`, configure share path and hot-rebind ports live, and copy the auto-resolved LAN `rsync://` URL. Credentials in VFS `rsync://` URIs use single-use 60-second in-memory `cred_ref` tokens instead of plaintext passwords.
