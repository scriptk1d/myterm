# Guide: Cross-Host File Management & Object Storage

> **Language**: English | [简体中文](../../zh-CN/guides/files-and-s3.md) · [Back to Docs Home](../README.md)

MyTerm unifies local files, SSH/SFTP servers, FTP/FTPS/WebDAV/TFTP shares, 10 S3-compatible object clouds, and pure-Go **Rsync v27** delta synchronization inside one consistent workspace.

## 1. Browse & Transfer Files with `Filer`

1. Switch the left-top panel to **Filer** whenever an SSH, SFTP, or MyDesk session is active—it binds automatically to the active tab's remote virtual filesystem (VFS).
2. Use the top toolbar for **Upload**, **Download**, **New Folder**, and **Delete** (in narrow `< 252px` sidebars, secondary tools like **Transfer Queue**, **Deep Search & Hash**, **Toggle Dotfiles**, **Sync Terminal Directory**, and **External Editor** fold neatly into `...`).
3. Select multiple files with `Ctrl/Cmd+Click` or `Shift+Click` to batch-transfer, compute checksums, or pack/extract streaming `.tar.gz` and `.zip` archives without exhausting RAM.

![Multi-Select Drag-and-Drop and Batch Operations](../../images/manual/16_multiselect_drag_and_batch_ops.png)

## 2. Manage Multi-Vendor S3 Object Storage

1. Press `Ctrl+N` -> **File Transfer -> S3 Object Storage** (or enter an `s3s://` URI).
2. Pick from 10 built-in cloud presets: **AWS S3**, **Cloudflare R2**, **Alibaba Cloud OSS**, **Tencent Cloud COS**, **Google Cloud Storage**, **Backblaze B2**, **MinIO**, and custom S3-compatible endpoints.
3. Open buckets in the **two-pane S3 workbench** to drag-and-drop folders recursively, generate time-limited **Presigned URLs**, inspect object metadata, and monitor concurrent transfers with interruptible cancel controls.

## 3. Fast Delta Sync with Pure-Go Rsync v27

MyTerm embeds a 100% zero-CGO **Rsync protocol v27** engine (rolling Adler-32 + MD4 delta transfer) that works over both `rsync://` and `rsync+ssh://`:

- **Client Sync**: Run **Directory Diff Sync** from **Filer** or open an `rsync://` / `rsync+ssh://` target directly; long directory walks and sync tasks support instant cancellation via `context.Context`.
- **Built-In Rsync Daemon**: Open **Toolkit -> Rsync Server**, pick a listen NIC (or `0.0.0.0:8873`), select the shared folder, and copy the auto-resolved LAN `rsync://` share URL.

For full reference, see [Manual: Files, SFTP, S3 & Rsync](../manual/files-and-storage.md).
