# 实战指南：跨端文件管理与对象存储

> **语言**：简体中文 | [English](../../en/guides/files-and-s3.md) · [返回文档首页](../README.md)

MyTerm 将本地文件、SSH/SFTP 服务器、FTP/FTPS/WebDAV/TFTP 共享、10 种 S3 兼容对象存储以及纯 Go **Rsync v27** 增量同步统一在同一个工作台内。

## 1. 使用 `Filer` 同屏浏览与传输

1. 当任意 SSH、SFTP 或 MyDesk 会话处于激活状态时，左上角切换到 **文件管理（Filer）** 即可自动绑定该会话的远端虚拟文件系统（VFS）。
2. 顶部工具栏保留高频操作（**上传**、**下载**、**新建文件夹**、**删除**）；当侧栏拖拽至 `< 252px` 窄屏模式时，**传输队列**、**深度搜索与哈希**、**隐藏文件切换**、**同步终端目录** 与 **外部编辑器** 会自动收纳进 `...` 菜单。
3. 按住 `Ctrl/Cmd+单击` 或 `Shift+单击` 多选文件，批量执行传输、校验哈希或恒定内存流式打包/解压 `.tar.gz` 与 `.zip`。

![多选拖拽与批量操作](../../images/manual/16_multiselect_drag_and_batch_ops.png)

## 2. 管理多云 S3 对象存储

1. 按 `Ctrl+N` -> **文件传输 -> S3 对象存储**（或直接输入 `s3s://` URI）。
2. 内置 10 种云厂商预设：**AWS S3**、**Cloudflare R2**、**阿里云 OSS**、**腾讯云 COS**、**Google Cloud Storage**、**Backblaze B2**、**MinIO** 及自定义 S3 兼容端点。
3. 在 **双栏 S3 工作台** 中支持递归拖拽上传/下载整个目录、生成有时效的 **预签名 URL（Presigned URL）**、查看对象元数据，并可随时取消并发传输任务。

## 3. 使用纯 Go Rsync v27 快速增量同步

MyTerm 内置 100% 零 CGO 的 **Rsync 协议 v27** 引擎（滚动 Adler-32 + MD4 增量传输），同时支持 `rsync://` 与 `rsync+ssh://`：

- **客户端增量同步**：可在 **Filer** 中发起 **目录差异同步（Directory Diff Sync）**，或直接打开 `rsync://` / `rsync+ssh://` 目标；长耗时遍历与同步均支持基于 `context.Context` 的即时中断。
- **内置 Rsync 服务端**：在 **工具箱 -> Rsync Server** 中选择监听网卡（或 `0.0.0.0:8873`）与共享目录，一键复制自动解析好的局域网 `rsync://` 分享地址。

完整参考请见 [操作手册：文件与对象存储](../manual/files-and-storage.md)。
