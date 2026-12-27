# 操作手册：文件管理、SFTP、多云 S3 与纯 Go Rsync

> **语言**：简体中文 | [English](../../en/manual/files-and-storage.md) · [返回文档首页](../README.md)

## 统一文件管理器（`Filer`）

`Filer` 自动绑定当前激活的 SSH、SFTP、FTP/FTPS、WebDAV、TFTP、Rsync 或 MyDesk 标签页的虚拟文件系统（VFS）：

- **路径导航**：可点击面包屑路径栏、快捷书签（**主目录**、**桌面**、**下载**、**根目录**）、隐藏文件开关与 **同步终端工作目录**（`OSC 7`）。
- **并发传输队列**：支持断点续传、基于 `context.Context` 的随时中断取消，以及交互式重名冲突弹窗。
- **归档与检索工具**：恒定内存（`32 KiB` 流式）远端 `.tar.gz` / `.zip` 打包解压、文件哈希校验、深度递归搜索、**目录差异同步（Directory Diff Sync）**、内置 `32 MiB` 有界文本编辑器及外部编辑器联动。

## 双栏多云 S3 对象存储工作台

通过 `Ctrl+N -> 文件传输 -> S3 对象存储` 或 `s3://` / `s3s://` URI 连接：

- **10 种内置云预设**：AWS S3、Cloudflare R2、阿里云 OSS、腾讯云 COS、Google Cloud Storage、Backblaze B2、MinIO、Wasabi、DigitalOcean Spaces 及自定义 S3 兼容端点。
- **核心能力**：双栏存储桶/本地目录浏览、递归文件夹上传/下载/同步、预签名 URL（Presigned URL）生成、对象元数据查看与可中断批量任务。

## 纯 Go Rsync v27 引擎（`rsync://` 与 `rsync+ssh://`）

零 CGO 原生 Rsync 协议 v27 实现（滚动 Adler-32 + MD4 增量同步，亦支持按需回退宿主机 `rsync`）：

- **客户端**：在 `Filer` 内直接浏览并增量同步 `rsync://` 或 `rsync+ssh://` 目标，支持实时进度与中断取消。
- **内置 Rsync 服务端（`工具箱 -> Rsync Server`）**：支持选择监听网卡或 `0.0.0.0:8873`、端口热重绑与自动解析局域网 `rsync://` 分享链接；VFS `rsync://` 凭据采用 60 秒一次性内存 `cred_ref` 令牌，避免明文密码暴露。
