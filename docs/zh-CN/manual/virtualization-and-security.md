# 操作手册：KVM/Libvirt 虚拟化、CryptoLab 与 KeePass 密钥库

> **语言**：简体中文 | [English](../../en/manual/virtualization-and-security.md) · [返回文档首页](../README.md)

## 纯 Go KVM / Libvirt 虚拟化工作台（`pkg/libvirt`）

通过 RFC 4506 XDR 二进制 RPC 直连本地 `libvirtd`/`virtqemud` Unix Socket 或经 SSH `direct-streamlocal@openssh.com` 连接远端宿主机（受限时自动回退 `nc -U` / `socat` / `python3`）。

![KVM 快速创建虚拟机向导](../../images/manual/20_kvm_new_connection_and_quick_create_wizard.png)

- **三大零公网端口暴露通道**：
  1. **内嵌 GPU VNC 桌面**：经 SSH 隧道直连 `127.0.0.1:590x` 或 Unix `vnc.sock`，附带顶部 KVM 快捷切换 HUD。
  2. **带外 `VIR_NET_STREAM` 串口控制台**：直连 `vtterm` 终端用于引导与救援。
  3. **三级 Guest OS SSH & SFTP 跳转**：自动探测虚拟机 IP（`dnsmasq` 租约 -> `qemu-guest-agent` -> `/proc/net/arp`）。
- **7 标签 `virt-manager` 级检查器**：
  - **概览与电源生命周期**：启动、ACPI 关机、强制断电、重启、硬复位、暂停/恢复、托管保存、开机自启、取消定义（内置关机防复启保护，防止重连误拉起已关机虚拟机）。
  - **计算与启动**：无损保留 PCI 拓扑编辑 vCPU、内存与启动顺序。
  - **存储与在线 ISO**：创建 `qcow2` 卷，经远端 SFTP 文件浏览器在线热挂载/弹出 CD-ROM ISO。
  - **网络**：虚拟网卡链路状态控制与本地端口转发。
  - **快照**：快照时间线创建、回滚与删除。
  - **Domain XML**：原始 XML 编辑器，内置 Myers 并排差异对比。
  - **SPICE 兼容**：一键附加内嵌 VNC（保留 SPICE）或临时 `127.0.0.1:0` 转发拉起本地 `virt-viewer`/`remote-viewer`。
- **快速创建虚拟机向导**：向导式创建 `x86_64` / `aarch64` 与 `SeaBIOS` / `UEFI` 虚拟机。

## 可视化密码学流水线工作台（`CryptoLab`）

- **82 项纯 Go 运算**覆盖 8 大分类：编解码、对称 AEAD/分组/流加密、摘要/HMAC/校验和、KDF、非对称/JWT/X.509/OpenSSH 工具、压缩、格式自动识别与实用工具。
- **可视化配方流水线**：串联多步处理、文件加载/保存、实时字节统计，支持将结果一键 **发送到密钥库**。

## KeePass（`.kdbx`）密钥库（`pkg/keepass`）

- 纯 Go 原生读写 **KDBX 3.1 / 4.0 / 4.1**（`Argon2d`、`Argon2id`、`AES-KDF`；`ChaCha20`、`AES-256-CBC`、`Twofish-256-CBC`）。
- 内置强密码、助记词、SSH 密钥对与 TOTP 动态口令生成器。
- 全协议支持 `?keyring_id=<uuid>` 实时凭据绑定。
