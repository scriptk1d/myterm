# 实战指南：KVM/Libvirt 虚拟化、CryptoLab 与 KeePass 密钥库

> **语言**：简体中文 | [English](../../en/guides/kvm-and-keyring.md) · [返回文档首页](../README.md)

MyTerm 将 `virt-manager` 级虚拟化管理、CyberChef 风格密码学流水线与 KeePass 密钥库以原生纯 Go 工作台形式整合到同一应用中。

## 1. 零公网端口暴露管理 KVM / Libvirt 虚拟机

![纯 Go KVM Libvirt 虚拟化工作台](../../images/manual/19_kvm_libvirt_virtualization_studio.png)

1. 按 `Ctrl+N` -> **图形桌面 -> KVM / Libvirt**（或输入 `libvirt+ssh://root@10.20.1.50:22/system`）。
2. 直接复用已保存的 SSH 宿主机书签，点击 **拉取虚拟机列表**，通过纯 Go Libvirt XDR 二进制 RPC 发现运行中与关机域（零 `virsh` 文本解析）。
3. 按场景选择入口模式：
   - **内嵌 VNC 桌面**：经 SSH 隧道直连宿主机回环 `127.0.0.1:590x` 或 Unix `vnc.sock`，渲染至纯 Go RFB 3.8 GPU 画布。
   - **带外串口控制台**：将 `VIR_NET_STREAM` 直连至 `vtterm` 终端，无网络时亦可排障与内核救援。
   - **Guest SSH 跳转**：自动探测虚拟机 IPv4（`dnsmasq` 租约 -> `qemu-guest-agent` -> `/proc/net/arp`）并直接跳入 Guest OS。
   - **KVM 虚拟化工作台**：完整管理电源生命周期、vCPU/内存/启动项、`qcow2` 存储卷、CD-ROM ISO 在线热挂载/弹出（内置远端 SFTP ISO 浏览器）、快照时间线、原始 Domain XML 对比以及 **快速创建虚拟机向导**（`x86_64`/`aarch64`、`SeaBIOS`/`UEFI`）。

![KVM 内嵌 VNC 与串口控制台](../../images/manual/21_kvm_embedded_vnc_and_serial_console.png)

## 2. 在 CryptoLab 编排可逆编解码与加解密流水线

![CryptoLab 与 KeePass 密钥库工作台](../../images/manual/22_cryptolab_and_keepass_keyring_studio.png)

1. 打开 **工具 -> CryptoLab**（或在工具箱 **CryptoLab & KeePass** 行点击 **打开视图**）。
2. 浏览或搜索 **82 项纯 Go 运算**，涵盖编解码（Base64/Hex/URL/JWT）、对称 AEAD/分组/流加密、摘要/HMAC/校验和、KDF、X.509/OpenSSH 密钥解析与压缩。
3. 在 **可视化配方流水线** 中串联多步操作，支持粘贴文本或加载本地文件，并可将生成的密钥或凭据一键 **发送到密钥库**。

## 3. 用 KeePass（`.kdbx`）集中管理凭据

1. 打开 **Keyring & KeePass** 新建或打开现有 **KDBX 3.1 / 4.0 / 4.1** 密码库（支持 `Argon2d`/`Argon2id`/`AES-KDF` 与 `ChaCha20`/`AES-256-CBC`/`Twofish-256-CBC`）。
2. 内置强密码、助记词、SSH 密钥对与 TOTP 令牌生成器。
3. 在任意协议会话中绑定 `?keyring_id=<uuid>`，在 `.kdbx` 中轮换一次密码即可让所有绑定会话自动生效。

完整参数请见 [操作手册：虚拟化与安全工具](../manual/virtualization-and-security.md)。
