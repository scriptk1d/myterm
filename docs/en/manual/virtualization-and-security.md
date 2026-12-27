# Manual: KVM/Libvirt Virtualization Studio, CryptoLab & KeePass Keyring

> **Language**: English | [简体中文](../../zh-CN/manual/virtualization-and-security.md) · [Back to Docs Home](../README.md)

## Native Pure-Go KVM / Libvirt Virtualization Studio (`pkg/libvirt`)

Connects directly via RFC 4506 XDR binary RPC to local `libvirtd`/`virtqemud` Unix sockets or remote hypervisors over SSH `direct-streamlocal@openssh.com` (with automatic `nc -U` / `socat` / `python3` fallback).

![KVM Quick-Create VM Wizard](../../images/manual/20_kvm_new_connection_and_quick_create_wizard.png)

- **Three Zero-Port-Exposure VM Channels**:
  1. **Embedded GPU VNC Desktop**: Tunnels loopback `127.0.0.1:590x` or Unix `vnc.sock` over SSH into MyTerm's RFB 3.8 canvas with quick-switch KVM HUD.
  2. **Out-of-Band `VIR_NET_STREAM` Serial Console**: Wires directly into `vtterm` for boot/rescue.
  3. **3-Tier Guest OS SSH & SFTP ProxyJump**: Auto-discovers guest IPs (`dnsmasq` leases -> `qemu-guest-agent` -> `/proc/net/arp`).
- **7-Tab `virt-manager`-Grade Inspector**:
  - **Overview & Power Lifecycle**: Start, ACPI Shutdown, Force Power Off, Reboot, Hard Reset, Pause/Resume, Managed Save, Autostart, Undefine (with shutdown re-power guard preventing auto-reconnect from restarting intentionally powered-off VMs).
  - **Compute & Boot**: Lossless PCI-preserving vCPU, RAM, and boot-order editing.
  - **Storage & Live ISO**: Create `qcow2` volumes, hot-mount/eject CD-ROM ISOs via remote SFTP file browser.
  - **Networking**: Virtual NIC link state and local port forwarding.
  - **Snapshots**: Create, revert, and delete snapshot timelines.
  - **Domain XML**: Raw XML editor with side-by-side Myers diff.
  - **SPICE Compatibility**: 1-click attach embedded VNC (preserving SPICE) or ephemeral `127.0.0.1:0` SSH forward launching local `virt-viewer`/`remote-viewer`.
- **Quick-Create VM Wizard**: Provision `x86_64` or `aarch64` VMs with `SeaBIOS` or `UEFI` in a single guided flow.

## Visual Cryptography Pipeline Studio (`CryptoLab`)

- **82 Pure-Go Operations** across 8 categories: Encodings, Symmetric AEAD/Block/Stream Ciphers, Digests/MACs/Checksums, KDFs, Asymmetric/JWT/X.509/OpenSSH tools, Compression, Format Detection, and Utilities.
- **Visual Recipe Pipeline**: Chain operations, load/save files, inspect live byte stats, and export generated secrets directly **To Keyring**.

## KeePass (`.kdbx`) Keyring (`pkg/keepass`)

- Full pure-Go **KDBX 3.1 / 4.0 / 4.1** read/write compatibility (`Argon2d`, `Argon2id`, `AES-KDF`; `ChaCha20`, `AES-256-CBC`, `Twofish-256-CBC`).
- Built-in password, passphrase, SSH keypair, and TOTP generators.
- Live `?keyring_id=<uuid>` credential binding across all session protocols.
