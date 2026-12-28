# Guide: KVM/Libvirt Virtualization, CryptoLab & KeePass Keyring

> **Language**: English | [简体中文](../../zh-CN/guides/kvm-and-keyring.md) · [Back to Docs Home](../README.md)

MyTerm replaces standalone virtualization managers, pipeline-based encoding tools, and separate password managers with native pure-Go studios inside the same workbench.

## 1. Manage KVM / Libvirt VMs Without Exposing VNC Ports

![Native Pure-Go KVM Libvirt Virtualization Studio](../../images/manual/19_kvm_libvirt_virtualization_studio.png)

1. Press `Ctrl+N` -> **Desktop -> KVM / Libvirt** (or enter `libvirt+ssh://root@10.20.1.50:22/system`).
2. Reuse an existing SSH hypervisor bookmark and click **Fetch VM List** to discover running and stopped domains over pure-Go Libvirt XDR binary RPC (zero `virsh` scraping).
3. Choose your preferred entry mode:
   - **Embedded VNC Desktop**: Tunnels hypervisor loopback `127.0.0.1:590x` or Unix `vnc.sock` over SSH into MyTerm's GPU RFB 3.8 canvas.
   - **Out-of-Band Serial Console**: Opens `VIR_NET_STREAM` directly inside `vtterm` for networkless boot or kernel rescue.
   - **Guest SSH Jump**: Auto-discovers Guest IPv4 (`dnsmasq` leases -> `qemu-guest-agent` -> `/proc/net/arp`) and jumps straight into the guest OS.
   - **KVM Virtualization Studio**: Manage power lifecycle, vCPU/RAM/Boot, `qcow2` storage volumes, live CD-ROM ISO hot-mount/eject (with SFTP ISO browser), snapshots, raw Domain XML diff, and the **Quick-Create VM Wizard** (`x86_64`/`aarch64`, `SeaBIOS`/`UEFI`).

![KVM Embedded VNC and Serial Console](../../images/manual/21_kvm_embedded_vnc_and_serial_console.png)

## 2. Build Reversible Pipelines in CryptoLab

![CryptoLab and KeePass Keyring Studio](../../images/manual/22_cryptolab_and_keepass_keyring_studio.png)

1. Open **Tools -> CryptoLab** (or click **Open View** on the Toolkit **CryptoLab & KeePass** row).
2. Browse or search **82 pure-Go operations** across encodings (Base64/Hex/URL/JWT), symmetric AEAD/block/stream ciphers, digests/HMACs/checksums, KDFs, X.509/OpenSSH key inspection, and compression.
3. Chain steps in the **Visual Recipe Pipeline**, run on pasted text or loaded files, and send generated keys or secrets directly **To Keyring**.

## 3. Centralize Credentials in KeePass (`.kdbx`) Keyring

1. Open **Keyring & KeePass** to create or open an existing **KDBX 3.1 / 4.0 / 4.1** vault (`Argon2d`/`Argon2id`/`AES-KDF`, `ChaCha20`/`AES-256-CBC`/`Twofish-256-CBC`).
2. Generate strong passwords, passphrases, SSH keypairs, or TOTP codes inline.
3. Bind any session to a Keyring entry (`?keyring_id=<uuid>`) so rotating a password in `.kdbx` updates every bound connection automatically.

For full reference, see [Manual: Virtualization & Security Tools](../manual/virtualization-and-security.md).
