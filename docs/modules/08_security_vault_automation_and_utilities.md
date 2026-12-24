# Module Guide 08: Cryptographic Vault, Sealed RAM Enclave, Automation & Diff Engines

**Covered Packages**:
- `pkg/vault`
- `pkg/memguard`
- `pkg/oskeychain`
- `pkg/dataprotect`
- `pkg/datasync`
- `pkg/snippetsec`
- `pkg/cryptolab`
- `pkg/keepass`
- `pkg/keyring`
- `pkg/playbook`
- `pkg/batchrun`
- `pkg/migration`
- `pkg/kvtree`
- `pkg/textdiff`

---

## 1. At-Rest, In-Memory & Cross-Device Credential Protection

### 1.1 Authenticated Configuration Vault (`pkg/vault`)

Persists bookmarks, folder hierarchies, SSH private keys, S3 accounts, custom themes, keybindings, Playbooks, Expect rules, Workspace Profiles, and per-host operational notes inside an atomic, corruption-resistant JSON/AEAD envelope:

- **Authenticated Encryption**: Derives 256-bit wrapping keys using `PBKDF2-HMAC-SHA256` (`standard` 210,000+ iterations or `paranoid` 600,000+ profile) with per-save cryptographic random salts and encrypts payloads via `AES-256-GCM` authenticated encryption with envelope version binding (`.mytermvault` portable backup format supported).
- **Atomic Write-Ahead Persistence**: Writes to a `0600` temporary sibling file, flushes (`Sync`), and renames atomically so power loss never truncates user configurations.

### 1.2 X25519 Ephemeral RAM Enclave (`pkg/memguard`)

Protects unlocked credentials against memory inspection while the user steps away (`Ctrl+Shift+L` Lock Screen or idle auto-lock):

```mermaid
stateDiagram-v2
    [*] --> Unlocked: "Vault Loaded / Unlocked"
    Unlocked --> Sealed: "Lock Screen (Generate Ephemeral X25519 Keypair, Seal Secrets, Zeroize Plaintext & Private Key Wrap)"
    Sealed --> Unlocked: "Master Password Verified (PBKDF2-AES-GCM Unwrap Ephemeral X25519 Key -> Decrypt Enclave)"
```

- **Asymmetric Seal-on-Lock**: Generates a fresh ephemeral `X25519` keypair on lock, wraps the ephemeral private key under the user's lock passphrase (`PBKDF2-HMAC-SHA256` + `AES-256-GCM`), encrypts sensitive workspace blobs to the ephemeral public key, pins sensitive pages via `mlock` (Unix) / `VirtualLock` (Windows), and overwrites plaintext byte slices with zeros (`clear`) before triggering `sshagent.PurgeAll()`.

### 1.3 Zero-CGO OS Native Keychain Integration (`pkg/oskeychain`)

Allows optional OS-authenticated vault unlock without storing plaintext master keys on disk:

- **Windows**: `System.Security.Cryptography.ProtectedData` (**DPAPI `CurrentUser`**) executed via hidden (`CREATE_NO_WINDOW`) PowerShell stdin/env pipe into `0700` user config storage.
- **macOS**: `/usr/bin/security` Keychain (`add-generic-password -X <hex>` / `find-generic-password -w`) encoding arbitrary Unicode passwords losslessly in hex.
- **Linux**: FreeDesktop Secret Service D-Bus keyring via `secret-tool`.

### 1.4 Data Loss Prevention & Paste Safety Firewall (`pkg/dataprotect`)

- **Zero-Allocation Fast-Path Redactor**: Scans outgoing session logs and `.cast` recordings for AWS `AKIA...` keys, `Bearer` / JWT tokens, PEM private keys, and `password=` / `token=` URI parameters, redacting secrets before disk writes while skipping regex execution altogether when fast ASCII prefix checks miss.
- **Paste Safety Firewall**: Intercepts multi-line clipboard pastes containing embedded `\n` (auto-execution hazard), `sudo rm -rf`, `:(){ :|:& };:`, `mkfs`, `dd if=`, or hidden ANSI/bidi homoglyph attacks, presenting an interactive preview modal before sending bytes to the PTY.

### 1.5 End-to-End Encrypted Workspace Sync (`pkg/datasync`) & Snippet Sanitizer (`pkg/snippetsec`)

- **`pkg/datasync`**: Client-side `AES-256-GCM` encrypted snapshot synchronization across workstations via either the built-in `:9760` LAN Peer Sync HTTP daemon (`Bearer` / `X-Myterm-Token` authenticated) or S3/Alibaba OSS/MinIO object storage buckets—cloud buckets store only opaque ciphertext.
- **`pkg/snippetsec`**: Audits imported JSON snippet packs and remote HTTPS snippet subscriptions (`io.LimitReader` bounded, TLS-enforced by default), stripping invisible Unicode bidi Trojan-Source characters (`U+202A..U+202E`, `U+2066..U+2069`), zero-width characters, and suspicious `curl | sh` / base64-obfuscated payloads into an audit report before merging.

### 1.6 Visual Cryptography Pipeline (`pkg/cryptolab`), KeePass KDBX (`pkg/keepass`) & Keyring (`pkg/keyring`)

- **`pkg/cryptolab`**: 82-operation pure-Go (`CGO_ENABLED=0`) cryptography, encoding, hashing, KDF, compression, and JWT/X.509/OpenSSH pipeline engine with magic format detection, 10 built-in presets, and 1-click reversible pipeline inversion.
- **`pkg/keepass`**: Pure-Go KeePass `.kdbx` 3.1 and 4.0/4.1 parser and writer supporting RFC 9106 Argon2d/Argon2id and AES-KDF, ChaCha20/AES-256-CBC/Twofish-256-CBC outer ciphers, ChaCha20/Salsa20 inner protected value streams, and Master Password + KeyFile composite keys.
- **`pkg/keyring`**: Unified credential and secret-entry store backed by `.kdbx` databases, providing password/passphrase/OpenSSH-keypair/TOTP generators and live in-memory `?keyring_id=<uuid>` credential resolution across SSH, SFTP, MyDesk, RDP, VNC, FTP, S3, Serial-over-SSH, and SOCKS5 proxies.

---

## 2. Multi-Host Automation & Session Migration

### 2.1 Stateful Runbook Playbook Engine (`pkg/playbook`)

Executes ordered operational pipelines (`StepExec`, `StepUpload`, `StepDownload`, `StepWaitTCP`, `StepSleep`) against any SSH + VFS target:

- Supports `{{var=default}}` runtime parameter substitution, per-step `OnError` policy (`abort` vs `continue`), zero-allocation `time.NewTicker` TCP readiness polling (`StepWaitTCP`), real-time step state callbacks, and cancellation propagation.

### 2.2 Parallel Multi-Host Cluster Batch Runner (`pkg/batchrun`)

Executes ad-hoc audit or maintenance commands across `1..32` SSH hosts concurrently using a bounded semaphore worker pool sharing the `ControlMaster` SSH pool:

- **Stdout Hash Outlier Clustering (`Summarize`)**: Computes normalized output hashes across all responding servers, automatically grouping identical fleet responses and flagging **Outliers** (nodes whose kernel version, config checksum, or exit status diverges from the fleet majority) for 1-click Myers Side-by-Side Diff inspection and CSV/JSON audit export.

### 2.3 Six-Format Session Migration Importers (`pkg/migration`)

Auto-detects and imports existing host inventories from **OpenSSH `~/.ssh/config`**, **PuTTY Windows Registry `.reg`**, **MobaXterm `.mxtsessions`**, **SecureCRT `.xml`**, **Ansible `hosts.ini`**, and **CSV host spreadsheets**, previewing deduplicated bookmark trees before vault commit (`0` credentials uploaded anywhere).

---

## 3. Structured Data Inspection & Diff Algorithms

### 3.1 Schema-Agnostic JSON & Key-Value Folder Tree Builder (`pkg/kvtree`)

Powers the center-canvas **Visual Property & Log Tree Workbench**:

- Extracts embedded JSON objects/arrays even when preceded by diagnostic header banners, recursively expands stringified inner JSON payloads, avoids false-positive key splitting on `journalctl` ISO-8601 timestamps, and flattens visible expanded nodes into O(1) virtualized `FlatRow` slices with vertical/branch tree guide metadata, breadcrumb path lookup, and subtree pretty-JSON export.

### 3.2 Pure-Go Eugene Myers `O(ND)` Diff Engine (`pkg/textdiff`)

Computes minimal edit scripts between two configurations, editor buffers vs. saved disk/remote files, or diverging Cluster Batch host outputs, emitting both **synchronized Side-by-Side comparison rows** (with intra-hunk line pairing) and standard **`diff -u` unified patches**.
