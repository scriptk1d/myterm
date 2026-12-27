# MyTerm Documentation Architecture & Collaboration Specification

> **Language**: English | [简体中文](./DOCS_ARCHITECTURE.zh-CN.md)

This specification defines the role, scope, ownership, and synchronization workflow for every layer of MyTerm documentation, organized around **the end-to-end user journey from discovering MyTerm to mastering it**. Each layer serves a distinct purpose to prevent content duplication and version drift between the upstream repository and the documentation site.

## 1. Documentation Ecosystem & Ownership

Ownership is divided along a clear boundary between **user-experience documentation** and **code-coupled technical documentation**, with a single source of truth (SSOT) for every section:

| Surface / Section | Niche | Core User Question | Owner | Single Source of Truth (SSOT) |
| :--- | :--- | :--- | :--- | :--- |
| **README** | Product introduction & entry point | What is this? Why try it? Where do I download it? | Upstream | Repository root `README.md` |
| **Overview & Getting Started** | Product experience & 5-minute onboarding | What does it feel like to use? How do I install it and make my first connection? | Docs Team | Maintained on the docs site; reuses upstream screenshots |
| **Guides** | End-to-end task walkthroughs | How do I accomplish a real ops or engineering workflow from start to finish? | Docs Team | Authored on the docs site by real-world scenarios |
| **Manual** | Exhaustive module-by-module reference | How do I configure a specific panel, flag, protocol option, or shortcut? | Shared (Upstream supplies deltas; Docs Team structures & edits) | Split from the monolithic `docs/USER_MANUAL.md` into per-module pages |
| **Security & Permissions** | Security model & privilege boundaries | How is the vault encrypted? Why does it ask for `sudo`/`setcap`/UAC? How does it degrade without root? | Upstream-reviewed, Docs-authored | Kept version-aligned with upstream security implementation |
| **Troubleshooting & FAQ** | Diagnostics & common questions | Why did a connection, capture, or NAT traversal fail? How do I fix it? | Docs Team | Curated from error symptoms and recurring community issues |
| **Reference & Architecture** | System architecture, protocols & module specs | How does it work under the hood? What are the module and protocol boundaries? | **Upstream** | Synced directly from `docs/ARCHITECTURE.md`, `docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`, and `docs/modules/01–08` |
| **Changelog** | Release history & upgrade notes | What changed in the latest release? Are there breaking changes? | Upstream | Synced from `docs/features/RELEASE_HIGHLIGHTS.md` |

## 2. User Journey & Information Architecture

MyTerm spans six major capability domains: **multi-protocol terminals, graphical remote control, file & object storage, host operations & live network topology/capture, tunneling & temporary sharing, and virtualization & security tooling**. The documentation site is structured to guide users from initial evaluation to deep technical mastery:

- **GitHub Repository**
  - **README**: Product positioning, capability matrix, download links, and entry point to the docs site
- **Documentation (Docs Site)**
  - **Overview**
    - Product panorama and positioning (all-in-one native operations and connectivity workbench)
    - Workbench tour (five-zone dockable layout, narrow-sidebar ergonomics, floating main tabs & floating tool windows)
    - Target audiences and use cases (SRE/ops engineers, backend/embedded developers, multi-environment operators)
  - **Getting Started**
    - Installation (Windows, macOS, Linux, and runtime prerequisites)
    - First launch & security setup (Argon2id vault encryption, themes, and localization)
    - First connection in 5 minutes (creating a session, terminal basics, and drag-and-drop file upload)
  - **Guides (Scenario-Driven Walkthroughs)**
    - **Replacing Your Everyday SSH Client**: Multi-protocol sessions, jump hosts & proxy chains, key auth & Agent Forwarding, split views, and QuickBar
    - **Zero-Trust Remote Desktop (MyDesk)**: LAN discovery, end-to-end encrypted sessions, P2P traversal & self-hosted relays, file clipboard, and Windows UIPI handling
    - **Cross-Host File Management & Object Storage**: Unified local/remote VFS (`Filer`), multi-vendor S3 workbench, multi-select drag-and-drop, and Rsync sync
    - **Remote Host Topology & Interactive Packet Capture**: Live SSH NIC, route-gateway, and peer topology tree; arbitrary-level collapsing and single-NIC focus; least-privilege elevation (`setcap` / `sudo -S`) and Packet Analyzer handoff
    - **Tunneling & Temporary Web Sharing**: Multi-hop tunnels, Cloudflare Named Tunnel studio, and read-only temporary screen/file sharing
    - **Virtualization & Keyring Workflows**: Native pure-Go KVM/Libvirt management with embedded VNC/serial consoles, CryptoLab pipelines, and KeePass (`.kdbx`) integration
  - **Manual (Modular Feature Reference)**
    - Workbench & Global Settings (dock zones, workspace snapshots, floating windows, active-connection tray guard, shortcuts, CLI flags)
    - Terminal & Bus Protocols (`vtterm` engine, SSH / Telnet / Serial / WSL, hardware serial & network bus Hex frame analyzer and single-packet replay)
    - Graphical Remote Control (MyDesk / RDP / VNC)
    - Files & Object Storage (Filer / SFTP / S3 / Rsync)
    - Host Operations & Network Diagnostics (host telemetry & physical NIC LED identification, process & listening port manager, system services & scheduled tasks, containers, log property tree, remote host topology, live PCAP capture & multi-layer protocol dissector)
    - Tunnels & Sharing (Multi-Hop Relay / Cloudflare Tunnel / WebShare)
    - Virtualization & Security Tools (KVM/Libvirt Studio, CryptoLab, KeePass Keyring, Argon2id Vault)
    - Automation (OS-aware QuickBar, Playbooks, Cluster Batch Runner)
  - **Security & Permissions**
    - Local vault encryption and zero-trust E2EE architecture
    - Cross-platform least-privilege decision matrix (Windows UAC, Linux `setcap cap_net_raw,cap_net_admin` / `sudo -S`, and graceful degradation when `sudo` or `tcpdump` is unavailable)
    - Remote capture safeguards (SSH self-loopback exclusion, in-memory-only password piping, strict parameter allowlist validation)
  - **Troubleshooting & FAQ**
    - **Troubleshooting (Symptom-Based)**: SSH/key authentication failures, missing `sudo` or `tcpdump` capture fallbacks, MyDesk P2P relay fallback, Windows UIPI input blocking, serial port permissions
    - **FAQ (Conceptual & Evaluation)**: How MyTerm compares to traditional terminal/remote-desktop tools, offline/air-gapped usage, privacy & telemetry stance, config paths & backup migration
  - **Reference & Architecture**
    - System architecture (synced from `docs/ARCHITECTURE.md`)
    - P2P traversal & relay protocol specification (synced from `docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`)
    - Per-module design references (synced from `docs/modules/01–08`)
    - Protocol URI & keyboard shortcut quick reference
  - **Changelog**
    - Synced from `docs/features/RELEASE_HIGHLIGHTS.md`, highlighting new capabilities, fixes, and upgrade notes per release

## 3. End-to-End User Journey Examples

### Scenario A: Evaluating MyTerm as a Replacement for an Existing SSH Client
1. **README**: Confirms native support for SSH, SFTP, jump hosts, and a multi-tab workbench, then links to downloads.
2. **Overview**: Shows screenshots and workflow demos of connecting to servers, managing files side by side, splitting panes, and floating tabs.
3. **Getting Started / Guides**: Walks the user through their first SSH connection, drag-and-drop file upload, and QuickBar commands.
4. **Manual**: Provides detailed reference for key authentication, proxy chains, Agent Forwarding, keyboard shortcuts, and workspace snapshots.

### Scenario B: Investigating Unexpected Outbound Traffic on a Linux Server & Capturing Packets
1. **Guides (Remote Topology & Interactive Capture)**: Demonstrates opening the live host topology from an active SSH session and tracing traffic across NICs, route gateways, and remote peers.
2. **Security & Permissions**: Explains least-privilege `setcap` vs. one-shot `sudo -S` elevation, SSH self-loopback protection, and unsupported-host degradation.
3. **Manual (Packet Analyzer)**: Documents Wireshark-style display filters, stream following, protocol hierarchy stats, and `.pcap` export.
4. **Troubleshooting**: Covers edge cases such as filesystems that reject `setcap` or restricted accounts without `sudo`.

### Scenario C: Managing a Remote Desktop Host Across NAT Boundaries (MyDesk)
1. **Overview**: Introduces MyDesk's zero-trust E2EE design, LAN discovery, and two-zone HUD.
2. **Guides (MyDesk)**: Guides host setup, LAN/WAN connection, and file clipboard transfers.
3. **Reference**: Links directly to `P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md` for teams deploying self-hosted relay servers.

## 4. Mapping & Sync Strategy with Existing Upstream `docs/`

The upstream repository already contains substantial documentation and automated screenshot assets that the docs site should build upon rather than duplicate:

| Existing Upstream Asset | Current State | Docs Site Integration & Sync Policy |
| :--- | :--- | :--- |
| `README.md` | Actively maintained | Remains upstream-owned; add prominent links to the documentation site near the top |
| `docs/USER_MANUAL.md` | 60 KB single file (19 chapters), currently at `v2.2.0` (missing `v2.3.x` features) | Split into modular pages under `Manual/` on the docs site and bring up to date with `v2.3.x` features (remote topology, floating main tabs, updated Packet Analyzer); keep a slim index or pointer upstream |
| `docs/features/KEY_CAPABILITIES.md` | 7-section capability overview | Distill into the docs site's `Overview` and `Guides` landing pages |
| `docs/features/RELEASE_HIGHLIGHTS.md` | Updated per release | Serves as the SSOT for `Changelog` and the release-sync checklist trigger |
| `docs/ARCHITECTURE.md`, `docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`, `docs/modules/01–08` | Tightly coupled to code and Doxygen | Upstream-owned; pulled via CI sync or submodule and rendered directly under `Reference & Architecture` without manual rewrites |
| `docs/images/manual/01–22` & GUI screenshot test suites | Covers core views with automated rendering | Reuse automated upstream screenshots as the primary visual source so imagery stays aligned with UI changes |

## 5. Editorial Standards, Localization & Release Sync

1. **Strict Separation of Guides vs. Manual**: `Guides` follow a single goal along the happy path and key decision points without listing every setting; `Manual` documents every panel, parameter, and default systematically by module. Link between them instead of repeating text.
2. **Strict Separation of Troubleshooting vs. FAQ**: `Troubleshooting` uses a consistent **Symptom / Error -> Likely Causes -> Resolution Steps** pattern; `FAQ` focuses strictly on conceptual, positioning, licensing, and compatibility questions.
3. **Screenshot & Visual Hygiene**: Standardize on `1440×900` captures sourced from upstream automated GUI tests whenever possible; explicitly verify both dark and light theme legibility when showcasing UI elements.
4. **Localization Strategy**: While the MyTerm client ships with `zh-CN`, `zh-TW`, `en`, and `ja`, the documentation site should launch with **Simplified Chinese (`zh-CN`) and English (`en`)** in 1-to-1 route parity, expanding to additional locales as community contributions grow.
5. **Release-Sync Checklist**: On every upstream pre-release or stable tag, review `RELEASE_HIGHLIGHTS.md` against four questions: (1) Does a new workflow merit a Guide? (2) Which Manual pages need updated controls or options? (3) Are there new permission or security behaviors to document? (4) Which automated screenshots need to be refreshed?
