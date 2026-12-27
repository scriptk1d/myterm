# Manual: Automation (QuickBar, Ops Notes, Playbooks & Cluster Batch Runner)

> **Language**: English | [简体中文](../../zh-CN/manual/automation.md) · [Back to Docs Home](../README.md)

## OS-Aware Quick Commands (`QuickBar`)

- **Repo-Subscribed Command Library**: Subscribe to the official 130-command bilingual library (`snippets/quick-commands.json`) or custom HTTPS/JSON URLs (guarded by SSRF transport checks) in one click. Subscribed items group cleanly under `<Subscription Name>/<Category>`.
- **Automatic OS Translation**: Detects target OS (`Linux` / `Windows` / `macOS` / `Embedded Serial`) and translates POSIX ↔ PowerShell and Linux GNU ↔ macOS BSD syntax automatically.
- **Execution Modes**:
  - **Double-Click**: Executes immediately (supports Windows PowerShell ConPTY `DECSET 9001`).
  - **`[Send]` (Send Without Enter)**: Stages the command and transfers focus straight to the active `vtterm` terminal so pressing `Enter` executes it once.
  - **Edit Before Send**: Customize parameters inline before dispatch.
  - **Multi-Select Batch Actions**: Select multiple snippets to **Run All**, **Paste All**, **Move**, **Export**, or **Delete**.

![Seam Drag-and-Drop Explorer and QuickBar](../../images/manual/14_seam_drag_drop_explorer_and_quickbar.png)

## Executable Markdown Ops Notes (`Notes Studio`)

- Persistent workspace Markdown notes with **Edit**, **Split**, and **Preview** modes, GFM pipe-table rendering, and an **All-Notes Explorer**.
- Every fenced code block includes a **`Send to Terminal ▾`** selector to dispatch runbook commands directly into any open terminal tab.

## Expect Rules, Playbook Studio & Cluster Batch Runner

- **Expect Automation Rules**: Locale-clean trigger rules scoped by protocol URI pattern for automated prompt responses.
- **Playbook Studio**: Author and run multi-step operational playbooks with structured step output.
- **Cluster Batch Runner**: Execute commands or playbooks in parallel across `1` to `32` concurrent workers with live per-host status and **Myers Side-by-Side Diff** to spot configuration drift across fleets.
