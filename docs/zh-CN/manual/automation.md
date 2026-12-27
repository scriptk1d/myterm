# 操作手册：自动化工具（QuickBar、运维笔记、Playbook 与集群批量执行）

> **语言**：简体中文 | [English](../../en/manual/automation.md) · [返回文档首页](../README.md)

## OS 感知快捷指令（`QuickBar`）

- **仓库订阅指令库**：一键订阅官方 130 条中英双语运维指令库（`snippets/quick-commands.json`）或自定义 HTTPS/JSON 地址（内置 SSRF 传输层防护），按 `<订阅名>/<分类>` 两级目录整洁归类。
- **自动跨系统语法翻译**：自动识别目标操作系统（`Linux` / `Windows` / `macOS` / `嵌入式串口`），实时在 POSIX ↔ PowerShell 及 Linux GNU ↔ macOS BSD 语法间转换。
- **执行模式**：
  - **双击执行**：立即运行（支持 Windows PowerShell ConPTY `DECSET 9001`）。
  - **`[发送]`（不回车）**：填入终端并将键盘焦点直接移交活跃 `vtterm`，按一次 `Enter` 即可执行。
  - **发送前编辑**：行内修改参数后再下发。
  - **多选批量操作**：支持多选指令 **全部运行**、**全部粘贴**、**移动**、**导出** 或 **批量删除**。

![接缝拖拽会话管理与快捷指令](../../images/manual/14_seam_drag_drop_explorer_and_quickbar.png)

## 可执行 Markdown 运维笔记（`Notes Studio`）

- 持久化工作区 Markdown 笔记，支持 **编辑**、**分栏**、**预览** 三种视图、GFM 表格渲染与 **全部笔记浏览器**。
- 每个代码块均附带 **`发送到终端 ▾`** 下拉选择器，可直接将排障手册中的命令发送到任意已打开终端。

## Expect 自动化规则、Playbook 与集群批量执行器

- **Expect 自动应答规则**：按协议 URI 范围匹配的自动化交互规则，支持四语动态本地化。
- **Playbook Studio**：编排并运行多步骤运维剧本，输出结构化执行结果。
- **集群批量执行器（Cluster Batch Runner）**：支持 `1` 至 `32` 并发 Worker 对多台主机并行下发命令或剧本，实时展示主机状态并通过 **Myers 并排差异对比** 快速定位集群配置漂移。
