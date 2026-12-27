# MyTerm 文档体系架构与协作规范

> **语言**：简体中文 | [English](./DOCS_ARCHITECTURE.md)

本文档以**用户从认识 MyTerm 到熟练掌握 MyTerm 的完整旅程**为主线，定义各文档载体的生态位、内容边界、上下游维护权责及同步机制，确保每一类文档都有不可替代的存在价值，避免重复维护与版本脱节。

## 1. 文档体系定位与维护权责

按照“产品体验强耦合”与“代码实现强耦合”两条边界，明确上游代码仓库与文档站团队的分工与单一事实来源（SSOT）：

| 载体 / 栏目 | 生态位 | 用户想解决的核心问题 | 维护方 | 单一事实来源（SSOT） |
| :--- | :--- | :--- | :--- | :--- |
| **README** | 产品名片与分发入口 | 这是什么？核心能力有哪些？值不值得试？去哪下载？ | 上游 | 仓库根目录 `README.md` |
| **Overview & Getting Started** | 产品体验展示与 5 分钟上手 | 实际用起来长什么样？如何安装并连上第一台设备？ | 文档团队 | 文档站独立维护，复用上游截图 |
| **Guides（场景指南）** | 端到端任务实战 | 我要完成某个具体运维或开发工作流，该怎么走通？ | 文档团队 | 文档站按真实场景编写 |
| **Manual（操作手册）** | 按模块穷尽的功能参考 | 某个面板、参数、协议选项或快捷键具体怎么配置？ | 共建（上游提供变更点，文档团队拆分维护） | 由仓库单文件 `docs/USER_MANUAL.md` 拆分迁移为多页 |
| **Security & Permissions** | 安全模型与权限边界说明 | 密码库怎么加密？为什么需要 `sudo`/`setcap`/UAC？无权限怎么降级？ | 上游审核 + 文档团队撰写 | 与上游安全实现保持版本对齐 |
| **Troubleshooting & FAQ** | 故障排查与高频答疑 | 报错了、连不上、抓包提示无权限或 NAT 打洞失败怎么办？ | 文档团队 | 按报错症状与社区高频问题持续沉淀 |
| **Reference & Architecture** | 架构设计、协议与模块规范 | 底层是怎么实现的？各模块边界和协议细节是什么？ | **上游主导** | 直接同步渲染上游 `docs/ARCHITECTURE.md`、`docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`、`docs/modules/01–08` |
| **Changelog** | 版本演进与迁移提示 | 新版本新增或改了什么？升级有没有破坏性变化？ | 上游 | 同步上游 `docs/features/RELEASE_HIGHLIGHTS.md` |

## 2. 用户旅程与站点信息架构

MyTerm 的能力范围涵盖**多协议终端、图形远控、文件与对象存储、主机运维与网络可视化抓包、内网穿透与临时分享、虚拟化与密钥管理**六大领域。站点结构按“认知 → 上手 → 实战 → 查阅 → 排障 → 深入”分层展开：

- **GitHub Repository**
  - **README**：产品定位、核心能力矩阵、平台下载入口与文档站导航
- **Documentation（文档站 / Docs Site）**
  - **Overview（产品概览）**
    - 产品全景与核心定位（一站式原生运维与连接工作台）
    - 工作台界面导览（五区可停靠布局、窄侧栏自适应、悬浮主标签页与悬浮子窗口）
    - 适用场景与典型角色（运维工程师、后端/嵌入式开发者、多环境管理用户）
  - **Getting Started（快速上手）**
    - 安装指南（Windows / macOS / Linux 及常见运行依赖）
    - 首次启动与安全初始化（Argon2id 配置库加密、主题与多语言切换）
    - 5 分钟完成第一次连接（新建会话、终端操作与文件上传）
  - **Guides（场景化实战指南）**
    - **替代传统 SSH 客户端**：多协议连接、跳板机与代理链、密钥认证与 Agent Forwarding、分屏与 QuickBar
    - **零信任远程桌面（MyDesk）**：局域网设备发现、E2EE 加密连接、P2P 打洞与自建中继、文件剪贴板与 Windows UIPI 处理
    - **跨端文件管理与对象存储**：Filer 统一本地/远端 VFS、多云 S3 管理、多选拖拽与 Rsync 同步
    - **远端网络拓扑与交互式抓包**：SSH 远端网卡/路由网关/连接拓扑树、任意层级折叠与单网卡聚焦、最小提权（`setcap` / `sudo -S`）与 Packet Analyzer 对接
    - **内网穿透与临时 Web 分享**：多跳隧道、Cloudflare Named Tunnel 配置、只读临时屏幕与文件分享
    - **虚拟化与密码工作流**：纯 Go KVM/Libvirt 虚拟机管理与 VNC/串口控制台、CryptoLab 编解码流水线与 KeePass（`.kdbx`）密钥库
  - **Manual（分模块操作手册）**
    - 工作台与全局设置（Dock 布局、工作区快照、悬浮窗、系统托盘防误关、快捷键、CLI 启动参数）
    - 终端与总线协议（`vtterm` 引擎、SSH / Telnet / Serial / WSL、串口与网络总线 Hex 帧分析及单包重放）
    - 图形远控（MyDesk / RDP / VNC）
    - 文件与对象存储（Filer / SFTP / S3 / Rsync）
    - 主机运维与网络诊断（主机遥测与网卡物理定位、进程与监听端口管理、系统服务与计划任务、容器管理、日志属性树、远端网络拓扑、实时 PCAP 抓包与协议解析器）
    - 穿透与分享（Multi-Hop Relay / Cloudflare Tunnel / WebShare）
    - 虚拟化与安全工具（KVM/Libvirt Studio、CryptoLab、KeePass Keyring、Argon2id Vault）
    - 批量与自动化（OS 感知 QuickBar、Playbooks、集群批量执行器）
  - **Security & Permissions（安全与权限专题）**
    - 本地配置库与零信任端到端加密模型
    - 跨平台最小提权决策矩阵（Windows UAC、Linux `setcap cap_net_raw,cap_net_admin` / `sudo -S`、无 `sudo` 或无 `tcpdump` 时的优雅降级）
    - 远程抓包安全边界（SSH 自回环过滤、密码仅内存传递不落盘、参数白名单校验）
  - **Troubleshooting & FAQ（排障指南与常见问题）**
    - **Troubleshooting（按症状排查）**：SSH/密钥连接失败、远端抓包权限不足或缺失 `tcpdump`、MyDesk 打洞失败回退中继、Windows UIPI 导致控制受限、串口设备权限不足等
    - **FAQ（概念与选型答疑）**：MyTerm 与传统终端/远控工具的差异、离线/内网环境可用性、隐私与遥测说明、数据存储路径与备份迁移
  - **Reference & Architecture（技术参考与架构）**
    - 系统整体架构（同步 `docs/ARCHITECTURE.md`）
    - P2P 穿透与中继协议规范（同步 `docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`）
    - 核心模块设计参考（同步 `docs/modules/01–08`）
    - 协议 URI 与快捷键速查表
  - **Changelog（版本日志）**
    - 同步 `docs/features/RELEASE_HIGHLIGHTS.md`，记录各版本核心特性、修复项与升级注意事项

## 3. 典型用户旅程示例

### 场景 A：第一次接触 MyTerm，评估能否替代现有 SSH 客户端
1. **README**：快速确认 MyTerm 原生支持 SSH、SFTP、跳板机与多标签工作台，并下载安装包。
2. **Overview**：通过界面截图与工作流展示，直观看到连接服务器、同屏文件管理、分屏终端与悬浮窗口的实际体验。
3. **Getting Started / Guides**：按步骤完成首次 SSH 连接，体验拖拽上传文件与常用快捷指令。
4. **Manual**：进一步查阅密钥认证、代理链、Agent Forwarding、快捷键与工作区快照等进阶配置。

### 场景 B：排查线上 Linux 主机异常外连并就地抓包
1. **Guides（远端网络拓扑与交互式抓包）**：学习如何从已连接的 SSH 会话打开远端网络拓扑，按网卡、路由网关与远端 IP 定位目标连接。
2. **Security & Permissions**：了解 `setcap` 最小授权与单次 `sudo -S` 提权的区别，以及无 `sudo`/无 `tcpdump` 时的降级机制与 SSH 防回环保护。
3. **Manual（Packet Analyzer）**：查阅显示过滤语法、TCP 流追踪、协议层级统计与 `.pcap` 离线导出。
4. **Troubleshooting**：遇到远端文件系统不支持 `setcap` 或权限受限时，按症状快速定位替代方案。

### 场景 C：跨网段远程维护带桌面的主机（MyDesk）
1. **Overview**：了解 MyDesk 零信任 E2EE 远控、局域网自动发现与双区 HUD 操作体验。
2. **Guides（MyDesk）**：按引导完成被控端部署、局域网/公网连接与文件剪贴板互传。
3. **Reference**：需要自建私有中继服务器时，查阅 `P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md` 协议细节。

## 4. 与上游仓库现有 `docs/` 的映射与同步机制

上游仓库已沉淀大量基础文档与自动化截图资产，文档站建设应直接复用而非另起炉灶：

| 上游仓库现有资产 | 当前状态 | 文档站承接方式与同步策略 |
| :--- | :--- | :--- |
| `README.md` | 维护中 | 保持由上游维护；在顶部显著位置增加文档站入口链接 |
| `docs/USER_MANUAL.md` | 60KB 单文件，共 19 章，内容停留在 `v2.2.0`（缺少 `v2.3.x` 新功能） | 拆分为文档站 `Manual/` 下的独立模块页，补齐 `v2.3.x` 新增的远端网络拓扑、悬浮主标签页与新版抓包分析器章节；拆分后上游保留目录索引或指向文档站 |
| `docs/features/KEY_CAPABILITIES.md` | 7 大核心能力概览 | 提炼并改写为文档站 `Overview` 与 `Guides` 的引导内容 |
| `docs/features/RELEASE_HIGHLIGHTS.md` | 随版本持续更新 | 作为 `Changelog` 的唯一数据源，并作为文档站发版更新的触发清单 |
| `docs/ARCHITECTURE.md`、`docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`、`docs/modules/01–08` | 与代码实现及 Doxygen 紧密耦合 | 由上游直接维护；文档站通过 CI 同步脚本或子模块拉取，直接渲染到 `Reference & Architecture`，严禁人工二次抄写 |
| `docs/images/manual/01–22` 及 GUI 截图测试套件 | 已覆盖核心界面，支持自动化生成 | 优先复用上游自动截图，避免 UI 迭代后文档配图过时 |

## 5. 内容规范、多语言与发版协作规则

1. **Guides 与 Manual 严格解耦**：`Guides` 以“完成一个目标”为线索，只讲主路径与关键决策，不罗列所有字段；`Manual` 以“产品模块”为索引，系统说明每个控件、选项与默认值，两处通过互链衔接而非重复粘贴。
2. **Troubleshooting 与 FAQ 分离**：`Troubleshooting` 按“现象 / 报错信息 → 可能原因 → 排查步骤”编写；`FAQ` 只回答架构、定位、授权、兼容性等概念性问题。
3. **截图与视觉规范**：统一使用 `1440×900` 标准分辨率截图，优先直接消费上游自动化测试产出的截图资产；涉及主题对比或界面引导时，明确标注默认暗色/亮色主题，避免出现裁切或文字不可读的旧图。
4. **多语言策略**：MyTerm 客户端原生支持 `zh-CN`、`zh-TW`、`en`、`ja`。文档站建议首期落地 **简体中文（`zh-CN`）与英文（`en`）** 双语并行，保持目录路径与锚点一对一映射，后续视社区贡献扩展其他语种。
5. **版本联动 Checklist**：每次上游发布新的预发布或正式版本时，以 `RELEASE_HIGHLIGHTS.md` 为基线检查 4 项更新——是否新增了需要写 Guide 的场景、是否需要补充 Manual 面板说明、是否引入了新的权限/安全提示、是否需要同步刷新受影响页面的截图。
