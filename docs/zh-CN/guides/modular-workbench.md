# 模块化可组合工作台架构与 AI 极速组装指南

`myterm` 提供了零横向耦合、可按需任意拼装的原生 GPU 桌面工作台架构，让每位开发者和 AI 编程助手只需编写约 25 行声明式 Go 代码，即可秒级构建出零冗余的专属单文件桌面工具。

## 四层解耦架构

1. **第一层 — 原子 UI 与纯领域引擎底座 (`pkg/*` + 独立 `nothing` 组件库)**：
   - 100% 纯 Go (`CGO_ENABLED=0`) 的终端仿真 (`pkg/vtterm`)、KeePass KDBX 3.1/4.x (`pkg/keepass`)、动态口令 (`pkg/totp`)、密码学流水线 (`pkg/cryptolab`)、VNC/RDP 图形桌面 (`pkg/remotedesk`)、MyDesk 端到端加密远控 (`pkg/mydesk`) 及跨协议虚拟文件系统 (`pkg/protocol`, `pkg/vfsops`)。
2. **第二层 — 零横向耦合标准功能模块 (`modules/*`)**：
   - 每个模块仅实现 `wb.Module` 接口，严禁互相 `import`（由 AST 架构契约测试强制守护）。模块自行声明所需的槽位、启动入口、快捷键、独立加密配置与强类型能力接口。
3. **第三层 — 主骨架编排内核 (`pkg/wb`)**：
   - 不包含任何具体业务代码，统一负责：自适应五区槽位编排（未挂载面板的侧栏/底栏自动零痕迹坍缩）、多标签与双栏分屏工作区、基于 AES-256-GCM 的模块隔离存储、四语种多语言字典 (`en` / `zh-CN` / `zh-TW` / `ja`)、后台任务与退出拦截调度器、CLI 守护钩子，以及强类型能力仲介总线 (`wb.Provide[T]` / `wb.Use[T]` / `wb.UseAll[T]`)。
4. **第四层 — 声明式产物组装层 (`cmd/*`)**：
   - 任意勾选模块组合即可编译；未勾选的模块由 Go 链接器自动死代码消除。

## 标准功能模块清单与自动联动矩阵

| 模块包路径 | 对外提供的能力 (Provide) | 自动消费联动的能力 (Use) | 默认槽位与职责 |
| :--- | :--- | :--- | :--- |
| `myterm/modules/term` | `wb.TerminalSinkCap` | — | 主工作区 GPU 终端 + Konsole 平滑动画光标 |
| `myterm/modules/quickcmd` | — | `wb.TerminalSinkCap`（无终端时自动退化为复制） | 右侧栏或底栏快捷命令面板（支持 `{{变量}}` 模板） |
| `myterm/modules/remote` | `wb.TerminalSinkCap`, `wb.VFSProviderCap`, `wb.URIOpenerCap` | `wb.CredentialProviderCap` | 左侧主机书签 + `ssh://`, `sftp://`, `vnc://`, `rdp://` 连接 |
| `myterm/modules/mydesk` | `wb.URIOpenerCap` | `wb.CredentialProviderCap` | MyDesk 端到端加密被控端、控制端及 `--mydesk-relay` 中继服务 |
| `myterm/modules/filer` | `wb.URIOpenerCap` | `wb.VFSProviderCap`, `wb.CryptoServiceCap`, `wb.TerminalSinkCap` | 本地 + 远程 SFTP 虚拟文件浏览器、内容预览与目录检索 |
| `myterm/modules/cryptolab` | `wb.CryptoServiceCap` | — | 哈希、AEAD 对称加密、密钥派生与编码可视化配方工坊 |
| `myterm/modules/keepass` | `wb.CredentialProviderCap`, `wb.URIOpenerCap` | `wb.CryptoServiceCap` | KDBX 3.1/4.x 密码保险箱 + 实时 RFC 6238 TOTP 动态口令 |

## 六大官方预设组合产物

- **1. 带快捷命令的极简终端**：`CGO_ENABLED=0 go build ./cmd/quickterm`
- **2. SSH 与图形远程桌面工具**：`CGO_ENABLED=0 go build ./cmd/remotedesk`
- **3. MyDesk 远控客户端/服务端/中继**：`CGO_ENABLED=0 go build ./cmd/mydesk-app`
- **4. 独立文件浏览器**：`CGO_ENABLED=0 go build ./cmd/filer-app`
- **5. 密码学工坊 + KeePass 密码库**：`CGO_ENABLED=0 go build ./cmd/ciphervault`
- **6. 全模块合体工作台样板**：`CGO_ENABLED=0 go build ./cmd/myterm-next`
