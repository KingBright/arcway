<p align="center">
  <img src="assets/arcway-icon.png" alt="Arcway Icon" width="144" height="144" />
</p>

<h1 align="center">Arcway · 弧渡</h1>

<p align="center">
  <strong>极致轻量的纯 Rust Apple Silicon macOS EasyConnect 兼容客户端</strong><br />
  原生 AppKit 菜单栏 · macOS 钥匙串记住密码 · 共享会话 IPC · 内置原生 Rust MCP 服务
</p>

<p align="center">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-GPL--3.0%20%2F%20AGPL--3.0-blue" /></a>
  <img alt="Platform" src="https://img.shields.io/badge/platform-macOS%20Apple%20Silicon%20(arm64)-black" />
  <img alt="Language" src="https://img.shields.io/badge/rust-100%25%20pure%20Rust-orange" />
</p>

---

## 为什么做 Arcway？

官方 EasyConnect macOS 客户端长期依赖 Intel x86_64（Rosetta 2）与 Electron，而现有开源图形客户端多依赖 Qt 6 + Chromium (`QtWebEngineCore`) 再外挂 Go 子进程。**Arcway（弧渡）** 致力于做到**单二进制、零重型 UI 框架、极致省资源**：

| 指标 | 传统 Qt6 + Chromium + Go 方案 | **Arcway（纯 Rust 单二进制）** |
| :--- | :--- | :--- |
| **UI 与运行时** | Qt 6 + `QtWebEngineCore` (280 MB) + Go + Python MCP | **纯 Rust + macOS 原生 AppKit (`objc2-app-kit`)** |
| **应用体积** | ~344 MB | **~3 MB**（含高清 `.icns` 图标，核心二进制 2.3 MB） |
| **常驻进程数** | 3 进程（GUI + VPN 核心 + MCP 脚本） | **1 进程**（菜单栏 + L3VPN 引擎 + IPC；MCP <5ms 按需通信） |
| **连接态物理内存** | ~104 MB RSS+ | **~14.6 MB Physical Footprint**（无头 `--daemon` 模式 ~11–13 MB） |
| **空闲 CPU** | — | **0.0%** |

## 核心特性

- **100% 纯 Rust 原生 ARM64**：零 Electron、零 Qt、零 Chromium、零 Docker、零外部 Go/Python 依赖。
- **原生 macOS AppKit 菜单栏 UI**：
  - 使用 macOS 原生 SF Symbols 模板图标常驻右上角菜单栏（`LSUIElement`，不占 Dock，自动适配深浅色模式）。
  - 按需弹出原生 `NSWindow` 网关管理与登录窗，关闭即隐藏。
- **多网关 + 记住账号密码（macOS 钥匙串）**：
  - 支持保存并快速切换多套企业网关；配置以 `0600` 权限保存在 `~/Library/Application Support/arcway/profiles.json`，**零明文密码落盘**。
  - 勾选「记住账号密码」后通过 `/usr/bin/security -i` 安全存入 macOS 钥匙串，不受网关 `<enablesavepwd>0</enablesavepwd>` 限制。
- **纯本地代理 + 授权资源自动防踢线**：
  - 提供本地 **SOCKS5 (`127.0.0.1:1080`) + HTTP/HTTPS CONNECT (`127.0.0.1:1081`)**，绝不篡改系统代理与现有分流工具（如 `sing-box` / Clash / Mihomo / Surge）的 TUN 路由表。
  - 自动解析网关 `/por/rclist.csp` 授权资源规则，仅将授权目标送入 L3VPN 隧道，防止非授权流量触发网关 `0x08 SHUTDOWN` 踢线。
  - 使用 TOFU 证书叶指纹固定（兼容自签与过期内网证书），并以 HTTPS `/por/update_session.csp` 进行加密会话保活与断线自动重连。
- **内置原生 Rust MCP 服务 (`--mcp-server`)**：
  - 直接通过本地 Unix Domain Socket (`control.sock`) 与菜单栏应用**共享同一会话**，AI Agent 与菜单栏状态 100% 实时同步，不冲突、不互踢。

## 快速构建与安装

环境要求：macOS 13+（Apple Silicon）、Rust 1.85+ (`edition = "2024"`)。

```bash
git clone https://github.com/KingBright/arcway.git
cd arcway
./scripts/build_and_install.sh --register-mcp
```

安装完成后：
- 应用位于 `/Applications/Arcway.app`（支持 Spotlight 启动）
- 命令行入口软链至 `~/.local/bin/arcway`
- 可选 `--connect` 参数在安装后自动连接默认网关，可选 `--replace-legacy` 清理旧版残留

## 命令行与模式说明

```bash
# 启动原生 macOS 菜单栏应用
arcway

# 纯无头后台守护模式（不加载 AppKit，常驻内存 ~11–13 MB）
arcway --daemon

# 启动内置 stdio MCP JSON-RPC 2.0 服务
arcway --mcp-server

# CLI 快捷控制（与菜单栏应用共享同一会话）
arcway cli status
arcway cli profiles
arcway cli migrate
arcway cli connect --profile default
arcway cli disconnect
arcway cli test-gateway
arcway cli open-gui
```

## MCP 配置示例

在支持 MCP 的客户端（如 Antigravity / Claude Desktop / Cursor）中配置：

```json
{
  "mcpServers": {
    "arcway": {
      "command": "/Users/<your-user>/.local/bin/arcway",
      "args": ["--mcp-server"],
      "env": {}
    }
  }
}
```

内置 MCP 工具清单：
- `status`：查看连接状态、虚拟 IP、已加载授权路由数、代理监听端口、实时内存与最近日志
- `list_profiles`：列出所有网关配置与钥匙串凭据就绪状态（绝不输出明文密码）
- `upsert_profile`：新增或更新网关配置（地址、端口、记住密码、自动连接、断线重连等）
- `save_credential`：安全写入或清除 macOS 钥匙串密码
- `connect` / `disconnect`：连接或断开指定网关（与菜单栏共享同一会话）
- `test_gateway`：直连探测网关 HTTPS 登录接口、延迟、叶证书指纹与认证方式
- `open_gui`：唤起原生登录与网关设置窗口
- `get_logs`：查看最近脱敏日志

## 开源协议与致谢

本项目为独立第三方开源兼容客户端，与深信服（Sangfor）无任何隶属关系。

- 协议引擎 `crates/ec-compat` 源自 [`Axfff/hkustgz-connect`](https://github.com/Axfff/hkustgz-connect) 与 [`class-undefined/easy-connect`](https://github.com/class-undefined/easy-connect)，并参考 [`Mythologyli/zju-connect`](https://github.com/Mythologyli/zju-connect) 的 HTTPS 会话保活与资源解析实践。
- 完整许可证与第三方声明见 [LICENSE](LICENSE) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)（`GPL-3.0-only AND AGPL-3.0-only`）。
