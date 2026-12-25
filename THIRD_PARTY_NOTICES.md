# 来源与许可证

Arcway（弧渡）的底层协议引擎位于 `crates/ec-compat`，基于 `Axfff/hkustgz-connect` 与 `class-undefined/easy-connect` 演进而来，完全独立实现 Sangfor/EasyConnect SSL VPN 兼容协议，不调用官方 EasyConnect、`ECAgent` 或 `svpnservice`。

## 上游归属

- 协议引擎上游：`https://github.com/Axfff/hkustgz-connect`（固定提交 `fa6c6c49aaac38cf127951cf6256c4e0d36a5dc8`）与 `https://github.com/class-undefined/easy-connect`
- 仓库内路径：`crates/ec-compat`
- 许可证：`GPL-3.0-only AND AGPL-3.0-only`（Arcway 整体遵循相同组合许可证发布）
- 完整许可证全文和上游来源声明保留于 `crates/ec-compat/LICENSES/`、`LICENSE`、`crates/ec-compat/LICENSE`、`crates/ec-compat/NOTICE.md`、`crates/ec-compat/PROVENANCE.md` 与 `crates/ec-compat/THIRD_PARTY_NOTICES.md`。
- 参考协议文档与设计思路：
  - `sing-easyconnect`（提交 `50752d75289cf2755b343d290b879c0c99857731`）：了解旧版与新版数据面通道区别
  - `Mythologyli/zju-connect`：参考 HTTPS `/por/update_session.csp` 会话保活机制

## Arcway 本地改动摘要

- **协议引擎 (`crates/ec-compat`)**：
  - 保留显式 HTTPS 叶证书 SHA-256 指纹校验（TOFU 固定叶证书，兼容自签名与过期企业证书，无全局跳过校验开关）。
  - 新增 `establish_data_plane_without_legacy_timq()` 与 `update_session_keepalive()`，适配不兼容旧版 plaintext `TIMQ` 续期的网关（如 `M7.6.8R2`），改用周期性 HTTPS `/por/update_session.csp` 稳定保活。
  - 新增 `RoutePolicy::from_rclist_xml()` 并在 SOCKS5/HTTP 代理侧执行授权网段/域名匹配，本地直接拦截非授权目标流量，防止触发服务端 `0x08 SHUTDOWN` 踢线。
- **桌面客户端与工具链 (`src/`)**：
  - 全新纯 Rust + macOS 原生 AppKit（`objc2-app-kit`）菜单栏客户端与账号管理面板，无 Qt/Chromium/Electron 依赖。
  - 集成 macOS 系统钥匙串（`security-framework`）凭据存储，支持忽略服务端 `<enablesavepwd>0</enablesavepwd>` 限制记住账号密码。
  - 内置本地 HTTP/CONNECT 代理、单实例 Unix Socket IPC 以及原生 Rust MCP（Model Context Protocol）JSON-RPC stdio 服务器。
