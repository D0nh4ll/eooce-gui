# Sing-box GUI (`eooce-gui`)

基于 **Tauri 2 + Vue 3 + TypeScript + Element Plus + Rust** 构建的 Windows 本地桌面 SSH 客户端，用于安全、可视化地管理远程 Debian VPS 上由 [eooce/Sing-box](https://github.com/eooce/Sing-box) 部署的 `sing-box` 代理服务。

> **核心定位**：本软件是 `eooce/Sing-box` 脚本的可视化管理客户端，而非另一套独立代理部署系统或 VPS 综合运维面板。所有远程通信完全基于本地 **SSH / SFTP**，不在 VPS 安装任何常驻管理 Agent。

---

## 核心特性

### 1. 本地安全与便携配置
- **单 INI 便携持久化**：运行目录仅生成单一 `config.ini`（`SingboxGUI/SingboxGUI.exe` + `config.ini`），若程序安装于只读目录（如 `Program Files`）则自动回落至 `%LOCALAPPDATA%\SingboxGUI\config.ini`。不使用 SQLite 或多配置文件。
- **Windows DPAPI 凭据加密**：SSH 密码与私钥口令经 Windows `CryptProtectData` / `CryptUnprotectData` 加密后存入 `config.ini`，绝不以明文存储，也不进入命令行参数或日志。
- **SSH Host Key 指纹校验**：基于纯 Rust `russh` + `russh-sftp` 实现密码与私钥认证；首次连接弹窗核对 `SHA256` 公钥指纹，指纹变更时强制警告并暂停连接。
- **内存脱敏日志**：本地与远程日志均在内存中环形缓存并自动脱敏（遮蔽密码、私钥、Token、UUID），仅在用户主动导出时生成日志文件。

### 2. 事务化远程配置（`ConfigTransaction`）
所有远程配置变更均走统一事务引擎：
1. 本地 `serde_json` 语法校验。
2. SFTP 读取原始文件并创建远程时间戳快照（`/etc/sing-box/backups/<tx_id>/`）。
3. SFTP 写入临时文件并执行 POSIX `mv -f` 原子替换。
4. 运行 `/etc/sing-box/sing-box check -C /etc/sing-box/conf`。
5. 重启服务并验证 `systemctl is-active` 状态；任一步骤失败均**自动回滚**至原始配置。

### 3. Proxy-Only 安全边界
- **完全隔离 Nginx**：默认采用 Proxy-Only 模式，不安装、不停止、不重载、不修改、不卸载系统 Nginx；不提供 Nginx 管理页或 File Browser 页面。
- **禁止静默系统升级**：安装流程拆分系统升级与代理依赖，绝不后台静默执行 `apt upgrade -y`。
- **增量防火墙规则**：仅增量放行代理所需端口，绝不修改默认 `INPUT / FORWARD / OUTPUT` 策略；删除 Hysteria2 端口跳跃时逐条精准删除匹配 `-D PREROUTING` 规则，绝不执行 `iptables -t nat -F PREROUTING`。
- **禁止无关转换与工具箱**：不生成 Clash / Mihomo YAML、不部署独立订阅 API、不集成第三方 SSH 综合工具箱。

---

## 功能模块总览

| 模块 | 页面 | 核心能力 |
|---|---|---|
| **总览与环境探测** | `DashboardView.vue` | 首次连接引导、Debian OS/架构/`systemd`/依赖命令探测、公网 IPv4/IPv6、`ss -tulnp` 监听端口、`sing-box check` 与服务状态 |
| **Proxy Manager** | `ProxyNodesView.vue` | 解析 `inbounds.json` + `url.txt` 动态识别全协议节点、复制原生分享 URI、本地离线生成二维码（`qrcode`）、改端口、UUID 引用分析与同步更新、Reality SNI、VMess 优选地址（`CFIP`）、IPv4/IPv6 切换、HY2 端口跳跃、Jetpac eSIM 免流 |
| **Installation** | `InstallWizardView.vue` | Proxy-Only 四协议安装向导（VLESS Reality、VMess WS/Argo、Hysteria2、TUIC），安装前展示文件清单、缺失依赖与防火墙规则预览 |
| **Additional Protocols** | `AdditionalProtocolsView.vue` | 增删 `Socks5`、`AnyTLS`、`Shadowsocks-2022`（支持 `2022-blake3-aes-128-gcm` / `256-gcm` / `chacha20-poly1305`） |
| **Argo Manager** | `ArgoManagerView.vue` | Argo 服务启停、临时隧道域名刷新、Token / `tunnel.json` 固定隧道配置、安全切回临时隧道（不覆写 `sing-box.service`） |
| **Routing 分流** | `RoutingManagerView.vue` | 管理 9 项分流规则集（OpenAI/Claude/Gemini/Google/TikTok/Twitter/YouTube/Netflix/Telegram）、增删 Socks5/HTTP 出站与连通性探测、高风险全局代理切换与恢复原 IP 直连 |
| **sing-box Manager** | `SingboxManagerView.vue` | 服务启停控制、`conf/*.json` 在线编辑/格式化/行级 Diff 预览、备份快照预览与一键恢复、实时日志轮询与安全清空 |
| **Script Manager** | `ScriptManagerView.vue` | 锁定上游基线展示、GitHub 上游提交对比、安全更新 `sing-box`/`argo` 二进制（含校验与回滚）、Proxy-Only 安全卸载 |
| **SFTP / 连接 / 设置** | `ReadonlyProbeView.vue`、`ProfilesView.vue`、`SettingsLogsView.vue` | SFTP 只读文件浏览器、多 VPS Profile 管理（密码/私钥/自动连接/重连）、基线版本与内存脱敏日志导出 |

---

## 上游基线与源码审计文档

本项目基于固定上游基线开发，不直接盲从浮动 `main` 分支：

- **上游仓库**：`https://github.com/eooce/Sing-box`
- **目标脚本**：`sing-box.sh`（2578 行）
- **锁定 Commit SHA**：`b1c3e10be74818902f8d2e961f662d839eda9439`（记录于 [upstream/UPSTREAM_PIN.json](./upstream/UPSTREAM_PIN.json)）

审计与设计文档：
- [SOURCE_AUDIT.md](./SOURCE_AUDIT.md) — 上游源码结构与 10 项审计缺陷记录
- [FUNCTION_MAP.md](./FUNCTION_MAP.md) — `sing-box.sh` 全函数清单、调用关系图与复用/隔离策略
- [SIDE_EFFECTS.md](./SIDE_EFFECTS.md) — Nginx、包管理、防火墙与远程文件写入副作用清单
- [ADAPTER_SPEC.md](./ADAPTER_SPEC.md) — 适配层架构、配置事务与安全校验规范

---

## 目录结构

```text
eooce-gui/
├── src/                        # Vue 3 + TypeScript + Element Plus 前端
│   ├── api/tauri.ts            # Tauri invoke 类型化封装
│   ├── types/ssh.ts            # 前后端共享 DTO 类型定义
│   ├── components/             # 通用组件（HostKeyDialog）
│   └── views/                  # 各功能模块页面
├── src-tauri/                  # Rust 本地核心与 SSH/SFTP 引擎
│   └── src/
│       ├── config.rs           # 单 config.ini 管理（rust-ini）
│       ├── dpapi.rs            # Windows DPAPI 加解密
│       ├── logger.rs           # 内存环形日志与敏感脱敏
│       ├── error.rs            # 统一结构化错误
│       ├── ssh/                # russh / russh-sftp 会话与 Host Key 校验
│       ├── tx/                 # ConfigTransaction 备份/校验/原子提交/回滚
│       ├── readonly/           # 环境探测、监听端口与配置只读解析
│       └── ops/                # 安装、节点编辑、Argo、分流、扩展协议与高级运维
└── upstream/UPSTREAM_PIN.json  # 上游 Commit 锁定元数据
```

---

## 本地开发与构建

### 环境要求
- Windows 10 / 11（内置 WebView2）
- Node.js 20+ & npm
- Rust toolchain（MSVC）

### 常用命令

```powershell
# 1. 安装前端依赖
npm install

# 2. 开发模式运行桌面端
npm run tauri dev

# 3. 前端类型检查与打包
npm run build

# 4. 运行 Rust 单元测试（28 项本地测试，无需连接远程 VPS）
cargo test --manifest-path src-tauri/Cargo.toml

# 5. 构建 Windows Release EXE 与安装包（NSIS / MSI）
npm run tauri build
```

构建产物位于 `src-tauri/target/release/SingboxGUI.exe` 及 `src-tauri/target/release/bundle/{nsis,msi}/`。

---

## 注意事项

- 修改远程配置前请先在独立测试 Debian VPS 上验证；软件所有写操作均默认生成备份并经 `sing-box check` 校验。
- 切勿将包含真实服务器密码、私钥或个人 Token 的 `config.ini` 提交到版本控制。
