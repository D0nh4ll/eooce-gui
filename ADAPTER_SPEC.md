# ADAPTER_SPEC.md — eooce 适配层与通信架构设计

本文档定义 Windows 桌面客户端（Rust 核心）与远程 Debian VPS（eooce `sing-box.sh` 适配逻辑 + `sing-box` 原生配置）之间的接口规范。

---

## 1. 核心架构原则

1. **禁止终端模拟**：严禁使用 `expect` 或向交互式菜单发送数字编号来驱动 `sing-box.sh`。
2. **禁止直连未固定 `main`**：生产不直接 `curl ... main/sing-box.sh | bash`；使用随版本锁定的适配层（基线 Commit `b1c3e10be74818902f8d2e961f662d839eda9439`）。
3. **零常驻 Agent**：不在 VPS 安装常驻后台进程、数据库或 HTTP 管理 API；全部操作通过一次性 SSH 命令与 SFTP 文件读写完成。
4. **Proxy-only 默认模式**：默认完全隔离 Nginx 安装、启停、配置修改与卸载。
5. **配置以 VPS 为唯一事实来源**：
   - 运行配置权威来源：`/etc/sing-box/conf/*.json`
   - 节点链接补充来源：`/etc/sing-box/url.txt`
   - 临时隧道来源：`/etc/sing-box/argo.log` + `/etc/systemd/system/argo.service`
   - 服务状态来源：`systemctl is-active` / `is-enabled` / `status`

---

## 2. 职责划分：Rust 直管 vs eooce Adapter 脚本

为最大化安全性、可回滚性和审计透明度，将远程操作拆为两类执行方式：

### 2.1 Rust + SSH/SFTP 直接处理（推荐用于所有结构化读写与配置事务）
- **只读探测**：系统版本（`/etc/os-release`）、CPU 架构（`uname -m`）、systemd 检查、依赖命令检查（`which`/`command -v`）、端口监听（`ss -tulnp`）、服务状态（`systemctl`）、读取 `conf/*.json`、`url.txt`、`argo.log`、`sb.log`。
- **ConfigTransaction（配置事务）**：所有对 `inbounds.json`、`outbounds.json`、`endpoints.json`、`route.json`、`dns.json`、`ntp.json`、`log.json`、`url.txt`、`tunnel.json`、`tunnel.yml` 的修改，均由 Rust 在本地完成解析、字段精确更新、JSON 语法校验，再经 SFTP 原子替换：
  1. SFTP 下载目标文件并缓存原始快照到本次事务备份区（及远程 `.bak.<timestamp>`）。
  2. Rust 本地解析 JSON（`serde_json`）并做精确变更（如修复 UUID 引用范围、修复 `add_rule_menu` 的 `jq` 覆盖 bug）。
  3. 生成完整新内容，上传至 `<path>.tmp.<pid>`。
  4. 远程执行原子重命名 `mv -f <path>.tmp.<pid> <path>`。
  5. 运行 `/etc/sing-box/sing-box check -C /etc/sing-box/conf` 校验配置合法性。
  6. 若 `check` 失败：立即用备份恢复并中止重启，返回明确错误。
  7. 若 `check` 通过：执行 `systemctl restart sing-box` 并轮询 `systemctl is-active sing-box`；若启动失败则恢复备份并重启旧配置。
- **日志流式读取**：通过 SSH 执行 `tail -n <N> /etc/sing-box/sb.log` 或 `journalctl -u sing-box -n <N>`，在 Rust 侧完成敏感字段脱敏后送往前端。

### 2.2 eooce Adapter 脚本（`eooce-sb-adapter.sh`，通过 SSH `bash -s -- ...` 临时执行或按需上传至 `/etc/sing-box/adapter.sh`）
适用于需要复用 eooce 原生安装/密钥生成/Argo 流程的场景，支持结构化 `--gui <subcommand> --json` 入口：

| 命令 | 说明 | 行为与副作用控制 |
|---|---|---|
| `sb-adapter --gui status --json` | 汇总环境、版本、服务、Argo 模式、协议清单 | **纯只读**，不写入任何文件 |
| `sb-adapter --gui install --json` | Proxy-only 适配安装 | 不安装 Nginx、不执行 `apt upgrade`；仅安装缺失基础依赖（`jq curl openssl`）；下载二进制、`generate reality-keypair`、生成 TLS 证书与 7 个 JSON、写 `sing-box.service` 与 `argo.service`、仅放行代理端口；返回 JSON 结果 |
| `sb-adapter --gui uninstall --json` | 安全卸载 sing-box 与 Argo | 停用并删除 `sing-box`/`argo` unit 与 `/etc/sing-box`；**绝不停止或卸载 Nginx，不触碰 `/etc/nginx`** |
| `sb-adapter --gui list-nodes --json` | 解析 `inbounds.json` + `url.txt` 输出节点结构 | 只读 |
| `sb-adapter --gui modify-node --json` | 变更端口/UUID/SNI/HY2跳跃/IPv4-IPv6/eSIM/CFIP | 仅在用户显式确认参数后执行，自带备份与 `sing-box check` 校验；HY2 删除跳跃仅移除对应 DNAT 规则，不执行 `-F PREROUTING` |
| `sb-adapter --gui argo-status --json` | 读取 Argo 运行状态、隧道模式（quick/fixed）、当前域名 | 只读 |
| `sb-adapter --gui argo-restart --json` | 重启 Argo；若为临时隧道则提取新 `trycloudflare.com` 并同步 `url.txt` | 仅在 `argo.service` 为临时隧道模式时更新 VMess host/sni |
| `sb-adapter --gui argo-set-fixed --json` | 配置固定隧道（Token 或 JSON） | 校验 JSON/Token，写 `tunnel.json`/`tunnel.yml`（权限 `600`），更新 `argo.service` 并同步 VMess |
| `sb-adapter --gui argo-set-quick --json` | 切回临时隧道 | **仅**重置 `argo.service`（不重写 `sing-box.service`），重启并提取新域名 |
| `sb-adapter --gui add-protocol --json` | 添加 `socks5-in` / `anytls` / `shadowsocks-2022` | 校验端口冲突 -> 更新 `inbounds.json` -> `sing-box check` -> 放行端口 -> 更新 `url.txt` -> 重启 |
| `sb-adapter --gui remove-protocol --json` | 删除额外协议 | 删除 inbound -> 清理 `url.txt` -> `sing-box check` -> 重启 |
| `sb-adapter --gui routing-status --json` | 读取 `route.json`、`outbounds.json`、`endpoints.json` | 只读 |
| `sb-adapter --gui routing-update --json` | 增删规则集、增删 socks/http 出站、全局代理/恢复直连 | 修复原 `jq` 覆盖 bug；全局代理前完整备份 `route.json`、`outbounds.json`、`endpoints.json` |

---

## 3. 统一 JSON 响应信封

所有 `--gui ... --json` 接口及 Rust 内部桥接结构均遵循统一输出格式：

```json
{
  "ok": true,
  "adapter_version": 1,
  "upstream_commit": "b1c3e10be74818902f8d2e961f662d839eda9439",
  "action": "status",
  "data": {},
  "warnings": [],
  "error": null
}
```

失败时：

```json
{
  "ok": false,
  "adapter_version": 1,
  "upstream_commit": "b1c3e10be74818902f8d2e961f662d839eda9439",
  "action": "modify-node",
  "data": null,
  "warnings": [],
  "error": {
    "code": "SINGBOX_CHECK_FAILED",
    "message": "sing-box configuration validation failed, rolled back to backup",
    "rolled_back": true
  }
}
```

---

## 4. 安全与输入校验规范

1. **禁止自由 Shell 拼接**：Vue 前端只能传强类型 DTO（如 `{ protocol: "vless", port: 24567 }`），Rust 层校验端口范围 `1..=65535`、合法域名/IP 正则、UUID 格式、枚举值白名单。
2. **凭据零落地日志与命令行**：
   - SSH 密码、私钥口令、Argo Token/JSON、SS2022 密钥、UUID 等敏感信息绝不拼接进进程命令行参数。
   - 必须通过标准输入（stdin）JSON payload 传递给远程适配器或由 SFTP 写入权限 `600` 的目标文件。
   - 日志模块内置正则脱敏器，默认遮蔽所有密码、密钥与 Token。
3. **防火墙变更可见性**：任何需要放行或删除端口/DNAT 规则的操作，在执行前由 GUI 预览将执行的防火墙命令及影响范围，不修改系统默认 `INPUT/FORWARD/OUTPUT` 链策略。
4. **开发阶段远程只读隔离**：Phase 0–2 期间只允许只读命令；未经用户明确授权与环境确认，绝不向生产 VPS 写入任何配置或执行安装/卸载/重启操作。
