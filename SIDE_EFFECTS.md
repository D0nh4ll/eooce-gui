# SIDE_EFFECTS.md — 远程写入与系统副作用审计

本文档完整记录 `upstream/Sing-box/sing-box.sh` 对远程 Debian/Linux VPS 产生的所有写入与状态变更副作用，以及 GUI / 适配层的安全约束。

---

## 1. Nginx 副作用（高危边界）

原脚本多处直接操作宿主机的 Nginx 服务和配置，若 VPS 上已部署其他网站或反代服务，会导致服务中断：

| 行号 | 函数 | 副作用行为 | 适配层/GUI 处理 |
|---|---|---|---|
| L794, L2532 | `auto_install`, `menu(1)` | `manage_packages install nginx ...` 安装 Nginx | **Proxy-only 默认模式禁止安装 Nginx** |
| L244, L253 | `install_singbox` | 计算 `nginx_port = vless_port + 1` 并开放防火墙 | **禁止生成/开放 `nginx_port`** |
| L601–L602 | `add_nginx_conf` | 执行 `manage_service nginx stop` 与 **`pkill nginx`** 强杀所有 Nginx 进程 | **严禁调用** |
| L606–L634 | `add_nginx_conf` | 写入 `/etc/nginx/conf.d/sing-box.conf` | **严禁调用** |
| L636–L661 | `add_nginx_conf` | 使用 `sed -i` 删除 `/etc/nginx/nginx.conf` 第 15、18 行并修改 `include`；不存在时新建覆盖 | **严禁调用** |
| L754–L760 | `uninstall_singbox` | 删除 `/etc/nginx/conf.d/sing-box.conf` 并询问是否 `apt remove -y nginx && apt autoremove -y` | **安全卸载绝对禁止删除/卸载 Nginx** |
| L839–L850 | `auto_uninstall` | 停止、禁用并**强制卸载系统 `nginx` 软件包**，还原 `nginx.conf.bak.sb` | **严禁调用** |
| L1248–L1323 | `disable_open_sub` | 启停/重载 Nginx、修改 `sing-box.conf` 端口与路径 | **完全排除（不提供菜单 7）** |

> 若未来提供“原版兼容模式”，必须显式弹出警告框列出以上全部 Nginx 影响，并要求用户二次主动确认后才可执行。

---

## 2. 系统软件包管理副作用（`manage_packages`, L74–L144）

1. **静默全量系统升级（L84–L98）**
   - 条件：`action == "install"` 且 `/etc/sing-box` 不存在。
   - 动作：执行 `DEBIAN_FRONTEND=noninteractive apt update -y && apt upgrade -y`（或 `dnf/yum update -y`、`apk upgrade`）。
   - 风险：在生产 VPS 上自动 `apt upgrade -y` 可能导致内核升级需重启、或升级 PostgreSQL/Nginx/Docker 等无关服务。
   - **GUI 约束**：安装向导必须先做只读检测，展示缺失依赖列表（如 `jq`、`curl`、`openssl`），仅安装缺少的最小代理依赖，绝不在后台静默执行 `apt upgrade`。
2. **依赖自动卸载（L125–L136）**
   - `apt remove -y "$package" && apt autoremove -y` 可能移除其他服务依赖的包。
   - **GUI 约束**：卸载阶段仅移除 `/etc/sing-box`、systemd unit 及 `/usr/bin/sb`，不执行 `apt remove` / `autoremove`。

---

## 3. 防火墙副作用（`allow_port`, L167–L216 & `change_config`, L1019–L1068）

| 行号 | 命令 | 副作用与风险 | GUI/适配层改造要求 |
|---|---|---|---|
| L178 | `ufw --force default allow outgoing` | 强制更改 UFW 默认出站策略 | **禁止修改默认策略**，仅 `ufw allow <port>/<proto>` |
| L179 | `firewall-cmd --permanent --zone=public --set-target=ACCEPT` | 将 firewalld `public` 区域默认 target 改为 `ACCEPT`（等价放开全部端口！） | **严禁执行**，仅 `--add-port=<port>/<proto>` |
| L183–L184, L189–L190 | `iptables/ip6tables -P FORWARD DROP`, `-P OUTPUT ACCEPT` | 修改系统全局 `FORWARD`/`OUTPUT` 默认链策略（会直接打断 Docker/WireGuard 转发！） | **严禁修改默认策略** |
| L181–L182, L198–L199 | `iptables -I INPUT 3/4 ...` | 硬编码插入索引 `3`、`4`，规则少于 3 条时报错，或插在现有安全规则上方 | 改用 `-C ... \|\| -A/-I INPUT` 且执行前向用户展示防火墙变更预览 |
| L209, L1034 | 自动安装 `iptables-persistent` / `netfilter-persistent save` | 自动安装包并覆盖 `/etc/iptables/rules.v4` | 安装/变更前提示用户确认 |
| L1019–L1020 | `iptables -t nat -A PREROUTING -p udp --dport min:max -j DNAT --to-destination :port` | 添加 HY2 端口跳跃规则 | 合法功能，但应先检查端口段占用并记录规则以便精准删除 |
| **L1056–L1057** | **`iptables -t nat -F PREROUTING`** / **`ip6tables -t nat -F PREROUTING`** | **高危：清空整个 NAT PREROUTING 表，破坏服务器上所有其他 DNAT/容器转发规则！** | **严禁 `-F PREROUTING`；改为逐条匹配 `DNAT --to-destination :<hy2_port>` 并精准 `-D` 删除** |

---

## 4. 远程文件系统写入清单

### 4.1 代理自身文件（允许在用户确认后由 GUI/Adapter 管理）

| 路径 | 写入函数 | 说明与注意 |
|---|---|---|
| `/etc/sing-box/` | `install_singbox` | 原脚本设为 `chmod 777`（安全隐患），适配后改为 `755` |
| `/etc/sing-box/sing-box` | `install_singbox` | 来自 `https://$ARCH.eooce.com/sb` |
| `/etc/sing-box/argo` | `install_singbox` | 来自 `https://$ARCH.eooce.com/bot` |
| `/etc/sing-box/qrencode` | `install_singbox` | 来自 `https://$ARCH.eooce.com/qrencode`（GUI 本地生成二维码，可不依赖此二进制） |
| `/etc/sing-box/private.key`, `cert.pem` | `install_singbox`, `set_jetpac_esim` | 自签 EC prime256v1 证书，私钥权限应为 `600` |
| `/etc/sing-box/conf/*.json` | `install_singbox`, `change_config`, `warp_manage`, `manage_protocols`, `set_jetpac_esim`, `restore_direct_outbound` | `log.json`, `ntp.json`, `dns.json`, `inbounds.json`, `outbounds.json`, `endpoints.json`, `route.json`；**L1832 `set_global_outbound` 会直接删除 `route.json` 与 `endpoints.json`，必须改为先备份** |
| `/etc/sing-box/url.txt`, `sub.txt` | `get_info`, `change_config`, `change_argo_domain`, `change_cfip`, `add/remove_*` | 需与 `inbounds.json` 保持严格同步 |
| `/etc/sing-box/tunnel.json`, `tunnel.yml` | `manage_argo(4)` | Argo 固定隧道凭据与配置，`tunnel.json` 权限应为 `600` |
| `/etc/sing-box/sb.log`, `argo.log` | `sing-box` / `argo` 运行输出 | 仅用于日志查看与临时域名提取 |
| `/etc/sing-box/sb.sh`, `/usr/bin/sb` | `create_shortcut` | 原版每次运行都 `curl` 拉取 `main` 分支，GUI 不依赖此快捷方式 |

### 4.2 系统服务文件

| 路径 | 写入函数 | 说明 |
|---|---|---|
| `/etc/systemd/system/sing-box.service` | `main_systemd_services` | Debian 目标 unit 文件 |
| `/etc/systemd/system/argo.service` | `main_systemd_services`, `manage_argo(4)`, `change_config(1.4)` | 注意 L1407/L1414 直接 `sed` 修改 `ExecStart` |
| `/etc/init.d/sing-box`, `argo`, `iptables` | `alpine_openrc_services`, `change_config(4)` | Alpine OpenRC 专用，Debian 不写入 |
| `/etc/hosts`, `/proc/sys/net/ipv4/ping_group_range` | `change_hosts`, `main_systemd_services` (CentOS) | Alpine/CentOS 专用，Debian 不写入 |

### 4.3 明确禁止写入或下载执行的远程目标

- `/etc/nginx/*` 任何文件（proxy-only 默认模式下禁止触碰）。
- `bash <(curl -Ls ssh_tool.eooce.com)`（菜单 10，完全排除）。
- 任意未知配置文件或非 sing-box 服务单元。

---

## 5. 外部网络请求审计

1. **二进制下载**：`https://$ARCH.eooce.com/{qrencode,sb,bot}`（`install_singbox`）。
2. **公网 IP 与 GeoIP 探测**：`ip.sb`、`http://ipinfo.io/org`、`https://api.ip.sb/geoip`、`https://ipapi.co/json`（`get_realip`、`get_info`、`change_config`、`add_*`）。
3. **节点出站连通性测试**：`curl --proxy ... https://api.ip.sb`（`add_socks5_proxy`）。
4. **远程规则集下载**（sing-box 运行时由 `route.json` 触发）：`https://main.ssss.nyc.mn/{gemini,claude}.srs` 及 `raw.githubusercontent.com/MetaCubeX/meta-rules-dat/...`。
5. **第三方订阅转换 URL**（仅文本输出，GUI 不使用）：`https://sublink.eooce.com/{clash,singbox,surge}?config=...`。
