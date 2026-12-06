# SOURCE_AUDIT.md — 上游源码基线审计报告

## 1. 上游基线信息

| 字段 | 值 |
|---|---|
| 上游仓库 | `https://github.com/eooce/Sing-box` |
| 目标脚本 | `sing-box.sh`（共 2578 行） |
| 固定 Commit SHA | `b1c3e10be74818902f8d2e961f662d839eda9439` |
| Commit 时间 | `2026-11-27 21:44:23 +0800` |
| Commit 说明 | `Enhance domain selection with custom input domain` |
| 脚本头标注日期 | `2026.11.25` |
| 本地基线文件 | `upstream/Sing-box/sing-box.sh`、`upstream/UPSTREAM_PIN.json` |
| 排除的上游文件 | `sb_serv00.sh`、`sb4.sh`、`sb_00.sh`、`go/`、`java/`、`nodejs/`、`php/`、`python/` |

---

## 2. 脚本总体结构

`sing-box.sh` 按功能自上而下组织如下：

1. **常量与基础辅助（L1–L72）**
   - 颜色输出与 `reading()` 交互输入函数（L10–L22）。
   - 核心路径常量：`server_name="sing-box"`、`work_dir="/etc/sing-box"`、`conf_dir="/etc/sing-box/conf"`、`client_dir="/etc/sing-box/url.txt"`（L25–L28）。
   - 默认环境变量：`vless_port=${PORT:-$(shuf -i 1000-65000 -n 1)}`、`CFIP=${CFIP:-'cdns.doon.eu.org'}`、`ARGO_PORT=${ARGO_PORT:-'8001'}`、`CFPORT=${CFPORT:-'443'}`（L29–L32）。
   - Root 权限检查：`[[ $EUID -ne 0 ]]`（L35）。
   - 服务检查：`command_exists`、`check_service`、`check_singbox`、`check_argo`、`check_nginx`（L38–L71）。
2. **系统包管理、IP 探测与防火墙（L73–L216）**
   - `manage_packages`（L74–L144）、`get_realip`（L147–L164）、`allow_port`（L167–L216）。
3. **核心安装与守护进程配置（L218–L523）**
   - `install_singbox`（L219–L443）：下载二进制、生成密钥与自签证书、生成 7 个 JSON 配置文件。
   - `main_systemd_services`（L446–L497）与 `alpine_openrc_services`（L500–L523）。
4. **节点信息生成与 Nginx 订阅服务（L525–L674）**
   - `get_info`（L526–L593）、`add_nginx_conf`（L596–L674）。
5. **服务启停、卸载与快捷指令（L676–L856）**
   - `get_current_uuid`、`manage_service`、服务别名包装、交互/非交互卸载与安装（`uninstall_singbox`、`auto_install`、`auto_uninstall`、`create_shortcut`、`change_hosts`）。
6. **节点配置修改与免流（L858–L1246）**
   - `change_config`（L859–L1123）、`set_jetpac_esim`（L1125–L1246）。
7. **订阅控制、服务菜单、Argo、节点展示与优选 IP（L1248–L1672）**
   - `disable_open_sub`（L1248–L1323，**Nginx 相关，排除**）、`manage_singbox`、`manage_argo`、`get_quick_tunnel`、`change_argo_domain`、`check_nodes`、`change_cfip`。
8. **WARP 与分流管理（L1674–L2035）**
   - `warp_manage`、`add_rule_menu`、`set_global_outbound`、`restore_direct_outbound`、`delete_rule_menu`、`add_socks5_proxy`、`delete_socks5_proxy`。
9. **扩展协议管理（L2037–L2447）**
   - `proto_exists`、`remove_url_by_tag`、`update_sub`、`add_socks5_inbound`、`remove_socks5_inbound`、`add_anytls`、`remove_anytls`、`add_ss2022`、`remove_ss2022`、`show_extra_proto_status`、`manage_protocols`。
10. **主菜单与 CLI 入口（L2449–L2578）**
    - `menu`、SIGINT `trap`、`case "$1"`（`-i` / `-u` / `-c` / `-r` / `-h` / 无参数交互菜单）。

---

## 3. 二进制来源、协议参数与配置布局

### 3.1 二进制下载来源（L222–L242）
- 架构映射：`x86_64/amd64 -> amd64`、`x86/i686/i386 -> 386`、`aarch64/arm64 -> arm64`、`armv7l -> armv7`、`s390x -> s390x`。
- 官方 GitHub Release 下载代码已被注释（L233–L235、L239–L241），实际从 eooce 域名下载预编译二进制：
  - `https://$ARCH.eooce.com/qrencode` -> `/etc/sing-box/qrencode`
  - `https://$ARCH.eooce.com/sb` -> `/etc/sing-box/sing-box`
  - `https://$ARCH.eooce.com/bot` -> `/etc/sing-box/argo`

### 3.2 默认四协议与端口分配（L244–L385）
- 端口计算：`vless_port` 随机 `1000–65000`（或 `PORT` 环境变量），`nginx_port = vless_port + 1`（proxy-only 模式下不应启用/开放），`tuic_port = vless_port + 2`，`hy2_port = vless_port + 3`，`vmess` 监听 `ARGO_PORT`（默认 `8001`）。
- 4 个基础 Inbound：
  1. `vless-reality` (`type: "vless"`, `flow: "xtls-rprx-vision"`, `sni: "www.iij.ad.jp"`, `short_id: [""]`)
  2. `vmess-ws` (`type: "vmess"`, `listen_port: 8001`, `transport.type: "ws"`, `path: "/vmess-argo"`, `early_data_header_name: "Sec-WebSocket-Protocol"`)
  3. `hysteria2` (`type: "hysteria2"`, `masquerade: "https://bing.com"`, `alpn: ["h3"]`, TLS 1.3, 自签 `cert.pem` / `private.key`)
  4. `tuic` (`type: "tuic"`, `congestion_control: "bbr"`, `alpn: ["h3"]`, `uuid` 与 `password` 均使用 `$uuid`)
- 3 个扩展 Inbound（L2061–L2367）：
  1. `socks5-in` (`type: "socks"`, 端口随机 `10000–65000` 或手动，默认用户名为 UUID 前 8 位、密码为 UUID 后 12 位)
  2. `anytls` (`type: "anytls"`, 使用已有 `cert.pem` / `private.key` 与 `$current_uuid` 作为密码)
  3. `shadowsocks-2022` (`type: "shadowsocks"`, `multiplex.enabled: true`, 加密方式 `2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`)

### 3.3 `/etc/sing-box/conf/*.json`
- `log.json`: `level: "error"`, `output: "/etc/sing-box/sb.log"`, `timestamp: true`
- `ntp.json`: `enabled: true`, `server: "time.apple.com"`, `server_port: 123`, `interval: "60m"`
- `dns.json`: `local` server, `strategy` 按 `8.8.8.8` / `2001:4860:4860::8888` ping 结果选 `prefer_ipv4` 或 `prefer_ipv6`
- `inbounds.json`: 所有入站节点数组
- `outbounds.json`: 默认 `[{"type": "direct", "tag": "direct"}]`，可增删 `socks`/`http` 出站
- `endpoints.json`: 内置 WireGuard WARP endpoint `wireguard-out`（`engage.cloudflareclient.com:2408`）
- `route.json`: 9 个远程 `.srs` 规则集（`gemini`, `claude`, `openai`, `tiktok`, `twitter`, `google`, `telegram`, `youtube`, `netflix`），默认 `final: "direct"`

---

## 4. 审计发现的上游源码缺陷与风险

GUI 与适配层开发必须规避以下在 `sing-box.sh` 中实测发现的问题：

1. **`manage_service()` 传参错误导致状态判断失效（L697）**
   - `manage_service` 调用 `check_service "$service_name"` 未传第 2 参数 `service_file`，导致 `check_service` 中 `[[ ! -f "" ]]` 恒成立并返回带 ANSI 颜色码的 `"not installed"`；后续 `[ "$status" == "running" ]` 永远为假。
   - **对策**：Rust/Adapter 直接调用 `systemctl is-active` / `is-enabled` / `start` / `stop` / `restart`，不依赖 `manage_service` 的字符串判断。
2. **修改 UUID 逻辑会误伤 Socks5 密码且覆盖 VMess 参数（L972–L985）**
   - L974 对所有 `.users[]` 含 `.password` 的入站统一把 `password` 改为 `$new_uuid`，会连带修改 `socks5-in` 密码，但 L977 正则未同步更新 `url.txt` 中的 `socks://`！
   - L982 重建 VMess JSON 时硬编码 `"port": "443"`, `"scy": "none"`, `"fp": ""`，丢失用户修改的优选端口与 fingerprint；且 L981 仅匹配 `trycloudflare.com`，在固定隧道模式下会清空 `host`/`sni`。
   - **对策**：GUI 在修改 UUID 前先解析 `inbounds.json` 引用关系，由用户确认受影响的协议，并通过 `ConfigTransaction` 精确更新对应字段与 `url.txt`。
3. **删除 Hysteria2 端口跳跃清空整条 NAT PREROUTING 链（L1056–L1057）**
   - `iptables -t nat -F PREROUTING` 会清除 VPS 上所有第三方 DNAT 规则（如 Docker 端口转发）。
   - **对策**：改为记录并仅删除与 `hysteria2` 目标端口匹配的指定 `DNAT` 规则。
4. **`add_rule_menu()` 的 `jq` 表达式会丢失其他出站的规则（L1790）**
   - `[.route.rules[] | select(.outbound == $out).rule_set += [$tag]]` 会把不等于 `$out` 的已有规则全部过滤丢弃！
   - **对策**：使用 `map(if .outbound == $out then .rule_set += [$tag] else . end)` 保留其他出站规则。
5. **`set_global_outbound()` 直接 `rm -rf` 删除 `route.json` 和 `endpoints.json`（L1832）**
   - 未先备份即删除文件，若中途失败无法回滚，且删除后其他分流函数会报错。
   - **对策**：通过 Rust `ConfigTransaction` 先完整备份，再写入备份/安全修改后的配置并运行 `sing-box check`。
6. **`change_cfip()` 默认回车的域名拼写错误（L1538）**
   - 空输入时设置为 `"ccf.877774.xyz"`（多了一个 `c`），而菜单展示为 `cf.877774.xyz`。
   - **对策**：GUI 表单显式传递完整域名与端口，不使用脚本交互分支。
7. **`manage_argo()` 固定隧道 JSON 解析脆弱且存在注入风险（L1393, L1414）**
   - L1393 用 `cut -d\" -f12` 提取 `TunnelID`，一旦 JSON 字段顺序变化即出错；L1414 直接将 token 拼入 `sed` 替换 `ExecStart`。
   - **对策**：使用 `jq -r '.TunnelID'` 与参数校验，或由 Rust SFTP 写入规范化 `tunnel.json` / `tunnel.yml` / drop-in。
8. **`manage_argo()` 切回临时隧道时误重写 `sing-box.service`（L1424）**
   - 直接调用 `main_systemd_services()`，会重新覆盖 `sing-box.service` 并重启 `sing-box`。
   - **对策**：仅重置 `argo.service` 并清理固定隧道引用，不触碰 `sing-box.service`。
9. **`/etc/sing-box` 目录权限过宽（L232）**
   - `chmod 777 /etc/sing-box` 使本地所有用户可读可写私钥（`private.key`）、证书和 `tunnel.json`。
   - **对策**：适配安装应使用 `chmod 750` 或 `755`（私钥文件 `600`）。
10. **无事务校验与回滚**
    - 原脚本所有 `jq ... > tmp && mv` 均未在重启前执行 `/etc/sing-box/sing-box check -C /etc/sing-box/conf`，配置写错会导致服务崩溃。
    - **对策**：Rust 端实现 `ConfigTransaction`（备份 -> 语法检查 -> 原子替换 -> `sing-box check` -> 重启验证 -> 失败回滚）。
