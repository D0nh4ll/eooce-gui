# FUNCTION_MAP.md — `sing-box.sh` 全函数清单与调用关系

基线文件：`upstream/Sing-box/sing-box.sh`（Commit `b1c3e10be74818902f8d2e961f662d839eda9439`，2578 行）。

---

## 1. 完整函数清单

| 行号 | 函数名 | 分类 | 交互/非交互 | 调用方 | 适配处理策略 |
|---|---|---|---|---|---|
| 17 | `red` | 终端输出 | 非交互 | 全局 | 仅脚本内部日志，GUI 不依赖 |
| 18 | `green` | 终端输出 | 非交互 | 全局 | 同上 |
| 19 | `yellow` | 终端输出 | 非交互 | 全局 | 同上 |
| 20 | `purple` | 终端输出 | 非交互 | 全局 | 同上 |
| 21 | `skyblue` | 终端输出 | 非交互 | 全局 | 同上 |
| 22 | `reading` | 终端输入 | **强交互 (`read -p`)** | 各菜单函数 | 适配模式禁止调用，由参数替代 |
| 38 | `command_exists` | 环境探测 | 非交互 | 多处 | 直接复用（只读） |
| 43 | `check_service` | 服务状态 | 非交互 | `check_*`, `manage_service` | 仅辅助；GUI 主路径使用 Rust `systemctl` |
| 58 | `check_singbox` | 服务状态 | 非交互 | `auto_install`, `menu`, 等 | 适配接口可复用或替代 |
| 63 | `check_argo` | 服务状态 | 非交互 | `manage_argo`, `menu` | 同上 |
| 68 | `check_nginx` | 服务状态 | 非交互 | `menu` | **禁止调用（Nginx 边界）** |
| 74 | `manage_packages` | 包管理 | 非交互（含全局升级副作用） | `auto_install`, `auto_uninstall`, `uninstall_singbox`, `allow_port`, `change_config` | **禁止直接原样调用**：拆分系统升级与代理依赖安装，严禁自动卸载 Nginx |
| 147 | `get_realip` | 网络探测 | 非交互（外连 `ip.sb`/`ipinfo.io`） | `get_info`, `change_config`, `check_nodes`, `add_*` | 复用探测逻辑，优先用本地/可验证探测 |
| 149 | `ipv6` | 网络探测 | 非交互 | `get_realip` | `get_realip` 内部嵌套函数 |
| 167 | `allow_port` | 防火墙 | 非交互（修改默认策略） | `install_singbox`, `change_config`, `disable_open_sub`, `add_*` | **安全改造**：禁止修改默认策略与 Zone Target，仅增量放行指定端口 |
| 219 | `install_singbox` | 核心安装 | 非交互（含 `nginx_port` 计算与 `chmod 777`） | `auto_install`, `menu(1)` | **适配复用**：保留目录/二进制/密钥/JSON 生成，隔离 `nginx_port` 与 `chmod 777` |
| 446 | `main_systemd_services` | 守护进程 | 非交互 | `auto_install`, `menu(1)`, `manage_argo(5)` | 拆分为 `install_singbox_service` 与 `install_argo_service` |
| 500 | `alpine_openrc_services` | 守护进程 | 非交互 | `auto_install`, `menu(1)`, `manage_argo(5)` | 首期面向 Debian/systemd，保留扩展接口 |
| 526 | `get_info` | 节点链接 | 非交互（含 `sleep` 与 Nginx 输出） | `auto_install`, `menu(1)` | **改造复用**：仅生成并更新 `url.txt`，剥离 `qrencode` 与 Nginx/sublink 输出 |
| 596 | `add_nginx_conf` | Nginx 配置 | 非交互（**pkill nginx**） | `auto_install`, `menu(1)` | **默认禁止调用（Nginx 边界）** |
| 677 | `get_current_uuid` | 配置读取 | 非交互 | `add_socks5_inbound`, `add_anytls` | 直接复用 |
| 689 | `manage_service` | 服务控制 | 非交互（**存在传参 Bug**） | `start_*`, `stop_*`, `restart_*`, `add_nginx_conf` | **不建议直接复用**：Rust 直接执行 `systemctl` 控制 `sing-box`/`argo` |
| 728–733 | `start_singbox` / `stop_singbox` / `restart_singbox` / `start_argo` / `stop_argo` / `restart_argo` | 服务控制别名 | 非交互 | 多处 | 由安全 `systemctl` 封装替代 |
| 734–735 | `start_nginx` / `restart_nginx` | Nginx 控制 | 非交互 | `add_nginx_conf`, `disable_open_sub` | **禁止调用（Nginx 边界）** |
| 738 | `uninstall_singbox` | 卸载 | **交互式（含 Nginx 卸载询问）** | `menu(2)` | **禁止原样调用**；适配安全卸载（绝不碰 Nginx） |
| 768 | `create_shortcut` | 快捷方式 | 非交互 | `auto_install`, `menu(1)` | 可选；若保留需注意 `/usr/bin/sb` 指向 `main` 远程脚本 |
| 779 | `change_hosts` | Alpine 适配 | 非交互 | `auto_install`, `menu(1)` | Debian 首期不调用 |
| 786 | `auto_install` | 自动安装 | 非交互（**含 apt upgrade 与 Nginx**） | `-i` | **禁止原样调用**；由 proxy-only 安装向导编排 |
| 817 | `auto_uninstall` | 自动卸载 | 非交互（**强制卸载 Nginx**） | `-u` | **禁止原样调用** |
| 859 | `change_config` | 节点编辑 | **强交互菜单** | `menu(6)` | **拆解重构**：端口/UUID/SNI/HY2跳跃/IPv4-IPv6/eSIM 转为非交互原子操作 |
| 1026–1027 | `depend` / `start` | OpenRC 片段 | N/A（`IEOF` heredoc 内文本） | 写入 `/etc/init.d/iptables` | 非脚本运行时函数，仅用于 Alpine |
| 1125 | `set_jetpac_esim` | 免流配置 | **强交互循环** | `change_config(9)` | 逻辑复用（参数化域名 + 证书重建 + `url.txt` 同步 + `ConfigTransaction`） |
| 1248 | `disable_open_sub` | 订阅管理 | 交互式（纯 Nginx 操作） | `menu(7)` | **完全排除（Nginx 边界）** |
| 1326 | `manage_singbox` | 服务菜单 | 交互式 | `menu(3)` | GUI `Service Manager` 直接替代 |
| 1351 | `manage_argo` | Argo 菜单 | 交互式 | `menu(4)` | 拆解为非交互子动作（控制/固定隧道/临时隧道） |
| 1442 | `get_quick_tunnel` | Argo 临时域名 | 非交互（含 `sleep` 循环） | `manage_argo`, `change_config(1.4)`, `-r` | 复用日志提取逻辑 |
| 1462 | `change_argo_domain` | 更新 VMess 域名 | 非交互 | `manage_argo`, `change_config(1.4)`, `-r` | 复用逻辑（需通过 `ConfigTransaction` 保证原子性） |
| 1479 | `check_nodes` | 节点查看 | 非交互（含 Nginx 订阅与 `sublink`） | `change_config(7,8)`, `menu(5)`, `-c` | **不直接复用**：GUI 优先读 `inbounds.json` + `url.txt` 解析 |
| 1521 | `change_cfip` | 优选域名 | **强交互循环（含拼写 Bug）** | `change_config(6)` | 复用解析/校验/替换 `vmess://` `.add` `.port` 的逻辑 |
| 1675 | `warp_manage` | 分流菜单 | 交互式 | `menu(8)` | GUI `Routing` 替代 |
| 1719 | `add_rule_menu` | 添加分流 | **交互式（含 jq 覆盖 Bug）** | `warp_manage(1)` | 修复 `jq` 逻辑后通过 `ConfigTransaction` 实现 |
| 1803 | `set_global_outbound` | 全局代理 | **交互式（直接 `rm -rf`）** | `add_rule_menu(10)` | 增加确认、完整备份与 `ConfigTransaction` |
| 1840 | `restore_direct_outbound` | 恢复直连 | 非交互（末尾递归 `warp_manage`） | `add_rule_menu(11)` | 复用恢复逻辑，去除尾部菜单递归 |
| 1901 | `delete_rule_menu` | 删除分流 | 交互式 | `warp_manage(2)` | 参数化规则 tag 删除 |
| 1923 | `add_socks5_proxy` | 添加出站 | 交互式（含外网测试提示） | `warp_manage(3)` | GUI 表单解析 URI + 可选连通性探测 + 写入 `outbounds.json` |
| 2012 | `delete_socks5_proxy` | 删除出站 | 交互式 | `warp_manage(4)` | 参数化按 tag 删除出站及关联规则 |
| 2042 | `proto_exists` | 协议检查 | 非交互 | `add_*`, `remove_*` | 直接复用（只读） |
| 2048 | `remove_url_by_tag` | 清理链接 | 非交互 | `remove_*` | 复用清理逻辑 |
| 2054 | `update_sub` | 更新 `sub.txt` | 非交互 | `add_*`, `remove_*` | 可选同步更新 `sub.txt` |
| 2061 | `add_socks5_inbound` | 添加 Socks5 | 交互式 | `manage_protocols(1)` | 参数化（端口/用户名/密码）复用 |
| 2156 | `remove_socks5_inbound` | 删除 Socks5 | 非交互 | `manage_protocols(2)` | 直接复用（加 `ConfigTransaction`） |
| 2174 | `add_anytls` | 添加 AnyTLS | 交互式 | `manage_protocols(3)` | 参数化（端口/密码）复用 |
| 2250 | `remove_anytls` | 删除 AnyTLS | 非交互 | `manage_protocols(4)` | 直接复用（加 `ConfigTransaction`） |
| 2268 | `add_ss2022` | 添加 SS2022 | 交互式 | `manage_protocols(5)` | 参数化（端口/加密方式/密钥）复用 |
| 2352 | `remove_ss2022` | 删除 SS2022 | 非交互 | `manage_protocols(6)` | 直接复用（加 `ConfigTransaction`） |
| 2370 | `show_extra_proto_status` | 额外协议状态 | 非交互（输出明文密码） | `manage_protocols` | 仅展示参考；GUI 从 `inbounds.json` 结构化读取并脱敏 |
| 2409 | `manage_protocols` | 协议菜单 | 交互式 | `menu(9)` | GUI `Protocol Manager` 替代 |
| 2450 | `menu` | 主菜单 | 终端渲染 | 主循环 | 不复用 |

---

## 2. 主调用关系图

```mermaid
flowchart TD
    Entry["CLI Entry ($1)"]
    Entry -->|"-i / --install"| AutoInstall["auto_install()"]
    Entry -->|"-u / --uninstall"| AutoUninstall["auto_uninstall() [EXCLUDED: Nginx]"]
    Entry -->|"-c / --check"| CheckNodes["check_nodes()"]
    Entry -->|"-r / --restart"| QuickTunnel["get_quick_tunnel() -> change_argo_domain()"]
    Entry -->|"(empty)"| MainMenu["menu() loop"]

    AutoInstall --> Pkg["manage_packages() [SIDE EFFECT: apt upgrade + nginx]"]
    AutoInstall --> InstallSB["install_singbox()"]
    AutoInstall --> Systemd["main_systemd_services()"]
    AutoInstall --> GetInfo["get_info()"]
    AutoInstall --> NginxConf["add_nginx_conf() [EXCLUDED: pkill nginx]"]
    AutoInstall --> Shortcut["create_shortcut()"]

    InstallSB --> AllowPort["allow_port() [SIDE EFFECT: firewall policy]"]
    GetInfo --> RealIP["get_realip()"]
    GetInfo --> RestartArgo["restart_argo()"]

    MainMenu -->|"1"| AutoInstallLike["manage_packages -> install_singbox -> services -> get_info -> add_nginx_conf"]
    MainMenu -->|"2"| Uninstall["uninstall_singbox() [SIDE EFFECT: nginx prompt]"]
    MainMenu -->|"3"| ManageSB["manage_singbox() -> start/stop/restart_singbox()"]
    MainMenu -->|"4"| ManageArgo["manage_argo() -> start/stop/restart_argo / get_quick_tunnel / change_argo_domain"]
    MainMenu -->|"5"| CheckNodes
    MainMenu -->|"6"| ChangeCfg["change_config() -> change_cfip / set_jetpac_esim / allow_port"]
    MainMenu -->|"7"| DisableSub["disable_open_sub() [EXCLUDED: Nginx]"]
    MainMenu -->|"8"| Warp["warp_manage() -> add_rule_menu / delete_rule_menu / add_socks5_proxy / delete_socks5_proxy"]
    Warp -->|"10"| GlobalOut["set_global_outbound() [SIDE EFFECT: rm route & endpoints]"]
    Warp -->|"11"| RestoreDirect["restore_direct_outbound()"]
    MainMenu -->|"9"| ManageProto["manage_protocols() -> add/remove socks5/anytls/ss2022"]
    MainMenu -->|"10"| SSHTool["curl ssh_tool.eooce.com | bash [EXCLUDED]"]
```

---

## 3. 复用与隔离结论

- **只读探测**：GUI 优先通过 Rust SSH/SFTP 读取 `/etc/sing-box/conf/*.json`、`url.txt`、`argo.log`、`systemctl status`，不运行交互式脚本。
- **可直接作为逻辑模板复用的函数**：`install_singbox`（剥离 `nginx_port`）、`get_current_uuid`、`get_quick_tunnel`、`change_argo_domain`、`set_jetpac_esim`、`change_cfip`（修复默认域名拼写）、`restore_direct_outbound`、`proto_exists`、`remove_url_by_tag`、`add_socks5_inbound` / `remove_socks5_inbound`、`add_anytls` / `remove_anytls`、`add_ss2022` / `remove_ss2022`。
- **绝对禁止调用的函数**：`check_nginx`、`add_nginx_conf`、`start_nginx`、`restart_nginx`、`disable_open_sub`、`auto_uninstall`、菜单 10 (`ssh_tool.eooce.com`)。
