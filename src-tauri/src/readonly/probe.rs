use super::models::*;
use super::parsers::*;
use crate::error::AppError;
use crate::ssh::SshManager;

const CONF_FILE_NAMES: [&str; 7] = [
    "inbounds.json",
    "outbounds.json",
    "endpoints.json",
    "route.json",
    "dns.json",
    "ntp.json",
    "log.json",
];

const CHECK_COMMANDS: [&str; 9] = [
    "curl",
    "jq",
    "openssl",
    "tar",
    "lsof",
    "ss",
    "iptables",
    "ufw",
    "firewall-cmd",
];

/// 执行全套只读探测（Phase 2：绝不执行任何写入、安装或服务控制）
pub async fn collect_readonly_snapshot(ssh: &SshManager) -> Result<ServerReadonlySnapshot, AppError> {
    let probe_script = r#"
echo "===ARCH==="
uname -m
echo "===OS==="
cat /etc/os-release 2>/dev/null || true
echo "===SYSTEMD==="
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  echo "yes"
  systemctl is-system-running 2>/dev/null || true
else
  echo "no"
  echo "unavailable"
fi
echo "===FILES==="
[ -d /etc/sing-box ] && echo "dir=1" || echo "dir=0"
[ -x /etc/sing-box/sing-box ] && echo "sb=1" || echo "sb=0"
[ -x /etc/sing-box/argo ] && echo "argo=1" || echo "argo=0"
[ -f /etc/sing-box/url.txt ] && echo "url=1" || echo "url=0"
ls -1 /etc/sing-box/conf/*.json 2>/dev/null || true
echo "===COMMANDS==="
for c in curl jq openssl tar lsof ss iptables ufw firewall-cmd; do
  p=$(command -v "$c" 2>/dev/null || true)
  echo "$c=$p"
done
echo "===PORTS==="
ss -tulnp 2>/dev/null || ss -tuln 2>/dev/null || true
echo "===PUBLIC_IP==="
echo "v4=$(curl -4 -sm 2 ip.sb 2>/dev/null || true)"
echo "v6=$(curl -6 -sm 2 ip.sb 2>/dev/null || true)"
echo "===VERSIONS==="
if [ -x /etc/sing-box/sing-box ]; then /etc/sing-box/sing-box version 2>/dev/null | head -n 1 || true; fi
if [ -x /etc/sing-box/argo ]; then /etc/sing-box/argo version 2>/dev/null | head -n 1 || true; fi
echo "===SB_SERVICE==="
systemctl is-active sing-box 2>/dev/null || true
systemctl is-enabled sing-box 2>/dev/null || true
[ -f /etc/systemd/system/sing-box.service ] && echo "unit=1" || echo "unit=0"
systemctl status sing-box --no-pager -n 10 2>/dev/null || true
echo "===ARGO_SERVICE==="
systemctl is-active argo 2>/dev/null || true
systemctl is-enabled argo 2>/dev/null || true
[ -f /etc/systemd/system/argo.service ] && echo "unit=1" || echo "unit=0"
systemctl status argo --no-pager -n 10 2>/dev/null || true
echo "===SB_CHECK==="
if [ -x /etc/sing-box/sing-box ] && [ -d /etc/sing-box/conf ]; then
  if /etc/sing-box/sing-box check -C /etc/sing-box/conf 2>&1; then
    echo "__CHECK_OK__"
  else
    echo "__CHECK_FAIL__"
  fi
fi
"#;

    let out = ssh.exec_readonly(probe_script).await?;
    let sections = split_sections(&out.stdout);

    let kernel_arch = sections
        .get("ARCH")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let eooce_arch = map_eooce_arch(&kernel_arch);

    let (os_pretty_name, os_id, os_version_id) =
        parse_os_release(sections.get("OS").map(String::as_str).unwrap_or(""));

    let systemd_lines: Vec<&str> = sections
        .get("SYSTEMD")
        .map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default();
    let systemd_available = systemd_lines.first().copied() == Some("yes");
    let systemd_state = systemd_lines
        .get(1)
        .copied()
        .unwrap_or("unknown")
        .to_string();

    let mut singbox_dir_exists = false;
    let mut singbox_binary_exists = false;
    let mut argo_binary_exists = false;
    let mut url_txt_exists = false;
    let mut conf_files = Vec::new();
    if let Some(files_sec) = sections.get("FILES") {
        for line in files_sec.lines().map(str::trim).filter(|l| !l.is_empty()) {
            match line {
                "dir=1" => singbox_dir_exists = true,
                "sb=1" => singbox_binary_exists = true,
                "argo=1" => argo_binary_exists = true,
                "url=1" => url_txt_exists = true,
                _ if line.ends_with(".json") => {
                    if let Some(fname) = line.rsplit('/').next() {
                        conf_files.push(fname.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    let mut cmd_map = std::collections::HashMap::new();
    if let Some(cmds_sec) = sections.get("COMMANDS") {
        for line in cmds_sec.lines().map(str::trim) {
            if let Some((k, v)) = line.split_once('=') {
                cmd_map.insert(k.to_string(), v.to_string());
            }
        }
    }
    let commands = CHECK_COMMANDS
        .iter()
        .map(|&name| {
            let path = cmd_map.get(name).cloned().unwrap_or_default();
            CommandCheck {
                name: name.to_string(),
                available: !path.is_empty(),
                path,
            }
        })
        .collect();

    let listening_ports = parse_ss_listening_ports(
        sections.get("PORTS").map(String::as_str).unwrap_or(""),
    );

    let mut public_ipv4 = String::new();
    let mut public_ipv6 = String::new();
    if let Some(ip_sec) = sections.get("PUBLIC_IP") {
        for line in ip_sec.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("v4=") {
                public_ipv4 = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("v6=") {
                public_ipv6 = v.trim().to_string();
            }
        }
    }

    let ver_lines: Vec<&str> = sections
        .get("VERSIONS")
        .map(|s| s.lines().map(str::trim).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default();
    let singbox_version = ver_lines.first().copied().unwrap_or("").to_string();
    let argo_version = ver_lines.get(1).copied().unwrap_or("").to_string();

    // 通过 SFTP 只读拉取单位文件与配置文件
    let sb_unit = ssh
        .sftp_read_text("/etc/systemd/system/sing-box.service", 64 * 1024)
        .await
        .ok()
        .unwrap_or_default();
    let argo_unit = ssh
        .sftp_read_text("/etc/systemd/system/argo.service", 64 * 1024)
        .await
        .ok()
        .unwrap_or_default();
    let tunnel_yml = ssh
        .sftp_read_text("/etc/sing-box/tunnel.yml", 64 * 1024)
        .await
        .ok()
        .unwrap_or_default();
    let argo_log_tail = ssh
        .exec_readonly("tail -n 120 /etc/sing-box/argo.log 2>/dev/null || true")
        .await
        .map(|o| o.stdout)
        .unwrap_or_default();

    let singbox_status = parse_service_section(
        "sing-box",
        singbox_binary_exists,
        sections.get("SB_SERVICE").map(String::as_str).unwrap_or(""),
        &sb_unit,
        false,
    );
    let argo_status = parse_service_section(
        "argo",
        argo_binary_exists,
        sections.get("ARGO_SERVICE").map(String::as_str).unwrap_or(""),
        &argo_unit,
        true,
    );
    let argo_tunnel = parse_argo_tunnel_status(&argo_unit, &argo_log_tail, &tunnel_yml);

    let (config_check_ok, config_check_message) = parse_sb_check(
        sections.get("SB_CHECK").map(String::as_str).unwrap_or(""),
    );

    let mut config_files = Vec::new();
    let mut conf_raw_map = std::collections::HashMap::new();
    for name in CONF_FILE_NAMES {
        let path = format!("/etc/sing-box/conf/{name}");
        let content = if singbox_dir_exists {
            ssh.sftp_read_text(&path, 512 * 1024).await.ok()
        } else {
            None
        };
        if let Some(ref raw) = content {
            conf_raw_map.insert(name.to_string(), raw.clone());
        }
        config_files.push(parse_config_file_entry(name, &path, content));
    }

    let url_txt = if url_txt_exists {
        ssh.sftp_read_text("/etc/sing-box/url.txt", 256 * 1024)
            .await
            .ok()
            .unwrap_or_default()
    } else {
        String::new()
    };

    let singbox_running = singbox_status.active_state == "active";
    let (nodes, unlinked_urls) = match conf_raw_map.get("inbounds.json") {
        Some(inbounds_raw) => {
            parse_nodes_from_inbounds_and_urls(inbounds_raw, &url_txt, singbox_running, &listening_ports)
        }
        None => (Vec::new(), Vec::new()),
    };

    let routing = parse_routing_overview(
        conf_raw_map.get("route.json").map(String::as_str),
        conf_raw_map.get("outbounds.json").map(String::as_str),
        conf_raw_map.get("endpoints.json").map(String::as_str),
    );

    let environment = EnvironmentProbe {
        os_pretty_name,
        os_id,
        os_version_id,
        kernel_arch,
        eooce_arch,
        systemd_available,
        systemd_state,
        singbox_dir_exists,
        singbox_binary_exists,
        argo_binary_exists,
        url_txt_exists,
        public_ipv4,
        public_ipv6,
        commands,
        conf_files,
        listening_ports,
    };

    let services = ServiceOverview {
        singbox: singbox_status,
        argo: argo_status,
        singbox_version,
        argo_version,
        argo_tunnel,
        config_check_ok,
        config_check_message,
    };

    let installed = singbox_binary_exists || singbox_dir_exists;

    Ok(ServerReadonlySnapshot {
        fetched_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        installed,
        environment,
        services,
        nodes,
        unlinked_urls,
        config_files,
        routing,
    })
}

pub async fn read_remote_logs(
    ssh: &SshManager,
    source: &str,
    tail_lines: u32,
) -> Result<RemoteLogsResult, AppError> {
    let n = tail_lines.clamp(10, 1000);
    let cmd = match source {
        "sing-box" | "sb.log" => format!("tail -n {n} /etc/sing-box/sb.log 2>/dev/null || true"),
        "argo" | "argo.log" => format!("tail -n {n} /etc/sing-box/argo.log 2>/dev/null || true"),
        "journal-sing-box" => {
            format!("journalctl -u sing-box -n {n} --no-pager 2>/dev/null || true")
        }
        "journal-argo" => format!("journalctl -u argo -n {n} --no-pager 2>/dev/null || true"),
        _ => return Err(AppError::Validation("不支持的日志来源".into())),
    };

    let out = ssh.exec_readonly(&cmd).await?;
    let raw_line_count = out.stdout.lines().count();
    let (lines, redacted_count) = redact_remote_log_lines(&out.stdout);
    Ok(RemoteLogsResult {
        source: source.to_string(),
        lines,
        raw_line_count,
        redacted_count,
    })
}

fn split_sections(raw: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let mut current_key = String::new();
    let mut buf = String::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("===") && trimmed.ends_with("===") && trimmed.len() > 6 {
            if !current_key.is_empty() {
                map.insert(current_key.clone(), buf.clone());
            }
            current_key = trimmed[3..trimmed.len() - 3].to_string();
            buf.clear();
        } else if !current_key.is_empty() {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    if !current_key.is_empty() {
        map.insert(current_key, buf);
    }
    map
}

fn parse_service_section(
    name: &str,
    installed: bool,
    sec: &str,
    unit_content: &str,
    mask_token: bool,
) -> ServiceUnitStatus {
    let mut lines = sec.lines();
    let active_state = lines
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string();
    let enabled_state = lines
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string();
    let unit_exists = lines.next().map(str::trim) == Some("unit=1");
    let status_output = lines.collect::<Vec<_>>().join("\n");

    let mut exec_start = parse_exec_start_from_unit(unit_content);
    if mask_token {
        exec_start = mask_argo_exec_start(&exec_start);
    }

    ServiceUnitStatus {
        name: name.to_string(),
        installed,
        active_state,
        enabled_state,
        unit_exists,
        exec_start,
        status_output,
    }
}

fn parse_sb_check(sec: &str) -> (Option<bool>, String) {
    let trimmed = sec.trim();
    if trimmed.is_empty() {
        return (None, "未安装或无配置目录".to_string());
    }
    if let Some(msg) = trimmed.strip_suffix("__CHECK_OK__") {
        let msg = msg.trim();
        return (
            Some(true),
            if msg.is_empty() {
                "sing-box check 配置校验通过".to_string()
            } else {
                msg.to_string()
            },
        );
    }
    if let Some(msg) = trimmed.strip_suffix("__CHECK_FAIL__") {
        return (Some(false), msg.trim().to_string());
    }
    (None, trimmed.to_string())
}
