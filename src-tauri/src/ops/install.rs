use super::node_ops::encode_sub_txt;
use super::service_ops::build_quick_argo_service;
use super::validation::{build_safe_firewall_preview, build_safe_firewall_script, validate_domain, validate_port};
use crate::error::AppError;
use crate::readonly::models::EnvironmentProbe;
use crate::readonly::parsers::extract_latest_trycloudflare_domain;
use crate::ssh::SshManager;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::info;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallOptions {
    pub vless_port: u16,
    pub tuic_port: Option<u16>,
    pub hy2_port: Option<u16>,
    pub argo_port: Option<u16>,
    pub reality_sni: Option<String>,
    pub cf_ip: Option<String>,
    pub cf_port: Option<u16>,
    pub install_missing_deps: bool,
    pub apply_firewall: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallPlanPreview {
    pub proxy_only: bool,
    pub nginx_untouched: bool,
    pub apt_upgrade_skipped: bool,
    pub eooce_arch: String,
    pub vless_port: u16,
    pub tuic_port: u16,
    pub hy2_port: u16,
    pub argo_port: u16,
    pub reality_sni: String,
    pub cf_ip: String,
    pub cf_port: u16,
    pub missing_deps: Vec<String>,
    pub port_conflicts: Vec<u16>,
    pub files_to_create: Vec<String>,
    pub firewall_commands_preview: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallExecutionResult {
    pub success: bool,
    pub vless_port: u16,
    pub tuic_port: u16,
    pub hy2_port: u16,
    pub argo_port: u16,
    pub argo_domain: String,
    pub singbox_active: bool,
    pub argo_active: bool,
    pub warnings: Vec<String>,
}

fn resolve_ports(opts: &InstallOptions) -> Result<(u16, u16, u16, u16), AppError> {
    let vless = validate_port(opts.vless_port)?;
    let tuic = validate_port(opts.tuic_port.unwrap_or_else(|| vless.saturating_add(2)))?;
    let hy2 = validate_port(opts.hy2_port.unwrap_or_else(|| vless.saturating_add(3)))?;
    let argo = validate_port(opts.argo_port.unwrap_or(8001))?;

    let all = [vless, tuic, hy2, argo];
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            if all[i] == all[j] {
                return Err(AppError::Validation(format!("安装端口不能重复: {}", all[i])));
            }
        }
    }
    Ok((vless, tuic, hy2, argo))
}

pub fn build_install_plan(
    env: &EnvironmentProbe,
    opts: &InstallOptions,
) -> Result<InstallPlanPreview, AppError> {
    if env.eooce_arch == "unsupported" {
        return Err(AppError::Validation(format!(
            "不支持的 CPU 架构: {}",
            env.kernel_arch
        )));
    }
    let (vless, tuic, hy2, argo) = resolve_ports(opts)?;
    let reality_sni = match &opts.reality_sni {
        Some(s) if !s.trim().is_empty() => validate_domain(s)?,
        _ => "www.iij.ad.jp".to_string(),
    };
    let cf_ip = match &opts.cf_ip {
        Some(s) if !s.trim().is_empty() => validate_domain(s)?,
        _ => "cdns.doon.eu.org".to_string(),
    };
    let cf_port = validate_port(opts.cf_port.unwrap_or(443))?;

    let needed = ["curl", "jq", "openssl"];
    let missing_deps = needed
        .iter()
        .filter(|&&name| {
            !env.commands
                .iter()
                .any(|c| c.name == name && c.available)
        })
        .map(|s| s.to_string())
        .collect();

    let listening: std::collections::HashSet<u16> =
        env.listening_ports.iter().map(|p| p.port).collect();
    let port_conflicts = [vless, tuic, hy2, argo]
        .into_iter()
        .filter(|p| listening.contains(p))
        .collect();

    let files_to_create = vec![
        "/etc/sing-box/sing-box".into(),
        "/etc/sing-box/argo".into(),
        "/etc/sing-box/private.key".into(),
        "/etc/sing-box/cert.pem".into(),
        "/etc/sing-box/conf/log.json".into(),
        "/etc/sing-box/conf/ntp.json".into(),
        "/etc/sing-box/conf/dns.json".into(),
        "/etc/sing-box/conf/inbounds.json".into(),
        "/etc/sing-box/conf/outbounds.json".into(),
        "/etc/sing-box/conf/endpoints.json".into(),
        "/etc/sing-box/conf/route.json".into(),
        "/etc/sing-box/url.txt".into(),
        "/etc/sing-box/sub.txt".into(),
        "/etc/systemd/system/sing-box.service".into(),
        "/etc/systemd/system/argo.service".into(),
    ];

    let firewall_commands_preview =
        build_safe_firewall_preview(&[(vless, "tcp"), (tuic, "udp"), (hy2, "udp")]);

    Ok(InstallPlanPreview {
        proxy_only: true,
        nginx_untouched: true,
        apt_upgrade_skipped: true,
        eooce_arch: env.eooce_arch.clone(),
        vless_port: vless,
        tuic_port: tuic,
        hy2_port: hy2,
        argo_port: argo,
        reality_sni,
        cf_ip,
        cf_port,
        missing_deps,
        port_conflicts,
        files_to_create,
        firewall_commands_preview,
    })
}

pub fn build_singbox_systemd_unit() -> &'static str {
    "[Unit]\n\
Description=sing-box service\n\
Documentation=https://sing-box.sagernet.org\n\
After=network.target nss-lookup.target\n\
\n\
[Service]\n\
User=root\n\
WorkingDirectory=/etc/sing-box\n\
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW\n\
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW\n\
ExecStart=/etc/sing-box/sing-box run -C /etc/sing-box/conf\n\
ExecReload=/bin/kill -HUP $MAINPID\n\
Restart=on-failure\n\
RestartSec=10\n\
LimitNOFILE=infinity\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
}

pub async fn execute_proxy_only_install(
    ssh: &SshManager,
    opts: InstallOptions,
) -> Result<InstallExecutionResult, AppError> {
    let env = crate::readonly::collect_readonly_snapshot(ssh).await?;
    if env.installed {
        return Err(AppError::Validation(
            "检测到服务器已存在 sing-box 环境，禁止重复覆盖安装".into(),
        ));
    }
    if !env.environment.systemd_available {
        return Err(AppError::Validation("当前服务器不支持 systemd".into()));
    }

    let plan = build_install_plan(&env.environment, &opts)?;
    if !plan.port_conflicts.is_empty() {
        return Err(AppError::Validation(format!(
            "以下端口已被占用，请更换端口: {:?}",
            plan.port_conflicts
        )));
    }

    let mut warnings = Vec::new();

    // 1. 仅在缺少必要工具且用户明确允许时安装最小依赖（绝不执行 apt upgrade，绝不安装 nginx）
    if !plan.missing_deps.is_empty() {
        if !opts.install_missing_deps {
            return Err(AppError::Validation(format!(
                "缺少必要依赖 {:?}，请先勾选安装缺失依赖",
                plan.missing_deps
            )));
        }
        let pkgs = plan.missing_deps.join(" ");
        let dep_cmd = format!(
            "if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y {pkgs}; else echo 'NO_APT'; exit 1; fi"
        );
        let dep_out = ssh.exec_command(&dep_cmd, None).await?;
        if dep_out.exit_code != Some(0) {
            return Err(AppError::Ssh(format!(
                "安装缺失依赖失败: {} {}",
                dep_out.stdout.trim(),
                dep_out.stderr.trim()
            )));
        }
    }

    // 2. 创建目录、下载 eooce 预编译二进制、生成密钥与证书（目录 750、私钥 600）
    let arch = &plan.eooce_arch;
    let prep_script = format!(
        "set -e\n\
mkdir -p /etc/sing-box/conf /etc/sing-box/backups\n\
chmod 750 /etc/sing-box /etc/sing-box/conf /etc/sing-box/backups\n\
curl -fsSL -o /etc/sing-box/sing-box https://{arch}.eooce.com/sb\n\
curl -fsSL -o /etc/sing-box/argo https://{arch}.eooce.com/bot\n\
chmod +x /etc/sing-box/sing-box /etc/sing-box/argo\n\
openssl ecparam -genkey -name prime256v1 -out /etc/sing-box/private.key 2>/dev/null\n\
chmod 600 /etc/sing-box/private.key\n\
openssl req -new -x509 -days 3650 -key /etc/sing-box/private.key -out /etc/sing-box/cert.pem -subj \"/CN=bing.com\" 2>/dev/null\n\
UUID=$(cat /proc/sys/kernel/random/uuid)\n\
KP=$(/etc/sing-box/sing-box generate reality-keypair)\n\
PRIV=$(echo \"$KP\" | awk '/PrivateKey:/ {{print $2}}')\n\
PUB=$(echo \"$KP\" | awk '/PublicKey:/ {{print $2}}')\n\
FP=$(openssl x509 -noout -fingerprint -sha256 -in /etc/sing-box/cert.pem | cut -d'=' -f2 | sed 's/:/%3A/g')\n\
DNS_STRAT=$(ping -c 1 -W 3 8.8.8.8 >/dev/null 2>&1 && echo prefer_ipv4 || (ping -c 1 -W 3 2001:4860:4860::8888 >/dev/null 2>&1 && echo prefer_ipv6 || echo prefer_ipv4))\n\
ISP=$(curl -sm 3 -H 'User-Agent: Mozilla/5.0' https://api.ip.sb/geoip | tr -d '\\n' | awk -F\\\" '{{c=\"\";i=\"\";for(x=1;x<=NF;x++){{if($x==\"country_code\")c=$(x+2);if($x==\"isp\")i=$(x+2)}};if(c&&i)print c\"-\"i}}' | sed 's/ /_/g' || hostname)\n\
[ -z \"$ISP\" ] && ISP=$(hostname)\n\
echo \"UUID=$UUID\"\n\
echo \"PRIV=$PRIV\"\n\
echo \"PUB=$PUB\"\n\
echo \"FP=$FP\"\n\
echo \"DNS=$DNS_STRAT\"\n\
echo \"ISP=$ISP\"\n"
    );

    let prep_out = ssh.exec_command(&prep_script, None).await?;
    if prep_out.exit_code != Some(0) {
        return Err(AppError::Ssh(format!(
            "下载核心二进制或生成密钥失败: {} {}",
            prep_out.stdout.trim(),
            prep_out.stderr.trim()
        )));
    }

    let mut uuid = String::new();
    let mut priv_key = String::new();
    let mut pub_key = String::new();
    let mut cert_fp = String::new();
    let mut dns_strategy = "prefer_ipv4".to_string();
    let mut isp = "SingBox".to_string();

    for line in prep_out.stdout.lines() {
        if let Some(v) = line.strip_prefix("UUID=") {
            uuid = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PRIV=") {
            priv_key = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PUB=") {
            pub_key = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("FP=") {
            cert_fp = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("DNS=") {
            if !v.trim().is_empty() {
                dns_strategy = v.trim().to_string();
            }
        } else if let Some(v) = line.strip_prefix("ISP=") {
            if !v.trim().is_empty() {
                isp = v.trim().to_string();
            }
        }
    }

    if uuid.is_empty() || priv_key.is_empty() || pub_key.is_empty() {
        return Err(AppError::Config("远程生成 UUID 或 Reality 密钥对失败".into()));
    }

    // 3. 在 Rust 中构造全部 7 个配置文件（保证严格遵循 eooce 参数结构与有效 JSON）
    let log_json = serde_json::to_string_pretty(&json!({
        "log": {
            "disabled": false,
            "level": "error",
            "output": "/etc/sing-box/sb.log",
            "timestamp": true
        }
    }))
    .unwrap();

    let ntp_json = serde_json::to_string_pretty(&json!({
        "ntp": {
            "enabled": true,
            "server": "time.apple.com",
            "server_port": 123,
            "interval": "60m"
        }
    }))
    .unwrap();

    let dns_json = serde_json::to_string_pretty(&json!({
        "dns": {
            "servers": [{ "tag": "local", "type": "local" }],
            "strategy": dns_strategy
        }
    }))
    .unwrap();

    let inbounds_json = serde_json::to_string_pretty(&json!({
        "inbounds": [
            {
                "type": "vless",
                "tag": "vless-reality",
                "listen": "::",
                "listen_port": plan.vless_port,
                "users": [{ "uuid": uuid, "flow": "xtls-rprx-vision" }],
                "tls": {
                    "enabled": true,
                    "server_name": plan.reality_sni,
                    "reality": {
                        "enabled": true,
                        "handshake": { "server": plan.reality_sni, "server_port": 443 },
                        "private_key": priv_key,
                        "short_id": [""]
                    }
                }
            },
            {
                "type": "vmess",
                "tag": "vmess-ws",
                "listen": "::",
                "listen_port": plan.argo_port,
                "users": [{ "uuid": uuid }],
                "transport": {
                    "type": "ws",
                    "path": "/vmess-argo",
                    "early_data_header_name": "Sec-WebSocket-Protocol"
                }
            },
            {
                "type": "hysteria2",
                "tag": "hysteria2",
                "listen": "::",
                "listen_port": plan.hy2_port,
                "users": [{ "password": uuid }],
                "ignore_client_bandwidth": false,
                "masquerade": "https://bing.com",
                "tls": {
                    "enabled": true,
                    "alpn": ["h3"],
                    "min_version": "1.3",
                    "max_version": "1.3",
                    "certificate_path": "/etc/sing-box/cert.pem",
                    "key_path": "/etc/sing-box/private.key"
                }
            },
            {
                "type": "tuic",
                "tag": "tuic",
                "listen": "::",
                "listen_port": plan.tuic_port,
                "users": [{ "uuid": uuid, "password": uuid }],
                "congestion_control": "bbr",
                "tls": {
                    "enabled": true,
                    "alpn": ["h3"],
                    "certificate_path": "/etc/sing-box/cert.pem",
                    "key_path": "/etc/sing-box/private.key"
                }
            }
        ]
    }))
    .unwrap();

    let outbounds_json = serde_json::to_string_pretty(&json!({
        "outbounds": [{ "type": "direct", "tag": "direct" }]
    }))
    .unwrap();

    let endpoints_json = serde_json::to_string_pretty(&json!({
        "endpoints": [{
            "type": "wireguard",
            "tag": "wireguard-out",
            "mtu": 1280,
            "address": ["172.16.0.2/32", "2606:4700:110:8dfe:d141:69bb:6b80:925/128"],
            "private_key": "YFYOAdbw1bKTHlNNi+aEjBM3BO7unuFC5rOkMRAz9XY=",
            "peers": [{
                "address": "engage.cloudflareclient.com",
                "port": 2408,
                "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "allowed_ips": ["0.0.0.0/0", "::/0"],
                "reserved": [78, 135, 76]
            }]
        }]
    }))
    .unwrap();

    let route_json = serde_json::to_string_pretty(&json!({
        "route": {
            "rule_set": [
                {"tag":"gemini","type":"remote","format":"binary","url":"https://main.ssss.nyc.mn/gemini.srs","download_detour":"direct"},
                {"tag":"claude","type":"remote","format":"binary","url":"https://main.ssss.nyc.mn/claude.srs","download_detour":"direct"},
                {"tag":"openai","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/openai.srs","download_detour":"direct"},
                {"tag":"tiktok","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/tiktok.srs","download_detour":"direct"},
                {"tag":"twitter","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/twitter.srs","download_detour":"direct"},
                {"tag":"google","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/google.srs","download_detour":"direct"},
                {"tag":"telegram","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/telegram.srs","download_detour":"direct"},
                {"tag":"youtube","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/youtube.srs","download_detour":"direct"},
                {"tag":"netflix","type":"remote","format":"binary","url":"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo-lite/geosite/netflix.srs","download_detour":"direct"}
            ],
            "rules": [{"rule_set": []}],
            "final": "direct"
        }
    }))
    .unwrap();

    for (p, c) in [
        ("/etc/sing-box/conf/log.json", log_json),
        ("/etc/sing-box/conf/ntp.json", ntp_json),
        ("/etc/sing-box/conf/dns.json", dns_json),
        ("/etc/sing-box/conf/inbounds.json", inbounds_json),
        ("/etc/sing-box/conf/outbounds.json", outbounds_json),
        ("/etc/sing-box/conf/endpoints.json", endpoints_json),
        ("/etc/sing-box/conf/route.json", route_json),
    ] {
        ssh.sftp_write_atomic(p, c.as_bytes(), Some(0o640)).await?;
    }

    ssh.sftp_write_atomic(
        "/etc/systemd/system/sing-box.service",
        build_singbox_systemd_unit().as_bytes(),
        Some(0o644),
    )
    .await?;
    ssh.sftp_write_atomic(
        "/etc/systemd/system/argo.service",
        build_quick_argo_service(plan.argo_port).as_bytes(),
        Some(0o644),
    )
    .await?;

    // 4. 运行 sing-box check 校验
    let check_out = ssh
        .exec_command("/etc/sing-box/sing-box check -C /etc/sing-box/conf 2>&1", None)
        .await?;
    if check_out.exit_code != Some(0) {
        return Err(AppError::Config(format!(
            "安装后 sing-box 配置校验失败: {}",
            check_out.stdout.trim()
        )));
    }

    // 5. 可选应用安全防火墙规则（仅放行必要代理端口，绝不改默认策略）
    if opts.apply_firewall {
        let fw_script = build_safe_firewall_script(&[
            (plan.vless_port, "tcp"),
            (plan.tuic_port, "udp"),
            (plan.hy2_port, "udp"),
        ])?;
        let fw_out = ssh.exec_command(&fw_script, None).await?;
        if fw_out.exit_code != Some(0) {
            warnings.push(format!("防火墙放行返回非零状态: {}", fw_out.stderr.trim()));
        }
    }

    // 6. 启用并启动 sing-box 与 argo
    let svc_out = ssh
        .exec_command(
            "systemctl daemon-reload && systemctl enable sing-box argo && systemctl start sing-box argo",
            None,
        )
        .await?;
    if svc_out.exit_code != Some(0) {
        return Err(AppError::Ssh(format!(
            "启动 sing-box / argo 服务失败: {}",
            svc_out.stderr.trim()
        )));
    }

    // 7. 等待获取 Argo 临时域名
    let mut argo_domain = String::new();
    for _ in 0..6 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let log_out = ssh
            .exec_readonly("tail -n 100 /etc/sing-box/argo.log 2>/dev/null || true")
            .await?;
        argo_domain = extract_latest_trycloudflare_domain(&log_out.stdout);
        if !argo_domain.is_empty() {
            break;
        }
    }
    if argo_domain.is_empty() {
        warnings.push("未能立即从 argo.log 提取到 trycloudflare.com 域名，可稍后在 Argo Manager 刷新".into());
    }

    // 8. 生成 url.txt 与 sub.txt
    let server_ip = if !env.environment.public_ipv4.is_empty() {
        env.environment.public_ipv4.clone()
    } else if !env.environment.public_ipv6.is_empty() {
        format!("[{}]", env.environment.public_ipv6)
    } else {
        "YOUR_SERVER_IP".to_string()
    };

    let vmess_payload = json!({
        "v": "2",
        "ps": isp,
        "add": plan.cf_ip,
        "port": plan.cf_port.to_string(),
        "id": uuid,
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": argo_domain,
        "path": "/vmess-argo?ed=2560",
        "tls": "tls",
        "sni": argo_domain,
        "alpn": "",
        "fp": "firefox",
        "allowInsecure": "false"
    });
    let vmess_b64 = STANDARD.encode(vmess_payload.to_string().as_bytes());

    let url_txt = format!(
        "vless://{uuid}@{server_ip}:{}?encryption=none&flow=xtls-rprx-vision&security=reality&sni={}&fp=firefox&pbk={pub_key}&type=tcp&headerType=none#{isp}\n\n\
vmess://{vmess_b64}\n\n\
hysteria2://{uuid}@{server_ip}:{}/?sni=www.bing.com&insecure=1&pinSHA256={cert_fp}&alpn=h3&obfs=none#{isp}\n\n\
tuic://{uuid}:{uuid}@{server_ip}:{}?sni=www.bing.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3&allow_insecure=1#{isp}\n",
        plan.vless_port, plan.reality_sni, plan.hy2_port, plan.tuic_port
    );
    let sub_txt = encode_sub_txt(&url_txt);
    ssh.sftp_write_atomic("/etc/sing-box/url.txt", url_txt.as_bytes(), Some(0o644))
        .await?;
    ssh.sftp_write_atomic("/etc/sing-box/sub.txt", sub_txt.as_bytes(), Some(0o644))
        .await?;

    let sb_active = ssh
        .exec_readonly("systemctl is-active sing-box 2>/dev/null || true")
        .await?
        .stdout
        .trim()
        == "active";
    let argo_active = ssh
        .exec_readonly("systemctl is-active argo 2>/dev/null || true")
        .await?
        .stdout
        .trim()
        == "active";

    info!(
        "Proxy-only 安装完成 vless={} tuic={} hy2={} argo={} sb_active={} argo_active={}",
        plan.vless_port, plan.tuic_port, plan.hy2_port, plan.argo_port, sb_active, argo_active
    );

    Ok(InstallExecutionResult {
        success: sb_active,
        vless_port: plan.vless_port,
        tuic_port: plan.tuic_port,
        hy2_port: plan.hy2_port,
        argo_port: plan.argo_port,
        argo_domain,
        singbox_active: sb_active,
        argo_active,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readonly::models::{CommandCheck, ListeningPort};

    #[test]
    fn install_plan_is_proxy_only_and_detects_port_conflicts() {
        let env = EnvironmentProbe {
            os_pretty_name: "Debian 12".into(),
            os_id: "debian".into(),
            os_version_id: "12".into(),
            kernel_arch: "x86_64".into(),
            eooce_arch: "amd64".into(),
            systemd_available: true,
            systemd_state: "running".into(),
            singbox_dir_exists: false,
            singbox_binary_exists: false,
            argo_binary_exists: false,
            url_txt_exists: false,
            public_ipv4: "1.2.3.4".into(),
            public_ipv6: String::new(),
            commands: vec![
                CommandCheck { name: "curl".into(), available: true, path: "/usr/bin/curl".into() },
                CommandCheck { name: "jq".into(), available: false, path: String::new() },
                CommandCheck { name: "openssl".into(), available: true, path: "/usr/bin/openssl".into() },
            ],
            conf_files: vec![],
            listening_ports: vec![ListeningPort {
                proto: "tcp".into(),
                local_addr: "0.0.0.0".into(),
                port: 24000,
                process: "other".into(),
            }],
        };

        let opts = InstallOptions {
            vless_port: 24000,
            tuic_port: None,
            hy2_port: None,
            argo_port: Some(8001),
            reality_sni: None,
            cf_ip: None,
            cf_port: None,
            install_missing_deps: true,
            apply_firewall: true,
        };

        let plan = build_install_plan(&env, &opts).unwrap();
        assert!(plan.proxy_only);
        assert!(plan.nginx_untouched);
        assert!(plan.apt_upgrade_skipped);
        assert_eq!(plan.missing_deps, vec!["jq"]);
        assert_eq!(plan.port_conflicts, vec![24000]);
        assert!(!plan.files_to_create.iter().any(|f| f.contains("nginx")));
    }
}
