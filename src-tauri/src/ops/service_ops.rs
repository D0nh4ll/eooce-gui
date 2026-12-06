use super::node_ops::{encode_sub_txt, mutate_vmess_domain_in_urls};
use super::validation::{validate_argo_token, validate_domain};
use crate::error::AppError;
use crate::readonly::parsers::{extract_latest_trycloudflare_domain, parse_exec_start_from_unit};
use crate::ssh::SshManager;
use crate::tx::{ConfigTransaction, RemoteTransport};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::info;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixedTunnelInput {
    pub mode: String, // "token" | "json"
    pub domain: String,
    pub credential: String,
    pub local_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceControlResult {
    pub service: String,
    pub action: String,
    pub active_state: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArgoOperationResult {
    pub mode: String,
    pub domain: String,
    pub url_updated: bool,
}

pub fn build_quick_argo_service(local_port: u16) -> String {
    format!(
        "[Unit]\n\
Description=Cloudflare Tunnel\n\
After=network.target\n\
\n\
[Service]\n\
Type=simple\n\
NoNewPrivileges=yes\n\
TimeoutStartSec=0\n\
ExecStart=/bin/sh -c \"/etc/sing-box/argo tunnel --url http://localhost:{local_port} --no-autoupdate --edge-ip-version auto --protocol http2 > /etc/sing-box/argo.log 2>&1\"\n\
Restart=on-failure\n\
RestartSec=5s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

pub fn build_fixed_token_argo_service(token: &str) -> String {
    format!(
        "[Unit]\n\
Description=Cloudflare Tunnel\n\
After=network.target\n\
\n\
[Service]\n\
Type=simple\n\
NoNewPrivileges=yes\n\
TimeoutStartSec=0\n\
ExecStart=/bin/sh -c \"/etc/sing-box/argo tunnel --edge-ip-version auto --no-autoupdate --protocol http2 run --token {token} > /etc/sing-box/argo.log 2>&1\"\n\
Restart=on-failure\n\
RestartSec=5s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

pub fn build_fixed_json_argo_service() -> String {
    "[Unit]\n\
Description=Cloudflare Tunnel\n\
After=network.target\n\
\n\
[Service]\n\
Type=simple\n\
NoNewPrivileges=yes\n\
TimeoutStartSec=0\n\
ExecStart=/bin/sh -c \"/etc/sing-box/argo tunnel --edge-ip-version auto --config /etc/sing-box/tunnel.yml run > /etc/sing-box/argo.log 2>&1\"\n\
Restart=on-failure\n\
RestartSec=5s\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
        .to_string()
}

pub fn build_tunnel_yml(tunnel_id: &str, domain: &str, local_port: u16) -> String {
    format!(
        "tunnel: {tunnel_id}\n\
credentials-file: /etc/sing-box/tunnel.json\n\
protocol: http2\n\
\n\
ingress:\n\
  - hostname: {domain}\n\
    service: http://localhost:{local_port}\n\
    originRequest:\n\
      noTLSVerify: true\n\
  - service: http_status:404\n"
    )
}

pub fn parse_tunnel_json_id(raw_json: &str) -> Result<String, AppError> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|e| AppError::Validation(format!("Tunnel JSON 格式无效: {e}")))?;
    let secret = val.get("TunnelSecret").and_then(Value::as_str).unwrap_or("");
    let id = val.get("TunnelID").and_then(Value::as_str).unwrap_or("");
    if secret.is_empty() || id.is_empty() {
        return Err(AppError::Validation(
            "Tunnel JSON 必须包含有效的 TunnelID 与 TunnelSecret 字段".into(),
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(AppError::Validation("TunnelID 包含非法字符".into()));
    }
    Ok(id.to_string())
}

pub async fn control_systemd_service(
    ssh: &SshManager,
    service: &str,
    action: &str,
) -> Result<ServiceControlResult, AppError> {
    if !matches!(service, "sing-box" | "argo") {
        return Err(AppError::Validation(format!("仅允许控制 sing-box 或 argo 服务")));
    }
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(AppError::Validation(format!("无效的服务动作: {action}")));
    }

    let out = ssh
        .exec_command(&format!("systemctl {action} {service}"), None)
        .await?;
    if out.exit_code != Some(0) {
        return Err(AppError::Ssh(format!(
            "执行 systemctl {action} {service} 失败: {}",
            out.stderr.trim()
        )));
    }

    let active_out = ssh
        .exec_readonly(&format!("systemctl is-active {service} 2>/dev/null || true"))
        .await?;
    let active_state = active_out.stdout.trim().to_string();
    info!("服务控制完成 service={} action={} state={}", service, action, active_state);

    Ok(ServiceControlResult {
        service: service.to_string(),
        action: action.to_string(),
        active_state,
    })
}

async fn read_vmess_listen_port(ssh: &SshManager) -> u16 {
    if let Ok(Some(raw)) = ssh.read_text("/etc/sing-box/conf/inbounds.json").await {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            if let Some(arr) = val.get("inbounds").and_then(Value::as_array) {
                for ib in arr {
                    if ib.get("type").and_then(Value::as_str) == Some("vmess") {
                        if let Some(p) = ib.get("listen_port").and_then(Value::as_u64) {
                            return p as u16;
                        }
                    }
                }
            }
        }
    }
    8001
}

async fn poll_quick_tunnel_domain(ssh: &SshManager) -> Result<String, AppError> {
    for _ in 0..8 {
        let log_out = ssh
            .exec_readonly("tail -n 120 /etc/sing-box/argo.log 2>/dev/null || true")
            .await?;
        let domain = extract_latest_trycloudflare_domain(&log_out.stdout);
        if !domain.is_empty() {
            return Ok(domain);
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    Err(AppError::Config(
        "已重启 Argo，但 16 秒内未在 argo.log 中获取到 trycloudflare.com 临时域名，请查看 Argo 日志".into(),
    ))
}

/// 刷新临时隧道域名（若当前为固定隧道则明确拒绝，避免误覆盖）
pub async fn argo_refresh_quick_tunnel(ssh: &SshManager) -> Result<ArgoOperationResult, AppError> {
    let unit = ssh
        .read_text("/etc/systemd/system/argo.service")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/systemd/system/argo.service".into()))?;
    let exec_start = parse_exec_start_from_unit(&unit);
    if !exec_start.contains("--url http://localhost:") && !exec_start.contains("--url https://localhost:") {
        return Err(AppError::Validation(
            "当前 Argo 使用固定隧道模式，不能执行临时域名刷新".into(),
        ));
    }

    // 清空旧 argo.log 避免匹配到过期域名，再重启 argo
    let _ = ssh.exec_command(": > /etc/sing-box/argo.log", None).await;
    control_systemd_service(ssh, "argo", "restart").await?;
    let domain = poll_quick_tunnel_domain(ssh).await?;

    let mut url_updated = false;
    if let Some(url_txt) = ssh.read_text("/etc/sing-box/url.txt").await? {
        let new_urls = mutate_vmess_domain_in_urls(&url_txt, &domain)?;
        let sub = encode_sub_txt(&new_urls);
        ConfigTransaction::new()
            .with_singbox_check(false)
            .stage_text("/etc/sing-box/url.txt", new_urls, Some(0o644), false)
            .stage_text("/etc/sing-box/sub.txt", sub, Some(0o644), false)
            .commit(ssh)
            .await?;
        url_updated = true;
    }

    Ok(ArgoOperationResult {
        mode: "quick".into(),
        domain,
        url_updated,
    })
}

/// 配置固定 Argo 隧道（Token 或 JSON），仅更新 argo.service 与 url.txt，不重写 sing-box.service
pub async fn argo_set_fixed_tunnel(
    ssh: &SshManager,
    input: FixedTunnelInput,
) -> Result<ArgoOperationResult, AppError> {
    let domain = validate_domain(&input.domain)?;
    let local_port = match input.local_port {
        Some(p) if p > 0 => p,
        _ => read_vmess_listen_port(ssh).await,
    };

    let mut tx = ConfigTransaction::new()
        .with_singbox_check(false)
        .with_daemon_reload(true)
        .restart_service("argo");

    let mode_label;
    match input.mode.as_str() {
        "token" => {
            let token = validate_argo_token(&input.credential)?;
            let unit = build_fixed_token_argo_service(&token);
            tx = tx.stage_text("/etc/systemd/system/argo.service", unit, Some(0o644), false);
            mode_label = "fixed_token";
        }
        "json" => {
            let tunnel_id = parse_tunnel_json_id(&input.credential)?;
            let yml = build_tunnel_yml(&tunnel_id, &domain, local_port);
            let unit = build_fixed_json_argo_service();
            tx = tx
                .stage_text("/etc/sing-box/tunnel.json", input.credential.trim(), Some(0o600), true)
                .stage_text("/etc/sing-box/tunnel.yml", yml, Some(0o600), false)
                .stage_text("/etc/systemd/system/argo.service", unit, Some(0o644), false);
            mode_label = "fixed_json";
        }
        _ => return Err(AppError::Validation("固定隧道模式仅支持 token 或 json".into())),
    }

    let mut url_updated = false;
    if let Some(url_txt) = ssh.read_text("/etc/sing-box/url.txt").await? {
        if let Ok(new_urls) = mutate_vmess_domain_in_urls(&url_txt, &domain) {
            let sub = encode_sub_txt(&new_urls);
            tx = tx
                .stage_text("/etc/sing-box/url.txt", new_urls, Some(0o644), false)
                .stage_text("/etc/sing-box/sub.txt", sub, Some(0o644), false);
            url_updated = true;
        }
    }

    tx.commit(ssh).await?;

    Ok(ArgoOperationResult {
        mode: mode_label.into(),
        domain,
        url_updated,
    })
}

/// 切回 Argo 临时隧道（仅修改 argo.service，绝不触碰 sing-box.service）
pub async fn argo_switch_to_quick_tunnel(ssh: &SshManager) -> Result<ArgoOperationResult, AppError> {
    let local_port = read_vmess_listen_port(ssh).await;
    let unit = build_quick_argo_service(local_port);

    let _ = ssh.exec_command(": > /etc/sing-box/argo.log", None).await;
    ConfigTransaction::new()
        .with_singbox_check(false)
        .with_daemon_reload(true)
        .stage_text("/etc/systemd/system/argo.service", unit, Some(0o644), false)
        .restart_service("argo")
        .commit(ssh)
        .await?;

    let domain = poll_quick_tunnel_domain(ssh).await?;
    let mut url_updated = false;
    if let Some(url_txt) = ssh.read_text("/etc/sing-box/url.txt").await? {
        if let Ok(new_urls) = mutate_vmess_domain_in_urls(&url_txt, &domain) {
            let sub = encode_sub_txt(&new_urls);
            ConfigTransaction::new()
                .with_singbox_check(false)
                .stage_text("/etc/sing-box/url.txt", new_urls, Some(0o644), false)
                .stage_text("/etc/sing-box/sub.txt", sub, Some(0o644), false)
                .commit(ssh)
                .await?;
            url_updated = true;
        }
    }

    Ok(ArgoOperationResult {
        mode: "quick".into(),
        domain,
        url_updated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tunnel_json_safely_regardless_of_key_order() {
        let json = r#"{"AccountTag":"abc","TunnelName":"my-sb","TunnelID":"11111111-2222-3333-4444-555555555555","TunnelSecret":"c2VjcmV0"}"#;
        let id = parse_tunnel_json_id(json).unwrap();
        assert_eq!(id, "11111111-2222-3333-4444-555555555555");

        let yml = build_tunnel_yml(&id, "cf.example.com", 8001);
        assert!(yml.contains("hostname: cf.example.com"));
        assert!(yml.contains("service: http://localhost:8001"));
    }
}
