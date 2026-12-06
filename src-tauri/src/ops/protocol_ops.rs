use super::node_ops::encode_sub_txt;
use super::validation::{build_safe_firewall_script, validate_port};
use crate::error::AppError;
use crate::ssh::SshManager;
use crate::tx::{ConfigTransaction, RemoteTransport, TransactionReport};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

pub const SS2022_METHODS: [&str; 3] = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddSocks5InboundInput {
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub apply_firewall: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddAnyTlsInput {
    pub port: u16,
    pub password: Option<String>,
    pub apply_firewall: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddSs2022Input {
    pub port: u16,
    pub method: String,
    pub apply_firewall: bool,
}

fn find_primary_uuid(inbounds: &[Value]) -> Option<String> {
    for ib in inbounds {
        let ptype = ib.get("type").and_then(Value::as_str).unwrap_or("");
        if matches!(ptype, "vless" | "vmess" | "tuic") {
            if let Some(u) = ib.pointer("/users/0/uuid").and_then(Value::as_str) {
                return Some(u.to_string());
            }
        }
    }
    None
}

fn check_tag_and_port_available(inbounds: &[Value], tag: &str, port: u16) -> Result<(), AppError> {
    validate_port(port)?;
    for ib in inbounds {
        if ib.get("tag").and_then(Value::as_str) == Some(tag) {
            return Err(AppError::Validation(format!("协议 '{tag}' 已存在")));
        }
        if ib.get("listen_port").and_then(Value::as_u64) == Some(port as u64) {
            let used_by = ib.get("tag").and_then(Value::as_str).unwrap_or("unknown");
            return Err(AppError::Validation(format!(
                "端口 {port} 已被 '{used_by}' 占用"
            )));
        }
    }
    Ok(())
}

fn append_url_line(url_txt: &str, line: &str) -> String {
    let mut out = url_txt.trim_end().to_string();
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    out.push_str(line);
    out.push('\n');
    out
}

fn remove_url_by_scheme(url_txt: &str, scheme_prefix: &str) -> String {
    let lines: Vec<&str> = url_txt
        .lines()
        .filter(|l| !l.trim().starts_with(scheme_prefix))
        .collect();
    let mut out = lines.join("\n");
    while out.contains("\n\n\n") {
        out = out.replace("\n\n\n", "\n\n");
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}\n")
    }
}

pub fn mutate_add_socks5_inbound(
    inbounds_json: &str,
    url_txt: &str,
    server_host: &str,
    isp_label: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(String, String), AppError> {
    let mut parsed: Value = serde_json::from_str(inbounds_json)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let inbounds = parsed
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("inbounds.json 缺少 inbounds 数组".into()))?;

    check_tag_and_port_available(inbounds, "socks5-in", port)?;

    let primary_uuid = find_primary_uuid(inbounds);
    let user = username
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| primary_uuid.as_deref().map(|u| u.chars().take(8).collect()))
        .ok_or_else(|| AppError::Validation("无法自动获取 UUID，请手动填写 Socks5 用户名".into()))?;

    let pass = password
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            primary_uuid.as_deref().map(|u| {
                let len = u.len();
                u[len.saturating_sub(12)..].to_string()
            })
        })
        .ok_or_else(|| AppError::Validation("无法自动获取 UUID，请手动填写 Socks5 密码".into()))?;

    inbounds.push(json!({
        "type": "socks",
        "tag": "socks5-in",
        "listen": "::",
        "listen_port": port,
        "users": [{ "username": user, "password": pass }]
    }));

    let new_inbounds = serde_json::to_string_pretty(&parsed)
        .map_err(|e| AppError::Config(format!("序列化 inbounds.json 失败: {e}")))?;

    let userinfo = STANDARD.encode(format!("{user}:{pass}").as_bytes());
    let uri = format!("socks://{userinfo}@{server_host}:{port}#{isp_label}");
    let new_urls = append_url_line(url_txt, &uri);
    Ok((new_inbounds, new_urls))
}

pub fn mutate_add_anytls_inbound(
    inbounds_json: &str,
    url_txt: &str,
    server_host: &str,
    isp_label: &str,
    port: u16,
    password: Option<&str>,
) -> Result<(String, String), AppError> {
    let mut parsed: Value = serde_json::from_str(inbounds_json)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let inbounds = parsed
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("inbounds.json 缺少 inbounds 数组".into()))?;

    check_tag_and_port_available(inbounds, "anytls", port)?;

    let pass = password
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| find_primary_uuid(inbounds))
        .ok_or_else(|| AppError::Validation("无法自动获取 UUID，请手动填写 AnyTLS 密码".into()))?;

    inbounds.push(json!({
        "type": "anytls",
        "tag": "anytls",
        "listen": "::",
        "listen_port": port,
        "users": [{ "password": pass }],
        "tls": {
            "enabled": true,
            "certificate_path": "/etc/sing-box/cert.pem",
            "key_path": "/etc/sing-box/private.key"
        }
    }));

    let new_inbounds = serde_json::to_string_pretty(&parsed)
        .map_err(|e| AppError::Config(format!("序列化 inbounds.json 失败: {e}")))?;

    let uri = format!("anytls://{pass}@{server_host}:{port}?insecure=1&sni=bing.com#{isp_label}");
    let new_urls = append_url_line(url_txt, &uri);
    Ok((new_inbounds, new_urls))
}

pub fn mutate_add_ss2022_inbound(
    inbounds_json: &str,
    url_txt: &str,
    server_host: &str,
    isp_label: &str,
    port: u16,
    method: &str,
    ss_key_b64: &str,
) -> Result<(String, String), AppError> {
    if !SS2022_METHODS.contains(&method) {
        return Err(AppError::Validation(format!(
            "不支持的 Shadowsocks-2022 加密方式: {method}"
        )));
    }
    let mut parsed: Value = serde_json::from_str(inbounds_json)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let inbounds = parsed
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("inbounds.json 缺少 inbounds 数组".into()))?;

    check_tag_and_port_available(inbounds, "shadowsocks-2022", port)?;

    inbounds.push(json!({
        "type": "shadowsocks",
        "tag": "shadowsocks-2022",
        "listen": "::",
        "listen_port": port,
        "method": method,
        "password": ss_key_b64.trim(),
        "multiplex": { "enabled": true }
    }));

    let new_inbounds = serde_json::to_string_pretty(&parsed)
        .map_err(|e| AppError::Config(format!("序列化 inbounds.json 失败: {e}")))?;

    let userinfo = STANDARD.encode(format!("{method}:{}", ss_key_b64.trim()).as_bytes());
    let uri = format!("ss://{userinfo}@{server_host}:{port}#{isp_label}");
    let new_urls = append_url_line(url_txt, &uri);
    Ok((new_inbounds, new_urls))
}

pub fn mutate_remove_extra_inbound(
    inbounds_json: &str,
    url_txt: &str,
    tag: &str,
    scheme_prefix: &str,
) -> Result<(String, String), AppError> {
    let mut parsed: Value = serde_json::from_str(inbounds_json)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let inbounds = parsed
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("inbounds.json 缺少 inbounds 数组".into()))?;

    let before = inbounds.len();
    inbounds.retain(|ib| ib.get("tag").and_then(Value::as_str) != Some(tag));
    if inbounds.len() == before {
        return Err(AppError::Validation(format!("未找到协议 '{tag}'")));
    }

    let new_inbounds = serde_json::to_string_pretty(&parsed)
        .map_err(|e| AppError::Config(format!("序列化 inbounds.json 失败: {e}")))?;
    let new_urls = remove_url_by_scheme(url_txt, scheme_prefix);
    Ok((new_inbounds, new_urls))
}

async fn resolve_remote_host_and_isp(ssh: &SshManager) -> (String, String) {
    let out = ssh
        .exec_readonly(
            r#"
V4=$(curl -4 -sm 2 ip.sb 2>/dev/null || true)
V6=$(curl -6 -sm 2 ip.sb 2>/dev/null || true)
ISP=$(curl -sm 3 -H 'User-Agent: Mozilla/5.0' https://api.ip.sb/geoip 2>/dev/null | tr -d '\n' | awk -F\" '{c="";i="";for(x=1;x<=NF;x++){if($x=="country_code")c=$(x+2);if($x=="isp")i=$(x+2)};if(c&&i)print c"-"i}' | sed 's/ /_/g' || true)
echo "V4=$V4"
echo "V6=$V6"
echo "ISP=$ISP"
"#,
        )
        .await
        .map(|o| o.stdout)
        .unwrap_or_default();

    let mut v4 = String::new();
    let mut v6 = String::new();
    let mut isp = "SingBox".to_string();
    for line in out.lines() {
        if let Some(val) = line.strip_prefix("V4=") {
            v4 = val.trim().to_string();
        } else if let Some(val) = line.strip_prefix("V6=") {
            v6 = val.trim().to_string();
        } else if let Some(val) = line.strip_prefix("ISP=") {
            if !val.trim().is_empty() {
                isp = val.trim().to_string();
            }
        }
    }
    let host = if !v4.is_empty() {
        v4
    } else if !v6.is_empty() {
        format!("[{v6}]")
    } else {
        "YOUR_SERVER_IP".to_string()
    };
    (host, isp)
}

pub async fn add_socks5_inbound_tx(
    ssh: &SshManager,
    input: AddSocks5InboundInput,
) -> Result<TransactionReport, AppError> {
    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 inbounds.json".into()))?;
    let url_txt = ssh.read_text("/etc/sing-box/url.txt").await?.unwrap_or_default();
    let (host, isp) = resolve_remote_host_and_isp(ssh).await;

    let (new_inbounds, new_urls) = mutate_add_socks5_inbound(
        &inbounds,
        &url_txt,
        &host,
        &isp,
        input.port,
        input.username.as_deref(),
        input.password.as_deref(),
    )?;

    let report = ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/inbounds.json", new_inbounds, Some(0o640), true)
        .stage_text("/etc/sing-box/url.txt", new_urls.clone(), Some(0o644), false)
        .stage_text("/etc/sing-box/sub.txt", encode_sub_txt(&new_urls), Some(0o644), false)
        .restart_service("sing-box")
        .commit(ssh)
        .await?;

    if input.apply_firewall {
        let fw = build_safe_firewall_script(&[(input.port, "tcp"), (input.port, "udp")])?;
        let _ = ssh.exec_command(&fw, None).await;
    }
    Ok(report)
}

pub async fn add_anytls_inbound_tx(
    ssh: &SshManager,
    input: AddAnyTlsInput,
) -> Result<TransactionReport, AppError> {
    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 inbounds.json".into()))?;
    let url_txt = ssh.read_text("/etc/sing-box/url.txt").await?.unwrap_or_default();
    let (host, isp) = resolve_remote_host_and_isp(ssh).await;

    let (new_inbounds, new_urls) = mutate_add_anytls_inbound(
        &inbounds,
        &url_txt,
        &host,
        &isp,
        input.port,
        input.password.as_deref(),
    )?;

    let report = ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/inbounds.json", new_inbounds, Some(0o640), true)
        .stage_text("/etc/sing-box/url.txt", new_urls.clone(), Some(0o644), false)
        .stage_text("/etc/sing-box/sub.txt", encode_sub_txt(&new_urls), Some(0o644), false)
        .restart_service("sing-box")
        .commit(ssh)
        .await?;

    if input.apply_firewall {
        let fw = build_safe_firewall_script(&[(input.port, "tcp")])?;
        let _ = ssh.exec_command(&fw, None).await;
    }
    Ok(report)
}

pub async fn add_ss2022_inbound_tx(
    ssh: &SshManager,
    input: AddSs2022Input,
) -> Result<TransactionReport, AppError> {
    if !SS2022_METHODS.contains(&input.method.as_str()) {
        return Err(AppError::Validation("不支持的 Shadowsocks-2022 加密方式".into()));
    }
    let key_bytes = if input.method == "2022-blake3-aes-128-gcm" {
        16
    } else {
        32
    };
    let key_out = ssh
        .exec_readonly(&format!("head -c {key_bytes} /dev/urandom | base64 -w0"))
        .await?;
    let ss_key = key_out.stdout.trim().to_string();
    if ss_key.is_empty() {
        return Err(AppError::Config("远程生成 SS2022 随机密钥失败".into()));
    }

    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 inbounds.json".into()))?;
    let url_txt = ssh.read_text("/etc/sing-box/url.txt").await?.unwrap_or_default();
    let (host, isp) = resolve_remote_host_and_isp(ssh).await;

    let (new_inbounds, new_urls) = mutate_add_ss2022_inbound(
        &inbounds,
        &url_txt,
        &host,
        &isp,
        input.port,
        &input.method,
        &ss_key,
    )?;

    let report = ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/inbounds.json", new_inbounds, Some(0o640), true)
        .stage_text("/etc/sing-box/url.txt", new_urls.clone(), Some(0o644), false)
        .stage_text("/etc/sing-box/sub.txt", encode_sub_txt(&new_urls), Some(0o644), false)
        .restart_service("sing-box")
        .commit(ssh)
        .await?;

    if input.apply_firewall {
        let fw = build_safe_firewall_script(&[(input.port, "tcp"), (input.port, "udp")])?;
        let _ = ssh.exec_command(&fw, None).await;
    }
    Ok(report)
}

pub async fn remove_extra_protocol_tx(
    ssh: &SshManager,
    protocol_kind: &str,
) -> Result<TransactionReport, AppError> {
    let (tag, scheme) = match protocol_kind {
        "socks5" | "socks5-in" => ("socks5-in", "socks://"),
        "anytls" => ("anytls", "anytls://"),
        "ss2022" | "shadowsocks-2022" => ("shadowsocks-2022", "ss://"),
        _ => return Err(AppError::Validation("仅支持删除 socks5-in / anytls / shadowsocks-2022".into())),
    };

    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 inbounds.json".into()))?;
    let url_txt = ssh.read_text("/etc/sing-box/url.txt").await?.unwrap_or_default();

    let (new_inbounds, new_urls) = mutate_remove_extra_inbound(&inbounds, &url_txt, tag, scheme)?;

    ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/inbounds.json", new_inbounds, Some(0o640), true)
        .stage_text("/etc/sing-box/url.txt", new_urls.clone(), Some(0o644), false)
        .stage_text("/etc/sing-box/sub.txt", encode_sub_txt(&new_urls), Some(0o644), false)
        .restart_service("sing-box")
        .commit(ssh)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_INBOUNDS: &str = r#"{
      "inbounds": [
        {"type":"vless","tag":"vless-reality","listen":"::","listen_port":10001,"users":[{"uuid":"11111111-2222-3333-4444-555555555555"}]}
      ]
    }"#;

    #[test]
    fn adds_and_removes_extra_protocols_and_updates_urls() {
        let (ib1, u1) = mutate_add_socks5_inbound(
            BASE_INBOUNDS,
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:10001#US\n",
            "1.2.3.4",
            "US",
            20001,
            None,
            None,
        )
        .unwrap();
        assert!(ib1.contains(r#""tag": "socks5-in""#));
        assert!(u1.contains("socks://"));

        let (ib2, u2) = mutate_add_anytls_inbound(&ib1, &u1, "1.2.3.4", "US", 20002, None).unwrap();
        assert!(ib2.contains(r#""tag": "anytls""#));
        assert!(u2.contains("anytls://"));

        let (ib3, u3) = mutate_add_ss2022_inbound(
            &ib2,
            &u2,
            "1.2.3.4",
            "US",
            20003,
            "2022-blake3-aes-128-gcm",
            "AAAAAAAAAAAAAAAAAAAAAA==",
        )
        .unwrap();
        assert!(ib3.contains(r#""tag": "shadowsocks-2022""#));
        assert!(u3.contains("ss://"));

        let (ib4, u4) = mutate_remove_extra_inbound(&ib3, &u3, "socks5-in", "socks://").unwrap();
        assert!(!ib4.contains("socks5-in"));
        assert!(!u4.contains("socks://"));
        assert!(u4.contains("anytls://"));
    }
}
