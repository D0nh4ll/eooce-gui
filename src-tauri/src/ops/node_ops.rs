use super::validation::{validate_domain, validate_port, validate_uuid};
use crate::error::AppError;
use crate::ssh::SshManager;
use crate::tx::{ConfigTransaction, RemoteTransport, TransactionReport};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use serde_json::Value;
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UuidReferenceTarget {
    pub tag: String,
    pub protocol: String,
    pub field_path: String,
    pub current_value_masked: String,
    pub independent_credential: bool,
    pub selected_by_default: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UuidImpactAnalysis {
    pub primary_uuid_masked: String,
    pub targets: Vec<UuidReferenceTarget>,
}

fn mask_cred(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 8 {
        return "***".into();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// 分析 inbounds.json 中各入站对 UUID/密码的引用关系（不盲目全局替换）
pub fn analyze_uuid_references(inbounds_json: &str) -> Result<UuidImpactAnalysis, AppError> {
    let parsed: Value = serde_json::from_str(inbounds_json)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let inbounds = parsed
        .get("inbounds")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::Config("inbounds.json 缺少 inbounds 数组".into()))?;

    let mut primary_uuid = String::new();
    for ib in inbounds {
        let t = ib.get("type").and_then(Value::as_str).unwrap_or("");
        if matches!(t, "vless" | "vmess" | "tuic") {
            if let Some(u) = ib.pointer("/users/0/uuid").and_then(Value::as_str) {
                primary_uuid = u.to_string();
                break;
            }
        }
    }

    let mut targets = Vec::new();
    for ib in inbounds {
        let protocol = ib.get("type").and_then(Value::as_str).unwrap_or("unknown").to_string();
        let tag = ib.get("tag").and_then(Value::as_str).unwrap_or("").to_string();

        match protocol.as_str() {
            "vless" | "vmess" => {
                let val = ib.pointer("/users/0/uuid").and_then(Value::as_str).unwrap_or("");
                targets.push(UuidReferenceTarget {
                    tag,
                    protocol,
                    field_path: "users[0].uuid".into(),
                    current_value_masked: mask_cred(val),
                    independent_credential: false,
                    selected_by_default: true,
                });
            }
            "hysteria2" => {
                let val = ib.pointer("/users/0/password").and_then(Value::as_str).unwrap_or("");
                let shares_primary = !primary_uuid.is_empty() && val == primary_uuid;
                targets.push(UuidReferenceTarget {
                    tag,
                    protocol,
                    field_path: "users[0].password".into(),
                    current_value_masked: mask_cred(val),
                    independent_credential: !shares_primary,
                    selected_by_default: shares_primary || primary_uuid.is_empty(),
                });
            }
            "tuic" => {
                let val = ib.pointer("/users/0/uuid").and_then(Value::as_str).unwrap_or("");
                targets.push(UuidReferenceTarget {
                    tag,
                    protocol,
                    field_path: "users[0].uuid & password".into(),
                    current_value_masked: mask_cred(val),
                    independent_credential: false,
                    selected_by_default: true,
                });
            }
            "anytls" => {
                let val = ib.pointer("/users/0/password").and_then(Value::as_str).unwrap_or("");
                let shares_primary = !primary_uuid.is_empty() && val == primary_uuid;
                targets.push(UuidReferenceTarget {
                    tag,
                    protocol,
                    field_path: "users[0].password".into(),
                    current_value_masked: mask_cred(val),
                    independent_credential: !shares_primary,
                    selected_by_default: shares_primary,
                });
            }
            "socks" => {
                let val = ib.pointer("/users/0/password").and_then(Value::as_str).unwrap_or("");
                targets.push(UuidReferenceTarget {
                    tag,
                    protocol,
                    field_path: "users[0].password (独立凭据)".into(),
                    current_value_masked: mask_cred(val),
                    independent_credential: true,
                    selected_by_default: false,
                });
            }
            "shadowsocks" => {
                let val = ib.get("password").and_then(Value::as_str).unwrap_or("");
                targets.push(UuidReferenceTarget {
                    tag,
                    protocol,
                    field_path: "password (SS2022 Base64 密钥)".into(),
                    current_value_masked: mask_cred(val),
                    independent_credential: true,
                    selected_by_default: false,
                });
            }
            _ => {}
        }
    }

    Ok(UuidImpactAnalysis {
        primary_uuid_masked: mask_cred(&primary_uuid),
        targets,
    })
}

pub fn encode_sub_txt(url_txt: &str) -> String {
    STANDARD.encode(url_txt.as_bytes())
}

/// 修改指定节点的监听端口，并同步更新 url.txt
pub fn mutate_inbound_port(
    inbounds_json: &str,
    url_txt: &str,
    target_tag: &str,
    new_port: u16,
) -> Result<(String, String, String, u16), AppError> {
    validate_port(new_port)?;
    let mut parsed: Value = serde_json::from_str(inbounds_json)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let inbounds = parsed
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("inbounds.json 缺少 inbounds 数组".into()))?;

    // 检查端口冲突
    for ib in inbounds.iter() {
        let tag = ib.get("tag").and_then(Value::as_str).unwrap_or("");
        let port = ib.get("listen_port").and_then(Value::as_u64).unwrap_or(0) as u16;
        if tag != target_tag && port == new_port {
            return Err(AppError::Validation(format!(
                "端口 {new_port} 已被节点 '{tag}' 占用"
            )));
        }
    }

    let mut target_type = String::new();
    let mut old_port = 0u16;
    for ib in inbounds.iter_mut() {
        let tag = ib.get("tag").and_then(Value::as_str).unwrap_or("");
        if tag == target_tag {
            target_type = ib
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            old_port = ib.get("listen_port").and_then(Value::as_u64).unwrap_or(0) as u16;
            ib["listen_port"] = serde_json::json!(new_port);
            break;
        }
    }
    if target_type.is_empty() {
        return Err(AppError::Validation(format!("未找到节点 tag '{target_tag}'")));
    }

    let new_inbounds = serde_json::to_string_pretty(&parsed)
        .map_err(|e| AppError::Config(format!("序列化 inbounds.json 失败: {e}")))?;

    // vmess 的 url.txt 端口为 Cloudflare 边缘端口（如 443），不修改 url.txt 中的边缘端口
    let new_url_txt = if target_type == "vmess" {
        url_txt.to_string()
    } else {
        replace_uri_port_for_scheme(url_txt, scheme_for_type(&target_type), old_port, new_port)
    };

    Ok((new_inbounds, new_url_txt, target_type, old_port))
}

/// 仅修改选定节点的 UUID / 密码字段，并精确同步对应分享链接（保留 VMess 优选域名与端口）
pub fn mutate_uuid_for_targets(
    inbounds_json: &str,
    url_txt: &str,
    new_uuid: &str,
    target_tags: &[String],
) -> Result<(String, String), AppError> {
    let new_uuid = validate_uuid(new_uuid)?;
    if target_tags.is_empty() {
        return Err(AppError::Validation("请至少选择一个受影响的节点".into()));
    }

    let mut parsed: Value = serde_json::from_str(inbounds_json)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let inbounds = parsed
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("inbounds.json 缺少 inbounds 数组".into()))?;

    let mut updated_types = Vec::new();
    for ib in inbounds.iter_mut() {
        let tag = ib.get("tag").and_then(Value::as_str).unwrap_or("").to_string();
        if !target_tags.contains(&tag) {
            continue;
        }
        let ptype = ib.get("type").and_then(Value::as_str).unwrap_or("").to_string();
        match ptype.as_str() {
            "vless" | "vmess" => {
                if let Some(u) = ib.pointer_mut("/users/0/uuid") {
                    *u = Value::String(new_uuid.clone());
                }
            }
            "hysteria2" | "anytls" => {
                if let Some(p) = ib.pointer_mut("/users/0/password") {
                    *p = Value::String(new_uuid.clone());
                }
            }
            "tuic" => {
                if let Some(u) = ib.pointer_mut("/users/0/uuid") {
                    *u = Value::String(new_uuid.clone());
                }
                if let Some(p) = ib.pointer_mut("/users/0/password") {
                    *p = Value::String(new_uuid.clone());
                }
            }
            _ => {
                return Err(AppError::Validation(format!(
                    "节点 '{tag}' ({ptype}) 使用独立密钥格式，不支持直接替换为 UUID"
                )));
            }
        }
        updated_types.push(ptype);
    }

    if updated_types.is_empty() {
        return Err(AppError::Validation("未匹配到任何目标节点".into()));
    }

    let new_inbounds = serde_json::to_string_pretty(&parsed)
        .map_err(|e| AppError::Config(format!("序列化 inbounds.json 失败: {e}")))?;

    let mut out_lines = Vec::new();
    for line in url_txt.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("vless://") && updated_types.iter().any(|t| t == "vless") {
            out_lines.push(replace_userinfo(trimmed, "vless://", &new_uuid));
        } else if trimmed.starts_with("hysteria2://")
            && updated_types.iter().any(|t| t == "hysteria2")
        {
            out_lines.push(replace_userinfo(trimmed, "hysteria2://", &new_uuid));
        } else if trimmed.starts_with("anytls://") && updated_types.iter().any(|t| t == "anytls") {
            out_lines.push(replace_userinfo(trimmed, "anytls://", &new_uuid));
        } else if trimmed.starts_with("tuic://") && updated_types.iter().any(|t| t == "tuic") {
            let tuic_auth = format!("{new_uuid}:{new_uuid}");
            out_lines.push(replace_userinfo(trimmed, "tuic://", &tuic_auth));
        } else if trimmed.starts_with("vmess://") && updated_types.iter().any(|t| t == "vmess") {
            out_lines.push(update_vmess_uri_json(trimmed, |obj| {
                obj["id"] = Value::String(new_uuid.clone());
            })?);
        } else {
            out_lines.push(line.to_string());
        }
    }

    Ok((new_inbounds, join_preserving_trailing_newline(url_txt, out_lines)))
}

/// 修改 VLESS Reality 伪装域名 (server_name + handshake.server) 并同步 url.txt 中的 sni=
pub fn mutate_reality_sni(
    inbounds_json: &str,
    url_txt: &str,
    target_tag: &str,
    new_sni: &str,
) -> Result<(String, String), AppError> {
    let sni = validate_domain(new_sni)?;
    let mut parsed: Value = serde_json::from_str(inbounds_json)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let inbounds = parsed
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("inbounds.json 缺少 inbounds 数组".into()))?;

    let mut found = false;
    let mut target_port = 0u16;
    for ib in inbounds.iter_mut() {
        let tag = ib.get("tag").and_then(Value::as_str).unwrap_or("");
        let ptype = ib.get("type").and_then(Value::as_str).unwrap_or("");
        if tag == target_tag && ptype == "vless" {
            target_port = ib.get("listen_port").and_then(Value::as_u64).unwrap_or(0) as u16;
            if let Some(tls) = ib.get_mut("tls") {
                tls["server_name"] = Value::String(sni.clone());
                if let Some(hs) = tls.pointer_mut("/reality/handshake") {
                    hs["server"] = Value::String(sni.clone());
                }
                found = true;
            }
            break;
        }
    }
    if !found {
        return Err(AppError::Validation(format!(
            "未找到 tag 为 '{target_tag}' 的 VLESS Reality 节点"
        )));
    }

    let new_inbounds = serde_json::to_string_pretty(&parsed)
        .map_err(|e| AppError::Config(format!("序列化 inbounds.json 失败: {e}")))?;

    let mut out_lines = Vec::new();
    for line in url_txt.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("vless://")
            && (target_port == 0 || uri_has_port(trimmed, target_port))
        {
            out_lines.push(upsert_query_param(trimmed, "sni", &sni));
        } else {
            out_lines.push(line.to_string());
        }
    }

    Ok((new_inbounds, join_preserving_trailing_newline(url_txt, out_lines)))
}

/// 更新 url.txt 中 vmess:// 的 host 与 sni（保留其它字段不变）
pub fn mutate_vmess_domain_in_urls(url_txt: &str, new_domain: &str) -> Result<String, AppError> {
    let domain = validate_domain(new_domain)?;
    let mut found = false;
    let mut out_lines = Vec::new();

    for line in url_txt.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("vmess://") {
            found = true;
            out_lines.push(update_vmess_uri_json(trimmed, |obj| {
                obj["host"] = Value::String(domain.clone());
                obj["sni"] = Value::String(domain.clone());
            })?);
        } else {
            out_lines.push(line.to_string());
        }
    }

    if !found {
        return Err(AppError::Config("url.txt 中未找到 vmess:// 节点".into()));
    }

    Ok(join_preserving_trailing_newline(url_txt, out_lines))
}

pub fn validate_cf_host(input: &str) -> Result<String, AppError> {
    let trimmed = input.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }
    validate_domain(trimmed)
}

/// 修改 VMess Argo 优选域名/IP 与端口
pub fn mutate_vmess_cfip(url_txt: &str, cf_host: &str, cf_port: u16) -> Result<String, AppError> {
    let host = validate_cf_host(cf_host)?;
    validate_port(cf_port)?;
    let mut found = false;
    let mut out_lines = Vec::new();

    for line in url_txt.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("vmess://") {
            found = true;
            out_lines.push(update_vmess_uri_json(trimmed, |obj| {
                obj["add"] = Value::String(host.clone());
                obj["port"] = Value::String(cf_port.to_string());
            })?);
        } else {
            out_lines.push(line.to_string());
        }
    }

    if !found {
        return Err(AppError::Config("url.txt 中未找到 vmess:// 节点".into()));
    }
    Ok(join_preserving_trailing_newline(url_txt, out_lines))
}

/// 切换直连节点 URI 中的服务器 IP（IPv4 或 [IPv6]），不影响 vmess://
pub fn mutate_direct_nodes_ip(url_txt: &str, new_host: &str) -> Result<String, AppError> {
    let direct_schemes = [
        "vless://",
        "hysteria2://",
        "tuic://",
        "anytls://",
        "socks://",
        "ss://",
    ];
    let mut out_lines = Vec::new();
    let mut changed = false;

    for line in url_txt.lines() {
        let trimmed = line.trim();
        if direct_schemes.iter().any(|s| trimmed.starts_with(s)) {
            if let Some(at_pos) = trimmed.find('@') {
                let prefix = &trimmed[..at_pos + 1];
                let rest = &trimmed[at_pos + 1..];
                let end_hp = rest.find(['?', '/', '#']).unwrap_or(rest.len());
                let host_port = &rest[..end_hp];
                let tail = &rest[end_hp..];
                let port_part = if host_port.starts_with('[') {
                    host_port.rsplit_once("]:").map(|(_, p)| p)
                } else {
                    host_port.rsplit_once(':').map(|(_, p)| p)
                };
                if let Some(port) = port_part {
                    out_lines.push(format!("{prefix}{new_host}:{port}{tail}"));
                    changed = true;
                    continue;
                }
            }
        }
        out_lines.push(line.to_string());
    }

    if !changed {
        return Err(AppError::Config("url.txt 中未找到可切换 IP 的直连节点".into()));
    }
    Ok(join_preserving_trailing_newline(url_txt, out_lines))
}

/// 更新或移除 hysteria2:// 链接中的 mport 端口跳跃参数
pub fn mutate_hy2_mport(
    url_txt: &str,
    hy2_port: u16,
    mport_range: Option<(u16, u16)>,
) -> Result<String, AppError> {
    let mut found = false;
    let mut out_lines = Vec::new();

    for line in url_txt.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("hysteria2://") {
            found = true;
            let (base, frag) = match trimmed.split_once('#') {
                Some((b, f)) => (b, Some(f)),
                None => (trimmed, None),
            };

            // 清除旧的 mport=...
            let cleaned = strip_query_param(base, "mport");
            let updated_base = match mport_range {
                Some((min_p, max_p)) => {
                    let sep = if cleaned.contains('?') { '&' } else { '?' };
                    format!("{cleaned}{sep}mport={hy2_port},{min_p}-{max_p}")
                }
                None => cleaned,
            };

            out_lines.push(match frag {
                Some(f) => format!("{updated_base}#{f}"),
                None => updated_base,
            });
        } else {
            out_lines.push(line.to_string());
        }
    }

    if !found {
        return Err(AppError::Config("url.txt 中未找到 hysteria2:// 节点".into()));
    }
    Ok(join_preserving_trailing_newline(url_txt, out_lines))
}

fn strip_query_param(uri_no_frag: &str, key: &str) -> String {
    let Some((path_part, query_part)) = uri_no_frag.split_once('?') else {
        return uri_no_frag.to_string();
    };
    let prefix = format!("{key}=");
    let kept: Vec<&str> = query_part
        .split('&')
        .filter(|kv| !kv.is_empty() && !kv.starts_with(&prefix))
        .collect();
    if kept.is_empty() {
        path_part.to_string()
    } else {
        format!("{path_part}?{}", kept.join("&"))
    }
}

/// 更新 Jetpac eSIM 免流配置（inbounds.json + url.txt 中 sni 与 pinSHA256）
pub fn mutate_jetpac_esim(
    inbounds_json: &str,
    url_txt: &str,
    domain: &str,
    cert_sha256_fp: &str,
) -> Result<(String, String), AppError> {
    let domain = validate_domain(domain)?;
    let mut parsed: Value = serde_json::from_str(inbounds_json)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let inbounds = parsed
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("inbounds.json 缺少 inbounds 数组".into()))?;

    for ib in inbounds.iter_mut() {
        let tag = ib.get("tag").and_then(Value::as_str).unwrap_or("");
        if tag == "vless-reality" {
            if let Some(tls) = ib.get_mut("tls") {
                tls["server_name"] = Value::String(domain.clone());
                if let Some(hs) = tls.pointer_mut("/reality/handshake") {
                    hs["server"] = Value::String(domain.clone());
                }
            }
        } else if tag == "hysteria2" {
            ib["masquerade"] = Value::String(format!("https://{domain}"));
        }
    }

    let new_inbounds = serde_json::to_string_pretty(&parsed)
        .map_err(|e| AppError::Config(format!("序列化 inbounds.json 失败: {e}")))?;

    let mut out_lines = Vec::new();
    for line in url_txt.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("vless://")
            || trimmed.starts_with("tuic://")
            || trimmed.starts_with("anytls://")
        {
            out_lines.push(upsert_query_param(trimmed, "sni", &domain));
        } else if trimmed.starts_with("hysteria2://") {
            let sni_updated = upsert_query_param(trimmed, "sni", &domain);
            out_lines.push(upsert_query_param(&sni_updated, "pinSHA256", cert_sha256_fp));
        } else {
            out_lines.push(line.to_string());
        }
    }

    Ok((new_inbounds, join_preserving_trailing_newline(url_txt, out_lines)))
}

pub async fn update_vmess_cfip_tx(
    ssh: &SshManager,
    cf_host: &str,
    cf_port: u16,
) -> Result<TransactionReport, AppError> {
    let url_txt = ssh
        .read_text("/etc/sing-box/url.txt")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/url.txt".into()))?;
    let new_urls = mutate_vmess_cfip(&url_txt, cf_host, cf_port)?;
    ConfigTransaction::new()
        .with_singbox_check(false)
        .stage_text("/etc/sing-box/url.txt", new_urls.clone(), Some(0o644), false)
        .stage_text("/etc/sing-box/sub.txt", encode_sub_txt(&new_urls), Some(0o644), false)
        .commit(ssh)
        .await
}

pub async fn switch_direct_ip_tx(
    ssh: &SshManager,
    ip_version: &str,
) -> Result<(TransactionReport, String), AppError> {
    let (flag, is_v6) = match ip_version {
        "ipv4" => ("-4", false),
        "ipv6" => ("-6", true),
        _ => return Err(AppError::Validation("仅支持切换为 ipv4 或 ipv6".into())),
    };

    let probe = ssh
        .exec_readonly(&format!(
            "IP=$(curl {flag} -sm 3 ip.sb 2>/dev/null || true); ORG=$(curl {flag} -sm 3 http://ipinfo.io/org 2>/dev/null || true); echo \"IP=$IP\"; echo \"ORG=$ORG\""
        ))
        .await?;

    let mut ip = String::new();
    let mut org = String::new();
    for line in probe.stdout.lines() {
        if let Some(v) = line.strip_prefix("IP=") {
            ip = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("ORG=") {
            org = v.trim().to_string();
        }
    }

    let parsed_ip: IpAddr = ip
        .parse()
        .map_err(|_| AppError::Config(format!("未检测到可用的公网 {ip_version}: '{ip}'")))?;
    if is_v6 != parsed_ip.is_ipv6() {
        return Err(AppError::Config(format!("探测到的 IP 类型不匹配: {ip}")));
    }
    if ["Cloudflare", "UnReal", "AEZA", "Andrei"]
        .iter()
        .any(|w| org.contains(w))
    {
        return Err(AppError::Validation(format!(
            "检测到 {ip} 属于 WARP 出站 ({org})，不可作为直连入站地址"
        )));
    }

    let formatted_host = if is_v6 { format!("[{ip}]") } else { ip.clone() };
    let url_txt = ssh
        .read_text("/etc/sing-box/url.txt")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/url.txt".into()))?;
    let new_urls = mutate_direct_nodes_ip(&url_txt, &formatted_host)?;

    let report = ConfigTransaction::new()
        .with_singbox_check(false)
        .stage_text("/etc/sing-box/url.txt", new_urls.clone(), Some(0o644), false)
        .stage_text("/etc/sing-box/sub.txt", encode_sub_txt(&new_urls), Some(0o644), false)
        .commit(ssh)
        .await?;
    Ok((report, formatted_host))
}

pub async fn set_hy2_port_hopping_tx(
    ssh: &SshManager,
    min_port: u16,
    max_port: u16,
) -> Result<TransactionReport, AppError> {
    validate_port(min_port)?;
    validate_port(max_port)?;
    if min_port >= max_port {
        return Err(AppError::Validation("跳跃起始端口必须小于结束端口".into()));
    }

    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 inbounds.json".into()))?;
    let url_txt = ssh
        .read_text("/etc/sing-box/url.txt")
        .await?
        .ok_or_else(|| AppError::Config("未找到 url.txt".into()))?;

    let val: Value = serde_json::from_str(&inbounds)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let hy2_port = val
        .get("inbounds")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|ib| ib.get("type").and_then(Value::as_str) == Some("hysteria2")))
        .and_then(|ib| ib.get("listen_port"))
        .and_then(Value::as_u64)
        .map(|p| p as u16)
        .ok_or_else(|| AppError::Config("inbounds.json 中未找到 hysteria2 节点".into()))?;

    // 先清理旧的同类 DNAT 规则再添加（避免重复叠加），绝不执行 -F PREROUTING
    let ipt_cmd = format!(
        "for bin in iptables ip6tables; do \
          if command -v $bin >/dev/null 2>&1; then \
            while $bin -t nat -S PREROUTING 2>/dev/null | grep -q -- '--to-destination :{hy2_port}'; do \
              rule=$($bin -t nat -S PREROUTING | grep -- '--to-destination :{hy2_port}' | head -n 1 | sed 's/^-A /-D /'); \
              [ -n \"$rule\" ] && $bin -t nat $rule || break; \
            done; \
            $bin -t nat -A PREROUTING -p udp --dport {min_port}:{max_port} -j DNAT --to-destination :{hy2_port}; \
          fi; \
        done; \
        command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true"
    );
    let out = ssh.exec_command(&ipt_cmd, None).await?;
    if out.exit_code != Some(0) {
        return Err(AppError::Ssh(format!(
            "设置 Hysteria2 端口跳跃规则失败: {}",
            out.stderr.trim()
        )));
    }

    let new_urls = mutate_hy2_mport(&url_txt, hy2_port, Some((min_port, max_port)))?;
    ConfigTransaction::new()
        .with_singbox_check(false)
        .stage_text("/etc/sing-box/url.txt", new_urls.clone(), Some(0o644), false)
        .stage_text("/etc/sing-box/sub.txt", encode_sub_txt(&new_urls), Some(0o644), false)
        .commit(ssh)
        .await
}

/// 精准删除 Hysteria2 端口跳跃 DNAT 规则（严禁清空整个 PREROUTING 链）
pub async fn remove_hy2_port_hopping_tx(ssh: &SshManager) -> Result<TransactionReport, AppError> {
    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 inbounds.json".into()))?;
    let url_txt = ssh
        .read_text("/etc/sing-box/url.txt")
        .await?
        .ok_or_else(|| AppError::Config("未找到 url.txt".into()))?;

    let val: Value = serde_json::from_str(&inbounds)
        .map_err(|e| AppError::Config(format!("解析 inbounds.json 失败: {e}")))?;
    let hy2_port = val
        .get("inbounds")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find(|ib| ib.get("type").and_then(Value::as_str) == Some("hysteria2")))
        .and_then(|ib| ib.get("listen_port"))
        .and_then(Value::as_u64)
        .map(|p| p as u16)
        .ok_or_else(|| AppError::Config("inbounds.json 中未找到 hysteria2 节点".into()))?;

    let ipt_cmd = format!(
        "for bin in iptables ip6tables; do \
          if command -v $bin >/dev/null 2>&1; then \
            while $bin -t nat -S PREROUTING 2>/dev/null | grep -q -- '--to-destination :{hy2_port}'; do \
              rule=$($bin -t nat -S PREROUTING | grep -- '--to-destination :{hy2_port}' | head -n 1 | sed 's/^-A /-D /'); \
              [ -n \"$rule\" ] && $bin -t nat $rule || break; \
            done; \
          fi; \
        done; \
        command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true"
    );
    let out = ssh.exec_command(&ipt_cmd, None).await?;
    if out.exit_code != Some(0) {
        return Err(AppError::Ssh(format!(
            "删除 Hysteria2 端口跳跃规则失败: {}",
            out.stderr.trim()
        )));
    }

    let new_urls = mutate_hy2_mport(&url_txt, hy2_port, None)?;
    ConfigTransaction::new()
        .with_singbox_check(false)
        .stage_text("/etc/sing-box/url.txt", new_urls.clone(), Some(0o644), false)
        .stage_text("/etc/sing-box/sub.txt", encode_sub_txt(&new_urls), Some(0o644), false)
        .commit(ssh)
        .await
}

pub async fn set_jetpac_esim_tx(
    ssh: &SshManager,
    domain: &str,
) -> Result<TransactionReport, AppError> {
    let valid_domain = validate_domain(domain)?;
    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 inbounds.json".into()))?;
    let url_txt = ssh
        .read_text("/etc/sing-box/url.txt")
        .await?
        .ok_or_else(|| AppError::Config("未找到 url.txt".into()))?;

    let cert_cmd = format!(
        "set -e\n\
openssl ecparam -genkey -name prime256v1 -out /etc/sing-box/private.key 2>/dev/null\n\
chmod 600 /etc/sing-box/private.key\n\
openssl req -new -x509 -days 3650 -key /etc/sing-box/private.key -out /etc/sing-box/cert.pem -subj \"/CN={valid_domain}\" 2>/dev/null\n\
openssl x509 -noout -fingerprint -sha256 -in /etc/sing-box/cert.pem | cut -d'=' -f2 | sed 's/:/%3A/g'"
    );
    let cert_out = ssh.exec_command(&cert_cmd, None).await?;
    if cert_out.exit_code != Some(0) {
        return Err(AppError::Ssh(format!(
            "重新生成自签 TLS 证书失败: {}",
            cert_out.stderr.trim()
        )));
    }
    let cert_fp = cert_out.stdout.trim().to_string();
    let (new_inbounds, new_urls) =
        mutate_jetpac_esim(&inbounds, &url_txt, &valid_domain, &cert_fp)?;

    ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/inbounds.json", new_inbounds, Some(0o640), true)
        .stage_text("/etc/sing-box/url.txt", new_urls.clone(), Some(0o644), false)
        .stage_text("/etc/sing-box/sub.txt", encode_sub_txt(&new_urls), Some(0o644), false)
        .restart_service("sing-box")
        .commit(ssh)
        .await
}

fn scheme_for_type(ptype: &str) -> &'static str {
    match ptype {
        "vless" => "vless://",
        "hysteria2" => "hysteria2://",
        "tuic" => "tuic://",
        "socks" => "socks://",
        "anytls" => "anytls://",
        "shadowsocks" => "ss://",
        _ => "",
    }
}

fn uri_has_port(uri: &str, port: u16) -> bool {
    let Some(after_at) = uri.split('@').nth(1) else {
        return false;
    };
    let host_port = after_at.split(['?', '/', '#']).next().unwrap_or("");
    let port_str = if host_port.starts_with('[') {
        host_port.rsplit_once("]:").map(|(_, p)| p)
    } else {
        host_port.rsplit_once(':').map(|(_, p)| p)
    };
    port_str.and_then(|p| p.parse::<u16>().ok()) == Some(port)
}

fn replace_uri_port_for_scheme(
    url_txt: &str,
    scheme: &str,
    old_port: u16,
    new_port: u16,
) -> String {
    if scheme.is_empty() {
        return url_txt.to_string();
    }
    let mut out_lines = Vec::new();
    for line in url_txt.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(scheme) && (old_port == 0 || uri_has_port(trimmed, old_port)) {
            if let Some(at_pos) = trimmed.find('@') {
                let prefix = &trimmed[..at_pos + 1];
                let rest = &trimmed[at_pos + 1..];
                let end_hp = rest.find(['?', '/', '#']).unwrap_or(rest.len());
                let host_port = &rest[..end_hp];
                let tail = &rest[end_hp..];
                let replaced_hp = if host_port.starts_with('[') {
                    if let Some((h, _)) = host_port.rsplit_once("]:") {
                        format!("{h}]:{new_port}")
                    } else {
                        host_port.to_string()
                    }
                } else if let Some((h, _)) = host_port.rsplit_once(':') {
                    format!("{h}:{new_port}")
                } else {
                    host_port.to_string()
                };
                out_lines.push(format!("{prefix}{replaced_hp}{tail}"));
                continue;
            }
        }
        out_lines.push(line.to_string());
    }
    join_preserving_trailing_newline(url_txt, out_lines)
}

fn replace_userinfo(uri: &str, scheme: &str, new_userinfo: &str) -> String {
    let Some(after_scheme) = uri.strip_prefix(scheme) else {
        return uri.to_string();
    };
    let Some(at_pos) = after_scheme.find('@') else {
        return uri.to_string();
    };
    format!("{scheme}{new_userinfo}@{}", &after_scheme[at_pos + 1..])
}

fn upsert_query_param(uri: &str, key: &str, val: &str) -> String {
    let pattern = format!("{key}=");
    if let Some(idx) = uri.find(&pattern) {
        let start = idx + pattern.len();
        let end = uri[start..]
            .find(['&', '#'])
            .map(|rel| start + rel)
            .unwrap_or(uri.len());
        let mut out = uri.to_string();
        out.replace_range(start..end, val);
        return out;
    }
    let (base, frag) = match uri.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (uri, None),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    match frag {
        Some(f) => format!("{base}{sep}{key}={val}#{f}"),
        None => format!("{base}{sep}{key}={val}"),
    }
}

fn update_vmess_uri_json<F>(uri: &str, mutator: F) -> Result<String, AppError>
where
    F: FnOnce(&mut Value),
{
    let encoded = uri
        .strip_prefix("vmess://")
        .ok_or_else(|| AppError::Config("无效的 vmess URI".into()))?;
    let raw = STANDARD
        .decode(encoded.trim())
        .map_err(|e| AppError::Config(format!("vmess Base64 解码失败: {e}")))?;
    let mut val: Value = serde_json::from_slice(&raw)
        .map_err(|e| AppError::Config(format!("vmess JSON 解析失败: {e}")))?;
    mutator(&mut val);
    let reencoded = serde_json::to_vec(&val)
        .map_err(|e| AppError::Config(format!("vmess JSON 序列化失败: {e}")))?;
    Ok(format!("vmess://{}", STANDARD.encode(reencoded)))
}

fn join_preserving_trailing_newline(original: &str, lines: Vec<String>) -> String {
    let mut joined = lines.join("\n");
    if original.ends_with('\n') && !joined.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_INBOUNDS: &str = r#"{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-reality",
      "listen": "::",
      "listen_port": 10001,
      "users": [{"uuid": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}],
      "tls": {
        "enabled": true,
        "server_name": "www.iij.ad.jp",
        "reality": {"enabled": true, "handshake": {"server": "www.iij.ad.jp", "server_port": 443}, "private_key": "pk", "short_id": [""]}
      }
    },
    {
      "type": "vmess",
      "tag": "vmess-ws",
      "listen": "::",
      "listen_port": 8001,
      "users": [{"uuid": "11111111-1111-1111-1111-111111111111"}],
      "transport": {"type": "ws", "path": "/vmess-argo"}
    },
    {
      "type": "hysteria2",
      "tag": "hysteria2",
      "listen": "::",
      "listen_port": 10004,
      "users": [{"password": "11111111-1111-1111-1111-111111111111"}]
    },
    {
      "type": "tuic",
      "tag": "tuic",
      "listen": "::",
      "listen_port": 10003,
      "users": [{"uuid": "11111111-1111-1111-1111-111111111111", "password": "11111111-1111-1111-1111-111111111111"}]
    },
    {
      "type": "socks",
      "tag": "socks5-in",
      "listen": "::",
      "listen_port": 20001,
      "users": [{"username": "myuser", "password": "CustomSocksPassword"}]
    }
  ]
}"#;

    fn sample_urls() -> String {
        let vm_json = serde_json::json!({
            "v": "2",
            "ps": "US-Test",
            "add": "saas.sin.fan",
            "port": "2053",
            "id": "11111111-1111-1111-1111-111111111111",
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "host": "old.trycloudflare.com",
            "path": "/vmess-argo?ed=2560",
            "tls": "tls",
            "sni": "old.trycloudflare.com",
            "fp": "firefox"
        });
        let vmess_uri = format!("vmess://{}", STANDARD.encode(vm_json.to_string().as_bytes()));
        format!(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:10001?encryption=none&security=reality&sni=www.iij.ad.jp&fp=firefox#US\n\
             {vmess_uri}\n\
             hysteria2://11111111-1111-1111-1111-111111111111@1.2.3.4:10004/?sni=www.bing.com&mport=10004,50000-50100#US\n\
             tuic://11111111-1111-1111-1111-111111111111:11111111-1111-1111-1111-111111111111@1.2.3.4:10003?sni=www.bing.com#US\n\
             socks://bXl1c2VyOkN1c3RvbVNvY2tzUGFzc3dvcmQ=@1.2.3.4:20001#US\n"
        )
    }

    #[test]
    fn analyzes_uuid_references_without_selecting_socks5_by_default() {
        let analysis = analyze_uuid_references(SAMPLE_INBOUNDS).unwrap();
        let socks = analysis.targets.iter().find(|t| t.tag == "socks5-in").unwrap();
        assert!(socks.independent_credential);
        assert!(!socks.selected_by_default);

        let vless = analysis.targets.iter().find(|t| t.tag == "vless-reality").unwrap();
        assert!(vless.selected_by_default);
    }

    #[test]
    fn mutates_uuid_precisely_and_preserves_vmess_cfip_and_socks5() {
        let new_uuid = "22222222-3333-4444-5555-666666666666";
        let targets = vec![
            "vless-reality".into(),
            "vmess-ws".into(),
            "hysteria2".into(),
            "tuic".into(),
        ];
        let (new_ib, new_urls) =
            mutate_uuid_for_targets(SAMPLE_INBOUNDS, &sample_urls(), new_uuid, &targets).unwrap();

        assert!(new_ib.contains(new_uuid));
        assert!(new_ib.contains("CustomSocksPassword"));
        assert!(new_urls.contains(&format!("vless://{new_uuid}@1.2.3.4:10001")));
        assert!(new_urls.contains(&format!("hysteria2://{new_uuid}@1.2.3.4:10004")));
        assert!(new_urls.contains(&format!("tuic://{new_uuid}:{new_uuid}@1.2.3.4:10003")));
        assert!(new_urls.contains("socks://bXl1c2VyOkN1c3RvbVNvY2tzUGFzc3dvcmQ=@1.2.3.4:20001"));

        let vmess_line = new_urls.lines().find(|l| l.starts_with("vmess://")).unwrap();
        let decoded: Value = serde_json::from_slice(
            &STANDARD.decode(vmess_line.strip_prefix("vmess://").unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(decoded["id"], new_uuid);
        assert_eq!(decoded["add"], "saas.sin.fan");
        assert_eq!(decoded["port"], "2053");
        assert_eq!(decoded["fp"], "firefox");
    }

    #[test]
    fn mutates_port_checks_collisions_and_syncs_url() {
        let err = mutate_inbound_port(SAMPLE_INBOUNDS, &sample_urls(), "vless-reality", 10003)
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));

        let (new_ib, new_urls, _, _) =
            mutate_inbound_port(SAMPLE_INBOUNDS, &sample_urls(), "vless-reality", 22345).unwrap();
        assert!(new_ib.contains("22345"));
        assert!(new_urls.contains("@1.2.3.4:22345?"));
    }

    #[test]
    fn mutates_reality_sni_and_vmess_argo_domain() {
        let (new_ib, new_urls) =
            mutate_reality_sni(SAMPLE_INBOUNDS, &sample_urls(), "vless-reality", "www.joom.com")
                .unwrap();
        assert!(new_ib.contains(r#""server_name": "www.joom.com""#));
        assert!(new_urls.contains("sni=www.joom.com&fp=firefox"));

        let updated = mutate_vmess_domain_in_urls(&new_urls, "tunnel.example.com").unwrap();
        let vmess_line = updated.lines().find(|l| l.starts_with("vmess://")).unwrap();
        let decoded: Value = serde_json::from_slice(
            &STANDARD.decode(vmess_line.strip_prefix("vmess://").unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(decoded["host"], "tunnel.example.com");
        assert_eq!(decoded["sni"], "tunnel.example.com");
    }

    #[test]
    fn mutates_cfip_direct_ip_hy2_mport_and_esim() {
        let urls = sample_urls();
        let cfip_urls = mutate_vmess_cfip(&urls, "cf.877774.xyz", 8443).unwrap();
        let vmess_line = cfip_urls.lines().find(|l| l.starts_with("vmess://")).unwrap();
        let decoded: Value = serde_json::from_slice(
            &STANDARD.decode(vmess_line.strip_prefix("vmess://").unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(decoded["add"], "cf.877774.xyz");
        assert_eq!(decoded["port"], "8443");

        let v6_urls = mutate_direct_nodes_ip(&cfip_urls, "[2001:db8::1]").unwrap();
        assert!(v6_urls.contains("@[2001:db8::1]:10001?"));
        assert!(v6_urls.contains("@[2001:db8::1]:20001#"));

        let no_mport = mutate_hy2_mport(&v6_urls, 10004, None).unwrap();
        assert!(!no_mport.contains("mport="));
        let with_mport = mutate_hy2_mport(&no_mport, 10004, Some((50000, 50100))).unwrap();
        assert!(with_mport.contains("mport=10004,50000-50100"));

        let (esim_ib, esim_urls) =
            mutate_jetpac_esim(SAMPLE_INBOUNDS, &with_mport, "maps.google.com", "AA%3ABB").unwrap();
        assert!(esim_ib.contains("https://maps.google.com"));
        assert!(esim_urls.contains("sni=maps.google.com"));
        assert!(esim_urls.contains("pinSHA256=AA%3ABB"));
    }
}
