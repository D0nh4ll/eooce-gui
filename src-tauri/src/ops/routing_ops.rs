use super::validation::{validate_domain, validate_port};
use crate::error::AppError;
use crate::ssh::SshManager;
use crate::tx::{ConfigTransaction, RemoteTransport, TransactionReport};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddProxyOutboundInput {
    pub uri: Option<String>,
    pub outbound_type: Option<String>, // "socks" | "http"
    pub tag: Option<String>,
    pub server: Option<String>,
    pub server_port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub switch_existing_rules: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundConnectivityResult {
    pub reachable: bool,
    pub exit_ip: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxyOutbound {
    pub outbound_type: String,
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

pub fn parse_proxy_outbound_input(input: &AddProxyOutboundInput) -> Result<ParsedProxyOutbound, AppError> {
    if let Some(raw_uri) = &input.uri {
        let uri = raw_uri.trim();
        if !uri.is_empty() {
            return parse_proxy_uri(uri);
        }
    }

    let outbound_type = match input
        .outbound_type
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "socks" | "socks5" => "socks".to_string(),
        "http" => "http".to_string(),
        other => return Err(AppError::Validation(format!("不支持的出站协议类型: {other}"))),
    };

    let server = input
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
        .ok_or_else(|| AppError::Validation("出站服务器地址不能为空".into()))?
        .to_string();

    let server_port = validate_port(
        input
            .server_port
            .ok_or_else(|| AppError::Validation("出站端口不能为空".into()))?,
    )?;

    let tag = input
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{outbound_type}-{server}-{server_port}"));

    if tag == "direct" || tag == "wireguard-out" {
        return Err(AppError::Validation("出站 Tag 不能使用保留名称 direct 或 wireguard-out".into()));
    }

    let username = input
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let password = input
        .password
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(ParsedProxyOutbound {
        outbound_type,
        tag,
        server,
        server_port,
        username,
        password,
    })
}

pub fn parse_proxy_uri(uri: &str) -> Result<ParsedProxyOutbound, AppError> {
    let trimmed = uri.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| AppError::Validation("代理 URI 格式无效，缺少 ://".into()))?;

    let outbound_type = match scheme.to_ascii_lowercase().as_str() {
        "socks" | "socks5" => "socks".to_string(),
        "http" => "http".to_string(),
        _ => return Err(AppError::Validation(format!("仅支持 socks:// / socks5:// / http:// 协议"))),
    };

    let (without_frag, tag_from_frag) = match rest.split_once('#') {
        Some((before, frag)) => (before, Some(frag.trim().to_string()).filter(|s| !s.is_empty())),
        None => (rest, None),
    };

    let (user_pass, host_port) = match without_frag.rsplit_once('@') {
        Some((up, hp)) => (Some(up), hp),
        None => (None, without_frag),
    };

    let (server, port_str) = if host_port.starts_with('[') {
        let (h, p) = host_port
            .rsplit_once("]:")
            .ok_or_else(|| AppError::Validation("IPv6 代理地址缺少端口".into()))?;
        (h.trim_start_matches('[').to_string(), p)
    } else {
        let (h, p) = host_port
            .rsplit_once(':')
            .ok_or_else(|| AppError::Validation("代理 URI 缺少端口".into()))?;
        (h.to_string(), p)
    };

    if server.is_empty() {
        return Err(AppError::Validation("代理服务器地址不能为空".into()));
    }
    let server_port = validate_port(
        port_str
            .trim_end_matches('/')
            .parse::<u16>()
            .map_err(|_| AppError::Validation("代理端口格式无效".into()))?,
    )?;

    let mut username = None;
    let mut password = None;
    if let Some(up) = user_pass {
        if !up.is_empty() {
            let decoded_str = STANDARD
                .decode(up)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .filter(|s| s.contains(':'));
            let pair = decoded_str.as_deref().unwrap_or(up);
            if let Some((u, p)) = pair.split_once(':') {
                if !u.is_empty() {
                    username = Some(u.to_string());
                }
                if !p.is_empty() {
                    password = Some(p.to_string());
                }
            } else {
                username = Some(pair.to_string());
            }
        }
    }

    let tag = tag_from_frag.unwrap_or_else(|| format!("{outbound_type}-{server}-{server_port}"));
    Ok(ParsedProxyOutbound {
        outbound_type,
        tag,
        server,
        server_port,
        username,
        password,
    })
}

/// 添加分流规则集到指定出站（修复原脚本 jq 覆盖其他出站规则的 bug）
pub fn mutate_add_rule(
    route_json: &str,
    rule_tag: &str,
    outbound_tag: &str,
) -> Result<String, AppError> {
    let mut val: Value = serde_json::from_str(route_json)
        .map_err(|e| AppError::Config(format!("解析 route.json 失败: {e}")))?;

    // 检查 rule_set 是否已存在于任意规则
    if let Some(rules) = val.pointer("/route/rules").and_then(Value::as_array) {
        for r in rules {
            if let Some(arr) = r.get("rule_set").and_then(Value::as_array) {
                if arr.iter().any(|x| x.as_str() == Some(rule_tag)) {
                    return Err(AppError::Validation(format!("规则集 '{rule_tag}' 已启用")));
                }
            }
        }
    }

    let rules = val
        .pointer_mut("/route/rules")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("route.json 缺少 route.rules 数组".into()))?;

    // 移除空白占位 {"rule_set": []}
    rules.retain(|r| {
        let is_empty_placeholder = r.get("outbound").is_none()
            && r.get("rule_set")
                .and_then(Value::as_array)
                .map(|a| a.is_empty())
                .unwrap_or(false);
        !is_empty_placeholder
    });

    if let Some(existing) = rules
        .iter_mut()
        .find(|r| r.get("outbound").and_then(Value::as_str) == Some(outbound_tag))
    {
        let arr = existing
            .get_mut("rule_set")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| AppError::Config("规则缺少 rule_set 数组".into()))?;
        arr.push(Value::String(rule_tag.to_string()));
    } else {
        rules.push(json!({
            "rule_set": [rule_tag],
            "outbound": outbound_tag
        }));
    }

    serde_json::to_string_pretty(&val)
        .map_err(|e| AppError::Config(format!("序列化 route.json 失败: {e}")))
}

pub fn mutate_remove_rule(route_json: &str, rule_tag: &str) -> Result<String, AppError> {
    let mut val: Value = serde_json::from_str(route_json)
        .map_err(|e| AppError::Config(format!("解析 route.json 失败: {e}")))?;

    let rules = val
        .pointer_mut("/route/rules")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("route.json 缺少 route.rules 数组".into()))?;

    let mut found = false;
    for r in rules.iter_mut() {
        if let Some(arr) = r.get_mut("rule_set").and_then(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|x| x.as_str() != Some(rule_tag));
            if arr.len() != before {
                found = true;
            }
        }
    }

    if !found {
        return Err(AppError::Validation(format!("规则集 '{rule_tag}' 当前未启用")));
    }

    rules.retain(|r| {
        r.get("rule_set")
            .and_then(Value::as_array)
            .map(|a| !a.is_empty())
            .unwrap_or(true)
    });

    if rules.is_empty() {
        rules.push(json!({ "rule_set": [] }));
    }

    serde_json::to_string_pretty(&val)
        .map_err(|e| AppError::Config(format!("序列化 route.json 失败: {e}")))
}

pub fn mutate_add_outbound(
    outbounds_json: &str,
    route_json: Option<&str>,
    parsed: &ParsedProxyOutbound,
    switch_existing_rules: bool,
) -> Result<(String, Option<String>), AppError> {
    let mut ob_val: Value = serde_json::from_str(outbounds_json)
        .map_err(|e| AppError::Config(format!("解析 outbounds.json 失败: {e}")))?;

    let outbounds = ob_val
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("outbounds.json 缺少 outbounds 数组".into()))?;

    if outbounds
        .iter()
        .any(|o| o.get("tag").and_then(Value::as_str) == Some(parsed.tag.as_str()))
    {
        return Err(AppError::Validation(format!(
            "出站标签 '{}' 已存在",
            parsed.tag
        )));
    }

    let mut entry = json!({
        "type": parsed.outbound_type,
        "tag": parsed.tag,
        "server": parsed.server,
        "server_port": parsed.server_port,
    });
    if let (Some(u), Some(p)) = (&parsed.username, &parsed.password) {
        entry["username"] = Value::String(u.clone());
        entry["password"] = Value::String(p.clone());
    }
    outbounds.push(entry);

    let new_outbounds = serde_json::to_string_pretty(&ob_val)
        .map_err(|e| AppError::Config(format!("序列化 outbounds.json 失败: {e}")))?;

    let mut new_route = None;
    if switch_existing_rules {
        if let Some(r_raw) = route_json {
            let mut r_val: Value = serde_json::from_str(r_raw)
                .map_err(|e| AppError::Config(format!("解析 route.json 失败: {e}")))?;
            if let Some(rules) = r_val.pointer_mut("/route/rules").and_then(Value::as_array_mut) {
                let mut changed = false;
                for rule in rules.iter_mut() {
                    if rule.get("outbound").is_some() {
                        rule["outbound"] = Value::String(parsed.tag.clone());
                        changed = true;
                    }
                }
                if changed {
                    new_route = Some(
                        serde_json::to_string_pretty(&r_val)
                            .map_err(|e| AppError::Config(format!("序列化 route.json 失败: {e}")))?,
                    );
                }
            }
        }
    }

    Ok((new_outbounds, new_route))
}

pub fn mutate_delete_outbound(
    outbounds_json: &str,
    route_json: Option<&str>,
    tag: &str,
) -> Result<(String, Option<String>), AppError> {
    if tag == "direct" || tag == "wireguard-out" {
        return Err(AppError::Validation(format!("'{tag}' 为内置出站，不可删除")));
    }
    let mut ob_val: Value = serde_json::from_str(outbounds_json)
        .map_err(|e| AppError::Config(format!("解析 outbounds.json 失败: {e}")))?;
    let outbounds = ob_val
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("outbounds.json 缺少 outbounds 数组".into()))?;

    let before = outbounds.len();
    outbounds.retain(|o| o.get("tag").and_then(Value::as_str) != Some(tag));
    if outbounds.len() == before {
        return Err(AppError::Validation(format!("未找到出站标签 '{tag}'")));
    }
    let new_outbounds = serde_json::to_string_pretty(&ob_val)
        .map_err(|e| AppError::Config(format!("序列化 outbounds.json 失败: {e}")))?;

    let mut new_route = None;
    if let Some(r_raw) = route_json {
        let mut r_val: Value = serde_json::from_str(r_raw)
            .map_err(|e| AppError::Config(format!("解析 route.json 失败: {e}")))?;
        if let Some(rules) = r_val.pointer_mut("/route/rules").and_then(Value::as_array_mut) {
            rules.retain(|r| r.get("outbound").and_then(Value::as_str) != Some(tag));
            if rules.is_empty() {
                rules.push(json!({ "rule_set": [] }));
            }
            new_route = Some(
                serde_json::to_string_pretty(&r_val)
                    .map_err(|e| AppError::Config(format!("序列化 route.json 失败: {e}")))?,
            );
        }
    }

    Ok((new_outbounds, new_route))
}

pub fn default_route_json() -> String {
    serde_json::to_string_pretty(&json!({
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
    .unwrap()
}

pub fn default_endpoints_json() -> String {
    serde_json::to_string_pretty(&json!({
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
    .unwrap()
}

pub fn mutate_set_global_proxy(
    outbounds_json: &str,
    target_outbound: &str,
) -> Result<(String, String, String), AppError> {
    if target_outbound == "direct" || target_outbound == "wireguard-out" {
        return Err(AppError::Validation("全局代理出站必须选择已添加的 Socks5/HTTP 出站".into()));
    }
    let mut ob_val: Value = serde_json::from_str(outbounds_json)
        .map_err(|e| AppError::Config(format!("解析 outbounds.json 失败: {e}")))?;
    let outbounds = ob_val
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("outbounds.json 缺少 outbounds 数组".into()))?;

    if !outbounds
        .iter()
        .any(|o| o.get("tag").and_then(Value::as_str) == Some(target_outbound))
    {
        return Err(AppError::Validation(format!(
            "未找到目标代理出站 '{target_outbound}'"
        )));
    }

    outbounds.retain(|o| o.get("tag").and_then(Value::as_str) != Some("direct"));
    let new_outbounds = serde_json::to_string_pretty(&ob_val)
        .map_err(|e| AppError::Config(format!("序列化 outbounds.json 失败: {e}")))?;

    // 清空引用 direct 的 remote rule_set，显式设置 final 为目标出站，确保 sing-box check 通过
    let new_route = serde_json::to_string_pretty(&json!({
        "route": {
            "rules": [],
            "final": target_outbound
        }
    }))
    .unwrap();

    let new_endpoints = serde_json::to_string_pretty(&json!({ "endpoints": [] })).unwrap();
    Ok((new_outbounds, new_route, new_endpoints))
}

pub fn mutate_restore_direct(outbounds_json: &str) -> Result<(String, String, String), AppError> {
    let mut ob_val: Value = serde_json::from_str(outbounds_json)
        .map_err(|e| AppError::Config(format!("解析 outbounds.json 失败: {e}")))?;
    let outbounds = ob_val
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| AppError::Config("outbounds.json 缺少 outbounds 数组".into()))?;

    if !outbounds
        .iter()
        .any(|o| o.get("tag").and_then(Value::as_str) == Some("direct"))
    {
        outbounds.insert(0, json!({ "type": "direct", "tag": "direct" }));
    }
    let new_outbounds = serde_json::to_string_pretty(&ob_val)
        .map_err(|e| AppError::Config(format!("序列化 outbounds.json 失败: {e}")))?;

    Ok((new_outbounds, default_route_json(), default_endpoints_json()))
}

pub async fn add_routing_rule_tx(
    ssh: &SshManager,
    rule_tag: &str,
    outbound_tag: &str,
) -> Result<TransactionReport, AppError> {
    let _ = validate_domain(&format!("{rule_tag}.local"))?;
    let route = ssh
        .read_text("/etc/sing-box/conf/route.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/route.json".into()))?;
    let new_route = mutate_add_rule(&route, rule_tag, outbound_tag)?;
    ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/route.json", new_route, Some(0o640), true)
        .restart_service("sing-box")
        .commit(ssh)
        .await
}

pub async fn remove_routing_rule_tx(
    ssh: &SshManager,
    rule_tag: &str,
) -> Result<TransactionReport, AppError> {
    let route = ssh
        .read_text("/etc/sing-box/conf/route.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/route.json".into()))?;
    let new_route = mutate_remove_rule(&route, rule_tag)?;
    ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/route.json", new_route, Some(0o640), true)
        .restart_service("sing-box")
        .commit(ssh)
        .await
}

pub async fn test_proxy_outbound_connectivity(
    ssh: &SshManager,
    parsed: &ParsedProxyOutbound,
) -> Result<OutboundConnectivityResult, AppError> {
    let scheme = if parsed.outbound_type == "socks" {
        "socks5"
    } else {
        "http"
    };
    let auth = match (&parsed.username, &parsed.password) {
        (Some(u), Some(p)) => format!("{u}:{p}@"),
        (Some(u), None) => format!("{u}@"),
        _ => String::new(),
    };
    let proxy_url = format!("{scheme}://{auth}{}:{}", parsed.server, parsed.server_port);
    // 通过 stdin 传递 curl 代理配置，避免密码出现在远程命令参数与日志中
    let stdin_cfg = format!("proxy = \"{proxy_url}\"\n");
    let out = ssh
        .exec_command(
            "curl -s --max-time 8 --config - https://api.ip.sb 2>/dev/null || true",
            Some(stdin_cfg.as_bytes()),
        )
        .await?;
    let ip = out.stdout.trim().to_string();
    if ip.is_empty() {
        Ok(OutboundConnectivityResult {
            reachable: false,
            exit_ip: String::new(),
            message: "通过该代理测试外网超时或失败".into(),
        })
    } else {
        Ok(OutboundConnectivityResult {
            reachable: true,
            exit_ip: ip.clone(),
            message: format!("代理可用，出口 IP: {ip}"),
        })
    }
}

pub async fn add_proxy_outbound_tx(
    ssh: &SshManager,
    input: AddProxyOutboundInput,
) -> Result<TransactionReport, AppError> {
    let parsed = parse_proxy_outbound_input(&input)?;
    let outbounds = ssh
        .read_text("/etc/sing-box/conf/outbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/outbounds.json".into()))?;
    let route = ssh.read_text("/etc/sing-box/conf/route.json").await?;

    let (new_outbounds, new_route) = mutate_add_outbound(
        &outbounds,
        route.as_deref(),
        &parsed,
        input.switch_existing_rules,
    )?;

    let mut tx = ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/outbounds.json", new_outbounds, Some(0o640), true)
        .restart_service("sing-box");
    if let Some(r) = new_route {
        tx = tx.stage_text("/etc/sing-box/conf/route.json", r, Some(0o640), true);
    }
    tx.commit(ssh).await
}

pub async fn remove_proxy_outbound_tx(
    ssh: &SshManager,
    tag: &str,
) -> Result<TransactionReport, AppError> {
    let outbounds = ssh
        .read_text("/etc/sing-box/conf/outbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/outbounds.json".into()))?;
    let route = ssh.read_text("/etc/sing-box/conf/route.json").await?;

    let (new_outbounds, new_route) = mutate_delete_outbound(&outbounds, route.as_deref(), tag)?;

    let mut tx = ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/outbounds.json", new_outbounds, Some(0o640), true)
        .restart_service("sing-box");
    if let Some(r) = new_route {
        tx = tx.stage_text("/etc/sing-box/conf/route.json", r, Some(0o640), true);
    }
    tx.commit(ssh).await
}

pub async fn set_global_proxy_tx(
    ssh: &SshManager,
    target_outbound: &str,
) -> Result<TransactionReport, AppError> {
    let outbounds = ssh
        .read_text("/etc/sing-box/conf/outbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/outbounds.json".into()))?;
    let (new_ob, new_route, new_ep) = mutate_set_global_proxy(&outbounds, target_outbound)?;
    ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/outbounds.json", new_ob, Some(0o640), true)
        .stage_text("/etc/sing-box/conf/route.json", new_route, Some(0o640), true)
        .stage_text("/etc/sing-box/conf/endpoints.json", new_ep, Some(0o640), true)
        .restart_service("sing-box")
        .commit(ssh)
        .await
}

pub async fn restore_direct_outbound_tx(ssh: &SshManager) -> Result<TransactionReport, AppError> {
    let outbounds = ssh
        .read_text("/etc/sing-box/conf/outbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/outbounds.json".into()))?;
    let (new_ob, new_route, new_ep) = mutate_restore_direct(&outbounds)?;
    ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/outbounds.json", new_ob, Some(0o640), true)
        .stage_text("/etc/sing-box/conf/route.json", new_route, Some(0o640), true)
        .stage_text("/etc/sing-box/conf/endpoints.json", new_ep, Some(0o640), true)
        .restart_service("sing-box")
        .commit(ssh)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socks_and_http_uris_including_base64_v2rayn_format() {
        let b64 = STANDARD.encode(b"alice:p@ss");
        let uri = format!("socks5://{b64}@203.0.113.5:1080#HK-Proxy");
        let parsed = parse_proxy_uri(&uri).unwrap();
        assert_eq!(parsed.outbound_type, "socks");
        assert_eq!(parsed.tag, "HK-Proxy");
        assert_eq!(parsed.server, "203.0.113.5");
        assert_eq!(parsed.server_port, 1080);
        assert_eq!(parsed.username.as_deref(), Some("alice"));
        assert_eq!(parsed.password.as_deref(), Some("p@ss"));
    }

    #[test]
    fn add_rule_preserves_other_outbound_rules_unlike_upstream_bug() {
        let initial = r#"{"route":{"rules":[{"rule_set":["openai"],"outbound":"wireguard-out"}]}}"#;
        let step1 = mutate_add_rule(initial, "claude", "socks-hk").unwrap();
        let val: Value = serde_json::from_str(&step1).unwrap();
        let rules = val.pointer("/route/rules").unwrap().as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["outbound"], "wireguard-out");
        assert_eq!(rules[1]["outbound"], "socks-hk");

        let step2 = mutate_remove_rule(&step1, "claude").unwrap();
        let val2: Value = serde_json::from_str(&step2).unwrap();
        assert_eq!(val2.pointer("/route/rules").unwrap().as_array().unwrap().len(), 1);
    }

    #[test]
    fn global_proxy_and_restore_direct_roundtrip() {
        let ob = r#"{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"proxy-1","server":"1.1.1.1","server_port":1080}]}"#;
        let (g_ob, g_route, _g_ep) = mutate_set_global_proxy(ob, "proxy-1").unwrap();
        assert!(!g_ob.contains(r#""tag": "direct""#));
        assert!(g_route.contains(r#""final": "proxy-1""#));

        let (r_ob, r_route, r_ep) = mutate_restore_direct(&g_ob).unwrap();
        assert!(r_ob.contains(r#""tag": "direct""#));
        assert!(r_route.contains(r#""final": "direct""#));
        assert!(r_ep.contains("wireguard-out"));
    }
}
