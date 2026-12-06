use super::models::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

pub fn map_eooce_arch(kernel_arch: &str) -> String {
    match kernel_arch.trim() {
        "x86_64" | "amd64" => "amd64",
        "x86" | "i686" | "i386" => "386",
        "aarch64" | "arm64" => "arm64",
        "armv7l" => "armv7",
        "s390x" => "s390x",
        _ => "unsupported",
    }
    .to_string()
}

pub fn parse_os_release(content: &str) -> (String, String, String) {
    let mut pretty = String::new();
    let mut id = String::new();
    let mut version_id = String::new();

    for line in content.lines() {
        let line = line.trim();
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            pretty = val.trim_matches('"').to_string();
        } else if let Some(val) = line.strip_prefix("ID=") {
            id = val.trim_matches('"').to_string();
        } else if let Some(val) = line.strip_prefix("VERSION_ID=") {
            version_id = val.trim_matches('"').to_string();
        }
    }
    (pretty, id, version_id)
}

pub fn parse_ss_listening_ports(output: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("Netid")
            || trimmed.starts_with("State")
            || trimmed.starts_with("Proto")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto = cols[0].to_ascii_lowercase();
        if !proto.starts_with("tcp") && !proto.starts_with("udp") {
            continue;
        }
        let local_col = cols[4];
        let Some((addr, port_str)) = local_col.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        let process = if cols.len() > 6 {
            extract_ss_process(cols[6..].join(" ").as_str())
        } else {
            String::new()
        };

        ports.push(ListeningPort {
            proto,
            local_addr: addr.to_string(),
            port,
            process,
        });
    }
    ports.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.proto.cmp(&b.proto)));
    ports
}

fn extract_ss_process(raw: &str) -> String {
    if let Some(start) = raw.find("((\"") {
        let rest = &raw[start + 3..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    String::new()
}

pub fn mask_secret(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 6 {
        return "***".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

pub fn parse_exec_start_from_unit(unit_content: &str) -> String {
    for line in unit_content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("ExecStart=") {
            return val.trim().to_string();
        }
    }
    String::new()
}

pub fn mask_argo_exec_start(exec_start: &str) -> String {
    if let Some(idx) = exec_start.find("--token ") {
        let prefix = &exec_start[..idx + "--token ".len()];
        let rest = &exec_start[idx + "--token ".len()..];
        let after_token = rest
            .find(char::is_whitespace)
            .map(|pos| &rest[pos..])
            .unwrap_or("");
        return format!("{prefix}***{after_token}");
    }
    exec_start.to_string()
}

pub fn parse_argo_tunnel_status(
    unit_content: &str,
    argo_log: &str,
    tunnel_yml: &str,
) -> ArgoTunnelStatus {
    let exec_start = parse_exec_start_from_unit(unit_content);
    let masked = mask_argo_exec_start(&exec_start);

    if exec_start.is_empty() {
        return ArgoTunnelStatus {
            mode: "not_configured".to_string(),
            domain: String::new(),
            tunnel_id: String::new(),
            local_port: None,
            exec_start_masked: String::new(),
        };
    }

    if exec_start.contains("--url http://localhost:") || exec_start.contains("--url https://localhost:")
    {
        let local_port = exec_start
            .split("localhost:")
            .nth(1)
            .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|p| p.parse::<u16>().ok());

        let domain = extract_latest_trycloudflare_domain(argo_log);
        return ArgoTunnelStatus {
            mode: "quick".to_string(),
            domain,
            tunnel_id: String::new(),
            local_port,
            exec_start_masked: masked,
        };
    }

    if exec_start.contains("--token") {
        return ArgoTunnelStatus {
            mode: "fixed_token".to_string(),
            domain: String::new(),
            tunnel_id: String::new(),
            local_port: None,
            exec_start_masked: masked,
        };
    }

    if exec_start.contains("--config") || exec_start.contains("tunnel.yml") {
        let mut domain = String::new();
        let mut tunnel_id = String::new();
        let mut local_port = None;
        for line in tunnel_yml.lines() {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("tunnel:") {
                tunnel_id = val.trim().to_string();
            } else if let Some(val) = trimmed.strip_prefix("- hostname:") {
                if domain.is_empty() {
                    domain = val.trim().to_string();
                }
            } else if let Some(val) = trimmed.strip_prefix("hostname:") {
                if domain.is_empty() {
                    domain = val.trim().to_string();
                }
            } else if let Some(pos) = trimmed.find("localhost:") {
                local_port = trimmed[pos + "localhost:".len()..]
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .and_then(|p| p.parse::<u16>().ok());
            }
        }
        return ArgoTunnelStatus {
            mode: "fixed_json".to_string(),
            domain,
            tunnel_id,
            local_port,
            exec_start_masked: masked,
        };
    }

    ArgoTunnelStatus {
        mode: "unknown".to_string(),
        domain: String::new(),
        tunnel_id: String::new(),
        local_port: None,
        exec_start_masked: masked,
    }
}

pub fn extract_latest_trycloudflare_domain(argo_log: &str) -> String {
    let mut latest = String::new();
    for line in argo_log.lines() {
        if let Some(idx) = line.find("https://") {
            let candidate = &line[idx + "https://".len()..];
            let host = candidate
                .split(|c: char| c == '/' || c.is_whitespace() || c == '|' || c == '"')
                .next()
                .unwrap_or("");
            if host.ends_with(".trycloudflare.com") {
                latest = host.to_string();
            }
        }
    }
    latest
}

fn scheme_for_inbound_type(inbound_type: &str) -> &'static str {
    match inbound_type {
        "vless" => "vless://",
        "vmess" => "vmess://",
        "hysteria2" => "hysteria2://",
        "tuic" => "tuic://",
        "socks" => "socks://",
        "anytls" => "anytls://",
        "shadowsocks" => "ss://",
        _ => "",
    }
}

fn extract_port_from_uri(uri: &str) -> Option<u16> {
    if uri.starts_with("vmess://") {
        return None;
    }
    let after_at = uri.split('@').nth(1)?;
    let host_port = after_at.split(['?', '/', '#']).next()?;
    let port_str = if host_port.starts_with('[') {
        host_port.rsplit_once("]:")?.1
    } else {
        host_port.rsplit_once(':')?.1
    };
    port_str.parse::<u16>().ok()
}

fn decode_vmess_uri(uri: &str) -> Option<Value> {
    let encoded = uri.strip_prefix("vmess://")?.trim();
    let decoded = STANDARD.decode(encoded).ok()?;
    serde_json::from_slice::<Value>(&decoded).ok()
}

pub fn parse_nodes_from_inbounds_and_urls(
    inbounds_json: &str,
    url_txt: &str,
    singbox_running: bool,
    listening_ports: &[ListeningPort],
) -> (Vec<ProxyNodeInfo>, Vec<String>) {
    let url_lines: Vec<String> = url_txt
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();

    let mut used_url_indices = HashSet::new();
    let mut nodes = Vec::new();

    let Ok(parsed) = serde_json::from_str::<Value>(inbounds_json) else {
        return (nodes, url_lines);
    };
    let Some(inbounds) = parsed.get("inbounds").and_then(Value::as_array) else {
        return (nodes, url_lines);
    };

    let listening_set: HashSet<u16> = listening_ports.iter().map(|p| p.port).collect();

    for inbound in inbounds {
        let protocol = inbound
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let tag = inbound
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let listen = inbound
            .get("listen")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let port = inbound
            .get("listen_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);

        let transport = inbound
            .pointer("/transport/type")
            .and_then(Value::as_str)
            .unwrap_or_else(|| match protocol.as_str() {
                "hysteria2" | "tuic" => "udp/quic",
                _ => "tcp",
            })
            .to_string();

        let tls_enabled = inbound
            .pointer("/tls/enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut sni = inbound
            .pointer("/tls/server_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut extra_params = BTreeMap::new();
        let auth_summary = summarize_inbound_auth(&protocol, inbound, &mut extra_params);

        // 匹配 url.txt 中对应协议与端口的链接
        let scheme = scheme_for_inbound_type(&protocol);
        let mut matched_uri = String::new();
        let mut url_mismatch_reason = String::new();

        if !scheme.is_empty() {
            // 优先匹配同协议且端口一致的链接
            let exact_idx = url_lines.iter().enumerate().position(|(idx, line)| {
                !used_url_indices.contains(&idx)
                    && line.starts_with(scheme)
                    && (scheme == "vmess://" || extract_port_from_uri(line) == Some(port))
            });

            if let Some(idx) = exact_idx {
                used_url_indices.insert(idx);
                matched_uri = url_lines[idx].clone();
            } else if let Some((idx, line)) = url_lines
                .iter()
                .enumerate()
                .find(|(idx, line)| !used_url_indices.contains(idx) && line.starts_with(scheme))
            {
                used_url_indices.insert(idx);
                matched_uri = line.clone();
                if let Some(uri_port) = extract_port_from_uri(line) {
                    if uri_port != port {
                        url_mismatch_reason = format!(
                            "url.txt 端口 ({uri_port}) 与 inbounds.json ({port}) 不一致"
                        );
                    }
                }
            }
        }

        if protocol == "vmess" && !matched_uri.is_empty() {
            if let Some(vm) = decode_vmess_uri(&matched_uri) {
                if let Some(add) = vm.get("add").and_then(Value::as_str) {
                    extra_params.insert("优选地址 (CFIP)".into(), add.to_string());
                }
                if let Some(cfport) = vm.get("port").and_then(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .or_else(|| v.as_u64().map(|n| n.to_string()))
                }) {
                    extra_params.insert("优选端口 (CFPORT)".into(), cfport);
                }
                if let Some(host) = vm.get("host").and_then(Value::as_str) {
                    if !host.is_empty() {
                        extra_params.insert("Argo Host".into(), host.to_string());
                        if sni.is_empty() {
                            sni = host.to_string();
                        }
                    }
                }
                if let Some(path) = vm.get("path").and_then(Value::as_str) {
                    extra_params.insert("WS Path".into(), path.to_string());
                }
            }
        }

        if protocol == "hysteria2" && matched_uri.contains("mport=") {
            if let Some(mport) = matched_uri
                .split("mport=")
                .nth(1)
                .and_then(|s| s.split(['&', '#']).next())
            {
                extra_params.insert("端口跳跃 (mport)".into(), mport.to_string());
            }
        }

        let (config_status, status_detail) = if !url_mismatch_reason.is_empty() {
            ("url_mismatch".to_string(), url_mismatch_reason)
        } else if !singbox_running {
            (
                "service_stopped".to_string(),
                "sing-box 服务未运行".to_string(),
            )
        } else if port > 0 && listening_set.contains(&port) {
            (
                "running".to_string(),
                format!("端口 {port} 正在监听"),
            )
        } else {
            (
                "port_not_listening".to_string(),
                format!("服务运行中，但未检测到端口 {port} 监听"),
            )
        };

        let raw_json = serde_json::to_string_pretty(inbound).unwrap_or_default();

        nodes.push(ProxyNodeInfo {
            protocol,
            tag,
            listen,
            port,
            transport,
            tls_enabled,
            sni,
            auth_summary,
            share_uri: matched_uri,
            config_status,
            status_detail,
            extra_params,
            raw_json,
        });
    }

    let unlinked_urls = url_lines
        .into_iter()
        .enumerate()
        .filter(|(idx, _)| !used_url_indices.contains(idx))
        .map(|(_, line)| line)
        .collect();

    (nodes, unlinked_urls)
}

fn summarize_inbound_auth(
    protocol: &str,
    inbound: &Value,
    extra: &mut BTreeMap<String, String>,
) -> String {
    match protocol {
        "vless" => {
            let uuid = inbound
                .pointer("/users/0/uuid")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(flow) = inbound.pointer("/users/0/flow").and_then(Value::as_str) {
                extra.insert("Flow".into(), flow.to_string());
            }
            if inbound
                .pointer("/tls/reality/enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                extra.insert("Security".into(), "Reality".into());
                if let Some(hs) = inbound
                    .pointer("/tls/reality/handshake/server")
                    .and_then(Value::as_str)
                {
                    extra.insert("Handshake".into(), hs.to_string());
                }
            }
            format!("UUID: {}", mask_secret(uuid))
        }
        "vmess" => {
            let uuid = inbound
                .pointer("/users/0/uuid")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(path) = inbound.pointer("/transport/path").and_then(Value::as_str) {
                extra.insert("WS Path".into(), path.to_string());
            }
            format!("UUID: {}", mask_secret(uuid))
        }
        "hysteria2" => {
            let pw = inbound
                .pointer("/users/0/password")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(masq) = inbound.get("masquerade").and_then(Value::as_str) {
                extra.insert("Masquerade".into(), masq.to_string());
            }
            format!("Password: {}", mask_secret(pw))
        }
        "tuic" => {
            let uuid = inbound
                .pointer("/users/0/uuid")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(cc) = inbound.get("congestion_control").and_then(Value::as_str) {
                extra.insert("拥塞控制".into(), cc.to_string());
            }
            format!("UUID: {}", mask_secret(uuid))
        }
        "socks" => {
            let user = inbound
                .pointer("/users/0/username")
                .and_then(Value::as_str)
                .unwrap_or("");
            let pw = inbound
                .pointer("/users/0/password")
                .and_then(Value::as_str)
                .unwrap_or("");
            format!("User: {user} / Pass: {}", mask_secret(pw))
        }
        "anytls" => {
            let pw = inbound
                .pointer("/users/0/password")
                .and_then(Value::as_str)
                .unwrap_or("");
            format!("Password: {}", mask_secret(pw))
        }
        "shadowsocks" => {
            let method = inbound
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("");
            let pw = inbound
                .get("password")
                .and_then(Value::as_str)
                .unwrap_or("");
            extra.insert("加密方式".into(), method.to_string());
            format!("{method} / Key: {}", mask_secret(pw))
        }
        _ => "已配置".to_string(),
    }
}

pub fn parse_config_file_entry(name: &str, path: &str, content: Option<String>) -> ConfigFileEntry {
    match content {
        None => ConfigFileEntry {
            name: name.to_string(),
            path: path.to_string(),
            exists: false,
            valid_json: false,
            parse_error: String::new(),
            formatted_content: String::new(),
        },
        Some(raw) => match serde_json::from_str::<Value>(&raw) {
            Ok(val) => ConfigFileEntry {
                name: name.to_string(),
                path: path.to_string(),
                exists: true,
                valid_json: true,
                parse_error: String::new(),
                formatted_content: serde_json::to_string_pretty(&val).unwrap_or(raw),
            },
            Err(err) => ConfigFileEntry {
                name: name.to_string(),
                path: path.to_string(),
                exists: true,
                valid_json: false,
                parse_error: err.to_string(),
                formatted_content: raw,
            },
        },
    }
}

pub fn parse_routing_overview(
    route_json: Option<&str>,
    outbounds_json: Option<&str>,
    endpoints_json: Option<&str>,
) -> RoutingOverview {
    let mut outbounds = Vec::new();
    let mut has_direct = false;

    if let Some(raw) = outbounds_json {
        if let Ok(val) = serde_json::from_str::<Value>(raw) {
            if let Some(arr) = val.get("outbounds").and_then(Value::as_array) {
                for item in arr {
                    let tag = item.get("tag").and_then(Value::as_str).unwrap_or("").to_string();
                    if tag == "direct" {
                        has_direct = true;
                    }
                    let outbound_type = item
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let server = item
                        .get("server")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let server_port = item
                        .get("server_port")
                        .and_then(Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok());
                    let has_auth = item.get("username").is_some() || item.get("password").is_some();
                    outbounds.push(OutboundSummary {
                        tag,
                        outbound_type,
                        server,
                        server_port,
                        has_auth,
                    });
                }
            }
        }
    }

    let mut endpoints = Vec::new();
    if let Some(raw) = endpoints_json {
        if let Ok(val) = serde_json::from_str::<Value>(raw) {
            if let Some(arr) = val.get("endpoints").and_then(Value::as_array) {
                for item in arr {
                    let tag = item.get("tag").and_then(Value::as_str).unwrap_or("").to_string();
                    let endpoint_type = item
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let peer_address = item
                        .pointer("/peers/0/address")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let peer_port = item
                        .pointer("/peers/0/port")
                        .and_then(Value::as_u64)
                        .and_then(|p| u16::try_from(p).ok());
                    endpoints.push(EndpointSummary {
                        tag,
                        endpoint_type,
                        peer_address,
                        peer_port,
                    });
                }
            }
        }
    }

    let mut final_outbound = String::new();
    let mut enabled_map: HashMap<String, String> = HashMap::new();
    let mut rule_sets = Vec::new();

    if let Some(raw) = route_json {
        if let Ok(val) = serde_json::from_str::<Value>(raw) {
            final_outbound = val
                .pointer("/route/final")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();

            if let Some(rules) = val.pointer("/route/rules").and_then(Value::as_array) {
                for rule in rules {
                    let out = rule
                        .get("outbound")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if let Some(sets) = rule.get("rule_set").and_then(Value::as_array) {
                        for rs in sets {
                            if let Some(tag) = rs.as_str() {
                                enabled_map.insert(tag.to_string(), out.clone());
                            }
                        }
                    }
                }
            }

            if let Some(defs) = val.pointer("/route/rule_set").and_then(Value::as_array) {
                for def in defs {
                    let tag = def.get("tag").and_then(Value::as_str).unwrap_or("").to_string();
                    let url = def.get("url").and_then(Value::as_str).unwrap_or("").to_string();
                    let outbound = enabled_map.get(&tag).cloned().unwrap_or_default();
                    let enabled = !outbound.is_empty();
                    rule_sets.push(RuleSetStatus {
                        tag,
                        url,
                        enabled,
                        outbound,
                    });
                }
            }
        }
    }

    let is_global_proxy_mode = !has_direct && !outbounds.is_empty();

    RoutingOverview {
        final_outbound,
        is_global_proxy_mode,
        outbounds,
        endpoints,
        rule_sets,
    }
}

/// 对远程日志文本执行敏感凭据脱敏
pub fn redact_remote_log_lines(raw: &str) -> (Vec<String>, usize) {
    let mut lines = Vec::new();
    let mut redacted_count = 0;

    for line in raw.lines() {
        let mut cleaned = crate::logger::redact_secrets(line);

        // 脱敏标准 UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)
        if let Some(masked) = redact_uuids(&cleaned) {
            cleaned = masked;
        }
        // 脱敏 Argo --token 参数
        if let Some(idx) = cleaned.find("--token ") {
            let prefix = &cleaned[..idx + "--token ".len()];
            let rest = &cleaned[idx + "--token ".len()..];
            let suffix = rest.find(char::is_whitespace).map(|i| &rest[i..]).unwrap_or("");
            cleaned = format!("{prefix}***{suffix}");
        }

        if cleaned != line {
            redacted_count += 1;
        }
        lines.push(cleaned);
    }

    (lines, redacted_count)
}

fn redact_uuids(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    if bytes.len() < 36 {
        return None;
    }
    let mut result = input.to_string();
    let mut changed = false;
    let mut i = 0;
    while i + 36 <= result.len() {
        let slice = &result.as_bytes()[i..i + 36];
        if is_uuid_bytes(slice) {
            let replacement = format!(
                "{}****-****-****-********{}",
                &result[i..i + 4],
                &result[i + 32..i + 36]
            );
            result.replace_range(i..i + 36, &replacement);
            changed = true;
            i += replacement.len();
        } else {
            i += 1;
        }
    }
    if changed {
        Some(result)
    } else {
        None
    }
}

fn is_uuid_bytes(b: &[u8]) -> bool {
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ss_listening_ports_and_process_names() {
        let sample = "\
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      4096   0.0.0.0:22          0.0.0.0:*         users:((\"sshd\",pid=512,fd=3))
tcp   LISTEN 0      4096      [::]:24567          [::]:*         users:((\"sing-box\",pid=900,fd=7))
udp   UNCONN 0      0            *:24570             *:*         users:((\"sing-box\",pid=900,fd=9))
";
        let ports = parse_ss_listening_ports(sample);
        assert_eq!(ports.len(), 3);
        assert_eq!(ports[0].port, 22);
        assert_eq!(ports[0].process, "sshd");
        assert_eq!(ports[1].port, 24567);
        assert_eq!(ports[1].process, "sing-box");
        assert_eq!(ports[2].proto, "udp");
        assert_eq!(ports[2].port, 24570);
    }

    #[test]
    fn parses_argo_quick_and_fixed_modes_with_token_redaction() {
        let quick_unit = r#"ExecStart=/bin/sh -c "/etc/sing-box/argo tunnel --url http://localhost:8001 --no-autoupdate""#;
        let log = "2026-12-06 INF +--- https://demo-abc-123.trycloudflare.com ---+";
        let quick = parse_argo_tunnel_status(quick_unit, log, "");
        assert_eq!(quick.mode, "quick");
        assert_eq!(quick.domain, "demo-abc-123.trycloudflare.com");
        assert_eq!(quick.local_port, Some(8001));

        let token_unit = r#"ExecStart=/bin/sh -c "/etc/sing-box/argo tunnel run --token eyJhbGciOiJIUzI1NiJ9SuperSecretToken 2>&1""#;
        let fixed = parse_argo_tunnel_status(token_unit, "", "");
        assert_eq!(fixed.mode, "fixed_token");
        assert!(!fixed.exec_start_masked.contains("SuperSecretToken"));
        assert!(fixed.exec_start_masked.contains("--token ***"));
    }

    #[test]
    fn parses_nodes_dynamically_including_extra_protocols_and_detects_port_mismatch() {
        let inbounds = r#"{
          "inbounds": [
            {
              "type": "vless",
              "tag": "vless-reality",
              "listen": "::",
              "listen_port": 10001,
              "users": [{"uuid": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision"}],
              "tls": {"enabled": true, "server_name": "www.iij.ad.jp", "reality": {"enabled": true, "handshake": {"server": "www.iij.ad.jp"}}}
            },
            {
              "type": "shadowsocks",
              "tag": "shadowsocks-2022",
              "listen": "::",
              "listen_port": 20002,
              "method": "2022-blake3-aes-128-gcm",
              "password": "base64secretkeyvalue=="
            }
          ]
        }"#;
        let urls = "\
vless://11111111-2222-3333-4444-555555555555@1.2.3.4:10001?security=reality#US-Demo
ss://YWJj@1.2.3.4:29999#US-Demo
";
        let listening = vec![ListeningPort {
            proto: "tcp".into(),
            local_addr: "[::]".into(),
            port: 10001,
            process: "sing-box".into(),
        }];

        let (nodes, unlinked) = parse_nodes_from_inbounds_and_urls(inbounds, urls, true, &listening);
        assert_eq!(nodes.len(), 2);
        assert!(unlinked.is_empty());
        assert_eq!(nodes[0].config_status, "running");
        assert!(!nodes[0].auth_summary.contains("11111111-2222"));
        assert_eq!(nodes[1].protocol, "shadowsocks");
        assert_eq!(nodes[1].config_status, "url_mismatch");
    }

    #[test]
    fn redacts_uuids_and_tokens_in_remote_logs() {
        let log = "user 11111111-2222-3333-4444-555555555555 connected\n--token MyArgoSecretToken12345";
        let (lines, count) = redact_remote_log_lines(log);
        assert_eq!(count, 2);
        assert!(!lines[0].contains("2222-3333"));
        assert!(!lines[1].contains("MyArgoSecretToken12345"));
    }
}
