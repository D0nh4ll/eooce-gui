use crate::error::AppError;

pub fn validate_port(port: u16) -> Result<u16, AppError> {
    if port == 0 {
        return Err(AppError::Validation("端口必须为 1-65535 之间的整数".into()));
    }
    Ok(port)
}

pub fn validate_domain(input: &str) -> Result<String, AppError> {
    let domain = input.trim();
    if domain.is_empty() || domain.len() > 253 {
        return Err(AppError::Validation("域名不能为空且长度不能超过 253".into()));
    }
    if domain.contains("://") || domain.chars().any(|c| c.is_whitespace()) {
        return Err(AppError::Validation("域名不能包含协议头 (http/https) 或空白字符".into()));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(AppError::Validation("请输入合法的完整域名（至少包含一个点）".into()));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(AppError::Validation("域名标签长度不合法".into()));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(AppError::Validation("域名标签首尾必须为字母或数字".into()));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(AppError::Validation("域名只能包含字母、数字、连字符和点".into()));
        }
    }
    Ok(domain.to_string())
}

pub fn validate_uuid(input: &str) -> Result<String, AppError> {
    let u = input.trim().to_ascii_lowercase();
    let b = u.as_bytes();
    if b.len() != 36 {
        return Err(AppError::Validation("UUID 必须为 36 位标准格式".into()));
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return Err(AppError::Validation("UUID 分隔符格式不正确".into()));
            }
        } else if !ch.is_ascii_hexdigit() {
            return Err(AppError::Validation("UUID 包含非十六进制字符".into()));
        }
    }
    Ok(u)
}

pub fn validate_argo_token(input: &str) -> Result<String, AppError> {
    let t = input.trim();
    if t.len() < 32 || t.len() > 512 {
        return Err(AppError::Validation("Argo Token 长度不合法".into()));
    }
    if !t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | '-' | '_' | '.'))
    {
        return Err(AppError::Validation("Argo Token 包含非法字符".into()));
    }
    Ok(t.to_string())
}

/// 生成仅放行指定端口的安全防火墙增量脚本与预览命令（绝不修改默认策略、绝不清空链）
pub fn build_safe_firewall_preview(rules: &[(u16, &str)]) -> Vec<String> {
    let mut cmds = Vec::new();
    for (port, proto) in rules {
        cmds.push(format!("ufw allow in {port}/{proto}"));
        cmds.push(format!("firewall-cmd --permanent --add-port={port}/{proto}"));
        cmds.push(format!(
            "iptables -C INPUT -p {proto} --dport {port} -j ACCEPT || iptables -A INPUT -p {proto} --dport {port} -j ACCEPT"
        ));
    }
    cmds
}

pub fn build_safe_firewall_script(rules: &[(u16, &str)]) -> Result<String, AppError> {
    let mut lines = Vec::new();
    for (port, proto) in rules {
        validate_port(*port)?;
        if !matches!(*proto, "tcp" | "udp") {
            return Err(AppError::Validation(format!("不支持的协议: {proto}")));
        }
        lines.push(format!(
            "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then ufw allow in {port}/{proto} >/dev/null 2>&1 || true; fi"
        ));
        lines.push(format!(
            "if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then firewall-cmd --permanent --add-port={port}/{proto} >/dev/null 2>&1 || true; fi"
        ));
        lines.push(format!(
            "if command -v iptables >/dev/null 2>&1; then iptables -C INPUT -p {proto} --dport {port} -j ACCEPT 2>/dev/null || iptables -A INPUT -p {proto} --dport {port} -j ACCEPT 2>/dev/null || true; fi"
        ));
        lines.push(format!(
            "if command -v ip6tables >/dev/null 2>&1; then ip6tables -C INPUT -p {proto} --dport {port} -j ACCEPT 2>/dev/null || ip6tables -A INPUT -p {proto} --dport {port} -j ACCEPT 2>/dev/null || true; fi"
        ));
    }
    lines.push(
        "if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then firewall-cmd --reload >/dev/null 2>&1 || true; fi".to_string()
    );
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_domains_uuids_and_tokens() {
        assert!(validate_domain("www.joom.com").is_ok());
        assert!(validate_domain("https://www.joom.com").is_err());
        assert!(validate_domain("bad;rm -rf /").is_err());
        assert!(validate_uuid("550e8400-e29b-41d4-a716-446655440000").is_ok());
        assert!(validate_uuid("not-a-uuid").is_err());
        assert!(validate_argo_token("eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eiJ9").is_ok());
        assert!(validate_argo_token("abc;ls").is_err());
    }

    #[test]
    fn firewall_script_never_alters_default_policies() {
        let script = build_safe_firewall_script(&[(24567, "tcp"), (24569, "udp")]).unwrap();
        assert!(!script.contains("DROP"));
        assert!(!script.contains("set-target=ACCEPT"));
        assert!(!script.contains("default allow"));
        assert!(!script.contains("-F "));
    }
}
