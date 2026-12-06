use super::node_ops::encode_sub_txt;
use crate::config::{DEFAULT_EOOCE_REPO, PINNED_EOOCE_COMMIT};
use crate::error::AppError;
use crate::readonly::parsers::map_eooce_arch;
use crate::ssh::{shell_quote, SshManager};
use crate::tx::{ConfigTransaction, RemoteTransport, TransactionReport};
use serde::{Deserialize, Serialize};
use tracing::info;

pub const ALLOWED_CONF_FILES: [&str; 7] = [
    "inbounds.json",
    "outbounds.json",
    "endpoints.json",
    "route.json",
    "dns.json",
    "ntp.json",
    "log.json",
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSnapshotInfo {
    pub tx_id: String,
    pub path: String,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallPlanPreview {
    pub services_to_stop: Vec<String>,
    pub paths_to_remove: Vec<String>,
    pub nginx_untouched: bool,
    pub packages_untouched: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallResult {
    pub success: bool,
    pub removed_paths: Vec<String>,
    pub nginx_untouched: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryUpdateResult {
    pub backup_dir: String,
    pub updated_binaries: Vec<String>,
    pub singbox_version: String,
    pub argo_version: String,
    pub rolled_back: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamCheckResult {
    pub repository: String,
    pub pinned_commit: String,
    pub latest_commit: String,
    pub latest_date: String,
    pub latest_message: String,
    pub is_up_to_date: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveConfigFileInput {
    pub filename: String,
    pub content: String,
    pub restart_service: bool,
}

pub fn validate_conf_filename(filename: &str) -> Result<String, AppError> {
    let f = filename.trim();
    if !ALLOWED_CONF_FILES.contains(&f) {
        return Err(AppError::Validation(format!(
            "不允许编辑非标准配置文件: {f}"
        )));
    }
    Ok(f.to_string())
}

pub fn validate_backup_tx_id(tx_id: &str) -> Result<String, AppError> {
    let trimmed = tx_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::Validation("备份 ID 格式不合法".into()));
    }
    Ok(trimmed.to_string())
}

pub fn map_backup_filename_to_target(filename: &str) -> Option<(&'static str, Option<u32>, bool)> {
    let f = filename.trim();
    if ALLOWED_CONF_FILES.contains(&f) {
        let target = match f {
            "inbounds.json" => "/etc/sing-box/conf/inbounds.json",
            "outbounds.json" => "/etc/sing-box/conf/outbounds.json",
            "endpoints.json" => "/etc/sing-box/conf/endpoints.json",
            "route.json" => "/etc/sing-box/conf/route.json",
            "dns.json" => "/etc/sing-box/conf/dns.json",
            "ntp.json" => "/etc/sing-box/conf/ntp.json",
            "log.json" => "/etc/sing-box/conf/log.json",
            _ => return None,
        };
        return Some((target, Some(0o640), true));
    }
    match f {
        "url.txt" => Some(("/etc/sing-box/url.txt", Some(0o644), false)),
        "sub.txt" => Some(("/etc/sing-box/sub.txt", Some(0o644), false)),
        "argo.service" => Some(("/etc/systemd/system/argo.service", Some(0o644), false)),
        "sing-box.service" => Some(("/etc/systemd/system/sing-box.service", Some(0o644), false)),
        "tunnel.yml" => Some(("/etc/sing-box/tunnel.yml", Some(0o600), false)),
        "tunnel.json" => Some(("/etc/sing-box/tunnel.json", Some(0o600), true)),
        _ => None,
    }
}

pub async fn save_config_file_tx(
    ssh: &SshManager,
    input: SaveConfigFileInput,
) -> Result<TransactionReport, AppError> {
    let fname = validate_conf_filename(&input.filename)?;
    let val: serde_json::Value = serde_json::from_str(&input.content)
        .map_err(|e| AppError::Validation(format!("JSON 语法校验失败: {e}")))?;
    let formatted = serde_json::to_string_pretty(&val)
        .map_err(|e| AppError::Validation(format!("JSON 格式化失败: {e}")))?;

    let target = format!("/etc/sing-box/conf/{fname}");
    let mut tx = ConfigTransaction::new().stage_text(target, formatted, Some(0o640), true);
    if input.restart_service {
        tx = tx.restart_service("sing-box");
    }
    tx.commit(ssh).await
}

pub async fn create_manual_backup(ssh: &SshManager) -> Result<BackupSnapshotInfo, AppError> {
    let tx_id = format!("manual-{}", chrono::Local::now().format("%Y%m%d-%H%M%S"));
    let backup_dir = format!("/etc/sing-box/backups/{tx_id}");
    ssh.sftp_mkdir_p(&backup_dir).await?;

    let mut backed_files = Vec::new();
    for fname in ALLOWED_CONF_FILES {
        let src = format!("/etc/sing-box/conf/{fname}");
        if let Some(content) = ssh.read_text(&src).await? {
            let dst = format!("{backup_dir}/{fname}");
            ssh.sftp_write_atomic(&dst, content.as_bytes(), Some(0o640))
                .await?;
            backed_files.push(fname.to_string());
        }
    }
    if let Some(url_txt) = ssh.read_text("/etc/sing-box/url.txt").await? {
        ssh.sftp_write_atomic(
            &format!("{backup_dir}/url.txt"),
            url_txt.as_bytes(),
            Some(0o644),
        )
        .await?;
        ssh.sftp_write_atomic(
            &format!("{backup_dir}/sub.txt"),
            encode_sub_txt(&url_txt).as_bytes(),
            Some(0o644),
        )
        .await?;
        backed_files.push("url.txt".to_string());
        backed_files.push("sub.txt".to_string());
    }

    if backed_files.is_empty() {
        return Err(AppError::Config("未发现可备份的 sing-box 配置文件".into()));
    }

    info!("已创建手动配置备份 {backup_dir} ({} 个文件)", backed_files.len());
    Ok(BackupSnapshotInfo {
        tx_id,
        path: backup_dir,
        files: backed_files,
    })
}

pub async fn list_backup_snapshots(ssh: &SshManager) -> Result<Vec<BackupSnapshotInfo>, AppError> {
    let out = ssh
        .exec_readonly(
            "if [ -d /etc/sing-box/backups ]; then \
               for d in $(ls -1r /etc/sing-box/backups 2>/dev/null); do \
                 if [ -d \"/etc/sing-box/backups/$d\" ]; then \
                   files=$(ls -1 \"/etc/sing-box/backups/$d\" 2>/dev/null | tr '\\n' ','); \
                   echo \"$d|$files\"; \
                 fi; \
               done; \
             fi",
        )
        .await?;

    let mut list = Vec::new();
    for line in out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some((tx_id, files_csv)) = line.split_once('|') {
            let files: Vec<String> = files_csv
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if !files.is_empty() {
                list.push(BackupSnapshotInfo {
                    tx_id: tx_id.to_string(),
                    path: format!("/etc/sing-box/backups/{tx_id}"),
                    files,
                });
            }
        }
    }
    Ok(list)
}

pub async fn read_backup_file(
    ssh: &SshManager,
    tx_id: &str,
    filename: &str,
) -> Result<String, AppError> {
    let valid_tx = validate_backup_tx_id(tx_id)?;
    if map_backup_filename_to_target(filename).is_none() {
        return Err(AppError::Validation("不支持预览该备份文件".into()));
    }
    let path = format!("/etc/sing-box/backups/{valid_tx}/{}", filename.trim());
    ssh.sftp_read_text(&path, 512 * 1024).await
}

pub async fn restore_backup_snapshot_tx(
    ssh: &SshManager,
    tx_id: &str,
) -> Result<TransactionReport, AppError> {
    let valid_tx = validate_backup_tx_id(tx_id)?;
    let snapshots = list_backup_snapshots(ssh).await?;
    let target_snap = snapshots
        .into_iter()
        .find(|s| s.tx_id == valid_tx)
        .ok_or_else(|| AppError::Config(format!("未找到备份快照 '{valid_tx}'")))?;

    let mut tx = ConfigTransaction::new();
    let mut need_daemon_reload = false;
    let mut need_singbox_restart = false;
    let mut need_argo_restart = false;

    for fname in &target_snap.files {
        let Some((dst_path, mode, validate_json)) = map_backup_filename_to_target(fname) else {
            continue;
        };
        let src_path = format!("{}/{fname}", target_snap.path);
        let content = ssh.sftp_read_text(&src_path, 1024 * 1024).await?;
        tx = tx.stage_text(dst_path, content, mode, validate_json);
        if dst_path.ends_with(".service") {
            need_daemon_reload = true;
        }
        if dst_path.starts_with("/etc/sing-box/conf/") {
            need_singbox_restart = true;
        }
        if dst_path.contains("argo.service") || dst_path.contains("tunnel.") {
            need_argo_restart = true;
        }
    }

    if need_daemon_reload {
        tx = tx.with_daemon_reload(true);
    }
    if need_singbox_restart {
        tx = tx.restart_service("sing-box");
    }
    if need_argo_restart {
        tx = tx.restart_service("argo");
    }

    tx.commit(ssh).await
}

pub async fn clear_remote_log(ssh: &SshManager, source: &str) -> Result<(), AppError> {
    let path = match source {
        "sing-box" | "sb.log" => "/etc/sing-box/sb.log",
        "argo" | "argo.log" => "/etc/sing-box/argo.log",
        _ => return Err(AppError::Validation("仅支持清空 sb.log 或 argo.log".into())),
    };
    let quoted = shell_quote(path)?;
    let out = ssh.exec_command(&format!(": > {quoted}"), None).await?;
    if out.exit_code != Some(0) {
        return Err(AppError::Ssh(format!(
            "清空日志 {path} 失败: {}",
            out.stderr.trim()
        )));
    }
    info!("已清空远程日志文件: {}", path);
    Ok(())
}

/// 安全更新 sing-box / argo 二进制（仅替换二进制并做版本与 check 校验，不覆盖配置、不碰 Nginx、不执行 apt upgrade）
pub async fn safe_update_binaries(
    ssh: &SshManager,
    update_singbox: bool,
    update_argo: bool,
) -> Result<BinaryUpdateResult, AppError> {
    if !update_singbox && !update_argo {
        return Err(AppError::Validation("请至少选择一个要更新的组件".into()));
    }
    let arch_out = ssh.exec_readonly("uname -m").await?;
    let eooce_arch = map_eooce_arch(arch_out.stdout.trim());
    if eooce_arch == "unsupported" {
        return Err(AppError::Validation(format!(
            "不支持的 CPU 架构: {}",
            arch_out.stdout.trim()
        )));
    }

    let tx_id = format!("bin-{}", chrono::Local::now().format("%Y%m%d-%H%M%S"));
    let backup_dir = format!("/etc/sing-box/backups/{tx_id}");
    ssh.sftp_mkdir_p(&backup_dir).await?;

    let mut updated = Vec::new();
    let mut cmd_parts = vec![format!("set -e\nmkdir -p '{backup_dir}'")];

    if update_singbox {
        updated.push("sing-box".to_string());
        cmd_parts.push(format!(
            "[ -f /etc/sing-box/sing-box ] && cp -f /etc/sing-box/sing-box '{backup_dir}/sing-box'\n\
             curl -fsSL -o /etc/sing-box/sing-box.new https://{eooce_arch}.eooce.com/sb\n\
             chmod +x /etc/sing-box/sing-box.new\n\
             /etc/sing-box/sing-box.new version >/dev/null\n\
             /etc/sing-box/sing-box.new check -C /etc/sing-box/conf >/dev/null"
        ));
    }
    if update_argo {
        updated.push("argo".to_string());
        cmd_parts.push(format!(
            "[ -f /etc/sing-box/argo ] && cp -f /etc/sing-box/argo '{backup_dir}/argo'\n\
             curl -fsSL -o /etc/sing-box/argo.new https://{eooce_arch}.eooce.com/bot\n\
             chmod +x /etc/sing-box/argo.new\n\
             /etc/sing-box/argo.new version >/dev/null"
        ));
    }

    let stage_out = ssh.exec_command(&cmd_parts.join("\n"), None).await?;
    if stage_out.exit_code != Some(0) {
        let _ = ssh
            .exec_command("rm -f /etc/sing-box/sing-box.new /etc/sing-box/argo.new", None)
            .await;
        return Err(AppError::Config(format!(
            "新二进制下载或兼容性校验失败（未替换原文件）: {} {}",
            stage_out.stdout.trim(),
            stage_out.stderr.trim()
        )));
    }

    let mut apply_parts = vec!["set -e".to_string()];
    if update_singbox {
        apply_parts.push("mv -f /etc/sing-box/sing-box.new /etc/sing-box/sing-box".to_string());
        apply_parts.push("systemctl restart sing-box".to_string());
    }
    if update_argo {
        apply_parts.push("mv -f /etc/sing-box/argo.new /etc/sing-box/argo".to_string());
        apply_parts.push("systemctl restart argo".to_string());
    }

    let apply_out = ssh.exec_command(&apply_parts.join("\n"), None).await?;
    if apply_out.exit_code != Some(0) {
        // 回滚二进制并尝试重启
        let mut rb_parts = Vec::new();
        if update_singbox {
            rb_parts.push(format!(
                "[ -f '{backup_dir}/sing-box' ] && mv -f '{backup_dir}/sing-box' /etc/sing-box/sing-box && systemctl restart sing-box || true"
            ));
        }
        if update_argo {
            rb_parts.push(format!(
                "[ -f '{backup_dir}/argo' ] && mv -f '{backup_dir}/argo' /etc/sing-box/argo && systemctl restart argo || true"
            ));
        }
        let _ = ssh.exec_command(&rb_parts.join("\n"), None).await;
        return Err(AppError::Config(format!(
            "应用新二进制并重启失败，已自动回滚原版本: {}",
            apply_out.stderr.trim()
        )));
    }

    let ver_out = ssh
        .exec_readonly(
            "SBV=$(/etc/sing-box/sing-box version 2>/dev/null | head -n 1 || true); \
             ARV=$(/etc/sing-box/argo version 2>/dev/null | head -n 1 || true); \
             echo \"SB=$SBV\"; echo \"AR=$ARV\"",
        )
        .await?;
    let mut singbox_version = String::new();
    let mut argo_version = String::new();
    for line in ver_out.stdout.lines() {
        if let Some(v) = line.strip_prefix("SB=") {
            singbox_version = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("AR=") {
            argo_version = v.trim().to_string();
        }
    }

    Ok(BinaryUpdateResult {
        backup_dir,
        updated_binaries: updated,
        singbox_version,
        argo_version,
        rolled_back: false,
    })
}

/// 只读检查上游 eooce/Sing-box 最新 commit（用于与本地锁定 SHA 对比，不自动执行远程脚本）
pub fn check_upstream_latest_commit() -> Result<UpstreamCheckResult, AppError> {
    let output = std::process::Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "8",
            "-H",
            "Accept: application/vnd.github.v3+json",
            "-H",
            "User-Agent: SingboxGUI",
            "https://api.github.com/repos/eooce/Sing-box/commits/main",
        ])
        .output()
        .map_err(|e| AppError::Io(e))?;

    if !output.status.success() {
        return Err(AppError::Ssh(format!(
            "查询 GitHub 上游提交失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    let val: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| AppError::Config(format!("解析 GitHub API 响应失败: {e}")))?;
    let latest_commit = val.get("sha").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let latest_date = val
        .pointer("/commit/committer/date")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let latest_message = val
        .pointer("/commit/message")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("")
        .to_string();

    Ok(UpstreamCheckResult {
        repository: DEFAULT_EOOCE_REPO.to_string(),
        pinned_commit: PINNED_EOOCE_COMMIT.to_string(),
        is_up_to_date: latest_commit == PINNED_EOOCE_COMMIT,
        latest_commit,
        latest_date,
        latest_message,
    })
}

pub fn build_safe_uninstall_plan() -> UninstallPlanPreview {
    UninstallPlanPreview {
        services_to_stop: vec!["sing-box".into(), "argo".into()],
        paths_to_remove: vec![
            "/etc/systemd/system/sing-box.service".into(),
            "/etc/systemd/system/argo.service".into(),
            "/etc/sing-box".into(),
            "/usr/bin/sb".into(),
        ],
        nginx_untouched: true,
        packages_untouched: true,
    }
}

pub fn build_safe_uninstall_script() -> &'static str {
    "set -e\n\
systemctl stop sing-box argo 2>/dev/null || true\n\
systemctl disable sing-box argo 2>/dev/null || true\n\
rm -f /etc/systemd/system/sing-box.service /etc/systemd/system/argo.service\n\
systemctl daemon-reload 2>/dev/null || true\n\
rm -rf /etc/sing-box\n\
rm -f /usr/bin/sb\n"
}

/// 安全卸载 sing-box 与 Argo（严格隔离 Nginx 与系统 apt 软件包）
pub async fn execute_safe_uninstall(ssh: &SshManager) -> Result<UninstallResult, AppError> {
    let plan = build_safe_uninstall_plan();
    let out = ssh
        .exec_command(build_safe_uninstall_script(), None)
        .await?;
    if out.exit_code != Some(0) {
        return Err(AppError::Ssh(format!(
            "执行安全卸载失败: {}",
            out.stderr.trim()
        )));
    }
    info!("已完成 Proxy-Only 安全卸载（未触碰 Nginx 与系统软件包）");
    Ok(UninstallResult {
        success: true,
        removed_paths: plan.paths_to_remove,
        nginx_untouched: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_allowed_conf_files_and_backup_paths() {
        assert!(validate_conf_filename("inbounds.json").is_ok());
        assert!(validate_conf_filename("../etc/passwd").is_err());
        assert!(validate_conf_filename("nginx.conf").is_err());
        assert!(validate_backup_tx_id("20261206-201000-123").is_ok());
        assert!(validate_backup_tx_id("../bad").is_err());
        assert_eq!(
            map_backup_filename_to_target("inbounds.json").unwrap().0,
            "/etc/sing-box/conf/inbounds.json"
        );
        assert!(map_backup_filename_to_target("unknown.txt").is_none());
    }

    #[test]
    fn safe_uninstall_never_touches_nginx_or_apt() {
        let plan = build_safe_uninstall_plan();
        assert!(plan.nginx_untouched);
        assert!(plan.packages_untouched);
        let script = build_safe_uninstall_script();
        assert!(!script.contains("nginx"));
        assert!(!script.contains("apt"));
        assert!(!script.contains("yum"));
        assert!(!script.contains("dnf"));
        assert!(!script.contains("PREROUTING"));
    }
}
