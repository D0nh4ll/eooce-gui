use crate::config::{
    AppConfigOverview, ApplicationSettings, ConfigStore, SaveServerProfileInput, ServerProfileView,
};
use crate::error::AppError;
use crate::logger::{clear_logs, export_logs, get_logs, LogEntry};
use crate::ops::admin_ops::{
    build_safe_uninstall_plan, check_upstream_latest_commit, clear_remote_log,
    create_manual_backup, execute_safe_uninstall, list_backup_snapshots, read_backup_file,
    restore_backup_snapshot_tx, safe_update_binaries, save_config_file_tx, BackupSnapshotInfo,
    BinaryUpdateResult, SaveConfigFileInput, UninstallPlanPreview, UninstallResult,
    UpstreamCheckResult,
};
use crate::ops::install::{
    build_install_plan, execute_proxy_only_install, InstallExecutionResult, InstallOptions,
    InstallPlanPreview,
};
use crate::ops::node_ops::{
    analyze_uuid_references, encode_sub_txt, mutate_inbound_port, mutate_reality_sni,
    mutate_uuid_for_targets, remove_hy2_port_hopping_tx, set_hy2_port_hopping_tx,
    set_jetpac_esim_tx, switch_direct_ip_tx, update_vmess_cfip_tx, UuidImpactAnalysis,
};
use crate::ops::protocol_ops::{
    add_anytls_inbound_tx, add_socks5_inbound_tx, add_ss2022_inbound_tx, remove_extra_protocol_tx,
    AddAnyTlsInput, AddSocks5InboundInput, AddSs2022Input,
};
use crate::ops::routing_ops::{
    add_proxy_outbound_tx, add_routing_rule_tx, parse_proxy_outbound_input,
    remove_proxy_outbound_tx, remove_routing_rule_tx, restore_direct_outbound_tx,
    set_global_proxy_tx, test_proxy_outbound_connectivity, AddProxyOutboundInput,
    OutboundConnectivityResult,
};
use crate::ops::service_ops::{
    argo_refresh_quick_tunnel, argo_set_fixed_tunnel, argo_switch_to_quick_tunnel,
    build_quick_argo_service, control_systemd_service, ArgoOperationResult, FixedTunnelInput,
    ServiceControlResult,
};
use crate::ops::validation::build_safe_firewall_script;
use crate::readonly::{
    collect_readonly_snapshot, read_remote_logs, RemoteLogsResult, ServerReadonlySnapshot,
};
use crate::ssh::{CommandOutput, ConnectionStatus, RemoteDirEntry, SshManager};
use crate::tx::{ConfigTransaction, RemoteTransport, TransactionReport};
use std::path::PathBuf;
use tauri::State;
use tracing::info;

#[tauri::command]
pub fn get_config_overview() -> Result<AppConfigOverview, AppError> {
    let store = ConfigStore::from_default_path()?;
    store.load_overview()
}

#[tauri::command]
pub fn save_server_profile(input: SaveServerProfileInput) -> Result<ServerProfileView, AppError> {
    let store = ConfigStore::from_default_path()?;
    let saved = store.save_profile(input)?;
    info!("保存服务器配置 profile={} host={}:{}", saved.id, saved.host, saved.port);
    Ok(saved)
}

#[tauri::command]
pub fn delete_server_profile(profile_id: String) -> Result<(), AppError> {
    let store = ConfigStore::from_default_path()?;
    store.delete_profile(&profile_id)?;
    info!("删除服务器配置 profile={}", profile_id);
    Ok(())
}

#[tauri::command]
pub fn update_app_settings(
    auto_connect: bool,
    last_profile: Option<String>,
) -> Result<ApplicationSettings, AppError> {
    let store = ConfigStore::from_default_path()?;
    store.update_application_settings(auto_connect, last_profile)
}

#[tauri::command]
pub fn trust_host_fingerprint(profile_id: String, fingerprint: String) -> Result<(), AppError> {
    if !fingerprint.trim().starts_with("SHA256:") {
        return Err(AppError::Validation("主机密钥指纹格式必须以 SHA256: 开头".into()));
    }
    let store = ConfigStore::from_default_path()?;
    store.update_host_fingerprint(&profile_id, &fingerprint)?;
    info!("用户已确认并记录主机指纹 profile={} fingerprint={}", profile_id, fingerprint.trim());
    Ok(())
}

#[tauri::command]
pub async fn ssh_get_status(ssh: State<'_, SshManager>) -> Result<ConnectionStatus, AppError> {
    Ok(ssh.status().await)
}

#[tauri::command]
pub async fn ssh_connect(
    ssh: State<'_, SshManager>,
    profile_id: String,
    password: Option<String>,
    passphrase: Option<String>,
) -> Result<ConnectionStatus, AppError> {
    let store = ConfigStore::from_default_path()?;
    ssh.connect_profile(&store, &profile_id, password, passphrase)
        .await
}

#[tauri::command]
pub async fn ssh_disconnect(ssh: State<'_, SshManager>) -> Result<(), AppError> {
    ssh.disconnect().await
}

#[tauri::command]
pub async fn ssh_probe_readonly(ssh: State<'_, SshManager>) -> Result<CommandOutput, AppError> {
    // 固定只读探测命令，绝不修改远程系统状态
    let cmd = "uname -srm; . /etc/os-release 2>/dev/null && echo \"OS=${PRETTY_NAME}\" || true; command -v systemctl || true";
    ssh.exec_readonly(cmd).await
}

#[tauri::command]
pub async fn sftp_list_dir_readonly(
    ssh: State<'_, SshManager>,
    remote_path: String,
) -> Result<Vec<RemoteDirEntry>, AppError> {
    ssh.sftp_list_dir(&remote_path).await
}

#[tauri::command]
pub async fn sftp_read_text_readonly(
    ssh: State<'_, SshManager>,
    remote_path: String,
) -> Result<String, AppError> {
    ssh.sftp_read_text(&remote_path, 512 * 1024).await
}

#[tauri::command]
pub async fn fetch_readonly_snapshot(
    ssh: State<'_, SshManager>,
) -> Result<ServerReadonlySnapshot, AppError> {
    info!("开始执行远程只读状态采集");
    collect_readonly_snapshot(&ssh).await
}

#[tauri::command]
pub async fn fetch_remote_logs(
    ssh: State<'_, SshManager>,
    source: String,
    tail_lines: u32,
) -> Result<RemoteLogsResult, AppError> {
    read_remote_logs(&ssh, &source, tail_lines).await
}

#[tauri::command]
pub async fn preview_install_plan(
    ssh: State<'_, SshManager>,
    options: InstallOptions,
) -> Result<InstallPlanPreview, AppError> {
    let snap = collect_readonly_snapshot(&ssh).await?;
    build_install_plan(&snap.environment, &options)
}

#[tauri::command]
pub async fn execute_install(
    ssh: State<'_, SshManager>,
    options: InstallOptions,
) -> Result<InstallExecutionResult, AppError> {
    execute_proxy_only_install(&ssh, options).await
}

#[tauri::command]
pub async fn preview_uuid_impact(ssh: State<'_, SshManager>) -> Result<UuidImpactAnalysis, AppError> {
    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/inbounds.json".into()))?;
    analyze_uuid_references(&inbounds)
}

#[tauri::command]
pub async fn modify_node_port(
    ssh: State<'_, SshManager>,
    tag: String,
    new_port: u16,
    apply_firewall: bool,
) -> Result<TransactionReport, AppError> {
    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/inbounds.json".into()))?;
    let url_txt = ssh
        .read_text("/etc/sing-box/url.txt")
        .await?
        .unwrap_or_default();

    let (new_inbounds, new_urls, ptype, old_port) =
        mutate_inbound_port(&inbounds, &url_txt, &tag, new_port)?;

    let mut tx = ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/inbounds.json", new_inbounds, Some(0o640), true)
        .restart_service("sing-box");

    if !url_txt.is_empty() && ptype != "vmess" {
        let sub_txt = encode_sub_txt(&new_urls);
        tx = tx
            .stage_text("/etc/sing-box/url.txt", new_urls, Some(0o644), false)
            .stage_text("/etc/sing-box/sub.txt", sub_txt, Some(0o644), false);
    }

    if ptype == "vmess" {
        if let Some(unit) = ssh.read_text("/etc/systemd/system/argo.service").await? {
            if unit.contains("--url http://localhost:") {
                tx = tx
                    .stage_text(
                        "/etc/systemd/system/argo.service",
                        build_quick_argo_service(new_port),
                        Some(0o644),
                        false,
                    )
                    .with_daemon_reload(true)
                    .restart_service("argo");
            } else if let Some(yml) = ssh.read_text("/etc/sing-box/tunnel.yml").await? {
                let updated_yml = yml.replace(
                    &format!("http://localhost:{old_port}"),
                    &format!("http://localhost:{new_port}"),
                );
                tx = tx
                    .stage_text("/etc/sing-box/tunnel.yml", updated_yml, Some(0o600), false)
                    .restart_service("argo");
            }
        }
    }

    let report = tx.commit(ssh.inner()).await?;

    if apply_firewall && ptype != "vmess" {
        let proto = match ptype.as_str() {
            "hysteria2" | "tuic" => "udp",
            _ => "tcp",
        };
        let fw_script = build_safe_firewall_script(&[(new_port, proto)])?;
        let _ = ssh.exec_command(&fw_script, None).await;
    }

    Ok(report)
}

#[tauri::command]
pub async fn modify_uuid(
    ssh: State<'_, SshManager>,
    new_uuid: String,
    target_tags: Vec<String>,
) -> Result<TransactionReport, AppError> {
    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/inbounds.json".into()))?;
    let url_txt = ssh
        .read_text("/etc/sing-box/url.txt")
        .await?
        .unwrap_or_default();

    let (new_inbounds, new_urls) =
        mutate_uuid_for_targets(&inbounds, &url_txt, &new_uuid, &target_tags)?;

    let mut tx = ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/inbounds.json", new_inbounds, Some(0o640), true)
        .restart_service("sing-box");

    if !url_txt.is_empty() {
        let sub_txt = encode_sub_txt(&new_urls);
        tx = tx
            .stage_text("/etc/sing-box/url.txt", new_urls, Some(0o644), false)
            .stage_text("/etc/sing-box/sub.txt", sub_txt, Some(0o644), false);
    }

    tx.commit(ssh.inner()).await
}

#[tauri::command]
pub async fn modify_reality_sni(
    ssh: State<'_, SshManager>,
    tag: String,
    new_sni: String,
) -> Result<TransactionReport, AppError> {
    let inbounds = ssh
        .read_text("/etc/sing-box/conf/inbounds.json")
        .await?
        .ok_or_else(|| AppError::Config("未找到 /etc/sing-box/conf/inbounds.json".into()))?;
    let url_txt = ssh
        .read_text("/etc/sing-box/url.txt")
        .await?
        .unwrap_or_default();

    let (new_inbounds, new_urls) = mutate_reality_sni(&inbounds, &url_txt, &tag, &new_sni)?;

    let mut tx = ConfigTransaction::new()
        .stage_text("/etc/sing-box/conf/inbounds.json", new_inbounds, Some(0o640), true)
        .restart_service("sing-box");

    if !url_txt.is_empty() {
        let sub_txt = encode_sub_txt(&new_urls);
        tx = tx
            .stage_text("/etc/sing-box/url.txt", new_urls, Some(0o644), false)
            .stage_text("/etc/sing-box/sub.txt", sub_txt, Some(0o644), false);
    }

    tx.commit(ssh.inner()).await
}

#[tauri::command]
pub async fn control_service(
    ssh: State<'_, SshManager>,
    service: String,
    action: String,
) -> Result<ServiceControlResult, AppError> {
    control_systemd_service(&ssh, &service, &action).await
}

#[tauri::command]
pub async fn argo_refresh_quick(ssh: State<'_, SshManager>) -> Result<ArgoOperationResult, AppError> {
    argo_refresh_quick_tunnel(&ssh).await
}

#[tauri::command]
pub async fn argo_set_fixed(
    ssh: State<'_, SshManager>,
    input: FixedTunnelInput,
) -> Result<ArgoOperationResult, AppError> {
    argo_set_fixed_tunnel(&ssh, input).await
}

#[tauri::command]
pub async fn argo_switch_quick(ssh: State<'_, SshManager>) -> Result<ArgoOperationResult, AppError> {
    argo_switch_to_quick_tunnel(&ssh).await
}

#[tauri::command]
pub async fn modify_vmess_cfip(
    ssh: State<'_, SshManager>,
    cf_host: String,
    cf_port: u16,
) -> Result<TransactionReport, AppError> {
    update_vmess_cfip_tx(&ssh, &cf_host, cf_port).await
}

#[tauri::command]
pub async fn switch_direct_nodes_ip(
    ssh: State<'_, SshManager>,
    ip_version: String,
) -> Result<serde_json::Value, AppError> {
    let (report, host) = switch_direct_ip_tx(&ssh, &ip_version).await?;
    Ok(serde_json::json!({
        "report": report,
        "host": host,
    }))
}

#[tauri::command]
pub async fn set_hy2_port_hopping(
    ssh: State<'_, SshManager>,
    min_port: u16,
    max_port: u16,
) -> Result<TransactionReport, AppError> {
    set_hy2_port_hopping_tx(&ssh, min_port, max_port).await
}

#[tauri::command]
pub async fn remove_hy2_port_hopping(ssh: State<'_, SshManager>) -> Result<TransactionReport, AppError> {
    remove_hy2_port_hopping_tx(&ssh).await
}

#[tauri::command]
pub async fn set_jetpac_esim(
    ssh: State<'_, SshManager>,
    domain: String,
) -> Result<TransactionReport, AppError> {
    set_jetpac_esim_tx(&ssh, &domain).await
}

#[tauri::command]
pub async fn routing_add_rule(
    ssh: State<'_, SshManager>,
    rule_tag: String,
    outbound_tag: String,
) -> Result<TransactionReport, AppError> {
    add_routing_rule_tx(&ssh, &rule_tag, &outbound_tag).await
}

#[tauri::command]
pub async fn routing_remove_rule(
    ssh: State<'_, SshManager>,
    rule_tag: String,
) -> Result<TransactionReport, AppError> {
    remove_routing_rule_tx(&ssh, &rule_tag).await
}

#[tauri::command]
pub async fn routing_test_outbound(
    ssh: State<'_, SshManager>,
    input: AddProxyOutboundInput,
) -> Result<OutboundConnectivityResult, AppError> {
    let parsed = parse_proxy_outbound_input(&input)?;
    test_proxy_outbound_connectivity(&ssh, &parsed).await
}

#[tauri::command]
pub async fn routing_add_outbound(
    ssh: State<'_, SshManager>,
    input: AddProxyOutboundInput,
) -> Result<TransactionReport, AppError> {
    add_proxy_outbound_tx(&ssh, input).await
}

#[tauri::command]
pub async fn routing_remove_outbound(
    ssh: State<'_, SshManager>,
    tag: String,
) -> Result<TransactionReport, AppError> {
    remove_proxy_outbound_tx(&ssh, &tag).await
}

#[tauri::command]
pub async fn routing_set_global(
    ssh: State<'_, SshManager>,
    target_outbound: String,
) -> Result<TransactionReport, AppError> {
    set_global_proxy_tx(&ssh, &target_outbound).await
}

#[tauri::command]
pub async fn routing_restore_direct(ssh: State<'_, SshManager>) -> Result<TransactionReport, AppError> {
    restore_direct_outbound_tx(&ssh).await
}

#[tauri::command]
pub async fn protocol_add_socks5(
    ssh: State<'_, SshManager>,
    input: AddSocks5InboundInput,
) -> Result<TransactionReport, AppError> {
    add_socks5_inbound_tx(&ssh, input).await
}

#[tauri::command]
pub async fn protocol_add_anytls(
    ssh: State<'_, SshManager>,
    input: AddAnyTlsInput,
) -> Result<TransactionReport, AppError> {
    add_anytls_inbound_tx(&ssh, input).await
}

#[tauri::command]
pub async fn protocol_add_ss2022(
    ssh: State<'_, SshManager>,
    input: AddSs2022Input,
) -> Result<TransactionReport, AppError> {
    add_ss2022_inbound_tx(&ssh, input).await
}

#[tauri::command]
pub async fn protocol_remove(
    ssh: State<'_, SshManager>,
    protocol_kind: String,
) -> Result<TransactionReport, AppError> {
    remove_extra_protocol_tx(&ssh, &protocol_kind).await
}

#[tauri::command]
pub async fn save_config_file(
    ssh: State<'_, SshManager>,
    input: SaveConfigFileInput,
) -> Result<TransactionReport, AppError> {
    save_config_file_tx(&ssh, input).await
}

#[tauri::command]
pub async fn create_manual_backup_cmd(
    ssh: State<'_, SshManager>,
) -> Result<BackupSnapshotInfo, AppError> {
    create_manual_backup(&ssh).await
}

#[tauri::command]
pub async fn list_backups(ssh: State<'_, SshManager>) -> Result<Vec<BackupSnapshotInfo>, AppError> {
    list_backup_snapshots(&ssh).await
}

#[tauri::command]
pub async fn read_backup_file_preview(
    ssh: State<'_, SshManager>,
    tx_id: String,
    filename: String,
) -> Result<String, AppError> {
    read_backup_file(&ssh, &tx_id, &filename).await
}

#[tauri::command]
pub async fn restore_backup(
    ssh: State<'_, SshManager>,
    tx_id: String,
) -> Result<TransactionReport, AppError> {
    restore_backup_snapshot_tx(&ssh, &tx_id).await
}

#[tauri::command]
pub async fn clear_remote_log_file(
    ssh: State<'_, SshManager>,
    source: String,
) -> Result<(), AppError> {
    clear_remote_log(&ssh, &source).await
}

#[tauri::command]
pub async fn safe_update_binaries_cmd(
    ssh: State<'_, SshManager>,
    update_singbox: bool,
    update_argo: bool,
) -> Result<BinaryUpdateResult, AppError> {
    safe_update_binaries(&ssh, update_singbox, update_argo).await
}

#[tauri::command]
pub fn check_upstream_commit() -> Result<UpstreamCheckResult, AppError> {
    check_upstream_latest_commit()
}

#[tauri::command]
pub fn preview_safe_uninstall() -> UninstallPlanPreview {
    build_safe_uninstall_plan()
}

#[tauri::command]
pub async fn execute_safe_uninstall_cmd(
    ssh: State<'_, SshManager>,
) -> Result<UninstallResult, AppError> {
    execute_safe_uninstall(&ssh).await
}

#[tauri::command]
pub fn get_memory_logs() -> Vec<LogEntry> {
    get_logs()
}

#[tauri::command]
pub fn clear_memory_logs() {
    clear_logs();
}

#[tauri::command]
pub fn export_memory_logs(file_path: Option<String>) -> Result<serde_json::Value, AppError> {
    let target = match file_path {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p.trim()),
        _ => {
            let store = ConfigStore::from_default_path()?;
            let dir = store
                .path()
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let filename = format!(
                "singbox-gui-logs-{}.log",
                chrono::Local::now().format("%Y%m%d-%H%M%S")
            );
            dir.join(filename)
        }
    };
    let count = export_logs(&target)?;
    info!("已导出内存日志共 {} 条到 {}", count, target.display());
    Ok(serde_json::json!({
        "path": target.to_string_lossy(),
        "count": count
    }))
}
