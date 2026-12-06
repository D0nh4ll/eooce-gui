mod commands;
mod config;
mod dpapi;
mod error;
mod logger;
mod ops;
mod readonly;
mod ssh;
mod tx;

use ssh::SshManager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    logger::init_logging();
    tracing::info!("Sing-box GUI 启动（Phase 5：高级管理）");

    tauri::Builder::default()
        .manage(SshManager::new())
        .invoke_handler(tauri::generate_handler![
            commands::get_config_overview,
            commands::save_server_profile,
            commands::delete_server_profile,
            commands::update_app_settings,
            commands::trust_host_fingerprint,
            commands::ssh_get_status,
            commands::ssh_connect,
            commands::ssh_disconnect,
            commands::ssh_probe_readonly,
            commands::sftp_list_dir_readonly,
            commands::sftp_read_text_readonly,
            commands::fetch_readonly_snapshot,
            commands::fetch_remote_logs,
            commands::preview_install_plan,
            commands::execute_install,
            commands::preview_uuid_impact,
            commands::modify_node_port,
            commands::modify_uuid,
            commands::modify_reality_sni,
            commands::modify_vmess_cfip,
            commands::switch_direct_nodes_ip,
            commands::set_hy2_port_hopping,
            commands::remove_hy2_port_hopping,
            commands::set_jetpac_esim,
            commands::control_service,
            commands::argo_refresh_quick,
            commands::argo_set_fixed,
            commands::argo_switch_quick,
            commands::routing_add_rule,
            commands::routing_remove_rule,
            commands::routing_test_outbound,
            commands::routing_add_outbound,
            commands::routing_remove_outbound,
            commands::routing_set_global,
            commands::routing_restore_direct,
            commands::protocol_add_socks5,
            commands::protocol_add_anytls,
            commands::protocol_add_ss2022,
            commands::protocol_remove,
            commands::save_config_file,
            commands::create_manual_backup_cmd,
            commands::list_backups,
            commands::read_backup_file_preview,
            commands::restore_backup,
            commands::clear_remote_log_file,
            commands::safe_update_binaries_cmd,
            commands::check_upstream_commit,
            commands::preview_safe_uninstall,
            commands::execute_safe_uninstall_cmd,
            commands::get_memory_logs,
            commands::clear_memory_logs,
            commands::export_memory_logs,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
