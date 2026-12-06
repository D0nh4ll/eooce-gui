import { invoke } from "@tauri-apps/api/core";
import type {
  AddAnyTlsInput,
  AddProxyOutboundInput,
  AddSocks5InboundInput,
  AddSs2022Input,
  AppConfigOverview,
  AppErrorPayload,
  ApplicationSettings,
  ArgoOperationResult,
  BackupSnapshotInfo,
  BinaryUpdateResult,
  CommandOutput,
  ConnectionStatus,
  FixedTunnelInput,
  InstallExecutionResult,
  InstallOptions,
  InstallPlanPreview,
  LogEntry,
  OutboundConnectivityResult,
  RemoteDirEntry,
  RemoteLogsResult,
  SaveConfigFileInput,
  SaveServerProfileInput,
  ServerProfileView,
  ServerReadonlySnapshot,
  ServiceControlResult,
  TransactionReport,
  UninstallPlanPreview,
  UninstallResult,
  UpstreamCheckResult,
  UuidImpactAnalysis,
} from "../types/ssh";

export function parseAppError(err: unknown): AppErrorPayload {
  if (typeof err === "object" && err !== null && "code" in err && "message" in err) {
    return err as AppErrorPayload;
  }
  if (typeof err === "string") {
    try {
      const parsed = JSON.parse(err);
      if (parsed && typeof parsed === "object" && "message" in parsed) {
        return parsed as AppErrorPayload;
      }
    } catch {
      return { code: "UNKNOWN_ERROR", message: err };
    }
    return { code: "UNKNOWN_ERROR", message: err };
  }
  return { code: "UNKNOWN_ERROR", message: String(err) };
}

export const api = {
  getConfigOverview(): Promise<AppConfigOverview> {
    return invoke("get_config_overview");
  },
  saveServerProfile(input: SaveServerProfileInput): Promise<ServerProfileView> {
    return invoke("save_server_profile", { input });
  },
  deleteServerProfile(profileId: string): Promise<void> {
    return invoke("delete_server_profile", { profileId });
  },
  updateAppSettings(autoConnect: boolean, lastProfile: string | null): Promise<ApplicationSettings> {
    return invoke("update_app_settings", { autoConnect, lastProfile });
  },
  trustHostFingerprint(profileId: string, fingerprint: string): Promise<void> {
    return invoke("trust_host_fingerprint", { profileId, fingerprint });
  },
  sshGetStatus(): Promise<ConnectionStatus> {
    return invoke("ssh_get_status");
  },
  sshConnect(
    profileId: string,
    password: string | null = null,
    passphrase: string | null = null
  ): Promise<ConnectionStatus> {
    return invoke("ssh_connect", { profileId, password, passphrase });
  },
  sshDisconnect(): Promise<void> {
    return invoke("ssh_disconnect");
  },
  sshProbeReadonly(): Promise<CommandOutput> {
    return invoke("ssh_probe_readonly");
  },
  sftpListDirReadonly(remotePath: string): Promise<RemoteDirEntry[]> {
    return invoke("sftp_list_dir_readonly", { remotePath });
  },
  sftpReadTextReadonly(remotePath: string): Promise<string> {
    return invoke("sftp_read_text_readonly", { remotePath });
  },
  fetchReadonlySnapshot(): Promise<ServerReadonlySnapshot> {
    return invoke("fetch_readonly_snapshot");
  },
  fetchRemoteLogs(source: string, tailLines = 200): Promise<RemoteLogsResult> {
    return invoke("fetch_remote_logs", { source, tailLines });
  },
  previewInstallPlan(options: InstallOptions): Promise<InstallPlanPreview> {
    return invoke("preview_install_plan", { options });
  },
  executeInstall(options: InstallOptions): Promise<InstallExecutionResult> {
    return invoke("execute_install", { options });
  },
  previewUuidImpact(): Promise<UuidImpactAnalysis> {
    return invoke("preview_uuid_impact");
  },
  modifyNodePort(
    tag: string,
    newPort: number,
    applyFirewall: boolean
  ): Promise<TransactionReport> {
    return invoke("modify_node_port", { tag, newPort, applyFirewall });
  },
  modifyUuid(newUuid: string, targetTags: string[]): Promise<TransactionReport> {
    return invoke("modify_uuid", { newUuid, targetTags });
  },
  modifyRealitySni(tag: string, newSni: string): Promise<TransactionReport> {
    return invoke("modify_reality_sni", { tag, newSni });
  },
  controlService(service: "sing-box" | "argo", action: "start" | "stop" | "restart"): Promise<ServiceControlResult> {
    return invoke("control_service", { service, action });
  },
  argoRefreshQuick(): Promise<ArgoOperationResult> {
    return invoke("argo_refresh_quick");
  },
  argoSetFixed(input: FixedTunnelInput): Promise<ArgoOperationResult> {
    return invoke("argo_set_fixed", { input });
  },
  argoSwitchQuick(): Promise<ArgoOperationResult> {
    return invoke("argo_switch_quick");
  },
  modifyVmessCfip(cfHost: string, cfPort: number): Promise<TransactionReport> {
    return invoke("modify_vmess_cfip", { cfHost, cfPort });
  },
  switchDirectNodesIp(ipVersion: "ipv4" | "ipv6"): Promise<{ report: TransactionReport; host: string }> {
    return invoke("switch_direct_nodes_ip", { ipVersion });
  },
  setHy2PortHopping(minPort: number, maxPort: number): Promise<TransactionReport> {
    return invoke("set_hy2_port_hopping", { minPort, maxPort });
  },
  removeHy2PortHopping(): Promise<TransactionReport> {
    return invoke("remove_hy2_port_hopping");
  },
  setJetpacEsim(domain: string): Promise<TransactionReport> {
    return invoke("set_jetpac_esim", { domain });
  },
  routingAddRule(ruleTag: string, outboundTag: string): Promise<TransactionReport> {
    return invoke("routing_add_rule", { ruleTag, outboundTag });
  },
  routingRemoveRule(ruleTag: string): Promise<TransactionReport> {
    return invoke("routing_remove_rule", { ruleTag });
  },
  routingTestOutbound(input: AddProxyOutboundInput): Promise<OutboundConnectivityResult> {
    return invoke("routing_test_outbound", { input });
  },
  routingAddOutbound(input: AddProxyOutboundInput): Promise<TransactionReport> {
    return invoke("routing_add_outbound", { input });
  },
  routingRemoveOutbound(tag: string): Promise<TransactionReport> {
    return invoke("routing_remove_outbound", { tag });
  },
  routingSetGlobal(targetOutbound: string): Promise<TransactionReport> {
    return invoke("routing_set_global", { targetOutbound });
  },
  routingRestoreDirect(): Promise<TransactionReport> {
    return invoke("routing_restore_direct");
  },
  protocolAddSocks5(input: AddSocks5InboundInput): Promise<TransactionReport> {
    return invoke("protocol_add_socks5", { input });
  },
  protocolAddAnytls(input: AddAnyTlsInput): Promise<TransactionReport> {
    return invoke("protocol_add_anytls", { input });
  },
  protocolAddSs2022(input: AddSs2022Input): Promise<TransactionReport> {
    return invoke("protocol_add_ss2022", { input });
  },
  protocolRemove(protocolKind: "socks5" | "anytls" | "ss2022"): Promise<TransactionReport> {
    return invoke("protocol_remove", { protocolKind });
  },
  saveConfigFile(input: SaveConfigFileInput): Promise<TransactionReport> {
    return invoke("save_config_file", { input });
  },
  createManualBackup(): Promise<BackupSnapshotInfo> {
    return invoke("create_manual_backup_cmd");
  },
  listBackups(): Promise<BackupSnapshotInfo[]> {
    return invoke("list_backups");
  },
  readBackupFilePreview(txId: string, filename: string): Promise<string> {
    return invoke("read_backup_file_preview", { txId, filename });
  },
  restoreBackup(txId: string): Promise<TransactionReport> {
    return invoke("restore_backup", { txId });
  },
  clearRemoteLogFile(source: "sing-box" | "argo"): Promise<void> {
    return invoke("clear_remote_log_file", { source });
  },
  safeUpdateBinaries(updateSingbox: boolean, updateArgo: boolean): Promise<BinaryUpdateResult> {
    return invoke("safe_update_binaries_cmd", { updateSingbox, updateArgo });
  },
  checkUpstreamCommit(): Promise<UpstreamCheckResult> {
    return invoke("check_upstream_commit");
  },
  previewSafeUninstall(): Promise<UninstallPlanPreview> {
    return invoke("preview_safe_uninstall");
  },
  executeSafeUninstall(): Promise<UninstallResult> {
    return invoke("execute_safe_uninstall_cmd");
  },
  getMemoryLogs(): Promise<LogEntry[]> {
    return invoke("get_memory_logs");
  },
  clearMemoryLogs(): Promise<void> {
    return invoke("clear_memory_logs");
  },
  exportMemoryLogs(filePath: string | null = null): Promise<{ path: string; count: number }> {
    return invoke("export_memory_logs", { filePath });
  },
};
