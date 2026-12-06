use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandCheck {
    pub name: String,
    pub available: bool,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListeningPort {
    pub proto: String,
    pub local_addr: String,
    pub port: u16,
    pub process: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentProbe {
    pub os_pretty_name: String,
    pub os_id: String,
    pub os_version_id: String,
    pub kernel_arch: String,
    pub eooce_arch: String,
    pub systemd_available: bool,
    pub systemd_state: String,
    pub singbox_dir_exists: bool,
    pub singbox_binary_exists: bool,
    pub argo_binary_exists: bool,
    pub url_txt_exists: bool,
    pub public_ipv4: String,
    pub public_ipv6: String,
    pub commands: Vec<CommandCheck>,
    pub conf_files: Vec<String>,
    pub listening_ports: Vec<ListeningPort>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceUnitStatus {
    pub name: String,
    pub installed: bool,
    pub active_state: String,
    pub enabled_state: String,
    pub unit_exists: bool,
    pub exec_start: String,
    pub status_output: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArgoTunnelStatus {
    pub mode: String, // "quick" | "fixed_token" | "fixed_json" | "not_configured" | "unknown"
    pub domain: String,
    pub tunnel_id: String,
    pub local_port: Option<u16>,
    pub exec_start_masked: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceOverview {
    pub singbox: ServiceUnitStatus,
    pub argo: ServiceUnitStatus,
    pub singbox_version: String,
    pub argo_version: String,
    pub argo_tunnel: ArgoTunnelStatus,
    pub config_check_ok: Option<bool>,
    pub config_check_message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyNodeInfo {
    pub protocol: String,
    pub tag: String,
    pub listen: String,
    pub port: u16,
    pub transport: String,
    pub tls_enabled: bool,
    pub sni: String,
    pub auth_summary: String,
    pub share_uri: String,
    pub config_status: String, // "running" | "port_not_listening" | "service_stopped" | "url_mismatch"
    pub status_detail: String,
    pub extra_params: BTreeMap<String, String>,
    pub raw_json: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigFileEntry {
    pub name: String,
    pub path: String,
    pub exists: bool,
    pub valid_json: bool,
    pub parse_error: String,
    pub formatted_content: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundSummary {
    pub tag: String,
    pub outbound_type: String,
    pub server: String,
    pub server_port: Option<u16>,
    pub has_auth: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointSummary {
    pub tag: String,
    pub endpoint_type: String,
    pub peer_address: String,
    pub peer_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSetStatus {
    pub tag: String,
    pub url: String,
    pub enabled: bool,
    pub outbound: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingOverview {
    pub final_outbound: String,
    pub is_global_proxy_mode: bool,
    pub outbounds: Vec<OutboundSummary>,
    pub endpoints: Vec<EndpointSummary>,
    pub rule_sets: Vec<RuleSetStatus>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteLogsResult {
    pub source: String,
    pub lines: Vec<String>,
    pub raw_line_count: usize,
    pub redacted_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerReadonlySnapshot {
    pub fetched_at: String,
    pub installed: bool,
    pub environment: EnvironmentProbe,
    pub services: ServiceOverview,
    pub nodes: Vec<ProxyNodeInfo>,
    pub unlinked_urls: Vec<String>,
    pub config_files: Vec<ConfigFileEntry>,
    pub routing: RoutingOverview,
}
