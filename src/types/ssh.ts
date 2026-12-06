export type AuthType = "password" | "private_key";

export interface ApplicationSettings {
  version: string;
  autoConnect: boolean;
  lastProfile: string;
}

export interface EooceBaseline {
  repository: string;
  pinnedCommit: string;
  adapterVersion: number;
}

export interface ServerProfileView {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  authType: AuthType;
  hasSavedPassword: boolean;
  privateKeyPath: string;
  hasSavedPassphrase: boolean;
  hostFingerprint: string;
  autoConnect: boolean;
}

export interface SaveServerProfileInput {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  authType: AuthType;
  password: string | null;
  privateKeyPath: string;
  passphrase: string | null;
  hostFingerprint: string | null;
  autoConnect: boolean;
}

export interface AppConfigOverview {
  configPath: string;
  application: ApplicationSettings;
  eooce: EooceBaseline;
  profiles: ServerProfileView[];
}

export interface ConnectionStatus {
  connected: boolean;
  profileId: string | null;
  profileName: string | null;
  host: string | null;
  port: number | null;
  username: string | null;
  hostFingerprint: string | null;
  connectedAt: string | null;
}

export interface HostKeyDetails {
  profileId: string;
  host: string;
  port: number;
  keyType: string;
  fingerprint: string;
  expectedFingerprint: string | null;
  isMismatch: boolean;
}

export interface AppErrorPayload {
  code: string;
  message: string;
  details?: HostKeyDetails | null;
}

export interface CommandOutput {
  stdout: string;
  stderr: string;
  exitCode: number | null;
}

export interface RemoteDirEntry {
  name: string;
  isDir: boolean;
  size: number | null;
}

export interface LogEntry {
  timestamp: string;
  level: string;
  target: string;
  message: string;
}

export interface CommandCheck {
  name: string;
  available: boolean;
  path: string;
}

export interface ListeningPort {
  proto: string;
  localAddr: string;
  port: number;
  process: string;
}

export interface EnvironmentProbe {
  osPrettyName: string;
  osId: string;
  osVersionId: string;
  kernelArch: string;
  eooceArch: string;
  systemdAvailable: boolean;
  systemdState: string;
  singboxDirExists: boolean;
  singboxBinaryExists: boolean;
  argoBinaryExists: boolean;
  urlTxtExists: boolean;
  publicIpv4: string;
  publicIpv6: string;
  commands: CommandCheck[];
  confFiles: string[];
  listeningPorts: ListeningPort[];
}

export interface ServiceUnitStatus {
  name: string;
  installed: boolean;
  activeState: string;
  enabledState: string;
  unitExists: boolean;
  execStart: string;
  statusOutput: string;
}

export interface ArgoTunnelStatus {
  mode: "quick" | "fixed_token" | "fixed_json" | "not_configured" | "unknown";
  domain: string;
  tunnelId: string;
  localPort: number | null;
  execStartMasked: string;
}

export interface ServiceOverview {
  singbox: ServiceUnitStatus;
  argo: ServiceUnitStatus;
  singboxVersion: string;
  argoVersion: string;
  argoTunnel: ArgoTunnelStatus;
  configCheckOk: boolean | null;
  configCheckMessage: string;
}

export interface ProxyNodeInfo {
  protocol: string;
  tag: string;
  listen: string;
  port: number;
  transport: string;
  tlsEnabled: boolean;
  sni: string;
  authSummary: string;
  shareUri: string;
  configStatus: "running" | "port_not_listening" | "service_stopped" | "url_mismatch";
  statusDetail: string;
  extraParams: Record<string, string>;
  rawJson: string;
}

export interface ConfigFileEntry {
  name: string;
  path: string;
  exists: boolean;
  validJson: boolean;
  parseError: string;
  formattedContent: string;
}

export interface OutboundSummary {
  tag: string;
  outboundType: string;
  server: string;
  serverPort: number | null;
  hasAuth: boolean;
}

export interface EndpointSummary {
  tag: string;
  endpointType: string;
  peerAddress: string;
  peerPort: number | null;
}

export interface RuleSetStatus {
  tag: string;
  url: string;
  enabled: boolean;
  outbound: string;
}

export interface RoutingOverview {
  finalOutbound: string;
  isGlobalProxyMode: boolean;
  outbounds: OutboundSummary[];
  endpoints: EndpointSummary[];
  ruleSets: RuleSetStatus[];
}

export interface RemoteLogsResult {
  source: string;
  lines: string[];
  rawLineCount: number;
  redactedCount: number;
}

export interface ServerReadonlySnapshot {
  fetchedAt: string;
  installed: boolean;
  environment: EnvironmentProbe;
  services: ServiceOverview;
  nodes: ProxyNodeInfo[];
  unlinkedUrls: string[];
  configFiles: ConfigFileEntry[];
  routing: RoutingOverview;
}

export interface InstallOptions {
  vlessPort: number;
  tuicPort: number | null;
  hy2Port: number | null;
  argoPort: number | null;
  realitySni: string | null;
  cfIp: string | null;
  cfPort: number | null;
  installMissingDeps: boolean;
  applyFirewall: boolean;
}

export interface InstallPlanPreview {
  proxyOnly: boolean;
  nginxUntouched: boolean;
  aptUpgradeSkipped: boolean;
  eooceArch: string;
  vlessPort: number;
  tuicPort: number;
  hy2Port: number;
  argoPort: number;
  realitySni: string;
  cfIp: string;
  cfPort: number;
  missingDeps: string[];
  portConflicts: number[];
  filesToCreate: string[];
  firewallCommandsPreview: string[];
}

export interface InstallExecutionResult {
  success: boolean;
  vlessPort: number;
  tuicPort: number;
  hy2Port: number;
  argoPort: number;
  argoDomain: string;
  singboxActive: boolean;
  argoActive: boolean;
  warnings: string[];
}

export interface UuidReferenceTarget {
  tag: string;
  protocol: string;
  fieldPath: string;
  currentValueMasked: string;
  independentCredential: boolean;
  selectedByDefault: boolean;
}

export interface UuidImpactAnalysis {
  primaryUuidMasked: string;
  targets: UuidReferenceTarget[];
}

export interface TransactionReport {
  txId: string;
  backupDir: string;
  filesWritten: string[];
  checkPassed: boolean;
  servicesRestarted: string[];
}

export interface ServiceControlResult {
  service: string;
  action: string;
  activeState: string;
}

export interface FixedTunnelInput {
  mode: "token" | "json";
  domain: string;
  credential: string;
  localPort: number | null;
}

export interface ArgoOperationResult {
  mode: string;
  domain: string;
  urlUpdated: boolean;
}

export interface AddProxyOutboundInput {
  uri: string | null;
  outboundType: "socks" | "http" | null;
  tag: string | null;
  server: string | null;
  serverPort: number | null;
  username: string | null;
  password: string | null;
  switchExistingRules: boolean;
}

export interface OutboundConnectivityResult {
  reachable: boolean;
  exitIp: string;
  message: string;
}

export interface AddSocks5InboundInput {
  port: number;
  username: string | null;
  password: string | null;
  applyFirewall: boolean;
}

export interface AddAnyTlsInput {
  port: number;
  password: string | null;
  applyFirewall: boolean;
}

export interface AddSs2022Input {
  port: number;
  method: "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305";
  applyFirewall: boolean;
}

export interface SaveConfigFileInput {
  filename: string;
  content: string;
  restartService: boolean;
}

export interface BackupSnapshotInfo {
  txId: string;
  path: string;
  files: string[];
}

export interface BinaryUpdateResult {
  backupDir: string;
  updatedBinaries: string[];
  singboxVersion: string;
  argoVersion: string;
  rolledBack: boolean;
}

export interface UpstreamCheckResult {
  repository: string;
  pinnedCommit: string;
  latestCommit: string;
  latestDate: string;
  latestMessage: string;
  isUpToDate: boolean;
}

export interface UninstallPlanPreview {
  servicesToStop: string[];
  pathsToRemove: string[];
  nginxUntouched: boolean;
  packagesUntouched: boolean;
}

export interface UninstallResult {
  success: boolean;
  removedPaths: string[];
  nginxUntouched: boolean;
}
