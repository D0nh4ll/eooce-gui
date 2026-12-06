<script setup lang="ts">
import { onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { api, parseAppError } from "./api/tauri";
import HostKeyDialog from "./components/HostKeyDialog.vue";
import AdditionalProtocolsView from "./views/AdditionalProtocolsView.vue";
import ArgoManagerView from "./views/ArgoManagerView.vue";
import DashboardView from "./views/DashboardView.vue";
import InstallWizardView from "./views/InstallWizardView.vue";
import ProfilesView from "./views/ProfilesView.vue";
import ProxyNodesView from "./views/ProxyNodesView.vue";
import ReadonlyProbeView from "./views/ReadonlyProbeView.vue";
import RoutingManagerView from "./views/RoutingManagerView.vue";
import ScriptManagerView from "./views/ScriptManagerView.vue";
import SettingsLogsView from "./views/SettingsLogsView.vue";
import SingboxManagerView from "./views/SingboxManagerView.vue";
import type {
  AppConfigOverview,
  ConnectionStatus,
  HostKeyDetails,
  ServerReadonlySnapshot,
} from "./types/ssh";

const activeMenu = ref("dashboard");
const overview = ref<AppConfigOverview | null>(null);
const connectionStatus = ref<ConnectionStatus>({
  connected: false,
  profileId: null,
  profileName: null,
  host: null,
  port: null,
  username: null,
  hostFingerprint: null,
  connectedAt: null,
});
const connectingId = ref<string | null>(null);

const snapshot = ref<ServerReadonlySnapshot | null>(null);
const snapshotLoading = ref(false);

const hostKeyModalVisible = ref(false);
const hostKeyDetails = ref<HostKeyDetails | null>(null);
const trustingHostKey = ref(false);
const pendingAuth = ref<{ password: string | null; passphrase: string | null }>({
  password: null,
  passphrase: null,
});

async function refreshAll() {
  try {
    const [cfg, status] = await Promise.all([api.getConfigOverview(), api.sshGetStatus()]);
    overview.value = cfg;
    connectionStatus.value = status;
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  }
}

async function refreshSnapshot() {
  if (!connectionStatus.value.connected) return;
  snapshotLoading.value = true;
  try {
    snapshot.value = await api.fetchReadonlySnapshot();
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    snapshotLoading.value = false;
  }
}

async function handleConnect(
  profileId: string,
  password: string | null,
  passphrase: string | null
) {
  connectingId.value = profileId;
  pendingAuth.value = { password, passphrase };
  try {
    connectionStatus.value = await api.sshConnect(profileId, password, passphrase);
    ElMessage.success(`已连接 ${connectionStatus.value.host}`);
    await refreshAll();
    await refreshSnapshot();
    activeMenu.value = "dashboard";
  } catch (err) {
    const parsed = parseAppError(err);
    if (
      (parsed.code === "HOST_KEY_UNKNOWN" || parsed.code === "HOST_KEY_MISMATCH") &&
      parsed.details
    ) {
      hostKeyDetails.value = parsed.details;
      hostKeyModalVisible.value = true;
    } else {
      ElMessage.error(parsed.message);
    }
  } finally {
    connectingId.value = null;
  }
}

async function handleConfirmHostKey(details: HostKeyDetails) {
  trustingHostKey.value = true;
  try {
    await api.trustHostFingerprint(details.profileId, details.fingerprint);
    hostKeyModalVisible.value = false;
    await handleConnect(
      details.profileId,
      pendingAuth.value.password,
      pendingAuth.value.passphrase
    );
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    trustingHostKey.value = false;
  }
}

async function handleDisconnect() {
  try {
    await api.sshDisconnect();
    connectionStatus.value = await api.sshGetStatus();
    snapshot.value = null;
    ElMessage.info("已断开 SSH 连接");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  }
}

async function handleReconnect() {
  const targetId =
    connectionStatus.value.profileId || overview.value?.application.lastProfile || "";
  if (!targetId) {
    activeMenu.value = "profiles";
    ElMessage.info("请先选择一个服务器配置进行连接");
    return;
  }
  await handleConnect(targetId, pendingAuth.value.password, pendingAuth.value.passphrase);
}

onMounted(async () => {
  await refreshAll();
  if (overview.value && overview.value.profiles.length === 0) {
    activeMenu.value = "dashboard";
    return;
  }
  if (
    overview.value?.application.autoConnect &&
    overview.value.application.lastProfile &&
    !connectionStatus.value.connected
  ) {
    const lastId = overview.value.application.lastProfile;
    const target = overview.value.profiles.find((p) => p.id === lastId);
    if (target && target.autoConnect && (target.hasSavedPassword || target.authType === "private_key")) {
      await handleConnect(lastId, null, null);
    }
  }
});
</script>

<template>
  <el-container class="app-shell">
    <el-aside width="235px" class="app-sidebar">
      <div class="brand">
        <div class="brand-title">Sing-box GUI</div>
        <div class="brand-sub">eooce SSH 管理端 · v1.0.0</div>
      </div>

      <el-menu :default-active="activeMenu" @select="(idx: string) => (activeMenu = idx)">
        <el-menu-item index="dashboard">Dashboard 总览</el-menu-item>
        <el-menu-item index="nodes">Proxy Manager 节点</el-menu-item>
        <el-menu-item index="install">Installation 安装向导</el-menu-item>
        <el-menu-item index="protocols">Additional Protocols 扩展</el-menu-item>
        <el-menu-item index="argo">Argo Manager 隧道</el-menu-item>
        <el-menu-item index="routing">Routing 分流管理</el-menu-item>
        <el-menu-item index="singbox">sing-box Manager</el-menu-item>
        <el-menu-item index="script">Script Manager 脚本</el-menu-item>
        <el-menu-item index="probe">SFTP 只读浏览</el-menu-item>
        <el-menu-item index="profiles">VPS 连接配置</el-menu-item>
        <el-menu-item index="settings">应用设置与日志</el-menu-item>
      </el-menu>

      <div class="sidebar-status">
        <div class="status-label">当前连接</div>
        <div v-if="connectionStatus.connected" class="status-online">
          ● {{ connectionStatus.profileName }} ({{ connectionStatus.host }})
        </div>
        <div v-else class="status-offline">○ 未连接</div>
        <div style="margin-top: 8px; display: flex; gap: 6px">
          <el-button
            v-if="connectionStatus.connected"
            size="small"
            @click="handleReconnect"
            :loading="Boolean(connectingId)"
          >
            重连
          </el-button>
          <el-button
            v-else-if="overview?.application.lastProfile"
            size="small"
            type="primary"
            plain
            @click="handleReconnect"
            :loading="Boolean(connectingId)"
          >
            快速连接上次服务器
          </el-button>
        </div>
      </div>
    </el-aside>

    <el-main class="app-main">
      <DashboardView
        v-if="activeMenu === 'dashboard'"
        :connection-status="connectionStatus"
        :snapshot="snapshot"
        :loading="snapshotLoading"
        :has-profiles="(overview?.profiles.length ?? 0) > 0"
        @refresh="refreshSnapshot"
        @navigate="(m: string) => (activeMenu = m)"
      />
      <ProxyNodesView
        v-else-if="activeMenu === 'nodes'"
        :connection-status="connectionStatus"
        :snapshot="snapshot"
        :loading="snapshotLoading"
        @refresh="refreshSnapshot"
      />
      <InstallWizardView
        v-else-if="activeMenu === 'install'"
        :connection-status="connectionStatus"
        :snapshot="snapshot"
        @installed="refreshSnapshot"
      />
      <AdditionalProtocolsView
        v-else-if="activeMenu === 'protocols'"
        :connection-status="connectionStatus"
        :snapshot="snapshot"
        :loading="snapshotLoading"
        @refresh="refreshSnapshot"
      />
      <ArgoManagerView
        v-else-if="activeMenu === 'argo'"
        :connection-status="connectionStatus"
        :snapshot="snapshot"
        :loading="snapshotLoading"
        @refresh="refreshSnapshot"
      />
      <RoutingManagerView
        v-else-if="activeMenu === 'routing'"
        :connection-status="connectionStatus"
        :snapshot="snapshot"
        :loading="snapshotLoading"
        @refresh="refreshSnapshot"
      />
      <SingboxManagerView
        v-else-if="activeMenu === 'singbox'"
        :connection-status="connectionStatus"
        :snapshot="snapshot"
        :loading="snapshotLoading"
        @refresh="refreshSnapshot"
      />
      <ScriptManagerView
        v-else-if="activeMenu === 'script'"
        :overview="overview"
        :connection-status="connectionStatus"
        :snapshot="snapshot"
        @refresh="refreshSnapshot"
      />
      <ReadonlyProbeView
        v-else-if="activeMenu === 'probe'"
        :connection-status="connectionStatus"
      />
      <ProfilesView
        v-else-if="activeMenu === 'profiles'"
        :profiles="overview?.profiles ?? []"
        :last-profile="overview?.application.lastProfile ?? ''"
        :connection-status="connectionStatus"
        :connecting-id="connectingId"
        @refresh="refreshAll"
        @connect="handleConnect"
        @disconnect="handleDisconnect"
      />
      <SettingsLogsView
        v-else
        :overview="overview"
        @refresh="refreshAll"
      />
    </el-main>

    <HostKeyDialog
      :visible="hostKeyModalVisible"
      :details="hostKeyDetails"
      :loading="trustingHostKey"
      @cancel="hostKeyModalVisible = false"
      @confirm="handleConfirmHostKey"
    />
  </el-container>
</template>

<style>
html,
body,
#app {
  margin: 0;
  padding: 0;
  height: 100%;
  font-family: "Segoe UI", "Microsoft YaHei", sans-serif;
  background: #f5f7fa;
}

.app-shell {
  height: 100vh;
}

.app-sidebar {
  background: #ffffff;
  border-right: 1px solid #e4e7ed;
  display: flex;
  flex-direction: column;
}

.brand {
  padding: 18px 16px;
  border-bottom: 1px solid #ebeef5;
}

.brand-title {
  font-size: 18px;
  font-weight: 700;
  color: #1f2937;
}

.brand-sub {
  font-size: 12px;
  color: #6b7280;
  margin-top: 4px;
}

.sidebar-status {
  margin-top: auto;
  padding: 14px 16px;
  border-top: 1px solid #ebeef5;
  font-size: 12px;
}

.status-label {
  color: #909399;
  margin-bottom: 4px;
}

.status-online {
  color: #67c23a;
  font-weight: 600;
  word-break: break-all;
}

.status-offline {
  color: #909399;
}

.app-main {
  padding: 20px 24px;
  overflow-y: auto;
}

.page-container {
  max-width: 1140px;
}

.page-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 16px;
}

.page-header h2 {
  margin: 0;
  font-size: 20px;
  color: #1f2937;
}

.subtitle {
  margin: 4px 0 0;
  font-size: 13px;
  color: #6b7280;
}

.mono-text {
  font-family: Consolas, monospace;
  font-size: 12px;
}

.code-box {
  background: #1e293b;
  color: #e2e8f0;
  padding: 12px;
  border-radius: 6px;
  font-family: Consolas, monospace;
  font-size: 12px;
  overflow-x: auto;
  max-height: 320px;
  margin: 0;
}

.error-box {
  margin-top: 8px;
  background: #450a0a;
  color: #fecaca;
}

.sftp-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.sftp-path-bar {
  display: flex;
  gap: 8px;
}

.preview-title {
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 6px;
}
</style>
