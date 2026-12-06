<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { api, parseAppError } from "../api/tauri";
import type {
  BackupSnapshotInfo,
  ConnectionStatus,
  RemoteLogsResult,
  ServerReadonlySnapshot,
} from "../types/ssh";

const props = defineProps<{
  connectionStatus: ConnectionStatus;
  snapshot: ServerReadonlySnapshot | null;
  loading: boolean;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
}>();

const activeTab = ref("services");
const svcBusy = ref(false);

// 配置查看 / 编辑 / Diff
const selectedConfigName = ref("inbounds.json");
const configKeyword = ref("");
const editMode = ref(false);
const draftContent = ref("");
const restartAfterSave = ref(true);
const savingConfig = ref(false);
const diffDialogVisible = ref(false);

const selectedConfig = computed(() =>
  props.snapshot?.configFiles.find((c) => c.name === selectedConfigName.value)
);

watch(
  [selectedConfigName, () => props.snapshot],
  () => {
    if (!editMode.value && selectedConfig.value) {
      draftContent.value = selectedConfig.value.formattedContent;
    }
  },
  { immediate: true }
);

const draftValidation = computed(() => {
  if (!editMode.value) return { ok: true, error: "" };
  try {
    JSON.parse(draftContent.value);
    return { ok: true, error: "" };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
});

const diffLines = computed(() => {
  const orig = (selectedConfig.value?.formattedContent ?? "").split("\n");
  let nextText = draftContent.value;
  try {
    nextText = JSON.stringify(JSON.parse(draftContent.value), null, 2);
  } catch {
    // keep raw draft
  }
  const next = nextText.split("\n");
  const maxLen = Math.max(orig.length, next.length);
  const out: Array<{ type: "same" | "del" | "add"; text: string }> = [];
  for (let i = 0; i < maxLen; i++) {
    const a = orig[i];
    const b = next[i];
    if (a === b) {
      if (a !== undefined) out.push({ type: "same", text: `  ${a}` });
    } else {
      if (a !== undefined) out.push({ type: "del", text: `- ${a}` });
      if (b !== undefined) out.push({ type: "add", text: `+ ${b}` });
    }
  }
  return out;
});

function enterEditMode() {
  draftContent.value = selectedConfig.value?.formattedContent ?? "";
  editMode.value = true;
}

function formatDraftJson() {
  try {
    draftContent.value = JSON.stringify(JSON.parse(draftContent.value), null, 2);
  } catch (err) {
    ElMessage.error(`JSON 语法有误，无法格式化: ${String(err)}`);
  }
}

async function commitConfigEdit() {
  savingConfig.value = true;
  try {
    const report = await api.saveConfigFile({
      filename: selectedConfigName.value,
      content: draftContent.value,
      restartService: restartAfterSave.value,
    });
    ElMessage.success(
      `${selectedConfigName.value} 已保存并通过 sing-box check（备份: ${report.backupDir}）`
    );
    diffDialogVisible.value = false;
    editMode.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    savingConfig.value = false;
  }
}

// 备份与恢复
const backupsLoading = ref(false);
const backups = ref<BackupSnapshotInfo[]>([]);
const backupPreviewVisible = ref(false);
const backupPreviewTitle = ref("");
const backupPreviewContent = ref("");

async function loadBackups() {
  if (!props.connectionStatus.connected) return;
  backupsLoading.value = true;
  try {
    backups.value = await api.listBackups();
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    backupsLoading.value = false;
  }
}

async function handleCreateBackup() {
  backupsLoading.value = true;
  try {
    const created = await api.createManualBackup();
    ElMessage.success(`已创建手动备份: ${created.txId}`);
    await loadBackups();
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    backupsLoading.value = false;
  }
}

async function handlePreviewBackupFile(txId: string, filename: string) {
  try {
    backupPreviewTitle.value = `${txId} / ${filename}`;
    backupPreviewContent.value = await api.readBackupFilePreview(txId, filename);
    backupPreviewVisible.value = true;
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  }
}

async function handleRestoreBackup(txId: string) {
  try {
    await ElMessageBox.confirm(
      `确认将配置恢复至备份快照 '${txId}'？恢复过程仍会通过 ConfigTransaction 创建当前配置备份并运行 sing-box check。`,
      "恢复备份确认",
      { type: "warning" }
    );
  } catch {
    return;
  }
  backupsLoading.value = true;
  try {
    await api.restoreBackup(txId);
    ElMessage.success(`已恢复备份 '${txId}' 并通过校验`);
    emit("refresh");
    await loadBackups();
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    backupsLoading.value = false;
  }
}

// 日志查看、实时刷新、清空
const logSource = ref("sing-box");
const logTailLines = ref(200);
const logKeyword = ref("");
const logLoading = ref(false);
const remoteLogs = ref<RemoteLogsResult | null>(null);
const livePolling = ref(false);
let pollTimer: number | null = null;

const filteredLogLines = computed(() => {
  if (!remoteLogs.value) return [];
  const kw = logKeyword.value.trim().toLowerCase();
  if (!kw) return remoteLogs.value.lines;
  return remoteLogs.value.lines.filter((line) => line.toLowerCase().includes(kw));
});

async function controlSingbox(action: "start" | "stop" | "restart") {
  if (action === "stop") {
    try {
      await ElMessageBox.confirm("确认停止 sing-box 服务？所有代理连接将中断。", "停止确认", {
        type: "warning",
      });
    } catch {
      return;
    }
  }
  svcBusy.value = true;
  try {
    const res = await api.controlService("sing-box", action);
    ElMessage.success(`sing-box ${action} 完成，当前状态: ${res.activeState}`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    svcBusy.value = false;
  }
}

async function loadRemoteLogs() {
  logLoading.value = true;
  try {
    remoteLogs.value = await api.fetchRemoteLogs(logSource.value, logTailLines.value);
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    logLoading.value = false;
  }
}

async function handleClearRemoteLog() {
  if (logSource.value !== "sing-box" && logSource.value !== "argo") {
    ElMessage.warning("仅支持清空 sb.log 或 argo.log 文件");
    return;
  }
  try {
    await ElMessageBox.confirm(
      `确认清空远程 ${logSource.value === "sing-box" ? "sb.log" : "argo.log"}？`,
      "清空日志确认",
      { type: "warning" }
    );
  } catch {
    return;
  }
  try {
    await api.clearRemoteLogFile(logSource.value);
    ElMessage.success("日志已清空");
    await loadRemoteLogs();
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  }
}

watch(livePolling, (enabled) => {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
  if (enabled) {
    loadRemoteLogs();
    pollTimer = window.setInterval(() => {
      if (props.connectionStatus.connected && activeTab.value === "logs") {
        loadRemoteLogs();
      }
    }, 3000);
  }
});

onUnmounted(() => {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
  }
});

function highlightMatches(content: string): string {
  const kw = configKeyword.value.trim();
  if (!kw) return content;
  return content
    .split("\n")
    .filter((line) => line.toLowerCase().includes(kw.toLowerCase()))
    .join("\n");
}
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>sing-box Manager</h2>
        <p class="subtitle">
          服务控制、JSON 配置编辑与差异校验、事务备份与一键恢复、实时脱敏日志管理。
        </p>
      </div>
      <el-button
        type="primary"
        :disabled="!connectionStatus.connected"
        :loading="loading"
        @click="emit('refresh')"
      >
        刷新状态
      </el-button>
    </div>

    <el-tabs
      v-model="activeTab"
      @tab-change="(name: string | number) => name === 'backups' && loadBackups()"
    >
      <el-tab-pane label="服务控制与状态" name="services">
        <template v-if="snapshot">
          <el-card shadow="never">
            <template #header>
              <div class="cfg-header">
                <span>sing-box.service</span>
                <div>
                  <el-button size="small" type="success" :loading="svcBusy" @click="controlSingbox('start')">
                    启动
                  </el-button>
                  <el-button size="small" type="warning" :loading="svcBusy" @click="controlSingbox('restart')">
                    重启
                  </el-button>
                  <el-button size="small" type="danger" :loading="svcBusy" @click="controlSingbox('stop')">
                    停止
                  </el-button>
                </div>
              </div>
            </template>
            <el-descriptions :column="2" border size="small" style="margin-bottom: 12px">
              <el-descriptions-item label="运行状态">
                <el-tag :type="snapshot.services.singbox.activeState === 'active' ? 'success' : 'warning'" size="small">
                  {{ snapshot.services.singbox.activeState }}
                </el-tag>
              </el-descriptions-item>
              <el-descriptions-item label="开机自启">{{ snapshot.services.singbox.enabledState }}</el-descriptions-item>
              <el-descriptions-item label="配置校验">
                <el-tag
                  v-if="snapshot.services.configCheckOk !== null"
                  :type="snapshot.services.configCheckOk ? 'success' : 'danger'"
                  size="small"
                >
                  {{ snapshot.services.configCheckMessage }}
                </el-tag>
                <span v-else>{{ snapshot.services.configCheckMessage }}</span>
              </el-descriptions-item>
              <el-descriptions-item label="ExecStart">
                <code>{{ snapshot.services.singbox.execStart || "无" }}</code>
              </el-descriptions-item>
            </el-descriptions>
            <pre class="code-box">{{ snapshot.services.singbox.statusOutput || "无 status 输出" }}</pre>
          </el-card>
        </template>
        <el-empty v-else description="请先连接 VPS 并刷新状态" />
      </el-tab-pane>

      <el-tab-pane label="配置查看与编辑" name="configs">
        <template v-if="snapshot">
          <div class="toolbar">
            <el-radio-group
              v-model="selectedConfigName"
              size="small"
              :disabled="editMode"
            >
              <el-radio-button
                v-for="cfg in snapshot.configFiles"
                :key="cfg.name"
                :value="cfg.name"
              >
                {{ cfg.name }}
              </el-radio-button>
            </el-radio-group>

            <div style="display: flex; gap: 8px; align-items: center">
              <el-input
                v-if="!editMode"
                v-model="configKeyword"
                size="small"
                clearable
                placeholder="按关键词过滤行"
                style="width: 190px"
              />
              <el-button
                v-if="!editMode && selectedConfig?.exists"
                size="small"
                type="primary"
                @click="enterEditMode"
              >
                编辑此配置
              </el-button>
              <template v-if="editMode">
                <el-button size="small" @click="formatDraftJson">格式化</el-button>
                <el-button size="small" @click="editMode = false">取消</el-button>
                <el-button
                  size="small"
                  type="primary"
                  :disabled="!draftValidation.ok"
                  @click="diffDialogVisible = true"
                >
                  预览差异并保存
                </el-button>
              </template>
            </div>
          </div>

          <el-card v-if="selectedConfig" shadow="never">
            <template #header>
              <div class="cfg-header">
                <span>{{ selectedConfig.path }}</span>
                <div>
                  <el-tag v-if="!selectedConfig.exists" type="info" size="small">文件不存在</el-tag>
                  <el-tag
                    v-else-if="editMode && !draftValidation.ok"
                    type="danger"
                    size="small"
                  >
                    JSON 语法错误: {{ draftValidation.error }}
                  </el-tag>
                  <el-tag
                    v-else-if="editMode || selectedConfig.validJson"
                    type="success"
                    size="small"
                  >
                    JSON 语法有效
                  </el-tag>
                  <el-tag v-else type="danger" size="small">
                    JSON 语法错误: {{ selectedConfig.parseError }}
                  </el-tag>
                </div>
              </div>
            </template>

            <el-input
              v-if="editMode"
              v-model="draftContent"
              type="textarea"
              :rows="20"
              class="mono-editor"
            />
            <pre v-else-if="selectedConfig.exists" class="code-box tall-box">{{
              highlightMatches(selectedConfig.formattedContent)
            }}</pre>
            <el-empty v-else description="远程服务器上不存在该配置文件" />
          </el-card>
        </template>
        <el-empty v-else description="请先连接 VPS 并刷新状态" />
      </el-tab-pane>

      <el-tab-pane label="备份与恢复" name="backups">
        <div class="toolbar">
          <span class="subtitle">每次事务修改前均会自动备份到 /etc/sing-box/backups/</span>
          <div style="display: flex; gap: 8px">
            <el-button size="small" :disabled="!connectionStatus.connected" @click="loadBackups">
              刷新列表
            </el-button>
            <el-button
              size="small"
              type="primary"
              :disabled="!connectionStatus.connected || !snapshot?.installed"
              :loading="backupsLoading"
              @click="handleCreateBackup"
            >
              立即创建手动备份
            </el-button>
          </div>
        </div>

        <el-table :data="backups" size="small" border v-loading="backupsLoading" empty-text="暂无备份快照">
          <el-table-column prop="txId" label="快照 ID" width="220" />
          <el-table-column label="包含文件（点击预览）" min-width="320">
            <template #default="{ row }">
              <div style="display: flex; flex-wrap: wrap; gap: 6px">
                <el-link
                  v-for="f in row.files"
                  :key="f"
                  type="primary"
                  @click="handlePreviewBackupFile(row.txId, f)"
                >
                  {{ f }}
                </el-link>
              </div>
            </template>
          </el-table-column>
          <el-table-column label="操作" width="130" fixed="right">
            <template #default="{ row }">
              <el-button size="small" type="warning" @click="handleRestoreBackup(row.txId)">
                恢复此备份
              </el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-tab-pane>

      <el-tab-pane label="远程日志查看（已脱敏）" name="logs">
        <div class="toolbar">
          <div class="log-controls">
            <el-select v-model="logSource" size="small" style="width: 180px">
              <el-option label="sing-box (sb.log)" value="sing-box" />
              <el-option label="Argo (argo.log)" value="argo" />
              <el-option label="systemd sing-box" value="journal-sing-box" />
              <el-option label="systemd argo" value="journal-argo" />
            </el-select>
            <el-input-number v-model="logTailLines" size="small" :min="20" :max="1000" :step="50" />
            <el-button
              size="small"
              type="primary"
              :disabled="!connectionStatus.connected"
              :loading="logLoading"
              @click="loadRemoteLogs"
            >
              读取日志
            </el-button>
            <el-switch
              v-model="livePolling"
              :disabled="!connectionStatus.connected"
              active-text="实时刷新(3s)"
            />
            <el-button
              v-if="logSource === 'sing-box' || logSource === 'argo'"
              size="small"
              type="danger"
              plain
              :disabled="!connectionStatus.connected"
              @click="handleClearRemoteLog"
            >
              清空日志
            </el-button>
          </div>
          <el-input
            v-model="logKeyword"
            size="small"
            clearable
            placeholder="搜索日志关键词"
            style="width: 210px"
          />
        </div>

        <el-alert
          v-if="remoteLogs"
          type="info"
          :closable="false"
          style="margin-bottom: 10px"
          :title="`来源: ${remoteLogs.source} | 读取 ${remoteLogs.rawLineCount} 行 | 已脱敏处理 ${remoteLogs.redactedCount} 行`"
        />
        <pre class="code-box tall-box">{{
          filteredLogLines.length > 0 ? filteredLogLines.join("\n") : "(暂无日志内容，请点击读取日志)"
        }}</pre>
      </el-tab-pane>
    </el-tabs>

    <!-- 差异预览弹窗 -->
    <el-dialog v-model="diffDialogVisible" :title="`确认提交变更 · ${selectedConfigName}`" width="680px">
      <div class="diff-box">
        <div
          v-for="(line, idx) in diffLines"
          :key="idx"
          :class="['diff-line', `diff-${line.type}`]"
        >
          {{ line.text }}
        </div>
      </div>
      <div style="margin-top: 12px">
        <el-checkbox v-model="restartAfterSave">
          校验通过后立即重启 sing-box 服务（失败自动回滚）
        </el-checkbox>
      </div>
      <template #footer>
        <el-button @click="diffDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="savingConfig" @click="commitConfigEdit">
          确认通过 ConfigTransaction 提交
        </el-button>
      </template>
    </el-dialog>

    <!-- 备份文件预览弹窗 -->
    <el-dialog v-model="backupPreviewVisible" :title="`备份内容 · ${backupPreviewTitle}`" width="640px">
      <pre class="code-box tall-box">{{ backupPreviewContent }}</pre>
    </el-dialog>
  </div>
</template>

<style scoped>
.toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 12px;
}

.log-controls {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}

.cfg-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.tall-box {
  max-height: 460px;
}

.mono-editor :deep(textarea) {
  font-family: Consolas, monospace;
  font-size: 12px;
}

.diff-box {
  background: #0f172a;
  color: #e2e8f0;
  padding: 10px;
  border-radius: 6px;
  max-height: 380px;
  overflow: auto;
  font-family: Consolas, monospace;
  font-size: 12px;
  white-space: pre;
}

.diff-del {
  background: rgba(239, 68, 68, 0.22);
  color: #fca5a5;
}

.diff-add {
  background: rgba(34, 197, 94, 0.22);
  color: #86efac;
}
</style>
