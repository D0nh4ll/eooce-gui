<script setup lang="ts">
import { onMounted, ref } from "vue";
import { ElMessage } from "element-plus";
import { api, parseAppError } from "../api/tauri";
import type { AppConfigOverview, LogEntry } from "../types/ssh";

const props = defineProps<{
  overview: AppConfigOverview | null;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
}>();

const logs = ref<LogEntry[]>([]);
const autoConnect = ref(true);

async function loadLogs() {
  logs.value = await api.getMemoryLogs();
}

async function handleToggleAutoConnect(val: boolean) {
  try {
    await api.updateAppSettings(val, null);
    ElMessage.success("已更新自动连接设置");
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  }
}

async function handleExportLogs() {
  try {
    const res = await api.exportMemoryLogs(null);
    ElMessage.success(`已导出 ${res.count} 条脱敏日志至 ${res.path}`);
    await loadLogs();
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  }
}

async function handleClearLogs() {
  await api.clearMemoryLogs();
  await loadLogs();
}

onMounted(() => {
  if (props.overview) {
    autoConnect.value = props.overview.application.autoConnect;
  }
  loadLogs();
});
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>应用设置与内存日志</h2>
        <p class="subtitle">运行日志默认仅保存在内存中并自动脱敏，仅在主动点击导出时写入磁盘。</p>
      </div>
      <div>
        <el-button @click="loadLogs">刷新日志</el-button>
        <el-button @click="handleClearLogs">清空内存日志</el-button>
        <el-button type="primary" @click="handleExportLogs">导出日志到文件</el-button>
      </div>
    </div>

    <el-card v-if="overview" shadow="never" style="margin-bottom: 16px">
      <el-descriptions :column="2" border size="small">
        <el-descriptions-item label="INI 配置文件路径">
          <code>{{ overview.configPath }}</code>
        </el-descriptions-item>
        <el-descriptions-item label="启动自动连接上次服务器">
          <el-switch v-model="autoConnect" @change="handleToggleAutoConnect" />
        </el-descriptions-item>
        <el-descriptions-item label="上游仓库基线">
          {{ overview.eooce.repository }}
        </el-descriptions-item>
        <el-descriptions-item label="锁定 Commit SHA">
          <code>{{ overview.eooce.pinnedCommit }}</code>
        </el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-table :data="logs" size="small" border height="420" empty-text="暂无内存日志">
      <el-table-column prop="timestamp" label="时间" width="180" />
      <el-table-column prop="level" label="级别" width="80" />
      <el-table-column prop="message" label="内容（已脱敏）" min-width="360" />
    </el-table>
  </div>
</template>
