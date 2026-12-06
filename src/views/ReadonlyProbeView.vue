<script setup lang="ts">
import { ref } from "vue";
import { ElMessage } from "element-plus";
import { api, parseAppError } from "../api/tauri";
import type { CommandOutput, ConnectionStatus, RemoteDirEntry } from "../types/ssh";

defineProps<{
  connectionStatus: ConnectionStatus;
}>();

const probing = ref(false);
const probeOutput = ref<CommandOutput | null>(null);

const remotePath = ref("/etc/sing-box");
const listing = ref(false);
const entries = ref<RemoteDirEntry[]>([]);
const filePreview = ref("");
const previewTitle = ref("");

async function runReadonlyProbe() {
  probing.value = true;
  try {
    probeOutput.value = await api.sshProbeReadonly();
    ElMessage.success("只读环境探测完成");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    probing.value = false;
  }
}

async function listRemoteDir() {
  listing.value = true;
  try {
    entries.value = await api.sftpListDirReadonly(remotePath.value);
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    listing.value = false;
  }
}

async function openEntry(entry: RemoteDirEntry) {
  const base = remotePath.value.replace(/\/+$/, "");
  const fullPath = `${base}/${entry.name}`;
  if (entry.isDir) {
    remotePath.value = fullPath;
    await listRemoteDir();
    return;
  }
  try {
    previewTitle.value = fullPath;
    filePreview.value = await api.sftpReadTextReadonly(fullPath);
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  }
}
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>只读 SSH / SFTP 验证（Phase 1）</h2>
        <p class="subtitle">
          当前处于 Phase 1：仅允许只读系统探测与 SFTP 只读查看，绝不执行任何远程写入、安装或服务修改。
        </p>
      </div>
      <el-button
        type="primary"
        :disabled="!connectionStatus.connected"
        :loading="probing"
        @click="runReadonlyProbe"
      >
        执行只读环境探测
      </el-button>
    </div>

    <el-alert
      v-if="!connectionStatus.connected"
      type="info"
      show-icon
      :closable="false"
      title="尚未连接 VPS"
      description="请先在「VPS 连接配置」中选择或新建服务器并连接。"
      style="margin-bottom: 16px"
    />

    <el-card v-if="probeOutput" shadow="never" style="margin-bottom: 16px">
      <template #header>系统只读探测输出 (Exit: {{ probeOutput.exitCode ?? "N/A" }})</template>
      <pre class="code-box">{{ probeOutput.stdout || "(无标准输出)" }}</pre>
      <pre v-if="probeOutput.stderr" class="code-box error-box">{{ probeOutput.stderr }}</pre>
    </el-card>

    <el-card shadow="never">
      <template #header>
        <div class="sftp-toolbar">
          <span>SFTP 只读文件浏览器</span>
          <div class="sftp-path-bar">
            <el-input
              v-model="remotePath"
              size="small"
              style="width: 320px"
              :disabled="!connectionStatus.connected"
            />
            <el-button
              size="small"
              type="primary"
              :disabled="!connectionStatus.connected"
              :loading="listing"
              @click="listRemoteDir"
            >
              读取目录
            </el-button>
          </div>
        </div>
      </template>

      <el-table :data="entries" size="small" stripe empty-text="点击「读取目录」以只读查看远程文件">
        <el-table-column label="名称" min-width="200">
          <template #default="{ row }">
            <el-link type="primary" @click="openEntry(row)">
              {{ row.isDir ? `[目录] ${row.name}` : row.name }}
            </el-link>
          </template>
        </el-table-column>
        <el-table-column label="大小" width="120">
          <template #default="{ row }">
            {{ row.isDir ? "-" : `${row.size ?? 0} B` }}
          </template>
        </el-table-column>
      </el-table>

      <div v-if="filePreview" style="margin-top: 16px">
        <div class="preview-title">只读预览：{{ previewTitle }}</div>
        <pre class="code-box">{{ filePreview }}</pre>
      </div>
    </el-card>
  </div>
</template>
