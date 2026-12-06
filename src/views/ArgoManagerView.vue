<script setup lang="ts">
import { reactive, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { api, parseAppError } from "../api/tauri";
import type { ConnectionStatus, ServerReadonlySnapshot } from "../types/ssh";

defineProps<{
  connectionStatus: ConnectionStatus;
  snapshot: ServerReadonlySnapshot | null;
  loading: boolean;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
}>();

const busy = ref(false);
const fixedForm = reactive<{
  mode: "token" | "json";
  domain: string;
  credential: string;
}>({
  mode: "token",
  domain: "",
  credential: "",
});

async function controlArgo(action: "start" | "stop" | "restart") {
  busy.value = true;
  try {
    const res = await api.controlService("argo", action);
    ElMessage.success(`argo ${action} 完成，当前状态: ${res.activeState}`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function handleRefreshQuick() {
  busy.value = true;
  try {
    const res = await api.argoRefreshQuick();
    ElMessage.success(`已获取新临时隧道域名: ${res.domain}`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function handleSetFixed() {
  try {
    await ElMessageBox.confirm(
      `确认将 Argo 切换为固定隧道 (${fixedForm.domain}) 并同步更新 VMess 节点链接？`,
      "确认配置固定隧道",
      { type: "warning" }
    );
  } catch {
    return;
  }

  busy.value = true;
  try {
    const res = await api.argoSetFixed({
      mode: fixedForm.mode,
      domain: fixedForm.domain,
      credential: fixedForm.credential,
      localPort: null,
    });
    fixedForm.credential = "";
    ElMessage.success(`固定隧道配置成功 (${res.domain})`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function handleSwitchQuick() {
  try {
    await ElMessageBox.confirm(
      "确认切回 Argo 临时隧道？该操作仅重置 argo.service 并提取 trycloudflare.com 域名，不会修改 sing-box.service。",
      "切换临时隧道确认",
      { type: "warning" }
    );
  } catch {
    return;
  }

  busy.value = true;
  try {
    const res = await api.argoSwitchQuick();
    ElMessage.success(`已切回临时隧道: ${res.domain}`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>Argo 隧道管理（Argo Manager）</h2>
        <p class="subtitle">控制 Argo 服务启停、刷新临时隧道域名、配置 Token/JSON 固定隧道并同步 VMess 节点。</p>
      </div>
      <el-button :disabled="!connectionStatus.connected" :loading="loading" @click="emit('refresh')">
        刷新状态
      </el-button>
    </div>

    <template v-if="snapshot">
      <el-card shadow="never" style="margin-bottom: 16px">
        <template #header>
          <div class="argo-header">
            <span>Argo 服务与隧道当前状态</span>
            <div>
              <el-button size="small" type="success" :loading="busy" @click="controlArgo('start')">启动</el-button>
              <el-button size="small" type="warning" :loading="busy" @click="controlArgo('restart')">重启</el-button>
              <el-button size="small" type="danger" :loading="busy" @click="controlArgo('stop')">停止</el-button>
            </div>
          </div>
        </template>

        <el-descriptions :column="2" border size="small">
          <el-descriptions-item label="运行状态">
            <el-tag :type="snapshot.services.argo.activeState === 'active' ? 'success' : 'warning'" size="small">
              {{ snapshot.services.argo.activeState }}
            </el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="隧道模式">
            <el-tag size="small">{{ snapshot.services.argoTunnel.mode }}</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="当前域名">
            {{ snapshot.services.argoTunnel.domain || "（Token 固定隧道或尚未生成）" }}
          </el-descriptions-item>
          <el-descriptions-item label="Tunnel ID">
            {{ snapshot.services.argoTunnel.tunnelId || "-" }}
          </el-descriptions-item>
          <el-descriptions-item label="ExecStart (已脱敏)" :span="2">
            <code>{{ snapshot.services.argoTunnel.execStartMasked || "无" }}</code>
          </el-descriptions-item>
        </el-descriptions>
      </el-card>

      <el-row :gutter="16">
        <el-col :span="10">
          <el-card shadow="never">
            <template #header>临时隧道 (trycloudflare.com)</template>
            <p class="subtitle" style="margin-bottom: 14px">
              仅在当前处于临时隧道 (quick) 模式时可刷新临时域名；固定隧道下可使用下方按钮安全切回。
            </p>
            <div style="display: flex; flex-direction: column; gap: 10px">
              <el-button
                type="primary"
                :loading="busy"
                :disabled="snapshot.services.argoTunnel.mode !== 'quick'"
                @click="handleRefreshQuick"
              >
                重新获取 Argo 临时域名
              </el-button>
              <el-button
                :loading="busy"
                :disabled="snapshot.services.argoTunnel.mode === 'quick'"
                @click="handleSwitchQuick"
              >
                切换回 Argo 临时隧道
              </el-button>
            </div>
          </el-card>
        </el-col>

        <el-col :span="14">
          <el-card shadow="never">
            <template #header>配置 Argo 固定隧道</template>
            <el-form label-width="110px">
              <el-form-item label="凭据类型">
                <el-radio-group v-model="fixedForm.mode">
                  <el-radio value="token">Cloudflare Token</el-radio>
                  <el-radio value="json">Tunnel JSON 凭据</el-radio>
                </el-radio-group>
              </el-form-item>
              <el-form-item label="Argo 域名">
                <el-input v-model="fixedForm.domain" placeholder="例如 sb.example.com" />
              </el-form-item>
              <el-form-item :label="fixedForm.mode === 'token' ? 'Token' : 'Tunnel JSON'">
                <el-input
                  v-model="fixedForm.credential"
                  :type="fixedForm.mode === 'token' ? 'password' : 'textarea'"
                  :rows="4"
                  show-password
                  :placeholder="fixedForm.mode === 'token' ? '粘贴 Cloudflare Tunnel Token' : '粘贴完整 tunnel.json 内容'"
                />
              </el-form-item>
              <el-button type="primary" :loading="busy" @click="handleSetFixed">
                保存并应用固定隧道
              </el-button>
            </el-form>
          </el-card>
        </el-col>
      </el-row>
    </template>

    <el-empty v-else description="请先连接 VPS 并刷新状态" />
  </div>
</template>

<style scoped>
.argo-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
</style>
