<script setup lang="ts">
import { reactive, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { api, parseAppError } from "../api/tauri";
import type {
  AppConfigOverview,
  ConnectionStatus,
  ServerReadonlySnapshot,
  UninstallPlanPreview,
  UpstreamCheckResult,
} from "../types/ssh";

defineProps<{
  overview: AppConfigOverview | null;
  connectionStatus: ConnectionStatus;
  snapshot: ServerReadonlySnapshot | null;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
}>();

const upstreamLoading = ref(false);
const upstreamCheck = ref<UpstreamCheckResult | null>(null);

const updateForm = reactive({
  updateSingbox: true,
  updateArgo: true,
});
const updatingBins = ref(false);

const uninstallPlan = ref<UninstallPlanPreview | null>(null);
const uninstallDialogVisible = ref(false);
const uninstallConfirmText = ref("");
const uninstalling = ref(false);

const shortcutMapping = [
  { cmd: "sb -i / --install", gui: "Installation 向导 (Proxy-Only)", note: "原版会静默 apt upgrade 并安装 Nginx；GUI 隔离 Nginx 且仅安装缺失最小依赖" },
  { cmd: "sb -u / --uninstall", gui: "Script Manager 安全卸载", note: "原版会卸载系统 Nginx；GUI 绝不触碰 Nginx 与系统软件包" },
  { cmd: "sb -c / --check", gui: "Proxy Manager 节点列表", note: "原版输出 Nginx 订阅与 sublink；GUI 直接解析 inbounds.json 与原生分享 URI" },
  { cmd: "sb -r / --restart", gui: "Argo Manager 刷新临时域名", note: "GUI 先校验当前确实处于 quick 模式，再重启提取并同步 VMess" },
  { cmd: "sb -h / --help", gui: "本页面适配说明", note: "展示受支持能力与安全隔离边界" },
];

async function handleCheckUpstream() {
  upstreamLoading.value = true;
  try {
    upstreamCheck.value = await api.checkUpstreamCommit();
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    upstreamLoading.value = false;
  }
}

async function handleSafeUpdate() {
  try {
    await ElMessageBox.confirm(
      "将先备份当前二进制文件到 /etc/sing-box/backups/，下载新版本并执行 version 与 sing-box check 校验后原子替换重启；失败自动回滚。绝不修改配置或触碰 Nginx。",
      "确认安全更新核心二进制",
      { type: "warning" }
    );
  } catch {
    return;
  }
  updatingBins.value = true;
  try {
    const res = await api.safeUpdateBinaries(updateForm.updateSingbox, updateForm.updateArgo);
    ElMessage.success(`已安全更新: ${res.updatedBinaries.join(", ")}（备份: ${res.backupDir}）`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    updatingBins.value = false;
  }
}

async function openUninstallDialog() {
  uninstallPlan.value = await api.previewSafeUninstall();
  uninstallConfirmText.value = "";
  uninstallDialogVisible.value = true;
}

async function submitSafeUninstall() {
  if (uninstallConfirmText.value.trim() !== "UNINSTALL") {
    ElMessage.error("请输入 UNINSTALL 以确认卸载");
    return;
  }
  uninstalling.value = true;
  try {
    await api.executeSafeUninstall();
    ElMessage.success("已完成 Proxy-Only 安全卸载（Nginx 与系统包保持完好）");
    uninstallDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    uninstalling.value = false;
  }
}
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>脚本与版本管理（Script Manager）</h2>
        <p class="subtitle">
          查看锁定 eooce 上游基线、检查上游差异、安全更新 sing-box/Argo 二进制及 Proxy-Only 安全卸载。
        </p>
      </div>
      <el-button :loading="upstreamLoading" @click="handleCheckUpstream">
        检查上游 GitHub 提交
      </el-button>
    </div>

    <el-card v-if="overview" shadow="never" style="margin-bottom: 16px">
      <template #header>上游基线与运行版本</template>
      <el-descriptions :column="2" border size="small">
        <el-descriptions-item label="上游仓库">{{ overview.eooce.repository }}</el-descriptions-item>
        <el-descriptions-item label="适配器版本">v{{ overview.eooce.adapterVersion }}</el-descriptions-item>
        <el-descriptions-item label="锁定 Commit SHA">
          <code>{{ overview.eooce.pinnedCommit }}</code>
        </el-descriptions-item>
        <el-descriptions-item label="远程 sing-box 版本">
          {{ snapshot?.services.singboxVersion || "未连接或未安装" }}
        </el-descriptions-item>
        <el-descriptions-item label="远程 Argo 版本" :span="2">
          {{ snapshot?.services.argoVersion || "未连接或未安装" }}
        </el-descriptions-item>
      </el-descriptions>

      <el-alert
        v-if="upstreamCheck"
        :type="upstreamCheck.isUpToDate ? 'success' : 'warning'"
        show-icon
        :closable="false"
        style="margin-top: 12px"
        :title="
          upstreamCheck.isUpToDate
            ? '上游 main 分支与当前锁定基线一致'
            : `检测到上游新提交: ${upstreamCheck.latestCommit.slice(0, 12)} (${upstreamCheck.latestDate})`
        "
        :description="upstreamCheck.latestMessage"
      />
    </el-card>

    <el-row :gutter="16" style="margin-bottom: 16px">
      <el-col :span="12">
        <el-card shadow="never">
          <template #header>安全更新二进制（sing-box / Argo）</template>
          <p class="subtitle" style="margin-bottom: 12px">
            下载验证通过后再原子替换并重启，保留 /etc/sing-box/conf/*.json，不碰 Nginx。
          </p>
          <div style="display: flex; flex-direction: column; gap: 8px; margin-bottom: 14px">
            <el-checkbox v-model="updateForm.updateSingbox">更新 sing-box 核心</el-checkbox>
            <el-checkbox v-model="updateForm.updateArgo">更新 Argo (cloudflared)</el-checkbox>
          </div>
          <el-button
            type="primary"
            :disabled="!connectionStatus.connected || !snapshot?.installed"
            :loading="updatingBins"
            @click="handleSafeUpdate"
          >
            执行安全更新
          </el-button>
        </el-card>
      </el-col>

      <el-col :span="12">
        <el-card shadow="never">
          <template #header>安全卸载（Proxy-Only）</template>
          <p class="subtitle" style="margin-bottom: 14px">
            仅停止并移除 sing-box、argo 服务与 /etc/sing-box 目录，绝对保留系统 Nginx 与 apt 软件包。
          </p>
          <el-button
            type="danger"
            plain
            :disabled="!connectionStatus.connected || !snapshot?.installed"
            @click="openUninstallDialog"
          >
            卸载 sing-box（安全预览）
          </el-button>
        </el-card>
      </el-col>
    </el-row>

    <el-card shadow="never">
      <template #header>eooce 原生快捷参数与 GUI 适配对照</template>
      <el-table :data="shortcutMapping" size="small" border>
        <el-table-column prop="cmd" label="原脚本参数" width="160" />
        <el-table-column prop="gui" label="GUI 对应模块" width="210" />
        <el-table-column prop="note" label="安全适配说明" min-width="320" />
      </el-table>
    </el-card>

    <el-dialog v-model="uninstallDialogVisible" title="Proxy-Only 安全卸载确认" width="520px">
      <template v-if="uninstallPlan">
        <el-alert
          type="error"
          show-icon
          :closable="false"
          title="高风险操作：将彻底删除远程 /etc/sing-box 配置、密钥与服务单元"
          description="本卸载流程不会停止、修改或卸载 Nginx，也不会卸载任何系统软件包。"
          style="margin-bottom: 12px"
        />
        <div class="preview-title">将停止并禁用的服务</div>
        <pre class="code-box" style="margin-bottom: 10px">{{ uninstallPlan.servicesToStop.join("\n") }}</pre>
        <div class="preview-title">将删除的路径</div>
        <pre class="code-box" style="margin-bottom: 14px">{{ uninstallPlan.pathsToRemove.join("\n") }}</pre>
        <el-form label-width="140px">
          <el-form-item label="输入 UNINSTALL 确认">
            <el-input v-model="uninstallConfirmText" placeholder="UNINSTALL" />
          </el-form-item>
        </el-form>
      </template>
      <template #footer>
        <el-button @click="uninstallDialogVisible = false">取消</el-button>
        <el-button
          type="danger"
          :loading="uninstalling"
          :disabled="uninstallConfirmText.trim() !== 'UNINSTALL'"
          @click="submitSafeUninstall"
        >
          确认安全卸载
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>
