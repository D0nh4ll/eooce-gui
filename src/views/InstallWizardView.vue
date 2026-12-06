<script setup lang="ts">
import { reactive, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { api, parseAppError } from "../api/tauri";
import type {
  ConnectionStatus,
  InstallExecutionResult,
  InstallOptions,
  InstallPlanPreview,
  ServerReadonlySnapshot,
} from "../types/ssh";

defineProps<{
  connectionStatus: ConnectionStatus;
  snapshot: ServerReadonlySnapshot | null;
}>();

const emit = defineEmits<{
  (e: "installed"): void;
}>();

const form = reactive<{
  vlessPort: number;
  tuicPort: number;
  hy2Port: number;
  argoPort: number;
  realitySni: string;
  cfIp: string;
  cfPort: number;
  installMissingDeps: boolean;
  applyFirewall: boolean;
}>({
  vlessPort: 24560,
  tuicPort: 24562,
  hy2Port: 24563,
  argoPort: 8001,
  realitySni: "www.iij.ad.jp",
  cfIp: "cdns.doon.eu.org",
  cfPort: 443,
  installMissingDeps: true,
  applyFirewall: true,
});

const previewLoading = ref(false);
const installing = ref(false);
const preview = ref<InstallPlanPreview | null>(null);
const installResult = ref<InstallExecutionResult | null>(null);

function randomizePorts() {
  const base = Math.floor(Math.random() * 40000) + 10000;
  form.vlessPort = base;
  form.tuicPort = base + 2;
  form.hy2Port = base + 3;
}

function buildOptions(): InstallOptions {
  return {
    vlessPort: form.vlessPort,
    tuicPort: form.tuicPort,
    hy2Port: form.hy2Port,
    argoPort: form.argoPort,
    realitySni: form.realitySni.trim() || null,
    cfIp: form.cfIp.trim() || null,
    cfPort: form.cfPort,
    installMissingDeps: form.installMissingDeps,
    applyFirewall: form.applyFirewall,
  };
}

async function handlePreview() {
  previewLoading.value = true;
  installResult.value = null;
  try {
    preview.value = await api.previewInstallPlan(buildOptions());
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    previewLoading.value = false;
  }
}

async function handleExecuteInstall() {
  if (!preview.value) return;
  if (preview.value.portConflicts.length > 0) {
    ElMessage.error(`存在端口冲突: ${preview.value.portConflicts.join(", ")}，请先修改端口`);
    return;
  }

  try {
    await ElMessageBox.confirm(
      "确认按预览计划在远程 VPS 上执行 proxy-only 安装？（不会安装或修改 Nginx，不会执行系统 apt upgrade）",
      "确认部署 sing-box 四协议",
      { type: "warning", confirmButtonText: "确认执行安装", cancelButtonText: "取消" }
    );
  } catch {
    return;
  }

  installing.value = true;
  try {
    installResult.value = await api.executeInstall(buildOptions());
    ElMessage.success("sing-box 基础四协议安装完成！");
    emit("installed");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    installing.value = false;
  }
}
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>安装向导（Proxy-Only · 四协议部署）</h2>
        <p class="subtitle">
          复用 eooce 核心参数与目录规范，默认严格隔离 Nginx、跳过静默系统升级、仅增量放行代理端口。
        </p>
      </div>
      <el-button @click="randomizePorts">随机生成端口</el-button>
    </div>

    <el-alert
      v-if="!connectionStatus.connected"
      type="info"
      show-icon
      :closable="false"
      title="请先连接一台 Debian VPS"
    />

    <el-alert
      v-else-if="snapshot?.installed"
      type="success"
      show-icon
      :closable="false"
      title="当前服务器已安装 sing-box"
      description="已自动识别现有环境，请前往 Proxy Manager、Argo Manager 或 sing-box Manager 进行日常管理。"
    />

    <template v-else>
      <el-card shadow="never" style="margin-bottom: 16px">
        <template #header>Step 1 · 配置基础四协议参数</template>
        <el-form label-width="150px">
          <el-row :gutter="16">
            <el-col :span="12">
              <el-form-item label="VLESS Reality 端口">
                <el-input-number v-model="form.vlessPort" :min="1" :max="65535" />
              </el-form-item>
              <el-form-item label="TUIC 端口 (UDP)">
                <el-input-number v-model="form.tuicPort" :min="1" :max="65535" />
              </el-form-item>
              <el-form-item label="Hysteria2 端口 (UDP)">
                <el-input-number v-model="form.hy2Port" :min="1" :max="65535" />
              </el-form-item>
              <el-form-item label="VMess Argo 本地端口">
                <el-input-number v-model="form.argoPort" :min="1" :max="65535" />
              </el-form-item>
            </el-col>
            <el-col :span="12">
              <el-form-item label="Reality 伪装 SNI">
                <el-input v-model="form.realitySni" />
              </el-form-item>
              <el-form-item label="VMess 优选域名/IP">
                <el-input v-model="form.cfIp" />
              </el-form-item>
              <el-form-item label="VMess 优选端口">
                <el-input-number v-model="form.cfPort" :min="1" :max="65535" />
              </el-form-item>
              <el-form-item label="安装缺失基础依赖">
                <el-checkbox v-model="form.installMissingDeps">
                  仅安装缺少的 curl / jq / openssl（不执行 apt upgrade）
                </el-checkbox>
              </el-form-item>
              <el-form-item label="防火墙端口放行">
                <el-checkbox v-model="form.applyFirewall">
                  仅增量放行所需代理端口（不更改默认链策略）
                </el-checkbox>
              </el-form-item>
            </el-col>
          </el-row>

          <el-button
            type="primary"
            :loading="previewLoading"
            :disabled="!connectionStatus.connected"
            @click="handlePreview"
          >
            生成安装预览（只读检测）
          </el-button>
        </el-form>
      </el-card>

      <el-card v-if="preview" shadow="never" style="margin-bottom: 16px">
        <template #header>Step 2 · 操作预览与安全边界确认</template>

        <el-alert
          v-if="preview.portConflicts.length > 0"
          type="error"
          show-icon
          :closable="false"
          :title="`端口冲突：${preview.portConflicts.join(', ')} 已被占用，请修改端口后重新预览`"
          style="margin-bottom: 12px"
        />

        <el-descriptions :column="2" border size="small" style="margin-bottom: 12px">
          <el-descriptions-item label="适配模式">
            <el-tag type="success" size="small">Proxy-Only（零 Nginx 副作用）</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="系统全面升级">
            <el-tag type="info" size="small">已跳过 apt upgrade</el-tag>
          </el-descriptions-item>
          <el-descriptions-item label="目标架构">{{ preview.eooceArch }}</el-descriptions-item>
          <el-descriptions-item label="缺失依赖">
            {{ preview.missingDeps.length ? preview.missingDeps.join(", ") : "无（全部就绪）" }}
          </el-descriptions-item>
        </el-descriptions>

        <div class="preview-title">将创建的远程文件</div>
        <pre class="code-box" style="margin-bottom: 12px">{{ preview.filesToCreate.join("\n") }}</pre>

        <div class="preview-title">防火墙安全增量规则预览（若勾选放行）</div>
        <pre class="code-box" style="margin-bottom: 14px">{{ preview.firewallCommandsPreview.join("\n") }}</pre>

        <el-button
          type="danger"
          :loading="installing"
          :disabled="preview.portConflicts.length > 0"
          @click="handleExecuteInstall"
        >
          确认执行 Proxy-Only 安装
        </el-button>
      </el-card>

      <el-alert
        v-if="installResult"
        :type="installResult.success ? 'success' : 'warning'"
        show-icon
        :closable="false"
        :title="installResult.success ? '安装成功并已启动服务' : '安装已完成，但服务状态异常'"
        :description="`Argo 域名: ${installResult.argoDomain || '等待生成'} | 警告: ${installResult.warnings.join('; ') || '无'}`"
      />
    </template>
  </div>
</template>
