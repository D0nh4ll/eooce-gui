<script setup lang="ts">
import { computed, reactive, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { api, parseAppError } from "../api/tauri";
import type {
  AddProxyOutboundInput,
  ConnectionStatus,
  OutboundConnectivityResult,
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

const busy = ref(false);

// 分流规则添加弹窗
const ruleDialogVisible = ref(false);
const ruleTagToAdd = ref("");
const selectedRuleOutbound = ref("wireguard-out");

// 添加 Socks5/HTTP 出站弹窗
const outboundDialogVisible = ref(false);
const outboundInputMode = ref<"uri" | "form">("uri");
const testingOutbound = ref(false);
const testResult = ref<OutboundConnectivityResult | null>(null);
const outboundForm = reactive<{
  uri: string;
  outboundType: "socks" | "http";
  tag: string;
  server: string;
  serverPort: number;
  username: string;
  password: string;
  switchExistingRules: boolean;
}>({
  uri: "",
  outboundType: "socks",
  tag: "",
  server: "",
  serverPort: 1080,
  username: "",
  password: "",
  switchExistingRules: true,
});

// 全局代理弹窗
const globalDialogVisible = ref(false);
const globalTargetTag = ref("");

const availableRuleOutbounds = computed(() => {
  const list: string[] = [];
  if (props.snapshot) {
    for (const ep of props.snapshot.routing.endpoints) {
      if (!list.includes(ep.tag)) list.push(ep.tag);
    }
    for (const ob of props.snapshot.routing.outbounds) {
      if (ob.tag !== "direct" && !list.includes(ob.tag)) list.push(ob.tag);
    }
  }
  if (list.length === 0) list.push("wireguard-out");
  return list;
});

const proxyOnlyOutbounds = computed(() =>
  (props.snapshot?.routing.outbounds ?? []).filter(
    (o) => o.tag !== "direct" && o.tag !== "wireguard-out"
  )
);

function openAddRule(ruleTag: string) {
  ruleTagToAdd.value = ruleTag;
  selectedRuleOutbound.value = availableRuleOutbounds.value[0] || "wireguard-out";
  ruleDialogVisible.value = true;
}

async function submitAddRule() {
  busy.value = true;
  try {
    await api.routingAddRule(ruleTagToAdd.value, selectedRuleOutbound.value);
    ElMessage.success(`规则集 '${ruleTagToAdd.value}' 已分流至 '${selectedRuleOutbound.value}'`);
    ruleDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function handleRemoveRule(ruleTag: string) {
  busy.value = true;
  try {
    await api.routingRemoveRule(ruleTag);
    ElMessage.success(`规则集 '${ruleTag}' 已禁用`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

function buildOutboundPayload(): AddProxyOutboundInput {
  return {
    uri: outboundInputMode.value === "uri" ? outboundForm.uri : null,
    outboundType: outboundInputMode.value === "form" ? outboundForm.outboundType : null,
    tag: outboundInputMode.value === "form" ? outboundForm.tag || null : null,
    server: outboundInputMode.value === "form" ? outboundForm.server : null,
    serverPort: outboundInputMode.value === "form" ? outboundForm.serverPort : null,
    username: outboundInputMode.value === "form" ? outboundForm.username || null : null,
    password: outboundInputMode.value === "form" ? outboundForm.password || null : null,
    switchExistingRules: outboundForm.switchExistingRules,
  };
}

async function handleTestOutbound() {
  testingOutbound.value = true;
  testResult.value = null;
  try {
    testResult.value = await api.routingTestOutbound(buildOutboundPayload());
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    testingOutbound.value = false;
  }
}

async function submitAddOutbound() {
  busy.value = true;
  try {
    await api.routingAddOutbound(buildOutboundPayload());
    ElMessage.success("代理出站已添加");
    outboundDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function handleDeleteOutbound(tag: string) {
  try {
    await ElMessageBox.confirm(
      `确认删除出站 '${tag}'？关联的分流规则也会一并清理。`,
      "删除出站",
      { type: "warning" }
    );
  } catch {
    return;
  }
  busy.value = true;
  try {
    await api.routingRemoveOutbound(tag);
    ElMessage.success(`已删除出站 '${tag}'`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

function openGlobalDialog() {
  globalTargetTag.value = proxyOnlyOutbounds.value[0]?.tag || "";
  globalDialogVisible.value = true;
}

async function submitSetGlobalProxy() {
  if (!globalTargetTag.value) return;
  try {
    await ElMessageBox.confirm(
      `高风险确认：将移除 direct 出站，所有服务器代理流量均通过 '${globalTargetTag.value}' 转发！ConfigTransaction 会提前备份原配置。`,
      "确认开启全局代理出站",
      { type: "error" }
    );
  } catch {
    return;
  }
  busy.value = true;
  try {
    await api.routingSetGlobal(globalTargetTag.value);
    ElMessage.success(`已启用全局代理出站：${globalTargetTag.value}`);
    globalDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function handleRestoreDirect() {
  try {
    await ElMessageBox.confirm(
      "确认恢复服务器原 IP (direct) 出站，并还原默认 9 项分流规则集与 wireguard-out？",
      "恢复直连出站",
      { type: "warning" }
    );
  } catch {
    return;
  }
  busy.value = true;
  try {
    await api.routingRestoreDirect();
    ElMessage.success("已恢复服务器原 IP 直连出站");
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
        <h2>WARP 与分流管理（Routing）</h2>
        <p class="subtitle">
          管理 route.json 规则集、Socks5/HTTP 代理出站及全局代理切换，全部修改通过 ConfigTransaction 备份校验。
        </p>
      </div>
      <div style="display: flex; gap: 8px">
        <el-button
          v-if="snapshot?.installed"
          type="warning"
          plain
          :loading="busy"
          @click="openGlobalDialog"
        >
          设置全局代理
        </el-button>
        <el-button
          v-if="snapshot?.installed"
          type="success"
          plain
          :loading="busy"
          @click="handleRestoreDirect"
        >
          恢复原 IP 直连
        </el-button>
        <el-button
          type="primary"
          :disabled="!connectionStatus.connected"
          :loading="loading"
          @click="emit('refresh')"
        >
          刷新分流状态
        </el-button>
      </div>
    </div>

    <template v-if="snapshot">
      <el-alert
        v-if="snapshot.routing.isGlobalProxyMode"
        type="error"
        show-icon
        :closable="false"
        title="当前处于全局代理出站模式（direct 出站已移除，所有流量通过指定代理转发）"
        style="margin-bottom: 16px"
      />
      <el-alert
        v-else
        type="info"
        show-icon
        :closable="false"
        :title="`默认兜底出站 (final): ${snapshot.routing.finalOutbound || '未配置'}`"
        style="margin-bottom: 16px"
      />

      <el-row :gutter="16" style="margin-bottom: 16px">
        <el-col :span="14">
          <el-card shadow="never">
            <template #header>
              <div class="card-head">
                <span>出站列表 (outbounds.json)</span>
                <el-button size="small" type="primary" @click="outboundDialogVisible = true">
                  添加 Socks5 / HTTP 出站
                </el-button>
              </div>
            </template>
            <el-table :data="snapshot.routing.outbounds" size="small" border empty-text="无出站配置">
              <el-table-column prop="tag" label="Tag" min-width="120" />
              <el-table-column prop="outboundType" label="类型" width="80" />
              <el-table-column label="目标地址" min-width="140">
                <template #default="{ row }">
                  {{ row.server ? `${row.server}:${row.serverPort ?? ""}` : "-" }}
                </template>
              </el-table-column>
              <el-table-column label="操作" width="90">
                <template #default="{ row }">
                  <el-button
                    v-if="row.tag !== 'direct' && row.tag !== 'wireguard-out'"
                    size="small"
                    type="danger"
                    link
                    @click="handleDeleteOutbound(row.tag)"
                  >
                    删除
                  </el-button>
                  <span v-else style="color: #909399; font-size: 12px">内置</span>
                </template>
              </el-table-column>
            </el-table>
          </el-card>
        </el-col>

        <el-col :span="10">
          <el-card shadow="never">
            <template #header>WARP / Endpoints (endpoints.json)</template>
            <el-table :data="snapshot.routing.endpoints" size="small" border empty-text="无 Endpoint 配置">
              <el-table-column prop="tag" label="Tag" min-width="120" />
              <el-table-column prop="endpointType" label="类型" width="95" />
              <el-table-column label="Peer" min-width="150">
                <template #default="{ row }">
                  {{ row.peerAddress ? `${row.peerAddress}:${row.peerPort ?? ""}` : "-" }}
                </template>
              </el-table-column>
            </el-table>
          </el-card>
        </el-col>
      </el-row>

      <el-card shadow="never">
        <template #header>分流规则集 (route.json)</template>
        <el-table :data="snapshot.routing.ruleSets" size="small" border empty-text="当前未加载 rule_set（如处于全局代理模式可点击右上角恢复直连）">
          <el-table-column prop="tag" label="规则集" width="130" />
          <el-table-column label="启用状态" width="110">
            <template #default="{ row }">
              <el-tag :type="row.enabled ? 'success' : 'info'" size="small">
                {{ row.enabled ? "已启用" : "未启用" }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="目标出站" width="160">
            <template #default="{ row }">
              {{ row.outbound || "-" }}
            </template>
          </el-table-column>
          <el-table-column prop="url" label="规则源 URL" min-width="240" show-overflow-tooltip />
          <el-table-column label="操作" width="120" fixed="right">
            <template #default="{ row }">
              <el-button
                v-if="!row.enabled"
                size="small"
                type="primary"
                :loading="busy"
                @click="openAddRule(row.tag)"
              >
                启用分流
              </el-button>
              <el-button
                v-else
                size="small"
                type="danger"
                plain
                :loading="busy"
                @click="handleRemoveRule(row.tag)"
              >
                删除规则
              </el-button>
            </template>
          </el-table-column>
        </el-table>
      </el-card>
    </template>

    <el-empty v-else description="请先连接 VPS 并刷新分流状态" />

    <!-- 选择规则出站弹窗 -->
    <el-dialog v-model="ruleDialogVisible" :title="`启用分流规则 · ${ruleTagToAdd}`" width="420px">
      <el-form label-width="95px">
        <el-form-item label="目标出站">
          <el-select v-model="selectedRuleOutbound" style="width: 100%">
            <el-option v-for="t in availableRuleOutbounds" :key="t" :label="t" :value="t" />
          </el-select>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="ruleDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="busy" @click="submitAddRule">确认启用</el-button>
      </template>
    </el-dialog>

    <!-- 添加 Socks5/HTTP 出站弹窗 -->
    <el-dialog v-model="outboundDialogVisible" title="添加 Socks5 / HTTP 代理出站" width="540px">
      <el-form label-width="110px">
        <el-form-item label="录入方式">
          <el-radio-group v-model="outboundInputMode">
            <el-radio value="uri">节点 URI</el-radio>
            <el-radio value="form">表单参数</el-radio>
          </el-radio-group>
        </el-form-item>

        <el-form-item v-if="outboundInputMode === 'uri'" label="代理 URI">
          <el-input
            v-model="outboundForm.uri"
            placeholder="支持 socks:// / socks5:// / http:// 及 v2rayN 导出格式"
          />
        </el-form-item>

        <template v-else>
          <el-form-item label="协议类型">
            <el-radio-group v-model="outboundForm.outboundType">
              <el-radio value="socks">Socks5</el-radio>
              <el-radio value="http">HTTP</el-radio>
            </el-radio-group>
          </el-form-item>
          <el-form-item label="Tag (可选)">
            <el-input v-model="outboundForm.tag" placeholder="留空自动生成" />
          </el-form-item>
          <el-form-item label="服务器地址">
            <el-input v-model="outboundForm.server" placeholder="IP 或域名" />
          </el-form-item>
          <el-form-item label="端口">
            <el-input-number v-model="outboundForm.serverPort" :min="1" :max="65535" />
          </el-form-item>
          <el-form-item label="用户名 (可选)">
            <el-input v-model="outboundForm.username" />
          </el-form-item>
          <el-form-item label="密码 (可选)">
            <el-input v-model="outboundForm.password" type="password" show-password />
          </el-form-item>
        </template>

        <el-form-item label="自动切换规则">
          <el-checkbox v-model="outboundForm.switchExistingRules">
            将现有已启用的分流规则出站切换为此出站
          </el-checkbox>
        </el-form-item>

        <el-alert
          v-if="testResult"
          :type="testResult.reachable ? 'success' : 'warning'"
          :closable="false"
          :title="testResult.message"
          style="margin-top: 8px"
        />
      </el-form>
      <template #footer>
        <el-button :loading="testingOutbound" @click="handleTestOutbound">测试连通性</el-button>
        <el-button @click="outboundDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="busy" @click="submitAddOutbound">保存出站</el-button>
      </template>
    </el-dialog>

    <!-- 高风险：设置全局代理弹窗 -->
    <el-dialog v-model="globalDialogVisible" title="设置全局代理出站（高风险）" width="500px">
      <el-alert
        type="error"
        show-icon
        :closable="false"
        title="警告：此操作将从 outbounds.json 移除 direct 出站，并重置 route.json 与 endpoints.json"
        description="启用后整台 sing-box 的所有代理出口流量将全部经由所选上游代理转发。修改前 ConfigTransaction 会自动创建完整备份，可随时点击「恢复原 IP 直连」还原。"
        style="margin-bottom: 14px"
      />
      <el-form v-if="proxyOnlyOutbounds.length > 0" label-width="110px">
        <el-form-item label="全局目标出站">
          <el-select v-model="globalTargetTag" style="width: 100%">
            <el-option v-for="o in proxyOnlyOutbounds" :key="o.tag" :label="`${o.tag} (${o.outboundType})`" :value="o.tag" />
          </el-select>
        </el-form-item>
      </el-form>
      <el-alert
        v-else
        type="warning"
        :closable="false"
        title="当前没有可用的 Socks5/HTTP 代理出站，请先添加出站"
      />
      <template #footer>
        <el-button @click="globalDialogVisible = false">取消</el-button>
        <el-button
          type="danger"
          :loading="busy"
          :disabled="!globalTargetTag"
          @click="submitSetGlobalProxy"
        >
          确认启用全局代理
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.card-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
</style>
