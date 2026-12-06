<script setup lang="ts">
import { computed, reactive, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import QRCode from "qrcode";
import { api, parseAppError } from "../api/tauri";
import type {
  ConnectionStatus,
  ProxyNodeInfo,
  ServerReadonlySnapshot,
  UuidImpactAnalysis,
} from "../types/ssh";

const props = defineProps<{
  connectionStatus: ConnectionStatus;
  snapshot: ServerReadonlySnapshot | null;
  loading: boolean;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
}>();

const detailVisible = ref(false);
const selectedNode = ref<ProxyNodeInfo | null>(null);

const qrVisible = ref(false);
const qrTitle = ref("");
const qrDataUrl = ref("");
const qrUri = ref("");

// 修改端口弹窗
const portDialogVisible = ref(false);
const portSaving = ref(false);
const portForm = reactive({
  tag: "",
  protocol: "",
  newPort: 10000,
  applyFirewall: true,
});

// 修改 Reality SNI 弹窗
const sniPresets = [
  "www.iij.ad.jp",
  "www.joom.com",
  "www.stengg.com",
  "www.wedgehr.com",
  "www.cerebrium.ai",
  "www.nazhumi.com",
];
const sniDialogVisible = ref(false);
const sniSaving = ref(false);
const sniForm = reactive({
  tag: "",
  newSni: "",
});

// 修改 UUID（含引用关系分析）弹窗
const uuidDialogVisible = ref(false);
const uuidLoading = ref(false);
const uuidSaving = ref(false);
const uuidImpact = ref<UuidImpactAnalysis | null>(null);
const uuidInput = ref("");
const selectedUuidTags = ref<string[]>([]);

// Phase 4 高级节点编辑：CFIP、HY2 端口跳跃、Jetpac eSIM、IPv4/IPv6
const cfipPresets = [
  "saas.sin.fan",
  "cf.877774.xyz",
  "cf.877771.xyz",
  "cdns.doon.eu.org",
  "cdn.664667.xyz",
  "time.is",
];
const cfipDialogVisible = ref(false);
const cfipSaving = ref(false);
const cfipForm = reactive({ host: "saas.sin.fan", port: 443 });

const hy2HopDialogVisible = ref(false);
const hy2HopSaving = ref(false);
const hy2HopForm = reactive({ minPort: 50000, maxPort: 50100 });

const esimPresets = ["maps.google.com", "api.whatsapp.com", "grab.com", "wa.me"];
const esimDialogVisible = ref(false);
const esimSaving = ref(false);
const esimDomain = ref("maps.google.com");

const ipSwitching = ref(false);
const hasHy2 = computed(() =>
  Boolean(props.snapshot?.nodes.some((n) => n.protocol === "hysteria2"))
);
const hasVmess = computed(() =>
  Boolean(props.snapshot?.nodes.some((n) => n.protocol === "vmess"))
);

function statusTagType(status: ProxyNodeInfo["configStatus"]) {
  switch (status) {
    case "running":
      return "success";
    case "url_mismatch":
      return "danger";
    case "port_not_listening":
      return "warning";
    default:
      return "info";
  }
}

function statusLabel(status: ProxyNodeInfo["configStatus"]) {
  switch (status) {
    case "running":
      return "运行中";
    case "url_mismatch":
      return "配置与链接不一致";
    case "port_not_listening":
      return "端口未监听";
    default:
      return "服务已停止";
  }
}

async function copyUri(uri: string) {
  if (!uri) {
    ElMessage.warning("该节点在 url.txt 中暂无对应分享链接");
    return;
  }
  await navigator.clipboard.writeText(uri);
  ElMessage.success("已复制原生节点分享链接");
}

function showDetails(node: ProxyNodeInfo) {
  selectedNode.value = node;
  detailVisible.value = true;
}

async function showQr(node: ProxyNodeInfo) {
  if (!node.shareUri) {
    ElMessage.warning("该节点在 url.txt 中暂无对应分享链接");
    return;
  }
  try {
    qrTitle.value = `${node.protocol.toUpperCase()} (${node.tag || node.port})`;
    qrUri.value = node.shareUri;
    qrDataUrl.value = await QRCode.toDataURL(node.shareUri, { width: 280, margin: 2 });
    qrVisible.value = true;
  } catch (err) {
    ElMessage.error(`生成二维码失败: ${String(err)}`);
  }
}

function openPortDialog(node: ProxyNodeInfo) {
  portForm.tag = node.tag;
  portForm.protocol = node.protocol;
  portForm.newPort = node.port;
  portForm.applyFirewall = node.protocol !== "vmess";
  portDialogVisible.value = true;
}

async function submitPortChange() {
  portSaving.value = true;
  try {
    const report = await api.modifyNodePort(
      portForm.tag,
      portForm.newPort,
      portForm.applyFirewall
    );
    ElMessage.success(
      `端口已修改为 ${portForm.newPort} 并通过 sing-box check（备份: ${report.backupDir}）`
    );
    portDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    portSaving.value = false;
  }
}

function openSniDialog(node: ProxyNodeInfo) {
  sniForm.tag = node.tag;
  sniForm.newSni = node.sni || "www.joom.com";
  sniDialogVisible.value = true;
}

async function submitSniChange() {
  sniSaving.value = true;
  try {
    const report = await api.modifyRealitySni(sniForm.tag, sniForm.newSni);
    ElMessage.success(`Reality SNI 已更新为 ${sniForm.newSni}（备份: ${report.backupDir}）`);
    sniDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    sniSaving.value = false;
  }
}

function generateRandomUuid() {
  uuidInput.value = crypto.randomUUID();
}

async function openUuidDialog() {
  uuidLoading.value = true;
  uuidDialogVisible.value = true;
  generateRandomUuid();
  try {
    const impact = await api.previewUuidImpact();
    uuidImpact.value = impact;
    selectedUuidTags.value = impact.targets
      .filter((t) => t.selectedByDefault)
      .map((t) => t.tag);
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
    uuidDialogVisible.value = false;
  } finally {
    uuidLoading.value = false;
  }
}

async function submitUuidChange() {
  uuidSaving.value = true;
  try {
    const report = await api.modifyUuid(uuidInput.value, selectedUuidTags.value);
    ElMessage.success(`已同步更新 ${selectedUuidTags.value.length} 个节点的 UUID（备份: ${report.backupDir}）`);
    uuidDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    uuidSaving.value = false;
  }
}

async function submitCfip() {
  cfipSaving.value = true;
  try {
    await api.modifyVmessCfip(cfipForm.host, cfipForm.port);
    ElMessage.success(`VMess 优选地址已更新为 ${cfipForm.host}:${cfipForm.port}`);
    cfipDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    cfipSaving.value = false;
  }
}

async function handleSwitchIp(ver: "ipv4" | "ipv6") {
  ipSwitching.value = true;
  try {
    const res = await api.switchDirectNodesIp(ver);
    ElMessage.success(`已将直连节点 IP 切换为 ${res.host}`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    ipSwitching.value = false;
  }
}

async function submitHy2Hop() {
  hy2HopSaving.value = true;
  try {
    await api.setHy2PortHopping(hy2HopForm.minPort, hy2HopForm.maxPort);
    ElMessage.success(`已设置 Hysteria2 端口跳跃 ${hy2HopForm.minPort}-${hy2HopForm.maxPort}`);
    hy2HopDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    hy2HopSaving.value = false;
  }
}

async function handleRemoveHy2Hop() {
  try {
    await ElMessageBox.confirm(
      "将仅精准移除与 Hysteria2 目标端口匹配的 NAT PREROUTING DNAT 规则，不会清空其他防火墙规则。是否继续？",
      "删除端口跳跃",
      { type: "warning" }
    );
  } catch {
    return;
  }
  hy2HopSaving.value = true;
  try {
    await api.removeHy2PortHopping();
    ElMessage.success("已精准移除 Hysteria2 端口跳跃");
    hy2HopDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    hy2HopSaving.value = false;
  }
}

async function submitEsim() {
  try {
    await ElMessageBox.confirm(
      `确认将 VLESS SNI / Hysteria2 伪装及自签证书切换为免流域名 '${esimDomain.value}' 并重启 sing-box？`,
      "确认设置 Jetpac eSIM",
      { type: "warning" }
    );
  } catch {
    return;
  }
  esimSaving.value = true;
  try {
    await api.setJetpacEsim(esimDomain.value);
    ElMessage.success(`Jetpac eSIM 免流域名已切换为 ${esimDomain.value}`);
    esimDialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    esimSaving.value = false;
  }
}
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>代理节点管理（Proxy Manager）</h2>
        <p class="subtitle">
          修改配置自动通过 ConfigTransaction 执行备份、JSON 校验、sing-box check、原子同步 url.txt 与失败回滚。
        </p>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap">
        <el-button
          v-if="hasVmess"
          :disabled="!connectionStatus.connected || !snapshot?.installed"
          @click="cfipDialogVisible = true"
        >
          VMess 优选地址
        </el-button>
        <el-button
          v-if="hasHy2"
          :disabled="!connectionStatus.connected || !snapshot?.installed"
          @click="hy2HopDialogVisible = true"
        >
          HY2 端口跳跃
        </el-button>
        <el-button
          :disabled="!connectionStatus.connected || !snapshot?.installed"
          @click="esimDialogVisible = true"
        >
          Jetpac eSIM
        </el-button>
        <el-button
          :disabled="!connectionStatus.connected || !snapshot?.installed"
          :loading="ipSwitching"
          @click="handleSwitchIp('ipv4')"
        >
          切 IPv4
        </el-button>
        <el-button
          :disabled="!connectionStatus.connected || !snapshot?.installed"
          :loading="ipSwitching"
          @click="handleSwitchIp('ipv6')"
        >
          切 IPv6
        </el-button>
        <el-button
          :disabled="!connectionStatus.connected || !snapshot?.installed"
          @click="openUuidDialog"
        >
          修改 UUID
        </el-button>
        <el-button
          type="primary"
          :disabled="!connectionStatus.connected"
          :loading="loading"
          @click="emit('refresh')"
        >
          刷新
        </el-button>
      </div>
    </div>

    <template v-if="snapshot">
      <el-table
        :data="snapshot.nodes"
        border
        stripe
        empty-text="未在 inbounds.json 中识别到代理节点"
      >
        <el-table-column prop="protocol" label="协议" width="110">
          <template #default="{ row }">
            <el-tag size="small">{{ row.protocol.toUpperCase() }}</el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="tag" label="Tag" min-width="130" />
        <el-table-column label="监听 / 端口" width="120">
          <template #default="{ row }">
            <span class="mono-text">{{ row.listen }}:{{ row.port }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="transport" label="传输" width="90" />
        <el-table-column label="TLS / SNI" min-width="150">
          <template #default="{ row }">
            <span v-if="row.tlsEnabled || row.sni">
              {{ row.tlsEnabled ? "TLS" : "Argo TLS" }} {{ row.sni ? `(${row.sni})` : "" }}
            </span>
            <span v-else style="color: #909399">无</span>
          </template>
        </el-table-column>
        <el-table-column prop="authSummary" label="认证摘要" min-width="160" />
        <el-table-column label="配置状态" width="135">
          <template #default="{ row }">
            <el-tooltip :content="row.statusDetail" placement="top">
              <el-tag :type="statusTagType(row.configStatus)" size="small">
                {{ statusLabel(row.configStatus) }}
              </el-tag>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column label="操作" width="330" fixed="right">
          <template #default="{ row }">
            <el-button size="small" type="primary" :disabled="!row.shareUri" @click="copyUri(row.shareUri)">
              复制
            </el-button>
            <el-button size="small" :disabled="!row.shareUri" @click="showQr(row)">
              二维码
            </el-button>
            <el-button size="small" @click="openPortDialog(row)">改端口</el-button>
            <el-button
              v-if="row.protocol === 'vless'"
              size="small"
              @click="openSniDialog(row)"
            >
              改 SNI
            </el-button>
            <el-button size="small" @click="showDetails(row)">详情</el-button>
          </template>
        </el-table-column>
      </el-table>

      <el-card
        v-if="snapshot.unlinkedUrls.length > 0"
        shadow="never"
        style="margin-top: 16px"
      >
        <template #header>url.txt 中未匹配到 inbounds.json 的条目</template>
        <pre class="code-box">{{ snapshot.unlinkedUrls.join("\n") }}</pre>
      </el-card>
    </template>

    <el-empty v-else description="请先连接 VPS 并刷新节点信息" />

    <!-- 详情弹窗 -->
    <el-dialog v-model="detailVisible" title="节点详细参数与原始配置" width="640px">
      <template v-if="selectedNode">
        <el-descriptions :column="2" border size="small" style="margin-bottom: 14px">
          <el-descriptions-item label="协议">{{ selectedNode.protocol }}</el-descriptions-item>
          <el-descriptions-item label="Tag">{{ selectedNode.tag }}</el-descriptions-item>
          <el-descriptions-item label="监听端口">{{ selectedNode.listen }}:{{ selectedNode.port }}</el-descriptions-item>
          <el-descriptions-item label="状态">{{ selectedNode.statusDetail }}</el-descriptions-item>
          <el-descriptions-item
            v-for="(val, key) in selectedNode.extraParams"
            :key="key"
            :label="key"
          >
            {{ val }}
          </el-descriptions-item>
        </el-descriptions>
        <div class="preview-title">原生分享 URI</div>
        <el-input
          :model-value="selectedNode.shareUri || '(url.txt 中无对应条目)'"
          readonly
          style="margin-bottom: 14px"
        />
        <div class="preview-title">inbounds.json 原始片段</div>
        <pre class="code-box">{{ selectedNode.rawJson }}</pre>
      </template>
    </el-dialog>

    <!-- 二维码弹窗 -->
    <el-dialog v-model="qrVisible" :title="`节点二维码 · ${qrTitle}`" width="360px">
      <div class="qr-box">
        <img v-if="qrDataUrl" :src="qrDataUrl" alt="节点二维码" />
        <el-input :model-value="qrUri" readonly size="small" style="margin-top: 12px" />
      </div>
    </el-dialog>

    <!-- 修改端口弹窗 -->
    <el-dialog v-model="portDialogVisible" :title="`修改节点端口 · ${portForm.tag}`" width="440px">
      <el-form label-width="110px">
        <el-form-item label="新监听端口">
          <el-input-number v-model="portForm.newPort" :min="1" :max="65535" />
        </el-form-item>
        <el-form-item v-if="portForm.protocol !== 'vmess'" label="防火墙放行">
          <el-checkbox v-model="portForm.applyFirewall">
            同步增量放行新端口（不改默认策略）
          </el-checkbox>
        </el-form-item>
        <el-alert
          v-else
          type="info"
          :closable="false"
          title="修改 VMess 本地端口将同步更新 argo.service / tunnel.yml 并重启 Argo"
        />
      </el-form>
      <template #footer>
        <el-button @click="portDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="portSaving" @click="submitPortChange">确认修改</el-button>
      </template>
    </el-dialog>

    <!-- 修改 Reality SNI 弹窗 -->
    <el-dialog v-model="sniDialogVisible" :title="`修改 Reality 伪装域名 · ${sniForm.tag}`" width="480px">
      <el-form label-width="110px">
        <el-form-item label="快捷预设">
          <div style="display: flex; flex-wrap: wrap; gap: 6px">
            <el-button
              v-for="preset in sniPresets"
              :key="preset"
              size="small"
              @click="sniForm.newSni = preset"
            >
              {{ preset }}
            </el-button>
          </div>
        </el-form-item>
        <el-form-item label="伪装域名">
          <el-input v-model="sniForm.newSni" placeholder="输入合法域名，不含 https://" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="sniDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="sniSaving" @click="submitSniChange">确认修改</el-button>
      </template>
    </el-dialog>

    <!-- 修改 UUID（影响分析）弹窗 -->
    <el-dialog v-model="uuidDialogVisible" title="修改 UUID（引用关系分析）" width="600px">
      <div v-loading="uuidLoading">
        <el-alert
          type="warning"
          show-icon
          :closable="false"
          title="仅更新下方勾选的节点凭据，独立密钥协议（如 Socks5 / SS2022）默认不受影响"
          style="margin-bottom: 12px"
        />

        <el-form label-width="90px">
          <el-form-item label="新 UUID">
            <div style="display: flex; gap: 8px; width: 100%">
              <el-input v-model="uuidInput" />
              <el-button @click="generateRandomUuid">随机生成</el-button>
            </div>
          </el-form-item>
        </el-form>

        <div class="preview-title">受影响节点预览</div>
        <el-checkbox-group v-model="selectedUuidTags" v-if="uuidImpact">
          <el-table :data="uuidImpact.targets" size="small" border>
            <el-table-column label="更新" width="70">
              <template #default="{ row }">
                <el-checkbox
                  :value="row.tag"
                  :disabled="row.protocol === 'socks' || row.protocol === 'shadowsocks'"
                >
                  <span></span>
                </el-checkbox>
              </template>
            </el-table-column>
            <el-table-column prop="tag" label="Tag" width="130" />
            <el-table-column prop="protocol" label="协议" width="100" />
            <el-table-column prop="fieldPath" label="受影响字段" min-width="160" />
            <el-table-column prop="currentValueMasked" label="当前值" width="120" />
          </el-table>
        </el-checkbox-group>
      </div>
      <template #footer>
        <el-button @click="uuidDialogVisible = false">取消</el-button>
        <el-button
          type="primary"
          :loading="uuidSaving"
          :disabled="selectedUuidTags.length === 0"
          @click="submitUuidChange"
        >
          确认同步修改
        </el-button>
      </template>
    </el-dialog>

    <!-- VMess Argo 优选域名弹窗 -->
    <el-dialog v-model="cfipDialogVisible" title="修改 VMess Argo 优选地址" width="480px">
      <el-form label-width="100px">
        <el-form-item label="快捷预设">
          <div style="display: flex; flex-wrap: wrap; gap: 6px">
            <el-button
              v-for="p in cfipPresets"
              :key="p"
              size="small"
              @click="cfipForm.host = p"
            >
              {{ p }}
            </el-button>
          </div>
        </el-form-item>
        <el-form-item label="优选域名/IP">
          <el-input v-model="cfipForm.host" />
        </el-form-item>
        <el-form-item label="优选端口">
          <el-input-number v-model="cfipForm.port" :min="1" :max="65535" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="cfipDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="cfipSaving" @click="submitCfip">确认修改</el-button>
      </template>
    </el-dialog>

    <!-- Hysteria2 端口跳跃弹窗 -->
    <el-dialog v-model="hy2HopDialogVisible" title="Hysteria2 端口跳跃管理" width="460px">
      <el-alert
        type="info"
        :closable="false"
        title="仅对 UDP 目标区间添加/精确删除 DNAT 规则，绝不清空整条 PREROUTING 链"
        style="margin-bottom: 12px"
      />
      <el-form label-width="100px">
        <el-form-item label="起始端口">
          <el-input-number v-model="hy2HopForm.minPort" :min="1000" :max="65534" />
        </el-form-item>
        <el-form-item label="结束端口">
          <el-input-number v-model="hy2HopForm.maxPort" :min="1001" :max="65535" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button type="danger" plain :loading="hy2HopSaving" @click="handleRemoveHy2Hop">
          删除现有跳跃
        </el-button>
        <el-button @click="hy2HopDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="hy2HopSaving" @click="submitHy2Hop">启用端口跳跃</el-button>
      </template>
    </el-dialog>

    <!-- Jetpac eSIM 免流设置弹窗 -->
    <el-dialog v-model="esimDialogVisible" title="一键设置 Jetpac eSIM 免流节点" width="480px">
      <el-form label-width="100px">
        <el-form-item label="预设免流域名">
          <div style="display: flex; flex-wrap: wrap; gap: 6px">
            <el-button
              v-for="d in esimPresets"
              :key="d"
              size="small"
              @click="esimDomain = d"
            >
              {{ d }}
            </el-button>
          </div>
        </el-form-item>
        <el-form-item label="免流域名">
          <el-input v-model="esimDomain" placeholder="例如 maps.google.com" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="esimDialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="esimSaving" @click="submitEsim">应用并重建证书</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.qr-box {
  display: flex;
  flex-direction: column;
  align-items: center;
}
</style>
