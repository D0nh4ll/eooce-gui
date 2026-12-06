<script setup lang="ts">
import { computed, reactive, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { api, parseAppError } from "../api/tauri";
import type { ConnectionStatus, ServerReadonlySnapshot } from "../types/ssh";

const props = defineProps<{
  connectionStatus: ConnectionStatus;
  snapshot: ServerReadonlySnapshot | null;
  loading: boolean;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
}>();

const busy = ref(false);

const socksNode = computed(() =>
  props.snapshot?.nodes.find((n) => n.tag === "socks5-in" || n.protocol === "socks")
);
const anytlsNode = computed(() =>
  props.snapshot?.nodes.find((n) => n.tag === "anytls" || n.protocol === "anytls")
);
const ss2022Node = computed(() =>
  props.snapshot?.nodes.find((n) => n.tag === "shadowsocks-2022" || n.protocol === "shadowsocks")
);

const socksForm = reactive({
  port: 30001,
  username: "",
  password: "",
  applyFirewall: true,
});

const anytlsForm = reactive({
  port: 30002,
  password: "",
  applyFirewall: true,
});

const ssForm = reactive({
  port: 30003,
  method: "2022-blake3-aes-128-gcm" as
    | "2022-blake3-aes-128-gcm"
    | "2022-blake3-aes-256-gcm"
    | "2022-blake3-chacha20-poly1305",
  applyFirewall: true,
});

async function handleAddSocks5() {
  busy.value = true;
  try {
    await api.protocolAddSocks5({
      port: socksForm.port,
      username: socksForm.username.trim() || null,
      password: socksForm.password.trim() || null,
      applyFirewall: socksForm.applyFirewall,
    });
    ElMessage.success("Socks5 入站已添加并同步 url.txt");
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function handleAddAnytls() {
  busy.value = true;
  try {
    await api.protocolAddAnytls({
      port: anytlsForm.port,
      password: anytlsForm.password.trim() || null,
      applyFirewall: anytlsForm.applyFirewall,
    });
    ElMessage.success("AnyTLS 入站已添加并同步 url.txt");
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function handleAddSs2022() {
  busy.value = true;
  try {
    await api.protocolAddSs2022({
      port: ssForm.port,
      method: ssForm.method,
      applyFirewall: ssForm.applyFirewall,
    });
    ElMessage.success("Shadowsocks-2022 入站已添加并同步 url.txt");
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function handleRemove(kind: "socks5" | "anytls" | "ss2022", label: string) {
  try {
    await ElMessageBox.confirm(`确认删除扩展协议 ${label}？`, "删除协议", { type: "warning" });
  } catch {
    return;
  }
  busy.value = true;
  try {
    await api.protocolRemove(kind);
    ElMessage.success(`${label} 已删除`);
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    busy.value = false;
  }
}

async function copyUri(uri: string) {
  await navigator.clipboard.writeText(uri);
  ElMessage.success("已复制节点分享链接");
}
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>扩展协议管理（Additional Protocols）</h2>
        <p class="subtitle">
          管理 Socks5、AnyTLS 与 Shadowsocks-2022 入站，自动校验端口冲突、同步 url.txt 与 sing-box check。
        </p>
      </div>
      <el-button :disabled="!connectionStatus.connected" :loading="loading" @click="emit('refresh')">
        刷新状态
      </el-button>
    </div>

    <template v-if="snapshot?.installed">
      <el-row :gutter="16">
        <!-- Socks5 -->
        <el-col :span="8">
          <el-card shadow="never">
            <template #header>
              <div class="proto-head">
                <span>Socks5 Inbound</span>
                <el-tag :type="socksNode ? 'success' : 'info'" size="small">
                  {{ socksNode ? "已启用" : "未启用" }}
                </el-tag>
              </div>
            </template>

            <template v-if="socksNode">
              <el-descriptions :column="1" border size="small" style="margin-bottom: 12px">
                <el-descriptions-item label="端口">{{ socksNode.port }}</el-descriptions-item>
                <el-descriptions-item label="认证">{{ socksNode.authSummary }}</el-descriptions-item>
              </el-descriptions>
              <div class="btn-row">
                <el-button size="small" type="primary" :disabled="!socksNode.shareUri" @click="copyUri(socksNode.shareUri)">
                  复制 socks://
                </el-button>
                <el-button size="small" type="danger" :loading="busy" @click="handleRemove('socks5', 'Socks5')">
                  删除协议
                </el-button>
              </div>
            </template>

            <el-form v-else label-width="80px" size="small">
              <el-form-item label="端口">
                <el-input-number v-model="socksForm.port" :min="1" :max="65535" />
              </el-form-item>
              <el-form-item label="用户名">
                <el-input v-model="socksForm.username" placeholder="留空自动使用 UUID 前8位" />
              </el-form-item>
              <el-form-item label="密码">
                <el-input v-model="socksForm.password" placeholder="留空自动使用 UUID 后12位" />
              </el-form-item>
              <el-form-item label="防火墙">
                <el-checkbox v-model="socksForm.applyFirewall">增量放行 TCP/UDP</el-checkbox>
              </el-form-item>
              <el-button type="primary" :loading="busy" @click="handleAddSocks5">添加 Socks5</el-button>
            </el-form>
          </el-card>
        </el-col>

        <!-- AnyTLS -->
        <el-col :span="8">
          <el-card shadow="never">
            <template #header>
              <div class="proto-head">
                <span>AnyTLS</span>
                <el-tag :type="anytlsNode ? 'success' : 'info'" size="small">
                  {{ anytlsNode ? "已启用" : "未启用" }}
                </el-tag>
              </div>
            </template>

            <template v-if="anytlsNode">
              <el-descriptions :column="1" border size="small" style="margin-bottom: 12px">
                <el-descriptions-item label="端口">{{ anytlsNode.port }}</el-descriptions-item>
                <el-descriptions-item label="认证">{{ anytlsNode.authSummary }}</el-descriptions-item>
              </el-descriptions>
              <div class="btn-row">
                <el-button size="small" type="primary" :disabled="!anytlsNode.shareUri" @click="copyUri(anytlsNode.shareUri)">
                  复制 anytls://
                </el-button>
                <el-button size="small" type="danger" :loading="busy" @click="handleRemove('anytls', 'AnyTLS')">
                  删除协议
                </el-button>
              </div>
            </template>

            <el-form v-else label-width="80px" size="small">
              <el-form-item label="端口">
                <el-input-number v-model="anytlsForm.port" :min="1" :max="65535" />
              </el-form-item>
              <el-form-item label="密码">
                <el-input v-model="anytlsForm.password" placeholder="留空使用主 UUID" />
              </el-form-item>
              <el-form-item label="TLS 证书">
                <span style="color: #6b7280">复用 /etc/sing-box/cert.pem</span>
              </el-form-item>
              <el-form-item label="防火墙">
                <el-checkbox v-model="anytlsForm.applyFirewall">增量放行 TCP</el-checkbox>
              </el-form-item>
              <el-button type="primary" :loading="busy" @click="handleAddAnytls">添加 AnyTLS</el-button>
            </el-form>
          </el-card>
        </el-col>

        <!-- Shadowsocks-2022 -->
        <el-col :span="8">
          <el-card shadow="never">
            <template #header>
              <div class="proto-head">
                <span>Shadowsocks-2022</span>
                <el-tag :type="ss2022Node ? 'success' : 'info'" size="small">
                  {{ ss2022Node ? "已启用" : "未启用" }}
                </el-tag>
              </div>
            </template>

            <template v-if="ss2022Node">
              <el-descriptions :column="1" border size="small" style="margin-bottom: 12px">
                <el-descriptions-item label="端口">{{ ss2022Node.port }}</el-descriptions-item>
                <el-descriptions-item label="参数">{{ ss2022Node.authSummary }}</el-descriptions-item>
              </el-descriptions>
              <div class="btn-row">
                <el-button size="small" type="primary" :disabled="!ss2022Node.shareUri" @click="copyUri(ss2022Node.shareUri)">
                  复制 ss://
                </el-button>
                <el-button size="small" type="danger" :loading="busy" @click="handleRemove('ss2022', 'Shadowsocks-2022')">
                  删除协议
                </el-button>
              </div>
            </template>

            <el-form v-else label-width="80px" size="small">
              <el-form-item label="端口">
                <el-input-number v-model="ssForm.port" :min="1" :max="65535" />
              </el-form-item>
              <el-form-item label="加密方式">
                <el-select v-model="ssForm.method" style="width: 100%">
                  <el-option label="2022-blake3-aes-128-gcm (16B)" value="2022-blake3-aes-128-gcm" />
                  <el-option label="2022-blake3-aes-256-gcm (32B)" value="2022-blake3-aes-256-gcm" />
                  <el-option label="2022-blake3-chacha20-poly1305 (32B)" value="2022-blake3-chacha20-poly1305" />
                </el-select>
              </el-form-item>
              <el-form-item label="密钥">
                <span style="color: #6b7280">自动安全生成 Base64 密钥</span>
              </el-form-item>
              <el-form-item label="防火墙">
                <el-checkbox v-model="ssForm.applyFirewall">增量放行 TCP/UDP</el-checkbox>
              </el-form-item>
              <el-button type="primary" :loading="busy" @click="handleAddSs2022">添加 SS-2022</el-button>
            </el-form>
          </el-card>
        </el-col>
      </el-row>
    </template>

    <el-empty v-else description="请先连接已安装 sing-box 的 VPS" />
  </div>
</template>

<style scoped>
.proto-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
}

.btn-row {
  display: flex;
  gap: 8px;
}
</style>
