<script setup lang="ts">
import { reactive, ref } from "vue";
import { ElMessage, ElMessageBox } from "element-plus";
import { api, parseAppError } from "../api/tauri";
import type {
  ConnectionStatus,
  SaveServerProfileInput,
  ServerProfileView,
} from "../types/ssh";

const props = defineProps<{
  profiles: ServerProfileView[];
  lastProfile: string;
  connectionStatus: ConnectionStatus;
  connectingId: string | null;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
  (e: "connect", profileId: string, password: string | null, passphrase: string | null): void;
  (e: "disconnect"): void;
}>();

const dialogVisible = ref(false);
const saving = ref(false);
const editingExisting = ref(false);

const form = reactive<{
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  authType: "password" | "private_key";
  password: string;
  keepSavedPassword: boolean;
  privateKeyPath: string;
  passphrase: string;
  keepSavedPassphrase: boolean;
  hostFingerprint: string;
  autoConnect: boolean;
}>({
  id: "",
  name: "",
  host: "",
  port: 22,
  username: "root",
  authType: "password",
  password: "",
  keepSavedPassword: false,
  privateKeyPath: "",
  passphrase: "",
  keepSavedPassphrase: false,
  hostFingerprint: "",
  autoConnect: true,
});

function openCreateDialog() {
  editingExisting.value = false;
  form.id = `vps_${Date.now().toString(36).slice(-4)}`;
  form.name = "";
  form.host = "";
  form.port = 22;
  form.username = "root";
  form.authType = "password";
  form.password = "";
  form.keepSavedPassword = false;
  form.privateKeyPath = "";
  form.passphrase = "";
  form.keepSavedPassphrase = false;
  form.hostFingerprint = "";
  form.autoConnect = true;
  dialogVisible.value = true;
}

function openEditDialog(row: ServerProfileView) {
  editingExisting.value = true;
  form.id = row.id;
  form.name = row.name;
  form.host = row.host;
  form.port = row.port;
  form.username = row.username;
  form.authType = row.authType;
  form.password = "";
  form.keepSavedPassword = row.hasSavedPassword;
  form.privateKeyPath = row.privateKeyPath;
  form.passphrase = "";
  form.keepSavedPassphrase = row.hasSavedPassphrase;
  form.hostFingerprint = row.hostFingerprint;
  form.autoConnect = row.autoConnect;
  dialogVisible.value = true;
}

async function handleSave() {
  saving.value = true;
  try {
    const payload: SaveServerProfileInput = {
      id: form.id,
      name: form.name,
      host: form.host,
      port: form.port,
      username: form.username,
      authType: form.authType,
      password:
        form.authType === "password"
          ? form.password.length > 0
            ? form.password
            : form.keepSavedPassword
              ? null
              : ""
          : "",
      privateKeyPath: form.authType === "private_key" ? form.privateKeyPath : "",
      passphrase:
        form.authType === "private_key"
          ? form.passphrase.length > 0
            ? form.passphrase
            : form.keepSavedPassphrase
              ? null
              : ""
          : "",
      hostFingerprint: form.hostFingerprint.trim(),
      autoConnect: form.autoConnect,
    };
    await api.saveServerProfile(payload);
    ElMessage.success("服务器配置已保存到 config.ini（密码已通过 Windows DPAPI 加密）");
    dialogVisible.value = false;
    emit("refresh");
  } catch (err) {
    ElMessage.error(parseAppError(err).message);
  } finally {
    saving.value = false;
  }
}

async function handleDelete(row: ServerProfileView) {
  try {
    await ElMessageBox.confirm(`确认删除服务器配置 "${row.name}" (${row.host})？`, "删除确认", {
      type: "warning",
    });
    await api.deleteServerProfile(row.id);
    ElMessage.success("已删除服务器配置");
    emit("refresh");
  } catch (err) {
    if (err !== "cancel") {
      ElMessage.error(parseAppError(err).message);
    }
  }
}
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>VPS 连接配置</h2>
        <p class="subtitle">
          单一 INI 存储多台 Debian VPS 资料，SSH 密码与私钥口令仅通过 Windows DPAPI 加密保存。
        </p>
      </div>
      <el-button type="primary" @click="openCreateDialog">新增服务器</el-button>
    </div>

    <el-table :data="profiles" border stripe empty-text="暂无服务器配置，请点击右上角新增">
      <el-table-column label="名称" min-width="140">
        <template #default="{ row }">
          <span>{{ row.name }}</span>
          <el-tag v-if="row.id === lastProfile" size="small" type="info" style="margin-left: 6px">
            上次使用
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="地址" min-width="180">
        <template #default="{ row }">
          {{ row.username }}@{{ row.host }}:{{ row.port }}
        </template>
      </el-table-column>
      <el-table-column label="认证方式" width="120">
        <template #default="{ row }">
          <el-tag :type="row.authType === 'password' ? 'primary' : 'success'" size="small">
            {{ row.authType === "password" ? "密码" : "私钥" }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="Host Key 指纹" min-width="200">
        <template #default="{ row }">
          <span v-if="row.hostFingerprint" class="mono-text">{{ row.hostFingerprint }}</span>
          <el-tag v-else type="warning" size="small">未验证（首次连接需确认）</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="状态" width="110">
        <template #default="{ row }">
          <el-tag
            v-if="connectionStatus.connected && connectionStatus.profileId === row.id"
            type="success"
          >
            已连接
          </el-tag>
          <el-tag v-else type="info">未连接</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="操作" width="260" fixed="right">
        <template #default="{ row }">
          <el-button
            v-if="connectionStatus.connected && connectionStatus.profileId === row.id"
            size="small"
            type="warning"
            @click="emit('disconnect')"
          >
            断开
          </el-button>
          <el-button
            v-else
            size="small"
            type="primary"
            :loading="connectingId === row.id"
            @click="emit('connect', row.id, null, null)"
          >
            连接
          </el-button>
          <el-button size="small" @click="openEditDialog(row)">编辑</el-button>
          <el-button size="small" type="danger" plain @click="handleDelete(row)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-dialog
      v-model="dialogVisible"
      :title="editingExisting ? '编辑服务器配置' : '新增服务器配置'"
      width="520px"
    >
      <el-form label-width="115px">
        <el-form-item label="Profile ID">
          <el-input v-model="form.id" :disabled="editingExisting" placeholder="如 main" />
        </el-form-item>
        <el-form-item label="显示名称">
          <el-input v-model="form.name" placeholder="如 主节点 VPS" />
        </el-form-item>
        <el-form-item label="IP / 域名">
          <el-input v-model="form.host" placeholder="例如 203.0.113.10" />
        </el-form-item>
        <el-form-item label="SSH 端口">
          <el-input-number v-model="form.port" :min="1" :max="65535" />
        </el-form-item>
        <el-form-item label="用户名">
          <el-input v-model="form.username" placeholder="root" />
        </el-form-item>
        <el-form-item label="认证方式">
          <el-radio-group v-model="form.authType">
            <el-radio value="password">密码认证</el-radio>
            <el-radio value="private_key">私钥认证</el-radio>
          </el-radio-group>
        </el-form-item>

        <template v-if="form.authType === 'password'">
          <el-form-item label="SSH 密码">
            <el-input
              v-model="form.password"
              type="password"
              show-password
              :placeholder="form.keepSavedPassword ? '留空表示保留已加密保存的密码' : '输入 SSH 密码'"
            />
          </el-form-item>
        </template>

        <template v-else>
          <el-form-item label="私钥路径">
            <el-input v-model="form.privateKeyPath" placeholder="C:\\Users\\...\\.ssh\\id_ed25519" />
          </el-form-item>
          <el-form-item label="私钥口令">
            <el-input
              v-model="form.passphrase"
              type="password"
              show-password
              :placeholder="form.keepSavedPassphrase ? '留空表示保留已加密口令' : '无口令可留空'"
            />
          </el-form-item>
        </template>

        <el-form-item label="主机指纹">
          <el-input
            v-model="form.hostFingerprint"
            placeholder="留空将在首次连接时弹出指纹确认框"
          />
        </el-form-item>
        <el-form-item label="自动连接">
          <el-switch v-model="form.autoConnect" />
        </el-form-item>
      </el-form>

      <template #footer>
        <el-button @click="dialogVisible = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="handleSave">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>
