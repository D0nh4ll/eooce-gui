<script setup lang="ts">
import type { HostKeyDetails } from "../types/ssh";

const props = defineProps<{
  visible: boolean;
  details: HostKeyDetails | null;
  loading?: boolean;
}>();

const emit = defineEmits<{
  (e: "cancel"): void;
  (e: "confirm", details: HostKeyDetails): void;
}>();
</script>

<template>
  <el-dialog
    :model-value="visible"
    :title="details?.isMismatch ? '警告：主机密钥指纹已发生变化' : '首次连接：确认服务器主机指纹'"
    width="540px"
    :close-on-click-modal="false"
    @close="emit('cancel')"
  >
    <template v-if="details">
      <el-alert
        v-if="details.isMismatch"
        type="error"
        show-icon
        :closable="false"
        title="检测到主机密钥指纹与本地记录不一致！"
        description="可能存在中间人攻击，或服务器已重装系统 / 重建 SSH 密钥。在确认原因前已暂停本次连接。"
        style="margin-bottom: 16px"
      />
      <el-alert
        v-else
        type="warning"
        show-icon
        :closable="false"
        title="首次连接到此服务器，本地尚未保存主机密钥指纹"
        description="请核对以下 SSH 主机公钥指纹，确认无误后将其保存至本地 config.ini。"
        style="margin-bottom: 16px"
      />

      <el-descriptions :column="1" border size="small">
        <el-descriptions-item label="目标主机">
          {{ details.host }}:{{ details.port }}
        </el-descriptions-item>
        <el-descriptions-item label="密钥算法">
          {{ details.keyType }}
        </el-descriptions-item>
        <el-descriptions-item label="服务器当前指纹">
          <code>{{ details.fingerprint }}</code>
        </el-descriptions-item>
        <el-descriptions-item v-if="details.expectedFingerprint" label="本地已保存指纹">
          <code>{{ details.expectedFingerprint }}</code>
        </el-descriptions-item>
      </el-descriptions>
    </template>

    <template #footer>
      <el-button @click="emit('cancel')">取消连接</el-button>
      <el-button
        v-if="details"
        :type="details.isMismatch ? 'danger' : 'primary'"
        :loading="loading"
        @click="emit('confirm', details)"
      >
        {{ details.isMismatch ? "仍要更新指纹并连接" : "信任此指纹并连接" }}
      </el-button>
    </template>
  </el-dialog>
</template>
