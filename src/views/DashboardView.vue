<script setup lang="ts">
import type { ConnectionStatus, ServerReadonlySnapshot } from "../types/ssh";

defineProps<{
  connectionStatus: ConnectionStatus;
  snapshot: ServerReadonlySnapshot | null;
  loading: boolean;
  hasProfiles: boolean;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
  (e: "navigate", menu: string): void;
}>();
</script>

<template>
  <div class="page-container">
    <div class="page-header">
      <div>
        <h2>服务器环境与状态总览（只读）</h2>
        <p class="subtitle">
          Phase 2 只读视图：实时探测 Debian 环境、sing-box/Argo 状态与监听端口，不执行远程修改。
        </p>
      </div>
      <el-button
        type="primary"
        :disabled="!connectionStatus.connected"
        :loading="loading"
        @click="emit('refresh')"
      >
        刷新只读状态
      </el-button>
    </div>

    <el-card v-if="!connectionStatus.connected" shadow="never">
      <el-alert
        type="info"
        show-icon
        :closable="false"
        :title="hasProfiles ? '尚未连接 VPS' : '欢迎使用 Sing-box GUI · 首次连接引导'"
        :description="
          hasProfiles
            ? '请前往「VPS 连接配置」选择已有服务器连接，或点击左侧边栏「重新连接」。'
            : '第 1 步：添加您的 Debian VPS（IP、SSH 端口、用户名与密码/私钥）；第 2 步：首次连接确认主机指纹；第 3 步：自动检测环境并进入安装向导或现有节点管理。'
        "
        style="margin-bottom: 14px"
      />
      <el-button type="primary" @click="emit('navigate', 'profiles')">
        {{ hasProfiles ? "前往 VPS 连接配置" : "立即添加第一台 VPS" }}
      </el-button>
    </el-card>

    <template v-else-if="snapshot">
      <el-alert
        v-if="!snapshot.installed"
        type="warning"
        show-icon
        :closable="false"
        title="检测到未安装 sing-box"
        description="当前服务器未发现 /etc/sing-box/sing-box（Phase 3 将提供可视化 proxy-only 安装向导）。"
        style="margin-bottom: 16px"
      />
      <el-alert
        v-else
        type="success"
        show-icon
        :closable="false"
        :title="`已检测到现有 sing-box 环境（采集时间：${snapshot.fetchedAt}）`"
        :description="`配置校验：${snapshot.services.configCheckMessage} | 已识别 ${snapshot.nodes.length} 个入站节点`"
        style="margin-bottom: 16px"
      />

      <el-row :gutter="16" style="margin-bottom: 16px">
        <el-col :span="12">
          <el-card shadow="never">
            <template #header>系统与网络探测</template>
            <el-descriptions :column="1" border size="small">
              <el-descriptions-item label="操作系统">
                {{ snapshot.environment.osPrettyName || "未知" }}
              </el-descriptions-item>
              <el-descriptions-item label="CPU 架构">
                {{ snapshot.environment.kernelArch }} (eooce: {{ snapshot.environment.eooceArch }})
              </el-descriptions-item>
              <el-descriptions-item label="systemd">
                <el-tag :type="snapshot.environment.systemdAvailable ? 'success' : 'danger'" size="small">
                  {{ snapshot.environment.systemdAvailable ? snapshot.environment.systemdState : "不可用" }}
                </el-tag>
              </el-descriptions-item>
              <el-descriptions-item label="公网 IPv4">
                {{ snapshot.environment.publicIpv4 || "未检测到" }}
              </el-descriptions-item>
              <el-descriptions-item label="公网 IPv6">
                {{ snapshot.environment.publicIpv6 || "未检测到" }}
              </el-descriptions-item>
            </el-descriptions>
          </el-card>
        </el-col>

        <el-col :span="12">
          <el-card shadow="never">
            <template #header>服务与 Argo 状态</template>
            <el-descriptions :column="1" border size="small">
              <el-descriptions-item label="sing-box 服务">
                <el-tag
                  :type="snapshot.services.singbox.activeState === 'active' ? 'success' : 'warning'"
                  size="small"
                >
                  {{ snapshot.services.singbox.activeState }}
                </el-tag>
                <span style="margin-left: 8px; color: #6b7280">
                  开机自启: {{ snapshot.services.singbox.enabledState }}
                </span>
              </el-descriptions-item>
              <el-descriptions-item label="sing-box 版本">
                {{ snapshot.services.singboxVersion || "未安装" }}
              </el-descriptions-item>
              <el-descriptions-item label="Argo 服务">
                <el-tag
                  :type="snapshot.services.argo.activeState === 'active' ? 'success' : 'warning'"
                  size="small"
                >
                  {{ snapshot.services.argo.activeState }}
                </el-tag>
                <span style="margin-left: 8px; color: #6b7280">
                  模式: {{ snapshot.services.argoTunnel.mode }}
                </span>
              </el-descriptions-item>
              <el-descriptions-item label="Argo 域名 / 隧道">
                {{ snapshot.services.argoTunnel.domain || snapshot.services.argoTunnel.tunnelId || "无 / Token 模式" }}
              </el-descriptions-item>
              <el-descriptions-item label="sing-box check">
                <el-tag
                  v-if="snapshot.services.configCheckOk !== null"
                  :type="snapshot.services.configCheckOk ? 'success' : 'danger'"
                  size="small"
                >
                  {{ snapshot.services.configCheckOk ? "通过" : "失败" }}
                </el-tag>
                <span v-else style="color: #909399">未执行</span>
              </el-descriptions-item>
            </el-descriptions>
          </el-card>
        </el-col>
      </el-row>

      <el-card shadow="never" style="margin-bottom: 16px">
        <template #header>依赖命令探测</template>
        <div class="cmd-grid">
          <el-tag
            v-for="cmd in snapshot.environment.commands"
            :key="cmd.name"
            :type="cmd.available ? 'success' : 'info'"
            effect="plain"
          >
            {{ cmd.name }}: {{ cmd.available ? "已安装" : "缺失" }}
          </el-tag>
        </div>
      </el-card>

      <el-card shadow="never">
        <template #header>当前监听端口 (ss -tulnp)</template>
        <el-table
          :data="snapshot.environment.listeningPorts"
          size="small"
          border
          max-height="280"
          empty-text="未采集到监听端口"
        >
          <el-table-column prop="proto" label="协议" width="90" />
          <el-table-column prop="localAddr" label="监听地址" min-width="180" />
          <el-table-column prop="port" label="端口" width="100" />
          <el-table-column prop="process" label="进程" min-width="150" />
        </el-table>
      </el-card>
    </template>

    <el-empty v-else description="点击右上角「刷新只读状态」以读取服务器信息" />
  </div>
</template>

<style scoped>
.cmd-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
</style>
