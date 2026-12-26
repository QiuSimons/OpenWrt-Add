<script setup>
import { tr } from './lang'
import { computed, h } from 'vue'
import { Settings2, RadioTower, Network, ShieldCheck, Database, Wrench } from 'lucide-vue-next'
import { Storage } from './kit'
import { s, settingsNames, locked, num, statusText, widgets, stats } from './store'
import { excludeError, dnsLocked, command, canCommand, saveDraft, openVersions } from './config'

const icons = [Settings2, RadioTower, Network, ShieldCheck, Database, Wrench]
const anchor = stats.anchor
const sectionKeys = { 0: ['service', 'high_performance', 'stock', 'dns', ...Object.keys(anchor.limits)], 2: ['exclude'] }
const changed = (i) => sectionKeys[i]?.some((key) => s.conf[key] !== s.settings[key])
const opts = computed(() => settingsNames.map((name, i) => ({
  label: name + (changed(i) ? ' •' : ''),
  key: i,
  value: i,
  icon: () => h(icons[i], { size: 17 }),
})))
const snap = computed(() => s.snapshot || {})
const updateLabel = computed(() => snap.value.auto_update ? tr('关闭更新', 'Disable auto-update') : tr('自动更新', 'Enable auto-update'))
const info = computed(() => {
  const { policy = {}, core, api, compatible } = snap.value
  return [
    [
      [tr('转发范围', 'Scope'), tr('本机及下游', 'Local and forwarded')],
      [tr('线路匹配', 'WAN match'), tr('实际出口设备', 'Actual egress device')],
      [tr('默认端口', 'Default port'), 'TCP 443'],
      [tr('低收益目标', 'Low gains'), tr('持续优选', 'Keep selecting')],
    ],
    widgets.policy(policy.probe),
    widgets.policy(policy.ports),
    widgets.policy(policy.limits),
    widgets.policy(policy.storage),
    [
      [tr('核心服务', 'Core service'), statusText.value],
      [tr('已装核心', 'Installed core'), core || '—'],
      [tr('协议版本', 'API version'), num(api)],
      [tr('兼容状态', 'Compatibility'), compatible && api === 1 ? tr('兼容', 'Compatible') : tr('只读', 'Read only')],
      [tr('自动更新', 'Auto-update'), snap.value.auto_update == null ? '—' : snap.value.auto_update ? tr('已开启', 'On') : tr('已关闭', 'Off')],
    ],
  ][s.sub] || []
})
const values = computed(() => {
  const status = snap.value.status || {}
  if (s.sub === 1) return [
    [tr('探测速率', 'Probe rate'), widgets.fmt(snap.value.probe_rate ?? status.probe_rate, 2, tr(' 次/秒', '/s'))],
    [tr('探测间隔', 'Probe interval'), widgets.fmt(status.probe_spacing_ms, 0, ' ms')],
    [tr('并发上限', 'Concurrency limit'), num(status.probe_limit)],
    ...(s.expert ? [
      [tr('累计探测', 'Total probes'), num(status.probe_starts)],
      [tr('并发峰值', 'Peak concurrency'), num(status.peak_inflight)],
      [tr('RTT 样本上限', 'RTT window'), num(status.rtt_window)],
    ] : []),
  ]
  const sys = status.system
  const reason = status.guard || sys?.Pressure
  return [
    [tr('保护状态', 'Protection'), status.guard ? tr('已暂停', 'Paused') : !sys ? '—' : sys.Reduced ? tr('降速中', 'Throttled') : tr('正常', 'Normal')],
    [tr('资源压力', 'Pressure'), widgets.reason(reason)],
    ...(s.expert ? [
      [tr('主服务 CPU', 'Core CPU'), widgets.fmt(sys?.CPU, 2, '%')],
      [tr('辅助进程 CPU', 'Helper CPU'), widgets.fmt(sys?.HelperCPU, 2, '%')],
      [tr('连接跟踪上限', 'Conntrack limit'), num(sys?.Limit)],
    ] : []),
  ]
})
function revert() {
  if (locked.value) return
  for (const key of sectionKeys[s.sub]) s.conf[key] = s.settings[key]
  saveDraft(true)
}
</script>

<template>
  <div class="row between">
    <h2>{{ tr('全局设置', 'Settings') }}</h2>
    <Seg
      :options="[tr('标准', 'Standard'), tr('专家', 'Expert')]"
      :label="tr('显示模式', 'Display mode')"
      :model-value="s.expert ? tr('专家', 'Expert') : tr('标准', 'Standard')"
      @update:model-value="(v) => (s.expert = v === tr('专家', 'Expert'))"
    />
  </div>
  <div class="settings" :class="{ side: s.width > 1050 }">
    <n-menu v-if="s.width > 1050" class="panel" v-model:value="s.sub" :options="opts" />
    <Pick v-else-if="s.width < 700" :label="tr('设置分组', 'Settings')" v-model="s.sub" :options="opts" />
    <div v-else class="subnav">
      <button v-for="(op, i) in opts" :key="i" :class="{ on: s.sub === i }" @click="s.sub = i">
        {{ op.label }}
      </button>
    </div>
    <div class="two" :class="{ one: s.width < 700 }">
      <div class="panel stack">
        <h3>{{ settingsNames[s.sub] }}</h3>
        <n-form v-if="s.sub === 0" label-placement="top" @submit.prevent>
          <n-form-item>
            <template #label>{{ tr('核心服务', 'Core service') }} <HelpButton topic="enabled" :label="tr('核心服务', 'Core service')" /></template>
            <Pick v-model="s.conf.service" :label="tr('核心服务', 'Core service')" :disabled="locked" :options="[tr('启用', 'Enabled'), tr('停用', 'Disabled')]" />
          </n-form-item>
          <n-form-item>
            <template #label>{{ tr('高性能模式', 'High performance') }} <HelpButton topic="high_performance" :label="tr('高性能模式', 'High performance')" /></template>
            <Pick v-model="s.conf.high_performance" index :label="tr('高性能模式', 'High performance')" :disabled="locked" :options="[tr('停用', 'Disabled'), tr('启用', 'Enabled')]" />
          </n-form-item>
          <n-form-item>
            <template #label>{{ tr('默认库存下限', 'Default pool floor') }} <HelpButton topic="floor" :label="tr('默认库存下限', 'Default pool floor')" /></template>
            <Pick v-model="s.conf.stock" :label="tr('默认库存下限', 'Default pool floor')" :disabled="locked" :options="['32', '64', '128']" />
          </n-form-item>
          <n-form-item>
            <template #label>{{ tr('地址检查间隔（分钟）', 'DNS interval (min)') }} <HelpButton topic="interval" :label="tr('地址检查间隔（分钟）', 'DNS interval (min)')" /></template>
            <Pick v-model="s.conf.dns" :label="tr('地址检查间隔', 'DNS interval')" :disabled="dnsLocked" :options="['15', '30', '60']" />
          </n-form-item>
          <n-form-item v-for="(limit, key) in anchor.limits" :key="key"
            :validation-status="anchor.limitError(key, s.conf[key]) ? 'error' : undefined"
            :feedback="anchor.limitError(key, s.conf[key])">
            <template #label>{{ anchor.labels[key] }} <HelpButton topic="anchor-limits" :label="anchor.labels[key]" /></template>
            <n-input-number v-model:value="s.conf[key]" class="fill" :disabled="locked" :show-button="false"
              :placeholder="'8–' + limit.max" :input-props="{ 'aria-label': anchor.labels[key], inputmode: 'numeric' }" />
          </n-form-item>
        </n-form>
        <Pairs v-if="s.sub === 1 || s.sub === 3" :items="values" />
        <n-form-item
          v-if="s.sub === 2"
          :validation-status="excludeError ? 'error' : undefined"
          :feedback="excludeError"
        >
          <template #label>
            {{ tr('全局优选端口排除', 'Excluded preferred ports') }}
            <HelpButton topic="exclude" :label="tr('全局优选端口排除', 'Excluded preferred ports')" />
          </template>
          <n-input
            v-model:value="s.conf.exclude"
            :disabled="locked"
            :input-props="{ 'aria-label': tr('全局优选端口排除', 'Excluded preferred ports') }"
            :placeholder="tr('单端口或区间，逗号分隔', 'Ports or ranges, comma-separated')"
          />
        </n-form-item>
        <div class="row" v-if="sectionKeys[s.sub]">
          <n-button :disabled="locked || !changed(s.sub)" @click="revert">{{ tr('重置本组', 'Reset group') }}</n-button>
        </div>
        <Storage v-if="s.sub === 4" />
        <template v-if="s.sub === 5">
          <n-button v-if="snap.auto_update != null" :disabled="locked" @click="command(updateLabel)">
            {{ updateLabel }}
          </n-button>
          <n-button :disabled="locked" @click="openVersions">{{ tr('历史配置', 'Saved versions') }}</n-button>
          <n-divider />
          <b class="bad">{{ tr('服务操作', 'Service actions') }}</b>
          <div class="row">
            <n-button :disabled="!canCommand()" @click="command(tr('重启', 'Restart'))">{{ tr('重启', 'Restart') }}</n-button>
            <n-button :disabled="!canCommand()" secondary type="error" @click="command(tr('清空历史', 'Clear history'))">
              {{ tr('清空历史', 'Clear history') }}
            </n-button>
          </div>
        </template>
      </div>
      <div class="panel">
        <h3>{{ [tr('匹配范围', 'Scope'), tr('采样规则', 'Sampling rules'), tr('端口范围', 'Port ranges'), tr('保护阈值', 'Thresholds'), tr('保留周期', 'Retention'), tr('版本管理', 'Versions')][s.sub] }}</h3>
        <Pairs v-if="info.length" :items="info" />
        <n-empty v-else :description="tr('暂无参数', 'No parameters')" />
      </div>
    </div>
  </div>
</template>
