<script setup>
import { tr } from './lang'
import { computed, ref, nextTick, watch } from 'vue'
import {
  s, locked, dns, dnsLocked, lineOptions, stateOptions, stats, wanKey,
  editorErrors, lookupEditor, resolving, saveEditor,
} from './store'

defineProps({ mobile: Boolean })
const form = ref(null)
const anchor = stats.anchor
const topics = {
  ip: 'address', state: 'mode', method: 'strategy', name: 'metadata', tag: 'metadata', region: 'metadata', note: 'metadata',
  anchor_enabled: 'anchor', anchor_mode: 'anchor', anchor_check: 'anchor-check', anchor_key: 'anchor-key',
}
const wanHint = computed(() => {
  const { raw, wan } = s.editor
  const key = wanKey(wan)
  const device = s.snapshot.wans?.find(w => w.wan === key)?.device || raw.device
  return anchor.hint(s.snapshot, { name: raw.name, wan: key, device })
})
const anchorFields = computed(() => {
  const t = s.editor
  const labels = anchor.labels
  const fields = [['anchor_enabled', labels.anchor_enabled, [
    { value: 0, label: tr('停用', 'Off') }, { value: 1, label: tr('启用', 'Enabled') },
  ]]]
  if (t.anchor_enabled || t.anchor || t.anchor_key || t.anchor_check) {
    fields.push(['anchor_mode', labels.anchor_mode, Object.entries(anchor.modes).map(([value, label]) => ({ value, label }))],
      ['anchor', labels.anchor])
    if (t.anchor_mode === 'echo') fields.push(['anchor_check', labels.anchor_check], ['anchor_key', labels.anchor_key])
  }
  return fields
})
function selectField(key, value) {
  if (key === 'anchor_mode' && value === 'idle' && (s.editor.anchor_key || s.editor.anchor_check)) {
    if (!window.confirm(anchor.clearEcho)) return
    s.editor.anchor_key = s.editor.anchor_check = ''
  }
  s.editor[key] = value
}
const groups = computed(() => [
  {
    label: tr('目标信息', 'Endpoint'),
    fields: [
      ['name', tr('目标名称', 'Target name')],
      ['wan', tr('出口线路', 'WAN'), lineOptions.value],
      ['domain', tr('域名', 'Domain')],
      ['port', tr('目标端口（TCP）', 'Remote TCP port')],
      ['dns', tr('地址策略', 'DNS policy'), dns],
      ['ip', tr('目标 IPv4', 'Remote IPv4')],
    ],
  },
  {
    label: tr('优选策略', 'Selection'),
    fields: [
      ['state', tr('运行方式', 'Mode'), stateOptions.value],
      ['method', tr('筛选策略', 'Selection'), [tr('自动', 'Auto'), tr('百分位', 'Top 20%')]],
      ['stock', tr('库存下限', 'Pool floor'), [{ value: 0, label: tr('继承', 'Inherit') }, 32, 64, 128]],
      ['omit', tr('普通端口排除', 'Excluded ordinary ports')],
    ],
  },
  {
    label: tr('端口映射', 'Port mapping'),
    fields: anchorFields.value,
    mapping: true,
  },
  {
    label: tr('更多设置', 'More options'),
    fields: [['region', tr('地区', 'Region')], ['tag', tr('标签', 'Tags')], ['note', tr('备注', 'Notes')]],
  },
])
const placeholders = {
  domain: 'example.com',
  omit: tr('单端口或区间', 'Port or range'),
  tag: tr('逗号分隔', 'Comma-separated'),
  anchor: tr('IPv4:端口', 'IPv4:port'),
  anchor_check: tr('IPv4:端口 · 选填', 'IPv4:port · optional'),
  anchor_key: anchor.keyHint,
}
const policy = computed(() => {
  if (s.editor.dns === tr('固定 IP', 'Fixed IP')) return tr('固定地址，不自动更新', 'Fixed address. No automatic updates.')
  if (s.editor.dns === tr('自动更新', 'Auto-update')) return tr('连续 2 次解析一致后自动更新；返回多个地址时需手动确认。', 'Two matching checks required. Confirm multiple answers.')
  return tr('每 ', 'Check every ') + s.conf.dns + tr(' 分钟检查，仅提醒变更', ' min. Notify only.')
})

watch(() => Object.values(editorErrors.value).some(Boolean), async (hasError) => {
  if (!hasError) return
  await nextTick()
  form.value?.querySelector('.problem input, .problem [tabindex="0"]')?.focus()
}, { immediate: true })
</script>

<template>
  <section class="panel" ref="form">
    <n-alert v-if="locked" type="warning">
      {{ s.conflict ? tr('配置已变更，保留当前输入', 'Configuration changed. Input retained.') : tr('当前只读', 'Read only') }}
    </n-alert>
    <n-form
      label-placement="top"
      :show-require-mark="false"
      :disabled="locked"
      class="edit-form"
      @submit.prevent="!locked && !resolving && saveEditor()"
    >
      <div v-for="group in groups" :key="group.label">
        <h3>{{ group.label }}</h3>
        <small v-if="group.mapping && wanHint">{{ wanHint }}</small>
        <div class="two" :class="{ one: mobile }">
          <n-form-item
            v-for="[key, label, options] in group.fields"
            :key="key"
            :label="label"
            :class="{ problem: !!editorErrors[key], 'full-field': key === 'note' }"
            :validation-status="editorErrors[key] ? 'error' : undefined"
            :feedback="editorErrors[key]"
          >
            <template #label>
              {{ label }} <HelpButton :label="label" :topic="topics[key] || key" />
            </template>
            <Pick
              v-if="options"
              :model-value="s.editor[key]"
              @update:model-value="value => selectField(key, value)"
              :label="label"
              :options="options"
              :disabled="locked"
            />
            <n-input-number
              v-else-if="key === 'port'"
              v-model:value="s.editor.port"
              :show-button="false"
              :input-props="{ 'aria-label': label, inputmode: 'numeric' }"
              class="fill"
            />
            <div v-else class="row fill">
              <n-input
                v-model:value="s.editor[key]"
                :input-props="{ 'aria-label': label, 'aria-invalid': !!editorErrors[key], autocomplete: key === 'anchor_key' ? 'off' : undefined }"
                :placeholder="key === 'ip' ? (s.editor.dns === tr('固定 IP', 'Fixed IP') ? tr('公网 IPv4', 'Public IPv4') : tr('按域名解析', 'Resolve domain')) : placeholders[key] || tr('选填', 'Optional')"
                :readonly="key === 'ip' && s.editor.dns !== tr('固定 IP', 'Fixed IP')"
              />
              <n-button
                v-if="key === 'ip'"
                :disabled="dnsLocked"
                :loading="resolving"
                @click="lookupEditor()"
              >{{ tr('解析', 'Resolve') }}</n-button>
            </div>
          </n-form-item>
        </div>
        <small v-if="group.label === tr('目标信息', 'Endpoint')">{{ policy }}</small>
        <small v-if="group.mapping && s.editor.anchor_enabled">
          {{ s.editor.anchor_mode === 'echo' ? anchor.echoHint : anchor.idleHint }}
        </small>
      </div>
    </n-form>
  </section>
</template>
