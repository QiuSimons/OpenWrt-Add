<script setup>
import { tr } from './lang'
import { computed, ref, nextTick, watch } from 'vue'
import {
  s, locked, dns, dnsLocked, lineOptions, stateOptions,
  editorErrors, lookupEditor, resolving, saveEditor,
} from './store'

defineProps({ mobile: Boolean })
const form = ref(null)
const topics = { ip: 'address', state: 'mode', method: 'strategy', name: 'metadata', tag: 'metadata', region: 'metadata', note: 'metadata' }
const groups = computed(() => [
  {
    label: tr('目标信息', 'Endpoint'),
    fields: [
      ['name', tr('目标名称', 'Target name')],
      ['wan', tr('出口线路', 'WAN'), lineOptions.value],
      ['domain', tr('域名', 'Domain')],
      ['port', tr('目标端口 · TCP', 'Remote TCP port')],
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
    label: tr('更多设置', 'More options'),
    fields: [['region', tr('地区', 'Region')], ['tag', tr('标签', 'Tags')], ['note', tr('备注', 'Notes')]],
  },
])
const placeholders = {
  domain: 'example.com',
  omit: tr('单端口或区间', 'Port or range'),
  tag: tr('逗号分隔', 'Comma-separated'),
}
const policy = computed(() => {
  if (s.editor.dns === tr('固定 IP', 'Fixed IP')) return tr('固定地址，不自动更新', 'Fixed address. No automatic updates.')
  if (s.editor.dns === tr('自动更新', 'Auto-update')) return tr('连续两次一致后更新，多地址需确认', 'Two matching checks required. Confirm multiple answers.')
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
              v-model="s.editor[key]"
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
                :input-props="{ 'aria-label': label, 'aria-invalid': !!editorErrors[key] }"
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
      </div>
    </n-form>
  </section>
</template>
