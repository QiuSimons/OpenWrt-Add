<script setup>
import { computed, ref, watch } from 'vue'
import { Check } from 'lucide-vue-next'
import { tr } from './lang'
import {
  s, stats, num, gain, can, changes, detail, go, isActive, lineName, locked, request,
  data, options, periods, domainOf, goodDomain, goodIP, wanIP, matchesSetup, observationTarget, reviewSetup,
} from './store'

const key = 'ecmp-optimizer.setup.v1'
const steps = [tr('添加目标', 'Add service'), tr('检查环境', 'Check setup'), tr('验证效果', 'Verify results')]
const endpointLabel = tr('公网 IPv4 或域名', 'Public IPv4 or domain')
const portLabel = tr('目标端口（TCP）', 'Remote TCP port')
const wanLabel = tr('出口线路', 'WAN')
const choiceLabel = tr('选择公网 IPv4', 'Choose public IPv4')
const missing = tr('样本不足', 'Insufficient samples')

const progress = ref(null)
const open = ref(false)
const host = ref('')
const port = ref(null)
const selected = ref(null)
const checked = ref(null)
const permitted = ref(false)
const mapped = ref(false)
const lookup = ref(false)
const results = ref([])
const selectedIP = ref(null)
const warning = ref('')

function remember(form) {
  const state = { revision: s.snapshot.revision, open: open.value, progress: progress.value, form }
  try { sessionStorage.setItem(key, JSON.stringify(state)) } catch {}
}

const config = computed(() => s.snapshot.config)
const active = computed(() => {
  const t = config.value?.targets?.[0]
  const marker = progress.value
  if (marker && marker.revision === s.snapshot.revision && config.value?.main.enabled &&
      config.value.targets.length === 1 && t.enabled && t.name === marker.name && t.mode === marker.mode) return t
})
const empty = computed(() => !config.value?.targets?.length && !s.saved.length && !s.draft.length)
const clean = computed(() => s.writable && s.snapshot.api === 1 && s.snapshot.compatible &&
  s.snapshot.features?.manage && !s.snapshot.pending && !s.conflict && !s.inputDirty && !s.editor && !changes.value.length)
const shown = computed(() => [0, 2].includes(s.page) && s.snapshot.now && !s.snapshot.config_error &&
  (empty.value || active.value && clean.value))
const disabled = computed(() => locked.value || !!s.failure || !clean.value || lookup.value)
const step = computed(() => active.value ? 2 : checked.value ? 1 : 0)
const observing = computed(() => active.value?.mode === 'observe')

// The first successful snapshot may arrive after mount. Resume only a matching
// UCI revision, without restoring DNS results or the user's confirmations.
let initialized = false
watch(() => s.snapshot, snapshot => {
  const main = snapshot.config?.main
  if (initialized || !main || !snapshot.revision || snapshot.pending || snapshot.config_error) return
  initialized = true
  let saved
  try { saved = JSON.parse(sessionStorage.getItem(key)) } catch {}
  if (saved?.revision === snapshot.revision && typeof saved.open === 'boolean') {
    open.value = saved.open
    progress.value = saved.progress
    const form = saved.form
    if (typeof form?.host === 'string' && Number.isInteger(form.port) && typeof form.wan === 'string') {
      host.value = form.host
      port.value = form.port
      selected.value = form.wan
    }
    return
  }
  open.value = empty.value && clean.value && can() && snapshot.status?.state !== 'running' &&
    main.enabled === false && !main.high_performance && main.stock === 32 && main.dns_interval === 30 && !main.exclude_preferred_ports &&
    Object.entries(stats.anchor.limits).every(([k, v]) => main[k] === v.initial)
}, { immediate: true })

function toggle(value) {
  open.value = value
  checked.value = null
  warning.value = ''
  remember()
}
function advanced() {
  toggle(false)
  go(2)
}
function finish() {
  progress.value = null
  toggle(false)
}

const wans = computed(() => s.snapshot.wans || [])
const online = w => !!(w?.up && w.device && wanIP(w.address))
const wanOptions = computed(() => wans.value.map(w => ({
  value: w.wan, label: lineName(w.wan) + ' · ' + w.device + (online(w) ? '' : tr(' · 无 IPv4', ' · No IPv4')),
  disabled: !online(w),
})))
const wan = computed(() => active.value?.wan || selected.value || (wans.value.length === 1 ? wans.value[0].wan : null))
const route = computed(() => wans.value.find(w => w.wan === wan.value))
const routeKey = computed(() => JSON.stringify([s.snapshot.revision, wan.value, route.value?.device,
  route.value?.address, route.value?.up]))
const domain = computed(() => goodDomain(domainOf(host.value)) ? domainOf(host.value) : '')
const address = computed(() => domain.value ? selectedIP.value : host.value.trim())
const remote = computed(() => !wans.value.some(w => w.address === address.value))
watch(host, () => {
  results.value = []
  selectedIP.value = null
  warning.value = ''
})
watch([wan, port, selectedIP], () => { warning.value = '' })
watch(routeKey, () => {
  permitted.value = mapped.value = false
  if (checked.value) {
    checked.value = null
    warning.value = tr('出口线路或配置已变更，请重新检查。', 'WAN or configuration changed. Check again.')
  }
})

async function resolve() {
  if (disabled.value || !domain.value || !can('dns')) return
  const name = domain.value
  lookup.value = true
  results.value = []
  selectedIP.value = null
  warning.value = ''
  try {
    const reply = await request('resolve', { domain: name })
    if (!isActive() || name !== domain.value || !can('dns') || !empty.value) return
    results.value = [...new Set((reply.addresses || []).filter(goodIP))]
    if (!results.value.length) warning.value = tr('未解析到公网 IPv4', 'No public IPv4 found')
    else if (reply.issue === 'invalid') warning.value = tr('部分解析结果不可用，请核对地址。', 'Some records were invalid. Check the addresses.')
    else if (results.value.length === 1) selectedIP.value = results.value[0]
  } catch {
    warning.value = tr('域名解析失败，请检查域名拼写或网络 DNS 设置后重试。', 'Lookup failed. Check the domain and DNS settings.')
  } finally {
    lookup.value = false
  }
}

function inspect() {
  if (disabled.value || !empty.value) return
  if (domain.value && !selectedIP.value)
    return warning.value = results.value.length ? choiceLabel : tr('请先解析域名', 'Resolve the domain first')
  if (!goodIP(address.value) || !remote.value)
    return warning.value = tr('请填写远端公网 IPv4 或域名', 'Enter a remote public IPv4 or domain')
  if (!online(route.value)) return warning.value = tr('请选择在线 IPv4 出口', 'Select an active IPv4 WAN')
  const { target, error } = observationTarget(wan.value, address.value, port.value, domain.value)
  if (error) return warning.value = error
  warning.value = ''
  permitted.value = mapped.value = false
  checked.value = target
  remember({ host: domain.value || address.value, port: port.value, wan: wan.value })
}

const current = computed(() => {
  const t = active.value
  const v = s.snapshot.status?.targets?.[t?.name]
  if (!t || !v || s.stale || s.failure || !online(route.value) || s.snapshot.status.state !== 'running') return
  if (v.wan === t.wan && v.device === t.device && v.device === route.value.device && v.address === route.value.address &&
      v.target === t.address && v.port === t.port && v.mode === t.mode) return v
})
const confirmed = computed(() => active.value
  ? observing.value && current.value?.state === 'observe' && !s.snapshot.status.guard
  : empty.value && !!checked.value && permitted.value && mapped.value && remote.value)

// The write can succeed while the readback fails. Only follow a target
// once the confirmed configuration is visible in a clean snapshot.
let awaiting
function follow() {
  if (!awaiting || s.failure || s.snapshot.pending || s.snapshot.config_error) return
  if (matchesSetup(awaiting, config.value)) {
    const t = config.value.targets[0]
    progress.value = { revision: s.snapshot.revision, name: t.name, mode: t.mode, since: s.snapshot.now }
    remember()
  }
  awaiting = null
}
watch(() => s.snapshot, follow)

function review() {
  if (disabled.value || !confirmed.value) return
  const before = routeKey.value
  const target = active.value ? { ...active.value, mode: 'live' } : checked.value
  const valid = () => before === routeKey.value && clean.value && !s.failure && confirmed.value
  reviewSetup(target, route.value.address, valid, published => {
    checked.value = null
    warning.value = ''
    awaiting = published
    follow()
  })
}

const sampleHint = (n, control) => tr('样本 ', 'Samples ') + num(n) + tr(' · 对照 ', ' · Control ') + num(control)
const probe = computed(() => {
  const { control, recheck } = current.value?.last_round || {}
  if (control?.Valid > 0 && recheck?.Valid > 0 && control.Mean > 0 && recheck.Mean > 0)
    return { value: gain(stats.ratio(control.Mean - recheck.Mean, control.Mean)), hint: sampleHint(recheck.Valid, control.Valid) }
})
const business = computed(() => {
  if (!current.value?.stats?.optimized?.Valid) return
  const history = data('target')
  if (!history.loaded || history.error) return
  const rows = history.rows.filter(r => r.At >= progress.value.since && r.Address === current.value.address &&
    r.WAN && r.Remote && stats.matches(r, active.value))
  const paired = stats.summary(rows, options.value).business
  if (paired.n && paired.control && paired.pct != null)
    return { value: gain(paired.pct), hint: sampleHint(paired.n, paired.control) }
})
</script>

<template>
  <section v-if="shown" class="panel stack first-setup">
    <div class="row between wraprow">
      <div class="row">
        <h2>{{ open && clean || active ? tr('首次配置', 'First setup') : tr('尚未添加目标', 'No targets yet') }}</h2>
        <HelpButton :topic="active ? 'verify' : 'first'" :label="tr('首次配置', 'First setup')" />
      </div>
      <div v-if="clean && open" class="row wraprow">
        <n-button text :disabled="s.busy" @click="advanced">{{ tr('高级配置', 'Advanced') }}</n-button>
        <n-button size="small" :disabled="s.busy" @click="toggle(false)">{{ active ? tr('收起', 'Collapse') : tr('跳过', 'Skip') }}</n-button>
      </div>
      <n-button v-else-if="clean" :disabled="disabled" @click="toggle(true)">
        {{ active ? tr('继续验证', 'Resume') : tr('配置向导', 'Guided setup') }}
      </n-button>
    </div>
    <template v-if="open && clean">
      <ol class="setup-steps">
        <li v-for="(title, i) in steps" :key="title" :aria-current="i === step ? 'step' : undefined" :class="{ reached: i <= step }">
          <Check v-if="i < step" :size="15" aria-hidden="true" /><span v-else>{{ i + 1 }}</span>{{ title }}
        </li>
      </ol>
      <template v-if="step === 0">
        <n-form label-placement="top" :show-feedback="false" :disabled="disabled" @submit.prevent="inspect">
          <div class="setup-form">
            <n-form-item :label="endpointLabel">
              <div class="row fill">
                <n-input v-model:value="host" :placeholder="tr('远端服务器', 'Remote server')" :maxlength="254"
                  :input-props="{ 'aria-label': endpointLabel, autocomplete: 'off', spellcheck: false }" />
                <n-button v-if="domain" :disabled="disabled || !can('dns')" :loading="lookup" @click="resolve">{{ tr('解析', 'Resolve') }}</n-button>
              </div>
            </n-form-item>
            <n-form-item :label="portLabel">
              <n-input-number v-model:value="port" :show-button="false" :placeholder="tr('必填', 'Required')"
                :input-props="{ 'aria-label': portLabel, inputmode: 'numeric' }" class="fill" />
            </n-form-item>
            <n-form-item :label="wanLabel">
              <Pick :model-value="wan" :label="tr('选择实际出口', 'Choose the actual WAN')" :options="wanOptions"
                :disabled="disabled" @update:model-value="selected = $event" />
            </n-form-item>
          </div>
          <n-form-item v-if="results.length" :label="choiceLabel">
            <Pick v-model="selectedIP" :label="choiceLabel" :options="results" :disabled="disabled" />
          </n-form-item>
        </n-form>
        <n-alert v-if="!wans.some(online)" type="warning">{{ tr('未发现在线 IPv4 出口', 'No active IPv4 WAN found') }}</n-alert>
        <n-alert v-else-if="warning" type="error" role="alert">{{ warning }}</n-alert>
        <div class="row between wraprow">
          <small>{{ tr('沿用现有出口策略', 'Existing routing rules stay in place.') }}</small>
          <n-button type="primary" :disabled="disabled || !wans.some(online)" @click="inspect">{{ tr('下一步', 'Next') }}</n-button>
        </div>
      </template>
      <template v-else-if="step === 1">
        <div :class="s.width < 800 ? 'stack' : 'two'">
          <Pairs :items="[
            [tr('远端服务', 'Service'), checked.address + ':' + checked.port + ' · TCP'],
            ...(checked.domain ? [[tr('域名 · 变更提醒', 'Domain · Notify'), checked.domain]] : []),
            [wanLabel, lineName(checked.wan) + ' · ' + checked.device],
            [tr('出口 IPv4', 'WAN IPv4'), route?.address],
          ]" />
          <Pairs :items="[
            [tr('普通源端口', 'Ordinary source ports'), tr('1024 至 60999', '1024–60999')],
            [tr('优选源端口', 'Preferred source ports'), tr('61000 至 65535', '61000–65535')],
            [tr('优选端口排除', 'Excluded preferred ports'), config.main.exclude_preferred_ports || tr('无', 'None')],
          ]" />
        </div>
        <small v-if="stats.anchor.hint(s.snapshot, checked)">{{ stats.anchor.hint(s.snapshot, checked) }}</small>
        <n-alert type="warning">
          <div>{{ tr('观察模式下，系统将主动探测目标服务器。', 'Observation actively probes the remote service.') }}</div>
          <div>{{ tr('匹配的新连接将调整源端口转发方式。', 'Source NAT changes for matching new connections.') }}</div>
          <div>{{ tr('系统不会自动检测其他服务的端口占用，请提前确认。', 'Conflicts with other services are not scanned.') }}</div>
        </n-alert>
        <n-checkbox v-model:checked="permitted" :disabled="disabled">{{ tr('已获准定期探测该服务', 'I have permission to probe this service periodically.') }}</n-checkbox>
        <n-checkbox v-model:checked="mapped" :disabled="disabled">{{ tr('已核对出口、转发与端口预留', 'I checked the WAN, NAT rules, forwarding and reserved ports.') }}</n-checkbox>
        <div class="row between wraprow">
          <n-button :disabled="s.busy" @click="checked = null">{{ tr('上一步', 'Back') }}</n-button>
          <n-button type="primary" :disabled="disabled || !confirmed" :loading="s.busy" @click="review">{{ tr('预览变更', 'Review changes') }}</n-button>
        </div>
      </template>
      <template v-else>
        <div class="row between wraprow">
          <b>{{ active.address }}:{{ active.port }} · {{ lineName(active.wan) }}</b>
          <Flag :label="stats.stateOf(active, current, true)[0]" />
        </div>
        <n-alert v-if="!current" type="warning">{{ tr('等待目标状态更新', 'Waiting for current target status') }}</n-alert>
        <template v-else>
          <div class="setup-metrics">
            <Tile :label="tr('有效探索', 'Valid probes')" :value="num(current.stats?.explore?.Valid)" />
            <Tile :label="tr('冷却中', 'Cooling')" :value="num(current.cooling)" />
            <Tile :label="tr('合格储备', 'Qualified spares')" :value="num(current.spare)" />
            <Tile :label="tr('有效复测', 'Valid retests')" :value="num(current.stats?.recheck?.Valid)" />
            <Tile :label="tr('可用端口', 'Ready')" :value="num(current.available)" />
            <Tile :label="tr('最近探测收益', 'Last probe gain')" :value="probe?.value" :hint="probe?.hint || missing" />
          </div>
          <n-alert v-if="current.conflicts > 0" type="warning">
            {{ tr('端口冲突 ', 'Port conflicts: ') + num(current.conflicts) + tr('，请核对排除项', '. Review exclusions.') }}
          </n-alert>
          <small v-if="observing">{{ tr('观察模式下，可用端口为 0 属于正常现象。', 'Zero ready ports is normal during observation.') }}</small>
          <template v-else>
            <b>{{ current.available > 0
              ? tr('请新建一条 TCP 连接，并观察下方计数是否增加。', 'Open a fresh TCP connection and check which counters increase.')
              : tr('请等待出现可用端口后，再新建 TCP 连接进行验证。', 'Wait for ready ports, then open a fresh TCP connection.') }}</b>
            <div class="setup-metrics">
              <Tile :label="tr('优选分配', 'Assignments')" :value="num(current.issued)" />
              <Tile :label="tr('库存不足回退', 'Empty pool')" :value="num(current.fallback_empty)" />
              <Tile :label="tr('未激活回退', 'Inactive fallback')" :value="num(current.fallback_inactive)" />
              <Tile :label="tr('业务收益 · ', 'Traffic gain · ') + periods[s.period]" :value="business?.value" :hint="business?.hint || missing" />
            </div>
          </template>
        </template>
        <div class="row between wraprow">
          <n-button @click="detail(active.name)">{{ tr('目标详情', 'Details') }}</n-button>
          <n-button v-if="observing" type="primary" :disabled="disabled || !confirmed" @click="review">{{ tr('切换优选', 'Switch to live') }}</n-button>
          <n-button v-else type="primary" @click="finish">{{ tr('完成', 'Done') }}</n-button>
        </div>
      </template>
    </template>
  </section>
</template>
