<script setup>
import { tr } from './lang'
import { computed, ref, shallowRef, watch, nextTick } from 'vue'
import { X, Maximize, Minimize, ChevronLeft, ChevronRight, ArrowLeft, PenLine, RotateCw } from 'lucide-vue-next'
import {
  s, data, focus, locked, stats, widgets, periods, num, pct, gain, diff, unlock, options, readRows,
  detail, edit, leaveEditor, command, canCommand, editorDirty, saveEditor, resolving,
} from './store'
import { matchingTargets, targetGroups, endpoint } from './targetRows'
import TargetActions from './TargetActions.vue'
import TargetEditor from './TargetEditor.vue'
import TargetPorts from './TargetPorts.vue'
import LiveConnections from './LiveConnections.vue'
import HandshakeRows from './HandshakeRows.vue'
import Trend from './Trend.vue'

const tabs = [tr('实时状态', 'Status'), tr('收益趋势', 'Trends'), tr('端口库存', 'Port pool'), tr('事件记录', 'Events')]
const t = focus
const anchor = computed(() => t.value && stats.anchor.details(s.snapshot, t.value.raw))
const checkLabel = tr('映射自检', 'Check mapping')
const width = ref(944)
const viewport = ref(window.innerWidth)
const outer = ref(null)
const phone = computed(() => viewport.value < 700)
const viewWidth = computed(() => s.full || phone.value ? viewport.value : Math.min(width.value, viewport.value))
const contentWidth = ref(null)
const mobile = computed(() => (contentWidth.value ?? viewWidth.value) < 660)
const side = computed(() => (contentWidth.value ?? viewWidth.value) >= 875)
const fromPort = computed(() => !s.editor && s.tab === 2 && s.selectedPort != null && !side.value)
const heading = computed(() => {
  if (s.editor) return s.id === -1 ? tr('新增目标', 'Add target') : tr('编辑目标', 'Edit target')
  if (fromPort.value) return tr('端口 ', 'Port ') + s.selectedPort
  return t.value?.name || tr('目标详情', 'Target details')
})
const draft = computed(() => s.draft.find((v) => v.id === s.id))
const history = computed(() => data('target'))
const handshakes = computed(() => stats.handshakes(t.value.history, options.value.businessEqual))
const handshakeCounts = computed(() => {
  const row = handshakes.value
  return [
    [tr('异常率', 'Rate'), pct(row.rate)],
    [tr('异常 / 尝试', 'Anomalies / Attempts'), num(row.abnormal) + ' / ' + num(row.attempts)],
    [tr('成功 > 1 秒', 'Success > 1 s'), num(row.slow)],
    [tr('观测重传', 'Observed retransmissions'), num(row.retransmit)],
    [tr('超时', 'Timeouts'), num(row.timeout)],
  ]
})
const anomalyScope = computed(() => {
  if (!s.drawer || s.stale || s.failure || s.editor || s.tab !== 0 || !t.value || !s.snapshot.features?.ports) return null
  const { raw, live } = t.value
  if (!raw.enabled || !live.address || live.target !== raw.address || live.port !== raw.port ||
      live.device !== raw.device || live.wan !== raw.wan) return null
  return JSON.stringify([t.value.id, s.wan, s.snapshot.revision, live.device, live.wan, live.address, live.target, live.port, s.snapshot.status.started])
})
const anomalies = shallowRef(null)
watch(anomalyScope, () => { anomalies.value = null }, { flush: 'sync' })
async function toggleAnomalies() {
  if (anomalies.value || !anomalyScope.value) {
    anomalies.value = null
    return
  }
  // The open panel owns one request. A close or identity change invalidates its reply.
  const now = s.snapshot.now
  const request = { loading: true }
  anomalies.value = request
  try {
    const rows = await readRows('history', {
      kind: 'handshakes', target: t.value.id, from: now - 86400, to: now + 1,
    })
    if (anomalies.value === request) anomalies.value = { rows }
  } catch {
    if (anomalies.value === request) anomalies.value = { error: true }
  }
}
const navigation = computed(() => {
  const manage = s.page === 2
  const groups = targetGroups(matchingTargets(manage), manage)
  const applied = new Set(s.saved.map((entry) => entry.id))
  return groups.flatMap((group) => group.rows.filter((r) => applied.has(r.id)))
})

watch(() => s.drawer, (show, _, cleanup) => {
  if (!show) {
    s.selectedPort = null
    return
  }
  const update = () => { viewport.value = window.innerWidth }
  window.addEventListener('resize', update)
  update()
  cleanup(() => window.removeEventListener('resize', update))
}, { immediate: true })
watch(outer, (el, _, cleanup) => {
  contentWidth.value = null
  if (!el) return
  const observer = new ResizeObserver(([entry]) => { contentWidth.value = entry.contentRect.width })
  observer.observe(el)
  cleanup(() => observer.disconnect())
})

const scroller = () => outer.value?.closest('.n-drawer-body-content-wrapper')
function scrollTo(y) {
  nextTick(() => {
    const box = scroller()
    if (box) box.scrollTop = y
  })
}
let previousTop = 0, listTop = 0
async function showPort(port) {
  s.tab = 2
  await nextTick()
  s.selectedPort = port
  await nextTick()
  if (side.value) outer.value?.querySelector('.port-area')?.scrollIntoView({ block: 'start' })
}
watch(() => s.editor, (editor, lastEditor) => {
  if (editor) {
    previousTop = scroller()?.scrollTop || 0
    scrollTo(0)
  } else if (lastEditor && s.drawer) scrollTo(previousTop)
})
watch(fromPort, (inside) => {
  if (inside) {
    listTop = scroller()?.scrollTop || 0
    scrollTo(0)
  } else if (s.drawer && s.tab === 2 && !s.editor) scrollTo(listTop)
})
watch([() => s.id, () => s.tab], () => {
  s.selectedPort = null
  unlock()
  scrollTo(0)
})
function step(direction) {
  const list = navigation.value
  if (!list.length || s.editor) return
  const index = list.findIndex((item) => item.id === s.id)
  const next = index < 0 ? (direction > 0 ? 0 : list.length - 1) : (index + direction + list.length) % list.length
  detail(list[next].id, s.tab)
}
function close(back = true) {
  if (s.modal || s.busy || document.getElementById('ecmp-quick-help')) return
  if (s.editor) {
    if (editorDirty.value) s.modal = tr('放弃编辑', 'Discard edits')
    else leaveEditor()
  } else if (fromPort.value && back) s.selectedPort = null
  else {
    s.drawer = false
    unlock()
  }
}

const comparison = computed(() => {
  const live = t.value.live
  const samples = ['control', 'recheck', 'optimized'].map((key) => live.stats?.[key])
  const metric = (key) => samples.map((v) => v?.Valid > 0 ? num(v[key], 2) : '—')
  return [
    [tr('均值', 'Mean'), ...metric('Mean')],
    [tr('中位数', 'Median'), ...metric('Median')],
    ['P95', ...metric('P95')],
    [tr('抖动', 'Jitter'), ...metric('Jitter')],
    [tr('成功率', 'Success rate'), ...samples.map((v) => pct(stats.ratio(v?.Connected, v?.Attempted)))],
    [tr('有效样本', 'Valid samples'), ...samples.map((v) => num(v?.Valid))],
  ]
})
const latency = computed(() => {
  const row = t.value
  const values = [
    [tr('随机对照', 'Random control'), row.rtt, 'var(--orange)'],
    [tr('独立复测', 'Retests'), row.probeR, 'var(--teal)'],
    [tr('业务优选', 'Live traffic'), row.opt, 'var(--blue)'],
  ]
  const max = Math.max(...values.map(([, v]) => v || 0))
  return values.map(([label, value, color]) => ({
    label, value, color, width: max && value > 0 ? (value / max) * 100 + '%' : '0',
  }))
})
const activity = computed(() => {
  const { live } = t.value
  return [
    [tr('优选分配', 'Issued'), num(t.value.station.issuedLive)],
    [tr('跳空命中', 'Recovered after a gap'), num(live.recovered)],
    [tr('连续可用', 'Ready before first gap'), num(live.contiguous)],
    [tr('库存不足回退', 'Empty pool'), num(live.fallback_empty)],
    [tr('未激活回退', 'Inactive'), num(live.fallback_inactive)],
    [tr('端口冲突', 'Port conflicts'), num(live.conflicts)],
    [tr('最近验证', 'Last verified'), widgets.stamp(live.verified_at)],
    [tr('出口地址', 'WAN address'), live.address || '—'],
  ]
})
const settings = computed(() => {
  const row = t.value
  return [
    [tr('筛选策略', 'Selection'), row.method],
    [tr('地址策略', 'DNS policy'), row.dns],
    [tr('普通端口排除', 'Excluded ports'), row.omit || '—'],
    [tr('标签', 'Tags'), row.raw.tags?.join('、') || '—'],
    [tr('备注', 'Notes'), row.note || '—'],
  ]
})
</script>

<template>
  <n-drawer
    to="#ecmp-next"
    :show="s.drawer"
    :width="viewWidth"
    :resizable="!s.full && !phone"
    :min-width="Math.min(440, viewport)"
    :max-width="viewport"
    :close-on-esc="!s.modal && !s.busy && !s.locked"
    :mask-closable="!s.modal && !s.busy"
    @update:width="(v) => (width = v)"
    @update:show="(show) => !show && close()"
  >
    <n-drawer-content :body-content-style="{ padding: mobile ? '12px' : '18px' }">
      <template #header>
        <div class="row between drawer-head">
          <div class="row tight">
            <IconBtn
              v-if="fromPort || (s.editor && s.fromDetail)"
              :icon="ArrowLeft" :label="tr('返回', 'Back')" :disabled="s.busy" @click="close()"
            />
            <IconBtn v-else-if="!s.editor" :icon="ChevronLeft" :label="tr('上个目标', 'Previous target')"
              :disabled="navigation.length < 2" @click="step(-1)" />
            <b :title="heading">{{ heading }}</b>
            <IconBtn v-if="!s.editor && !fromPort" :icon="ChevronRight" :label="tr('下个目标', 'Next target')"
              :disabled="navigation.length < 2" @click="step(1)" />
          </div>
          <div class="row tight">
            <HelpButton :topic="s.editor ? 'first' : ['details', 'benefits', 'ports', 'history'][s.tab]" :text="tr('帮助', 'Help')" />
            <IconBtn
              v-if="!phone" :icon="s.full ? Minimize : Maximize" :label="s.full ? tr('收起', 'Collapse') : tr('全屏', 'Full screen')"
              @click="s.full = !s.full"
            />
            <IconBtn :icon="X" :label="tr('关闭', 'Close')" :disabled="s.busy" @click="close(false)" />
          </div>
        </div>
      </template>
      <div ref="outer" class="stack target-detail" :class="{ 'small-drawer': mobile }">
        <section class="panel stack" v-if="t && !fromPort">
          <n-alert v-if="history.error" type="error">{{ tr('历史数据读取失败：', 'History unavailable: ') }}{{ history.error }}</n-alert>
          <small v-else-if="!history.loaded && history.loading" role="status">{{ tr('读取历史中', 'Loading history') }}</small>
          <div class="row between wraprow">
            <div class="target-summary">
              <div class="row wraprow">
                <h2>{{ t.domain || endpoint(t) }}</h2>
                <Flag :label="t.status" />
                <small v-if="s.editor">{{ tr('已生效', 'Applied') }}</small>
                <small v-if="t.live.pause">{{ widgets.reason(t.live.pause) }}</small>
                <HelpButton v-if="widgets.targetGuide(t.live)" :topic="widgets.targetGuide(t.live)" :text="tr('排查', 'Diagnose')" />
              </div>
              <small>{{ [t.domain && endpoint(t), t.region].filter(Boolean).join(' · ') }}</small>
            </div>
            <div v-if="!s.editor" class="row">
              <n-button size="small" :disabled="!canCommand(t.id)" @click="command(tr('复测', 'Retest'), t.id)">
                <template #icon><RotateCw :size="14" /></template>{{ tr('复测', 'Retest') }}
              </n-button>
              <n-button type="primary" size="small" :disabled="locked || !draft" @click="edit(draft)">
                <template #icon><PenLine :size="14" /></template>{{ tr('编辑', 'Edit') }}
              </n-button>
              <TargetActions :target="t" in-detail />
            </div>
          </div>
          <div class="four inline-stats">
            <Tile :label="tr('出口线路', 'WAN')" :value="t.wan" :hint="t.algo" />
            <Tile :label="tr('业务收益 · 均值', 'Traffic gain · mean')" :value="gain(t.b)" :color="t.b < 0 ? 'var(--red)' : 'var(--blue)'" :hint="diff(t.delta)" />
            <Tile :label="tr('探测收益', 'Probe gain')" :value="gain(t.p)" :color="t.p < 0 ? 'var(--red)' : 'var(--teal)'" :hint="diff(t.pdelta)" />
            <Tile :label="tr('可用库存', 'Available ports')" :value="num(t.stockN) + ' / ' + num(t.cap)" :hint="num(t.conn) + tr(' 个连接', ' open')" />
          </div>
        </section>
        <TargetEditor v-if="s.editor" :mobile="mobile" />
        <template v-else-if="t">
          <n-alert v-if="s.stale || s.failure" type="warning">{{ s.failure || tr('当前状态数据已过期，请刷新页面。', 'Stale snapshot') }}</n-alert>
          <n-tabs v-if="!fromPort" v-model:value="s.tab" type="line">
            <n-tab-pane v-for="(label, i) in tabs" :name="i" :tab="label" :key="i" />
          </n-tabs>
          <LiveConnections v-if="s.drawer && !fromPort && (s.tab === 0 || s.tab === 2) && s.snapshot.features?.connections"
            :key="t.id" :target="t" @select="showPort" />
          <div v-if="s.tab === 0" class="stack">
            <section class="panel stack">
              <div class="row between wraprow">
                <h3>{{ tr('业务握手', 'Live handshakes') }}</h3>
                <div class="row wraprow">
                  <small>{{ periods[s.period] }} · {{ tr('异常已去重', 'Counted once per attempt') }}</small>
                  <n-button v-if="s.snapshot.features?.ports" size="small" :disabled="!anomalyScope"
                    :aria-expanded="!!anomalies" @click="toggleAnomalies">
                    {{ anomalies ? tr('收起明细', 'Hide details') : tr('异常明细', 'View anomalies') }}
                  </n-button>
                </div>
              </div>
              <div class="row wraprow">
                <span>{{ tr('中位收益', 'Median gain') }}</span>
                <b :class="handshakes.typical.pct < 0 ? 'bad' : 'blue'">{{ gain(handshakes.typical.pct) }}</b>
                <span v-if="handshakes.typical.delta != null">{{ diff(handshakes.typical.delta) }}</span>
                <small class="push">{{ handshakes.typical.n ? tr('同窗配对 ', 'Matched samples · ') + num(handshakes.typical.n) : tr('暂无配对样本', 'No paired samples') }}</small>
              </div>
              <Pairs v-if="mobile" :items="handshakeCounts" />
              <Matrix v-else :headers="handshakeCounts.map(([label]) => label)" :rows="[handshakeCounts.map(([, value]) => value)]" />
              <template v-if="anomalies">
                <div class="row between wraprow"><h3>{{ tr('异常明细', 'Anomalies') }}</h3><small>{{ tr('近 24 小时 · 最近 50 条', 'Last 24 h · latest 50') }}</small></div>
                <small v-if="anomalies.loading" role="status">{{ tr('正在读取', 'Loading') }}</small>
                <n-alert v-else-if="anomalies.error" type="error">{{ tr('异常明细加载失败，请稍后重试。', 'Details unavailable') }}</n-alert>
                <HandshakeRows v-else-if="anomalies.rows.length" :rows="anomalies.rows" :compact="mobile" multiple />
                <n-empty v-else :description="tr('暂无异常明细', 'No anomaly records')" />
              </template>
            </section>
            <section class="panel stack">
              <div class="row between">
                <h3>{{ tr('延迟对照', 'RTT comparison') }}</h3>
                <small>{{ periods[s.period] }} · {{ s.measure }}</small>
              </div>
              <div class="compare-bar" v-for="item in latency" :key="item.label">
                <span>{{ item.label }}</span>
                <div class="bar-track">
                  <i :style="{ background: item.color, width: item.width }" />
                </div>
                <b>{{ item.value == null ? '—' : num(item.value, 2) + ' ms' }}</b>
              </div>
              <div class="four inline-stats">
                <Tile :label="tr('命中率', 'Hit rate')" :value="pct(t.hit, 1)" />
                <Tile :label="tr('回退', 'Fallbacks')" :value="num(t.fallback)" />
                <Tile :label="tr('业务样本', 'Traffic samples')" :value="num(t.optimizedN)" />
                <Tile :label="tr('复测样本', 'Retest samples')" :value="num(t.recheckN)" />
              </div>
            </section>
            <section class="panel stack">
              <div class="row between"><h3>{{ tr('握手对比', 'TCP handshakes') }}</h3><small>{{ tr('最近样本 · ms', 'Recent samples · ms') }}</small></div>
              <Matrix :headers="[tr('指标', 'Metric'), tr('随机对照', 'Random control'), tr('独立复测', 'Retests'), tr('业务优选', 'Live traffic')]" :rows="comparison" />
            </section>
            <section class="panel stack">
              <div class="row between wraprow">
                <div class="row wraprow">
                  <h3>{{ stats.anchor.labels.anchor_enabled }}</h3>
                  <HelpButton topic="anchor" :label="stats.anchor.labels.anchor_enabled" />
                  <b :class="t.live.anchor?.reason ? 'bad' : 'hint'">{{ anchor.state }}</b>
                </div>
                <n-button v-if="anchor.enabled && anchor.echo && t.raw.anchor_check" size="small"
                  :disabled="!canCommand(t.id, checkLabel)" @click="command(checkLabel, t.id)">
                  {{ checkLabel }}
                </n-button>
              </div>
              <small v-if="anchor.hint">{{ anchor.hint }}</small>
              <template v-if="anchor.enabled">
                <div class="two" :class="{ one: mobile }">
                  <div>
                    <h3>{{ tr('连接状态', 'Connection status') }}</h3>
                    <Pairs :items="anchor.health" />
                  </div>
                  <div>
                    <h3>{{ tr('资源占用', 'Resource usage') }} <HelpButton topic="anchor-limits" :label="tr('资源占用', 'Resource usage')" /></h3>
                    <Pairs :items="anchor.resources" />
                  </div>
                </div>
                <Pairs :items="anchor.test" />
                <div class="row wraprow">
                  <small>{{ anchor.note }}</small>
                  <HelpButton topic="anchor-check" :text="tr('帮助', 'Help')" />
                </div>
                <h3>{{ tr('锚定前后业务收益', 'Traffic gain before and after anchoring') }}</h3>
                <Matrix :headers="anchor.comparison.headers" :rows="anchor.comparison.rows" />
                <small>{{ anchor.comparison.note }}</small>
              </template>
            </section>
            <div class="two" :class="{ one: mobile }">
              <section class="panel">
                <h3>{{ tr('运行统计', 'Counters') }}</h3>
                <Pairs :items="activity" />
              </section>
              <section class="panel">
                <h3>{{ tr('目标配置', 'Configuration') }}</h3>
                <Pairs :items="settings" />
              </section>
            </div>
          </div>
          <template v-else-if="s.tab === 1">
            <Seg v-model="s.period" :options="periods.slice(0, s.page === 1 ? 5 : 4)" :index="true" :label="tr('趋势时段', 'Trend period')" />
            <Trend v-for="idx in [0, 3, 1]" :key="idx" group="detail" :rows="[t]" :idx="idx" />
          </template>
          <section class="panel" v-else-if="s.tab === 3"><Events :target="t" :key="t.id" /></section>
        </template>
        <n-alert v-else type="warning">{{ tr('目标已变更', 'Target changed') }}</n-alert>
        <TargetPorts v-if="s.drawer && t && s.tab === 2 && (!s.editor || s.fromDetail)"
          v-show="!s.editor" :key="t.id" :target="t" :side="side" :compact="side || mobile" />
      </div>
      <template #footer v-if="s.editor">
        <div class="row">
          <n-button :disabled="s.busy" @click="close()">{{ tr('取消', 'Cancel') }}</n-button>
          <n-button :disabled="locked || resolving" type="primary" @click="saveEditor()">{{ tr('保存', 'Save') }}</n-button>
        </div>
      </template>
    </n-drawer-content>
  </n-drawer>
</template>
