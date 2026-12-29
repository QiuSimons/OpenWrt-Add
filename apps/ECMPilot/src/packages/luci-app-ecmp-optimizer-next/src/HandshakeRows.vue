<script setup>
import { tr } from './lang'
import { computed, h } from 'vue'
import { stats, widgets, num } from './store'

const props = defineProps({ rows: Array, multiple: Boolean, compact: Boolean })
const events = {
  explore: tr('探索', 'Discovery'), recheck: tr('独立复测', 'Retest'),
  issued: tr('发放', 'Assigned'), optimized: tr('业务使用', 'Traffic'),
}
const points = computed(() => stats.portHistory(props.rows))
const headers = computed(() => {
  const item = props.multiple ? tr('端口', 'Port') : tr('事件', 'Event')
  const rtt = props.multiple ? tr('业务', 'Live') : 'RTT'
  return props.compact
    ? [item + tr(' / 时间', ' / Time'), rtt + tr(' / 复测', ' / Retest'), tr('偏差 / 结果', 'Δ / Result')]
    : [tr('时间', 'Time'), item, tr('近 1 小时复测', 'Retest < 1 h'), rtt, tr('偏差', 'Δ'), tr('结果', 'Result')]
})

function pair(value, hint) {
  return h('div', [h('div', [value]), h('small', [hint])])
}
const rows = computed(() => points.value.map(r => {
  const valid = r.ok !== false && !r.retransmit && r.rtt > 0
  const rtt = valid ? num(r.rtt, r.slow ? 3 : 2) : '—'
  const item = props.multiple ? r.port : events[r.kind] || r.kind
  const time = widgets.stamp(r.at)
  const previous = r.kind === 'optimized' && r.previous != null
    ? h('span', { title: r.previousAt ? widgets.stamp(r.previousAt) : undefined }, num(r.previous, 2)) : '—'
  const delta = r.delta == null ? '—' : (r.delta > 0 ? '+' : '') + num(r.delta, 2)
  const result = h('span', { class: r.ok === false ? 'bad' : r.slow || r.retransmit ? 'caution' : '' }, stats.outcome(r))
  return props.compact ? [pair(item, time), pair(rtt, previous), pair(delta, result)]
    : [time, item, previous, rtt, delta, result]
}))
</script>

<template>
  <div class="row between wraprow">
    <small>{{ tr('偏差 = 业务 − 近 1 小时复测（ms）', 'Δ = live RTT − last valid retest within 1 h (ms)') }}</small>
    <small v-if="points.some(row => row.suspected)">{{ tr('疑似重传仅供参考', 'Timing alone cannot confirm retransmission') }}</small>
  </div>
  <Matrix :class="{ 'handshake-compact': compact }" :headers="headers" :rows="rows" :pages="rows.length > 12 ? 12 : 0" />
</template>
