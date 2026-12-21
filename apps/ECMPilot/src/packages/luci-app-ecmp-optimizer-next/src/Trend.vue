<script setup>
import { tr } from './lang'
import { computed, ref, onMounted, onBeforeUnmount, watch } from 'vue'
import { Table2, Maximize, ChevronDown, ChevronUp, LockKeyhole, LockKeyholeOpen } from 'lucide-vue-next'
import { s, prefs, chartNames, num, unlock } from './store'
import { series, formatVal } from './metrics'
const props = defineProps({
  idx: Number,
  rows: Array,
  slotId: Number,
  port: Object,
  period: Number,
  spec: Object,
  shared: Object,
  group: String,
  big: Boolean,
  solo: Boolean,
})
const collapsed = computed(() => props.slotId != null && prefs.fold[props.slotId])
const model = computed(() => {
  if (props.spec) return props.spec
  if (collapsed.value) return { title: chartNames[props.idx], seq: [], x: [], spans: [] }
  return series(props.idx, props.rows, props.port, props.period, props.shared)
})
const root = ref(null)
const w = ref(580)
const viewport = ref(window.innerHeight)
const height = computed(() => props.big ? Math.max(240, viewport.value * 0.55) : 189)
const hidden = ref([])
const seq = computed(() => model.value.seq.filter((x) => !hidden.value.includes(x.name)))

// Only the chart that initiated a selection may migrate it as the history window moves.
const source = Symbol()
const local = ref(null)
const joined = computed(() => !!model.value.spans.length && !props.solo && !props.big)
const group = computed(() => props.group || 'page-' + s.page)
const range = computed(() => {
  const { spans, step } = model.value
  return { from: spans[0]?.start, to: spans[spans.length - 1]?.end, step }
})
function locate(selection) {
  if (!selection) return -1
  if (!model.value.spans.length) {
    return model.value.labels[selection.index] === selection.label ? selection.index : -1
  }
  if (selection.step !== model.value.step) return -1
  return model.value.spans.findIndex((b) => b.start === selection.start && b.end === selection.end)
}
const current = computed(() => {
  if (!joined.value) return locate(local.value)
  const target = s.linkTime
  if (target?.group !== group.value || target.from !== range.value.from || target.to !== range.value.to)
    return -1
  return locate(target)
})
const fixed = computed(() => current.value >= 0 && (joined.value ? s.locked : local.value?.locked))
function axisWidth(scale, min) {
  if (!scale) return 16
  return Math.max(min, ...scale.ticks.map(({ text }) => 12 + text.length * 7))
}
const left = computed(() => axisWidth(scales.value[0], w.value < 420 ? 43 : 52))
const right = computed(() => w.value - axisWidth(scales.value[1], 50))
const width = computed(() => Math.max(40, right.value - left.value))
const count = computed(() => model.value.x.length)
const bottom = computed(() => height.value - 29)
const step = computed(() => width.value / Math.max(count.value, 1))
const x = (i) => left.value + step.value * (i + 0.5)
const empty = computed(() => !seq.value.some((r) => r.values.some(Number.isFinite)))
const barType = (t) => ['bar', 'stack', 'group'].includes(t)
function scale(axis) {
  const data = seq.value.filter((r) => r.axis === axis)
  const vals = data.flatMap((r) => r.values).filter(Number.isFinite)
  if (!vals.length) return null
  const unit = data[0].unit
  const bar = data.some((d) => barType(d.type))
  if (props.idx === 1 && !axis) {
    for (let i = 0; i < count.value; i++)
      vals.push(data.reduce((sum, d) => sum + (d.values[i] ?? 0), 0))
  }
  const min = Math.min(...vals)
  const max = Math.max(...vals)
  const countAxis = [tr('次', 'count'), tr('个', 'ports')].includes(unit)
  const pad = (max - min || Math.max(Math.abs(max) * 0.02, 0.2)) * 0.14
  let lo = bar ? Math.min(0, min - (min < 0 ? pad : 0)) : min - pad
  let hi = bar ? Math.max(0, max + (max > 0 ? pad : 0)) : max + pad
  if (min >= 0) lo = Math.max(0, lo)
  if (unit === '%' && max <= 100) hi = Math.min(100, hi)
  if (countAxis) {
    lo = Math.floor(lo)
    hi = lo + 4 * Math.max(1, Math.ceil((hi - lo) / 4))
  }
  if (hi <= lo) hi = lo + 1
  const digits = countAxis ? 0 : Math.max(0, Math.min(3, Math.ceil(-Math.log10((hi - lo) / 4))))
  const fmt = (v) => {
    const value = Math.abs(v) >= 10000 ? num(v / 1000, 1) + 'k' : num(v, digits)
    return unit === '%' ? (v === 100 ? '100%' : value + '%') : value
  }
  const y = (v) => bottom.value - ((v - lo) / (hi - lo)) * (bottom.value - 13)
  const ticks = Array.from({ length: 5 }, (_, i) => {
    const value = hi - (hi - lo) * i / 4
    return { y: y(value), text: fmt(value) }
  })
  return { y, ticks }
}
const scales = computed(() => [scale(0), scale(1)])
const marks = computed(() => {
  const display = Math.min(
    count.value,
    Math.max(2, Math.floor(width.value / (model.value.step === 21600000 ? 100 : 65))),
  )
  return Array.from({ length: display }, (_, i) =>
    Math.round((i * (count.value - 1)) / Math.max(1, display - 1)),
  )
})
const paths = computed(() =>
  seq.value.map((d) => {
    const sc = scales.value[d.axis]
    if (!sc) return { ...d, points: [], path: '' }
    const grouped = seq.value.filter((r) => r.type === 'group')
    const points = d.values.map((v, i) => {
      if (!Number.isFinite(v)) return null
      const base = d.type === 'stack' ? seq.value.find((r) => r.type === 'bar')?.values[i] || 0 : 0
      const size =
        d.type === 'group'
          ? Math.min(35, (step.value * 0.78) / grouped.length)
          : Math.min(44, step.value * 0.63)
      const offset = d.type === 'group' ? (grouped.indexOf(d) - 0.5 * (grouped.length - 1)) * size : 0
      return { x: x(i) + offset, y: sc.y(v + base), base: sc.y(base), width: Math.max(1, size - 1), i }
    })
    const path = points.map((p, i) => (!p ? '' : (points[i - 1] ? 'L' : 'M') + p.x + ',' + p.y)).join(' ')
    return { ...d, path, points: points.filter(Boolean) }
  }),
)
const title = computed(() => model.value.labels[current.value])
function clear() {
  if (joined.value && current.value >= 0) unlock()
  local.value = null
}
function set(i, locked = false) {
  if (i < 0 || i >= count.value) return
  const point = model.value.spans[i]
  if (joined.value) {
    s.linkTime = { ...range.value, ...point, group: group.value, source }
    s.locked = locked
  } else {
    local.value = { ...point, step: model.value.step, index: i, label: model.value.labels[i], locked }
  }
}
function track(e, clicked = false) {
  if (!clicked && (e.pointerType === 'touch' || fixed.value || (joined.value && s.locked))) return
  const pos = e.clientX - e.currentTarget.getBoundingClientRect().left
  const i = Math.max(0, Math.min(count.value - 1, Math.floor((pos - left.value) / step.value)))
  if (clicked && fixed.value && i === current.value) clear()
  else set(i, clicked)
}
function key(e) {
  if (e.key === 'Escape' && current.value >= 0) {
    clear()
    e.stopPropagation()
    return
  }
  if (['ArrowLeft', 'ArrowRight', 'Enter', ' '].includes(e.key)) {
    e.preventDefault()
    const delta = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0
    if (!delta && fixed.value) return clear()
    set(
      Math.max(0, Math.min(count.value - 1, current.value < 0 ? count.value - 1 : current.value + delta)),
      true,
    )
  }
}
function flip(name) {
  if (hidden.value.includes(name)) hidden.value = hidden.value.filter((n) => n !== name)
  else if (seq.value.length > 1) hidden.value.push(name)
}
function open(type) {
  // The dialog and its data table use exactly the values visible when opened.
  s.chart = { idx: props.idx, spec: model.value }
  s.modal = type
}
let observer, frame
onMounted(() => {
  observer = new ResizeObserver(([e]) => {
    const width = e.contentRect.width
    cancelAnimationFrame(frame)
    frame = requestAnimationFrame(() => {
      if (width > 0) w.value = width
      viewport.value = window.innerHeight
    })
  })
  observer.observe(root.value)
})
function release() {
  if (s.linkTime?.source === source) unlock()
  local.value = null
}
onBeforeUnmount(() => {
  observer?.disconnect()
  cancelAnimationFrame(frame)
  release()
})
watch(() => [props.idx, collapsed.value], () => {
  hidden.value = []
  release()
})
watch(model, () => {
  if (local.value && locate(local.value) < 0) local.value = null
  const active = s.linkTime
  if (active?.source !== source) return
  if (!joined.value || locate(active) < 0) unlock()
  else if (active.from !== range.value.from || active.to !== range.value.to)
    s.linkTime = { ...active, ...range.value }
})
</script>
<template>
  <n-card class="plot-card" :class="{ big, collapsed }" size="small" :bordered="false">
    <div ref="root">
      <div class="row between">
        <n-dropdown
          to="#ecmp-next"
          v-if="slotId != null"
          trigger="click"
          :options="chartNames.map((label, key) => ({ label, key }))"
          @select="(v) => (prefs.plots[slotId] = v)"
        >
          <button class="plot-title">{{ model.title }} <ChevronDown :size="15" /></button>
        </n-dropdown>
        <h3 v-else>{{ model.title }}</h3>
        <div class="row tight chart-controls">
          <button class="mini-link" v-if="fixed && current >= 0" @click="clear">
            <LockKeyholeOpen :size="14" />{{ tr('解锁', 'Unlock') }}
          </button>
          <IconBtn v-if="!big" :icon="Table2" :label="tr('查看数据', 'Show data')" @click="open(tr('图表数据', 'Chart data'))" />
          <IconBtn v-if="!big" :icon="Maximize" :label="tr('放大图表', 'Chart detail')" @click="open(tr('放大图表', 'Chart detail'))" />
          <IconBtn
            v-if="slotId != null"
            :icon="collapsed ? ChevronDown : ChevronUp"
            :label="collapsed ? tr('展开', 'Expand') : tr('收起', 'Collapse')"
            @click="prefs.fold[slotId] = !collapsed"
          />
        </div>
      </div>
      <template v-if="!collapsed">
        <div class="legend row">
          <button
            v-for="d in model.seq"
            :key="d.name"
            :class="{ muted: hidden.includes(d.name) }"
            :aria-pressed="!hidden.includes(d.name)"
            @click="flip(d.name)"
          >
            <i :style="{ color: d.color }" :class="d.type"></i>{{ d.name }}
          </button>
          <small v-if="idx === 3 || idx === 8">ms</small>
          <small v-if="idx === 6">{{ model.seq[0].unit }}</small>
          <small v-if="idx === 7">MiB</small>
        </div>
        <n-empty v-if="empty" class="blank" :description="model.state || tr('暂无样本', 'No samples')" />
        <div
          v-else
          class="figure"
          tabindex="0"
          role="group"
          :aria-label="model.title"
          aria-keyshortcuts="ArrowLeft ArrowRight Enter Escape"
          @keydown="key"
          @pointermove="track"
          @pointerleave="!fixed && clear()"
          @click="track($event, true)"
        >
          <svg :width="w" :height="height" aria-hidden="true">
            <g v-for="(sc, a) in scales" :key="a">
              <g v-for="(t, i) in sc?.ticks" :key="i">
                <line
                  v-if="!a || !scales[0]"
                  :x1="left"
                  :x2="right"
                  :y1="t.y"
                  :y2="t.y"
                  class="axis"
                  :stroke-dasharray="i === 4 ? '0' : '3 4'"
                />
                <text :x="a ? right + 7 : left - 7" :y="t.y + 4" :text-anchor="a ? 'start' : 'end'">
                  {{ t.text }}
                </text>
              </g>
            </g>
            <text
              v-for="(i, k) in marks"
              :key="i"
              :x="
                Math.min(
                  right - (model.step === 21600000 ? 31 : 14),
                  Math.max(left + (model.step === 21600000 ? 31 : 14), x(i)),
                )
              "
              :y="height - 6"
              text-anchor="middle"
            >
              {{ model.x[i] }}
            </text>
            <g v-for="d in paths" :key="d.name">
              <template v-if="barType(d.type)">
                <rect
                  v-for="p in d.points"
                  :key="p.i"
                  :x="p.x - p.width / 2"
                  :width="p.width"
                  :y="Math.min(p.y, p.base)"
                  :height="Math.abs(p.base - p.y)"
                  rx="1.8"
                  :fill="d.color"
                  :opacity="current === p.i ? 1 : 0.84"
                />
              </template>
              <template v-else>
                <path
                  :d="d.path"
                  fill="none"
                  :stroke="d.color"
                  stroke-width="2.2"
                  :stroke-dasharray="d.type === 'dash' ? '6 4' : '0'"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
                <circle
                  v-for="p in d.points.filter((v) => count < 9 || current === v.i || v.i === count - 1 ||
                    (!Number.isFinite(d.values[v.i - 1]) && !Number.isFinite(d.values[v.i + 1])))"
                  :key="p.i"
                  :cx="p.x"
                  :cy="p.y"
                  :r="current === p.i ? 4 : 2.7"
                  :stroke="d.color"
                  fill="var(--panel)"
                  stroke-width="2"
                />
              </template>
            </g>
            <line
              v-if="current >= 0"
              :x1="x(current)"
              :x2="x(current)"
              y1="8"
              :y2="bottom"
              stroke="var(--muted)"
              stroke-dasharray="4 3"
            />
          </svg>
          <div
            class="tip"
            v-if="current >= 0"
            role="status"
            :style="x(current) > w / 2
              ? { right: Math.max(0, Math.min(w - 198, w - x(current) + 12)) + 'px' }
              : { left: Math.max(0, Math.min(w - 198, x(current) + 12)) + 'px' }"
          >
            <b><LockKeyhole v-if="fixed" :size="12" /> {{ title }}</b>
            <div v-for="a in seq" :key="a.name" class="row between">
              <span><em :style="{ background: a.color }" />{{ a.name }}</span
              ><strong>{{ formatVal(a.values[current], a.unit) }}</strong>
            </div>
          </div>
        </div>
      </template>
    </div>
  </n-card>
</template>
