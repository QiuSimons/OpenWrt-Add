<script setup>
import { tr } from './lang'
import { computed, h, ref } from 'vue'
import { Download, Info } from 'lucide-vue-next'
import {
  s, all, scoped, prefs, lines, periods, measures, byLine, total, num, pct, gain,
  diff, detail, statusText, time, stats, widgets, data, options, isPhone, wanKey, changes, unlock,
} from './store'
import { history, distribution, histogram, decaySeries } from './metrics'
import { HistoryNote, Storage } from './kit'
import Trend from './Trend.vue'

const analysis = [tr('收益总览', 'Summary'), tr('线路对比', 'WANs'), tr('延迟分布', 'Distribution'), tr('质量衰减', 'Aging'), tr('收益排行', 'Ranking')]
const system = [tr('资源监测', 'Resources'), tr('探测开销', 'Probe cost'), tr('运行健康', 'Health'), tr('事件记录', 'Events')]
const mode = ref(0)
const age = ref(0)
const address = ref('')
const rank = ref(tr('业务收益', 'Traffic gain'))
const minimum = ref(0)
const monitor = computed(() => s.page === 3)
const rows = computed(() =>
  monitor.value ? all.value : scoped.value.filter((t) => s.filter === -1 || t.id === s.filter),
)
const source = computed(() => data('target'))
const summary = computed(() => byLine(rows.value))
const sum = computed(() => total(rows.value))
const trend = computed(() => history(rows.value))
const gains = computed(() => [
  [tr('业务收益', 'Traffic gain'), 'bw', sum.value.business, sum.value.optimizedN, tr('握手', 'handshakes'), 'blue'],
  [tr('探测收益', 'Probe gain'), 'pw', sum.value.probeStats, sum.value.recheckN, tr('复测', 'retests'), 'teal'],
])
const anomalies = computed(() => {
  const report = stats.handshakeReport(rows.value, options.value.businessEqual)
  const table = report.rows.map(({ station, abnormal, attempts, rate }) => {
    const name = h('button', { type: 'button', class: 'name-link', title: station.name, onClick: () => detail(station.id) },
      station.name + ':' + station.port)
    const target = isPhone.value ? [h('div', [name, h('div', [h('small', station.wan)])])] : [name, station.wan]
    return [...target, num(abnormal) + ' / ' + num(attempts), pct(rate), pct(stats.ratio(abnormal, report.count))]
  })
  const headers = isPhone.value
    ? [tr('目标 / 线路', 'Target / WAN'), tr('异常 / 尝试', 'Anomalies / Attempts'), tr('异常率', 'Rate'), tr('占比', 'Share')]
    : [tr('目标', 'Target'), tr('线路', 'WAN'), tr('异常 / 尝试', 'Anomalies / Attempts'), tr('目标异常率', 'Target rate'), tr('异常占比', 'Share of anomalies')]
  return { ...report, headers, table }
})
const one = computed(() => rows.value[0])
const distSource = computed(() => {
  if (!one.value || !s.snapshot.features?.distribution) return null
  // If table percentiles already require every target, reuse the same response.
  return data('distribution', options.value.measure === 'Mean' ? { target: one.value.t.name } : {})
})
const available = computed(() =>
  distSource.value?.rows.filter((r) => stats.matches(r, one.value.t)) || [],
)
const current = computed(() => available.value.find((r) => r.Address === address.value) || available.value[0])
const samples = computed(() => distribution(current.value))
const histogramSpec = computed(() => histogram(samples.value, mode.value === 1, isPhone.value, distSource.value))
const box = computed(() => {
  const values = samples.value.flatMap((r) => r.quantiles.slice(0, 5)).filter(Number.isFinite)
  const lo = Math.min(...values)
  const hi = Math.max(...values)
  return (n) => (lo === hi ? 50 : ((n - lo) / (hi - lo)) * 84 + 8) + '%'
})
const decaySource = computed(() => {
  if (!s.snapshot.features?.decay) return null
  const filters = {}
  if (s.filter !== -1) filters.target = s.filter
  if (s.wan !== tr('全部线路', 'All WANs')) filters.wan = wanKey(s.wan)
  return data('decay', filters)
})
const decay = computed(() => {
  const selected = new Map(rows.value.map(({ t }) => [t.name, t]))
  const items = decaySource.value?.rows.filter((r) => {
    const target = selected.get(r.Target)
    return target && stats.matches(r, target)
  }) || []
  return stats.decay(items, age.value ? 'used' : 'verified', options.value)
})
const decaySpec = computed(() => decaySeries(decay.value, decaySource.value))
const rankKey = computed(() => rank.value === tr('业务收益', 'Traffic gain') ? 'b' : 'p')
const ranking = computed(() => {
  const key = rankKey.value
  return rows.value
    .filter((r) => r[key] != null && r[key === 'b' ? 'n' : 'probe'] >= (minimum.value || 0))
    .sort((a, b) => b[key] - a[key])
})
const rankMax = computed(() => Math.max(0, ...ranking.value.map((t) => Math.abs(t[rankKey.value]))))

const status = computed(() => s.snapshot.status || {})
const sys = computed(() => status.value.system || {})
const connectionRate = computed(() => stats.ratio(sys.value.Conntrack, sys.value.Limit))
const resourceHistory = computed(() => history([], true))
const resources = computed(() => {
  const v = sys.value
  const cores = (v.CoreCPU || []).map((n) => ({ n }))
  const bars = [[tr('整机 CPU', 'System CPU'), stats.average(cores, 'n'), '系统负载']]
  if (v.TotalKiB && Number.isFinite(v.AvailableKiB)) {
    bars.push([tr('内存使用', 'Memory usage'), stats.ratio(v.TotalKiB - v.AvailableKiB, v.TotalKiB)])
  }
  for (const [i, value] of (v.SoftIRQ || []).entries())
    bars.push([tr('核 ', 'Core ') + i + tr(' 软中断', ' soft IRQ'), value, '单核软中断'])
  bars.push([tr('连接跟踪', 'Conntrack'), connectionRate.value, '连接跟踪'])
  return bars
})
function limit(key) {
  const item = s.snapshot.policy?.limits?.find(([name]) => name === key)
  if (!item) return ''
  const [low, high] = item[1].split(' / ')
  return low + (low.includes(' ') || !high?.includes(' ') ? '' : ' ' + high.split(' ').pop())
}
function warning(key) {
  const value = limit(key)
  return value ? tr('预警 ', 'Warn ') + value : ''
}
function pressure(key, value) {
  const threshold = parseFloat(limit(key))
  return value != null && value >= threshold ? 'var(--orange)' : 'var(--blue)'
}
const cards = computed(() => {
  const v = sys.value
  const snapshot = s.snapshot
  const current = status.value
  if (s.sub === 0) return [
    [tr('服务单核 CPU', 'Service CPU'), pct(v.ServiceCPU), warning('插件单核')],
    [tr('服务内存占用', 'Service memory'), widgets.size(v.ServiceRSSKiB * 1024), warning('常驻内存')],
    [tr('系统可用内存', 'Available memory'), widgets.size(v.AvailableKiB * 1024), warning('可用内存')],
    [tr('连接跟踪', 'Conntrack'), pct(connectionRate.value, 1), num(v.Conntrack) + ' / ' + num(v.Limit)],
  ]
  return [
    [tr('全局速率', 'Global rate'), num(snapshot.probe_rate, 2), current.probe_spacing_ms > 0
      ? tr('次/秒 · 间隔 ', '/s · interval ') + num(current.probe_spacing_ms) + ' ms' : tr('次/秒', '/s')],
    [tr('当前并发', 'Concurrency'), num(current.inflight) + ' / ' + num(current.probe_limit), tr('进行中 / 上限', 'Active / limit')],
    [tr('今日流量', 'Traffic today'), widgets.size(sum.value.todayFlow), snapshot.today_partial
      ? tr('截至 ', 'Through ') + widgets.stamp(snapshot.today_through, true).slice(0, 5) : tr('发送及接收', 'Sent and received')],
    [tr('今日计量覆盖', 'Metered today'), pct(sum.value.todayCoverage, 1)],
  ]
})
const health = computed(() => {
  const snap = s.snapshot
  const v = status.value
  const targets = Object.values(v.targets || {})
  const config = s.conflict ? tr('存在冲突', 'Conflict') : snap.pending ? tr('其他更改待提交', 'Other pending changes') : changes.value.length ? tr('待应用', 'Pending') : tr('已同步', 'Synced')
  const guard = v.guard ? widgets.reason(v.guard) + tr(' · 暂停', ' · paused') : !v.system ? '—' : v.system.Reduced ? tr('降速中', 'Throttled') : tr('正常', 'Normal')
  return [
    [tr('运行状态', 'Service'), [
      [tr('核心服务', 'Core service'), !v.state ? '—' : v.state === 'running' ? tr('运行中', 'Running') : tr('已停止', 'Stopped')],
      [tr('资源保护', 'Protection'), guard],
      [tr('配置变更', 'Configuration'), snap.config_error || config],
      [tr('界面兼容', 'API'), snap.api === 1 && snap.compatible ? tr('兼容', 'Compatible') : tr('只读', 'Read only')],
      [tr('最近更新', 'Last snapshot'), widgets.stamp(v.updated)],
      [tr('启动时间', 'Started'), widgets.stamp(v.started)],
    ]],
    [tr('优选与回退', 'Assignments and fallback'), [
      [tr('端口冲突', 'Port conflicts'), num(stats.sum(targets, 'conflicts'))],
      [tr('库存用尽', 'Empty pools'), num(targets.filter((t) => t.state === 'live' && t.available === 0).length) + tr(' 个目标', ' targets')],
      [tr('可用端口', 'Available ports'), num(stats.sum(targets.filter((t) => t.state === 'live'), 'available'))],
      [tr('库存不足回退', 'Empty pool'), num(stats.sum(targets, 'fallback_empty'))],
      [tr('未激活回退', 'Inactive'), num(stats.sum(targets, 'fallback_inactive'))],
      [tr('历史存储', 'History storage'), v.history_error || (v.history_error === '' ? tr('正常', 'Normal') : '—')],
    ]],
  ]
})
function chooseTab(n) {
  s.sub = n
  unlock()
}
</script>

<template>
  <div class="subnav">
    <button
      v-for="(n, i) in monitor ? system : analysis"
      :key="n" type="button" :class="{ on: s.sub === i }"
      :aria-pressed="s.sub === i" @click="chooseTab(i)"
    >{{ n }}</button>
  </div>
  <div class="row between filters">
    <div v-if="!monitor" class="row wraprow analysis-filters">
      <Pick v-model="s.wan" :options="[tr('全部线路', 'All WANs'), ...lines]" :width="108" :label="tr('出口线路', 'WAN')" />
      <Pick v-model="s.filter" :filterable="true" :width="146" :label="tr('目标', 'Target')"
        :options="[{ label: tr('全部目标', 'All targets'), value: -1 }, ...scoped.map((t) => ({ label: t.name, value: t.id }))]" />
      <Pick v-model="s.measure" :options="measures" :width="88" :label="tr('统计值', 'Statistic')" />
      <IconBtn :icon="Info" :label="tr('统计口径', 'Metrics')" @click="s.modal = tr('统计口径', 'Metrics')" />
      <HistoryNote v-if="s.sub !== 2 && s.sub !== 3" />
    </div>
    <div v-else-if="!isPhone" class="row">
      <Flag :label="statusText" />
      <span class="hint">{{ tr('最近更新', 'Last snapshot') }} {{ time(status.updated * 1000) }}</span>
    </div>
    <div class="row wraprow">
      <Seg v-if="!monitor || s.sub !== 2" v-model="s.period" :options="periods" :index="true" :label="tr('统计时段', 'Time range')" />
      <n-button @click="s.modal = tr('导出数据', 'Export data')">
        <template #icon><Download :size="15" /></template>{{ tr('导出', 'Export') }}
      </n-button>
    </div>
  </div>
  <n-alert v-if="(!monitor && ![2, 3].includes(s.sub) || monitor && s.sub === 1) && source.error" type="error">
    {{ tr('历史数据读取失败：', 'History unavailable: ') }}{{ source.error }}
  </n-alert>
  <template v-if="!monitor">
    <template v-if="s.sub === 0">
      <div class="two">
        <div class="panel stack" v-for="[title, key, pair, count, type, color] in gains" :key="key">
          <div class="row between">
            <h3>{{ title }}</h3>
            <Pick v-model="prefs[key]" :options="[tr('连接加权', 'By traffic'), tr('目标等权', 'Equal targets')]" :width="138" :label="title + tr('权重', ' weighting')" />
          </div>
          <div class="row wraprow">
            <b class="bigvalue" :class="pair.pct < 0 ? 'bad' : color">{{ gain(pair.pct) }}</b>
            <span v-if="pair.delta != null">{{ diff(pair.delta) }}</span>
            <small class="push" :class="{ caution: pair.n === 1 }">
              {{ pair.n ? (pair.n === 1 ? tr('仅 ', 'Only ') : '') + num(pair.n) + ' / ' + num(count) + tr(' 次', ' ') + type
                : source.loading && !source.loaded ? tr('正在读取', 'Loading') : tr('样本不足', 'Too few samples') }}
            </small>
          </div>
          <small v-if="key === 'bw'">
            {{ tr('中位收益', 'Median gain') }} {{ gain(sum.typical.pct) }}
            <span v-if="sum.typical.n"> · {{ num(sum.typical.n) }} {{ tr('次配对', 'matched samples') }}</span>
          </small>
          <small>{{ tr('样本覆盖', 'Coverage') }} {{ pair.coverage }} / {{ rows.length }} {{ tr('个目标', rows.length === 1 ? 'target' : 'targets') }}</small>
        </div>
      </div>
      <div class="two charts">
        <Trend :idx="0" :rows="rows" :shared="trend" />
        <Trend :idx="1" :rows="rows" :shared="trend" />
      </div>
      <section class="panel stack">
        <div class="row between wraprow">
          <h3>{{ tr('业务握手异常', 'Live handshake anomalies') }}</h3>
          <small v-if="anomalies.covered">
            {{ tr('异常', 'Anomalies') }} {{ num(anomalies.count) }} / {{ num(anomalies.attempts) }}
            · {{ tr('已统计', 'Targets covered') }} {{ anomalies.covered }} / {{ rows.length }}
          </small>
        </div>
        <Matrix v-if="anomalies.table.length" :key="[s.wan, s.filter, s.period].join('/')"
          :class="{ 'handshake-compact handshake-rank': isPhone }" :headers="anomalies.headers"
          :rows="anomalies.table" :pages="anomalies.table.length > 6 ? 6 : 0" />
        <small v-else-if="source.loading && !source.loaded">{{ tr('正在读取', 'Loading') }}</small>
        <small v-else-if="!source.error">{{ anomalies.covered ? tr('已统计目标暂无异常', 'No anomalies in covered targets') : tr('暂无握手统计', 'No handshake statistics') }}</small>
      </section>
      <Trend :idx="5" :rows="rows" :shared="trend" solo />
    </template>
    <template v-else-if="s.sub === 1">
      <Trend :idx="2" :rows="rows" />
      <section class="panel">
        <Matrix :headers="[tr('线路', 'WAN'), tr('目标', 'Target'), tr('业务收益', 'Traffic gain'), tr('探测收益', 'Probe gain'), tr('业务样本', 'Traffic samples'), tr('独立复测', 'Retests'), tr('回退', 'Fallback')]"
          :rows="summary.map(({ key, summary: a }) => [
            key, a.l, gain(a.b), gain(a.p), num(a.n), num(a.probe), num(a.fallback),
          ])" />
      </section>
    </template>
    <template v-else-if="s.sub === 2">
      <n-empty v-if="!s.snapshot.features?.distribution" :description="tr('当前版本缺少分布数据', 'Distribution unavailable on this version')" />
      <n-empty v-else-if="!one" :description="tr('暂无目标', 'No targets')" />
      <template v-else>
        <div class="row wraprow">
          <Seg v-model="mode" :index="true" :options="[tr('直方图', 'Histogram'), tr('累计分布', 'CDF'), tr('箱线图', 'Box plot')]" :label="tr('分布图', 'Distribution')" />
          <Pick v-if="available.length > 1" :model-value="current.Address" :options="available.map(r => r.Address)"
            :width="166" :label="tr('出口地址', 'WAN address')" @update:model-value="v => address = v" />
          <small class="endpoint">{{ one.name }} · {{ one.wan }}</small>
        </div>
        <n-alert v-if="distSource.error" type="error">{{ distSource.error }}</n-alert>
        <n-empty v-if="!current && !distSource.error" :description="distSource.loading ? tr('正在读取', 'Loading') : tr('暂无分布样本', 'No distribution data')" />
        <template v-if="current">
          <Trend v-if="mode !== 2" :idx="10 + mode" :spec="histogramSpec" solo />
          <section v-else class="panel stack">
            <h3>{{ tr('延迟分布 · ms', 'Distribution · ms') }}</h3>
            <div v-for="{name, color, quantiles: q} in samples" :key="name" class="row">
              {{ name }}
              <div v-if="q.slice(0, 5).every(Number.isFinite)" class="boxline" :style="{ '--color': color }">
                <div :style="{ left: box(q[0]), right: 'calc(100% - ' + box(q[4]) + ')' }"></div>
                <i :style="{ left: box(q[1]), right: 'calc(100% - ' + box(q[3]) + ')' }"></i>
                <b :style="{ left: box(q[2]) }"></b>
                <small :style="{ left: box(q[2]) }">{{ num(q[2], 2) }}</small>
              </div>
              <small v-else>{{ tr('样本不足', 'Too few samples') }}</small>
            </div>
          </section>
          <section class="panel">
            <Matrix :headers="[tr('样本 · ms', 'Sample · ms'), tr('最低', 'Min'), 'P25', tr('中位数', 'Median'), 'P75', tr('最高', 'Max'), 'P95', tr('有效数', 'Valid')]"
              :rows="samples.map((r) => [r.name, ...r.quantiles.map(v => num(v, 2)), num(r.n)])" />
          </section>
        </template>
      </template>
    </template>
    <template v-else-if="s.sub === 3">
      <n-empty v-if="!decaySource" :description="tr('当前版本缺少衰减数据', 'Aging unavailable on this version')" />
      <template v-else>
        <Seg v-model="age" :index="true" :options="[tr('距上次验证', 'Since verification'), tr('距上次使用', 'Since use')]" :label="tr('间隔基准', 'Reference time')" />
        <n-alert v-if="decaySource.error" type="error">{{ decaySource.error }}</n-alert>
        <Trend :idx="9" :spec="decaySpec" solo />
        <section class="panel">
          <Matrix :headers="[tr('间隔（分钟）', 'Age (min)'), tr('业务收益', 'Traffic gain'), tr('探测收益', 'Probe gain'), tr('复测通过率', 'Retest pass rate'), tr('RTT 漂移（ms）', 'RTT drift (ms)'), tr('复测数', 'Retests')]"
            :rows="decay.map(r => [r.label, gain(r.business.pct), gain(r.probe.pct), pct(r.pass),
              num(r.drift, 2), num(r.checked)])" />
        </section>
      </template>
    </template>
    <section v-else class="panel stack">
      <div class="row wraprow">
        <Pick v-model="rank" :options="[tr('业务收益', 'Traffic gain'), tr('探测收益', 'Probe gain')]" :width="112" :label="tr('排行依据', 'Rank by')" /> {{ tr('最少样本', 'Min samples') }}
        <n-input-number v-model:value="minimum" :min="0" :precision="0" style="width: 106px"
          :input-props="{ 'aria-label': tr('最少样本', 'Min samples') }" />
      </div>
      <div class="rankrow rank-label">
        <small>#</small><small>{{ tr('目标', 'Target') }}</small><small>{{ tr('线路', 'WAN') }}</small><small class="desk">{{ tr('排序依据 ·', 'Ranked by ·') }} {{ rank }}</small>
        <small>{{ tr('业务收益', 'Traffic gain') }}</small><small>{{ tr('探测收益', 'Probe gain') }}</small>
      </div>
      <div v-for="(r, i) in ranking" :key="r.id" class="rankrow">
        <small>{{ i + 1 }}</small>
        <button type="button" class="name-link" :title="r.name" @click="detail(r.id)">{{ r.name }}</button>
        <small>{{ r.wan }}</small>
        <div class="bar-track">
          <i :style="{ width: rankMax ? Math.abs(r[rankKey]) * 100 / rankMax + '%' : 0,
            background: r[rankKey] < 0 ? 'var(--red)' : rankKey === 'b' ? 'var(--blue)' : 'var(--teal)' }"></i>
        </div>
        <b :class="r.b < 0 ? 'bad' : 'blue'">{{ gain(r.b) }}<small>{{ num(r.n) }} {{ tr('次', 'samples') }}</small></b>
        <b :class="r.p < 0 ? 'bad' : 'teal'">{{ gain(r.p) }}<small>{{ num(r.probe) }} {{ tr('次', 'samples') }}</small></b>
      </div>
      <n-empty v-if="!ranking.length" :description="source.loading && !source.loaded ? tr('正在读取', 'Loading') : tr('暂无匹配样本', 'No matching samples')" />
    </section>
  </template>
  <template v-else>
    <div class="four" v-if="s.sub < 2">
      <div class="panel" v-for="a in cards" :key="a[0]">
        <Tile :label="a[0]" :value="a[1]" :hint="a[2]" />
      </div>
    </div>
    <div class="two resources" v-if="s.sub === 0">
      <div class="stack">
        <n-alert v-if="resourceHistory.source.error" type="error">{{ resourceHistory.source.error }}</n-alert>
        <Trend :idx="7" :shared="resourceHistory" solo />
        <div class="panel stack">
          <h3>{{ tr('资源使用', 'Utilization') }}</h3>
          <div class="meter" v-for="[label, value, key] in resources" :key="label">
            <div class="row between">
              <span>{{ label }}</span><b>{{ pct(value, 1) }}</b>
            </div>
            <n-progress v-if="value != null" type="line" :percentage="Math.min(100, Math.max(0, value))"
              :show-indicator="false" :color="pressure(key, value)" />
          </div>
        </div>
      </div>
      <div class="panel stack">
        <h3>{{ tr('历史存储', 'Storage') }}</h3>
        <Storage />
      </div>
    </div>
    <template v-if="s.sub === 1">
      <Trend :idx="6" :rows="all" :shared="trend" solo />
      <div class="panel">
        <Matrix :headers="[tr('线路', 'WAN'), tr('发送', 'Sent'), tr('接收', 'Received'), tr('复测次数', 'Retests'), tr('计量覆盖', 'Metered')]"
          :rows="summary.map(({ key, summary: a }) => [
            key, widgets.size(a.tx), widgets.size(a.rx), num(a.checked), pct(a.coverage, 1),
          ])" />
      </div>
    </template>
    <div v-if="s.sub === 2" class="two">
      <div class="panel" v-for="[title, items] in health" :key="title">
        <h3>{{ title }}</h3>
        <Pairs :items="items" />
      </div>
    </div>
    <div class="panel" v-if="s.sub === 3"><Events /></div>
  </template>
</template>
