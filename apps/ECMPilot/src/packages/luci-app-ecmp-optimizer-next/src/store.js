import { tr } from './lang'
import { computed, reactive, watch, markRaw, shallowReactive } from 'vue'
import { syncConfig, beforeSwitch } from './config'
export * from './config'

export const clone = (x) => JSON.parse(JSON.stringify(x))
export const names = [tr('运行概览', 'Overview'), tr('收益分析', 'Gains'), tr('目标管理', 'Targets'), tr('系统监测', 'Monitor'), tr('全局设置', 'Settings')]
export const lines = reactive([])
export const periods = [tr('1 小时', '1 h'), tr('6 小时', '6 h'), tr('24 小时', '24 h'), tr('7 天', '7 d'), tr('30 天', '30 d')]
export const measures = [tr('均值', 'Mean'), tr('中位数', 'Median'), 'P95'],
  states = [tr('优选', 'Live'), tr('观察', 'Observe'), tr('停用', 'Disabled')]
export const dns = [tr('变更提醒', 'Notify'), tr('自动更新', 'Auto-update'), tr('固定 IP', 'Fixed IP')]
export const columns = [
  tr('目标', 'Target'),
  tr('线路', 'WAN'),
  tr('状态', 'State'),
  tr('筛选策略', 'Method'),
  tr('随机 RTT', 'Random RTT'),
  tr('优选 RTT', 'Live RTT'),
  tr('业务收益', 'Traffic gain'),
  tr('探测收益', 'Probe gain'),
  tr('命中率', 'Hit rate'),
  tr('库存', 'Pool'),
  tr('连接', 'Open'),
]
export const chartNames = [
  tr('优化收益趋势', 'RTT gains'),
  tr('业务连接趋势', 'Connections'),
  tr('线路收益对比', 'Gains by WAN'),
  tr('延迟变化趋势', 'RTT over time'),
  tr('端口库存趋势', 'Port pool'),
  tr('连接质量趋势', 'Connection quality'),
  tr('探测开销趋势', 'Probe traffic'),
  tr('资源占用趋势', 'Resource usage'),
]
export const settingsNames = [tr('基础设置', 'General'), tr('探测策略', 'Probes'), tr('端口管理', 'Ports'), tr('资源保护', 'Protection'), tr('数据存储', 'Storage'), tr('维护管理', 'Maintenance')]
export const num = (n, d = 0) =>
  n == null ? '—' : n.toLocaleString('zh-CN', { minimumFractionDigits: d, maximumFractionDigits: d })
export const pct = (x, k = 2) => (x == null ? '—' : num(x, k) + '%')
export const gain = (x) => (x == null ? '—' : (x > 0 ? '+' : '') + pct(x))
export const diff = (x) => (x == null ? '—' : (x >= 0 ? '↓ ' : '↑ ') + num(Math.abs(x), 2) + ' ms')
export const time = (ms) => !ms ? '—' : new Date(ms).toLocaleTimeString('zh-CN', { hour12: false })
export const hhmm = (ms) => time(ms).slice(0, 5)

const prefKey = 'ecmp-optimizer.ui.v1'
const intervals = [5, 10, 30, 60, 0]
let previous
try { previous = JSON.parse(localStorage.getItem(prefKey)) } catch {}
const old = previous || {}
const keep = Array.isArray(old.columns) && old.columns[0] === 0
  ? [...new Set(old.columns)].filter(i => Number.isInteger(i) && columns[i]) : columns.map((_, i) => i)
export const prefs = reactive({
  dark: old.dark ?? matchMedia('(prefers-color-scheme: dark)').matches,
  compact: !!old.compact,
  cards: !!old.cards,
  group: old.group !== false,
  cols: keep,
  plots: [0, 1].map(i => Number.isInteger(old.plots?.[i]) && chartNames[old.plots[i]] ? old.plots[i] : i),
  fold: [0, 1].map(i => !!old.collapsed?.[i]),
  tick: old.tick === 0 ? tr('暂停', 'Paused') : (intervals.includes(old.tick) ? old.tick : 5) + tr(' 秒', ' s'),
  bw: old.businessEqual ? tr('目标等权', 'Equal targets') : tr('连接加权', 'By traffic'),
  pw: old.probeEqual === false ? tr('连接加权', 'By traffic') : tr('目标等权', 'Equal targets'),
})
const quantiles = ['Mean', 'Median', 'P95']
export const s = reactive({
  page: 0, sub: 0, wan: tr('全部线路', 'All WANs'), period: 2, measure: measures[quantiles.indexOf(old.measure)] || measures[0],
  filter: -1, width: window.innerWidth, saved: [], draft: [], settings: {}, conf: {}, versions: [],
  last: null,
  get stamp() { return data('target').receipt?.end * 1000 || null },
  drawer: false, id: -1, tab: 0, full: false, editor: null,
  fromDetail: false, modal: '', selected: [], cmd: '', cmdId: null, linkTime: null, locked: false,
  chart: null, chartRows: null, toast: '', expert: !!old.expert, sortKey: '', desc: false,
  folded: [], q: '', status: tr('全部状态', 'All states'), eventKind: tr('全部事件', 'All events'), selectedPort: null,
  writable: false, busy: false, conflict: false, stale: true, failure: '', inputDirty: false,
  snapshot: {}, refreshing: false,
})
export const options = computed(() => ({
  measure: quantiles[measures.indexOf(s.measure)] || 'Mean',
  businessEqual: prefs.bw === tr('目标等权', 'Equal targets'),
  probeEqual: prefs.pw === tr('目标等权', 'Equal targets'),
}))
watch([prefs, () => s.expert, () => s.measure], () => {
  try {
    localStorage.setItem(prefKey, JSON.stringify({
      dark: prefs.dark, tick: frequency(), group: prefs.group, cards: prefs.cards, compact: prefs.compact,
      columns: prefs.cols, plots: prefs.plots, collapsed: prefs.fold, expert: s.expert, ...options.value,
    }))
  } catch {}
}, { deep: true })

export let stats, widgets
let bridge, lastRead, nextRead, timer, toast, active = false, refreshing
const lineMap = new Map()
const entries = new Map()
const pending = new Map()
let generation = 0
export const isPhone = computed(() => s.width < 700)
export const isActive = () => active
export const locked = computed(() => !can())
export const slow = computed(() => !!s.snapshot.status?.system?.Reduced)
export const statusText = computed(() => {
  const { config, status } = s.snapshot
  if (s.stale) return tr('数据过期', 'Stale')
  if (!config?.main?.enabled) return tr('已停用', 'Disabled')
  if (status?.state !== 'running') return tr('离线', 'Offline')
  if (status.guard) return tr('保护暂停', 'Paused')
  return slow.value ? tr('保护降速', 'Throttled') : tr('运行中', 'Running')
})

export function can(feature = 'manage') {
  const v = s.snapshot
  return active && s.writable && v.api === 1 && v.compatible === true && !!v.features?.manage &&
    !!v.features[feature] && !s.stale && !s.conflict && !s.busy && !v.pending
}

export const lineName = wan => lineMap.get(wan) || wan
export const wanKey = name => [...lineMap].find(([, label]) => label === name)?.[0] || name
function updateLines(snapshot) {
  const pairs = widgets.lineOptions(snapshot)
  lineMap.clear()
  for (const [wan, label] of pairs)
    lineMap.set(wan, pairs.some(([id, value]) => value === label && id !== wan) ? label + ' (' + wan + ')' : label)
  const values = [...lineMap.values()]
  if (values.length !== lines.length || values.some((v, i) => lines[i] !== v)) lines.splice(0, lines.length, ...values)
  if (s.wan !== tr('全部线路', 'All WANs') && !lines.includes(s.wan)) s.wan = tr('全部线路', 'All WANs')
}

export function say(t) {
  s.toast = t
  clearTimeout(toast)
  toast = setTimeout(() => (s.toast = ''), 2600)
}
export function unlock() {
  s.locked = false
  s.linkTime = null
}
watch(() => [s.period, s.wan, s.filter], unlock)
watch(() => s.wan, () => {
  s.filter = -1
  s.selected = []
})
export function go(page, index = 0) {
  s.page = page
  s.sub = index
  s.drawer = false
  s.editor = null
  s.filter = -1
  s.q = ''
  s.status = tr('全部状态', 'All states')
  s.selected = []
  s.folded = []
  s.sortKey = ''
  if (page !== 1) s.period = Math.min(s.period, 3)
  unlock()
  window.scrollTo(0, 0)
}
export function detail(id, tab = 0) {
  s.id = id
  s.tab = tab
  s.editor = null
  s.fromDetail = false
  s.selectedPort = null
  s.drawer = true
  unlock()
}
export async function switchUI() {
  if (active && !s.busy && await beforeSwitch()) bridge.switchUI()
}

export async function request(method, args = {}) {
  if (!active) throw new Error(tr('已离开面板', 'Dashboard closed'))
  const reply = await bridge.request(method, args)
  if (!active) throw new Error(tr('已离开面板', 'Dashboard closed'))
  return reply
}
function identity(kind, target) {
  if (!['ports', 'connections', 'timeline'].includes(kind)) return ''
  const t = s.snapshot.status?.targets?.[target]
  return JSON.stringify([t?.wan, t?.device, t?.address, t?.target, t?.port, s.snapshot.status?.started])
}

// One in-flight paginator per selection, including when an export reuses the visible range.
export async function readRows(method, args) {
  const version = generation
  const route = identity(method, args.target)
  const key = JSON.stringify([version, method, args, route])
  if (pending.has(key)) return pending.get(key)
  const task = (async () => {
    const rows = []
    let { to, offset = 0 } = args
    while (true) {
      if (document.hidden || !active) throw new Error(tr('读取已暂停', 'Paused'))
      const page = await request(method, { ...args, to, offset })
      if (version !== generation || route !== identity(method, args.target)) throw new Error(tr('读取范围已变化', 'Range changed'))
      if (!Array.isArray(page.rows)) throw new Error(tr('数据加载异常，请刷新页面或检查版本兼容性。', 'Incompatible data'))
      rows.push(...page.rows)
      if (page.next == null && !page.cursor) return rows
      const next = page.cursor || { to, offset: page.next }
      if (!Number.isSafeInteger(next.offset) || next.offset < 0 ||
          (page.cursor && (!Number.isSafeInteger(next.to) || next.to <= args.from || next.to > to)) ||
          (next.to === to && next.offset <= offset)) throw new Error(tr('历史数据读取中断，请刷新页面后重试。', 'Invalid pagination'))
      to = next.to
      offset = next.offset
    }
  })()
  pending.set(key, task)
  try { return await task } finally { pending.delete(key) }
}


// The RPC end time clips an aggregation bucket. It is not a commit marker.
// Use actual rows for 15-minute groups and changed counters for larger groups.
// With no comparable group, verify the latest occupied bucket at 15-minute resolution.
async function settlement(entry, rows, query, args) {
  const end = Math.floor((query.to - 1) / 900) * 900
  const base = rows.reduce((latest, row) => row.At < end ? Math.max(latest, row.At) : latest, 0)
  if (!base) return { end: 0 }
  const old = entry.receipt
  const signature = at => JSON.stringify(rows.filter(row => row.At === at).map(row =>
    [row.Target, row.WAN, row.Address, row.Remote, row.Counts, row.Active, row.Ready]))
  if (query.step === 900) {
    // A stop or reload can write a partial interval before the quarter ends.
    if (old?.partialAt === base && old.partial === signature(base)) return old
    return { end: base + 900, partialAt: end, partial: signature(end) }
  }
  const fingerprint = signature(base)
  if (old?.base === base && old.fingerprint !== fingerprint && old.end + 900 === end && base + query.step >= end)
    return { base, fingerprint, end }
  if (old?.base === base && old.fingerprint === fingerprint && old.end === end) return old
  const to = Math.min(end, base + query.step)
  const tail = await readRows('history', {
    kind: 'target', from: Math.max(query.from, base, to - 3600), to, step: 900,
    ...(args.target ? { target: args.target } : {}), ...(args.wan ? { wan: args.wan } : {}),
  })
  const last = tail.reduce((t, row) => Math.max(t, row.At), 0)
  return { base, fingerprint, end: last ? last + 900 : old?.end || 0 }
}

const ttls = { event: 30, ports: 15, connections: 4, timeline: 30, resource: 60 }
export function data(kind, filters = {}, period = s.period) {
  const snap = s.snapshot
  const query = { ...stats.range(snap.now || 0, period), dayStart: snap.day_start }
  if (kind === 'resource' && period === 0) query.step = 60
  if (period === 2 && snap.now - snap.status?.started < 21600) {
    if (kind === 'target') query.step = 900
    if (kind === 'resource') query.step = 300
  }
  if (kind === 'target' && options.value.measure !== 'Mean' && snap.features?.distribution &&
      ((s.page === 0 && prefs.plots.includes(3)) || (s.drawer && s.tab === 1))) filters = { ...filters, bins: true }
  const key = JSON.stringify([kind, filters, period, identity(kind, filters.target)])
  let entry = entries.get(key)
  if (!entry) {
    entry = shallowReactive({ rows: [], query, due: 0, retries: 0, loading: false, loaded: false, error: '', delayed: false })
    if (entries.size >= 18) entries.delete(entries.keys().next().value)
    entries.set(key, entry)
  }
  const now = snap.now
  const quarter = Math.floor(now / 900) * 900
  const elapsed = ttls[kind] ? entry.due <= now : entry.quarter !== quarter || entry.due <= now
  if (active && !entry.loading && elapsed && !document.hidden && !s.stale && now) {
    const { from, to, step } = query
    const args = kind === 'ports' || kind === 'connections' ? filters : { from, to, step, ...filters }
    const historical = ['target', 'event', 'resource', 'daily'].includes(kind)
    if (historical) args.kind = kind
    if (entry.quarter !== quarter) entry.retries = 0
    entry.quarter = quarter
    entry.loading = true
    entry.due = Infinity
    readRows(historical ? 'history' : kind, args).then(async rows => {
      if (entries.get(key) !== entry || !active) return
      const receipt = kind === 'target' ? await settlement(entry, rows, query, args) : null
      if (entries.get(key) !== entry || !active) return
      entry.delayed = !!receipt && receipt.end < quarter && snap.status?.state === 'running' &&
        !!snap.status.started && snap.status.started < quarter && !!s.saved.length
      entry.error = ''
      if (entry.delayed) {
        if (entry.retries++ < 2) entry.due = now + (entry.retries === 1 ? 5 : 15)
        if (entry.loaded && entry.receipt?.end >= receipt.end) return
      }
      entry.receipt = receipt
      entry.rows = rows
      entry.query = query
      entry.loaded = true
      if (ttls[kind]) entry.due = now + ttls[kind]
    }).catch(e => {
      entry.error = e.message
      if (ttls[kind] || entry.retries++ < 2) entry.due = now + 30
    }).finally(() => { entry.loading = false })
  }
  return entry
}

const flow = bytes => bytes == null ? null : bytes / 1048576
function display(t, row) {
  const { live, business, probe, today } = row
  return {
    ...t, t: row.t, station: row, history: row.history, live, todayCounters: today, business, probeStats: probe,
    status: row.state[0], active: row.state[0] === tr('优选', 'Live'), algo: row.method,
    rtt: row.control, opt: row.optimized, probeR: row.recheck,
    b: business.pct, p: probe.pct, delta: business.delta, pdelta: probe.delta, n: business.n, probe: probe.n,
    controlN: row.controlN, optimizedN: row.optimizedN, recheckN: row.recheckN,
    issued: row.issued, fallback: row.fallback, hit: row.hit, success: row.success, coverage: row.coverage,
    today: today?.issued, cap: row.stock, stockN: live.available, conn: live.established,
    flow: today?.probe_tx_bytes != null && today?.probe_rx_bytes != null
      ? flow(today.probe_tx_bytes + today.probe_rx_bytes) : null,
  }
}
function stations(period) {
  const entry = data('target', {}, period)
  const dist = options.value.measure !== 'Mean' && s.snapshot.features?.distribution
    ? data('distribution', {}, period).rows : []
  const list = stats.targets(s.snapshot, s.saved.map(t => t.raw), entry.rows, options.value, dist)
  return list.map((row, i) => display(s.saved[i], row))
}
export const all = computed(() => stations(s.period))
export const scoped = computed(() => all.value.filter(t => s.wan === tr('全部线路', 'All WANs') || t.wan === s.wan))
export const focus = computed(() => all.value.find(t => t.id === s.id))
export function stat(t, period = s.period) {
  return (period === s.period ? all.value : stations(period)).find(row => row.id === t.id)
}
export function total(rows) {
  const v = stats.total(rows.map(t => t.station), options.value)
  return {
    ...v, b: v.business.pct, p: v.probe.pct, delta: v.business.delta, pdelta: v.probe.delta,
    n: v.business.n, probe: v.probe.n, probeStats: v.probe, cap: v.stock, conn: v.connections,
    flow: flow(v.todayFlow), l: v.count,
  }
}
export const byLine = rows => lines
  .map(key => ({ key, rows: rows.filter(t => t.wan === key) }))
  .filter(group => group.rows.length)
  .map(group => ({ ...group, summary: total(group.rows) }))
export const overview = computed(() => total(scoped.value))


const frequency = () => parseInt(prefs.tick, 10) || 0
function schedule() { nextRead = performance.now() + frequency() * 1000 }
watch(() => prefs.tick, schedule)
function checkAge() {
  const { status, now } = s.snapshot
  const age = status?.state === 'running' && status.updated ? (now - status.updated) * 1000 : 0
  s.stale = !now || age + performance.now() - lastRead > 10000
}

function receive(snapshot, force = false) {
  const prior = s.snapshot
  const initial = !prior.now
  const addressChanged = Object.entries(prior.status?.targets || {}).some(([id, live]) =>
    live.address !== snapshot.status?.targets?.[id]?.address)
  if (snapshot.revision !== prior.revision || snapshot.status?.started !== prior.status?.started || initial || addressChanged) {
    generation++
    entries.clear()
  } else if (force) {
    generation++
    for (const [key, entry] of entries) {
      entries.set(key, shallowReactive({ ...entry, loading: false, due: 0, retries: 0 }))
    }
  }
  snapshot.probe_rate ??= snapshot.status?.probe_rate
  lastRead = performance.now()
  s.snapshot = markRaw(snapshot)
  s.last = snapshot.now * 1000
  s.writable = !!bridge.canWrite()
  s.failure = ''
  checkAge()
  updateLines(snapshot)
  syncConfig(snapshot, initial)
}

export async function tick(force = false) {
  if (refreshing) {
    if (!force) return refreshing
    await refreshing
    if (refreshing) return refreshing
  }
  if (!active || (document.hidden || s.busy) && !force) return
  if (force) schedule()
  s.refreshing = true
  refreshing = (async () => {
    try {
      const reply = await request('snapshot')
      if (active) receive(reply, force)
    } catch (e) {
      if (active) s.failure = e.message
    } finally {
      s.refreshing = false
      refreshing = null
    }
  })()
  return refreshing
}
function visibility() {
  if (document.hidden || !active) return
  checkAge()
  if (frequency()) tick(true)
}
function clock() {
  if (document.hidden || !active) return
  checkAge()
  const interval = frequency() * 1000
  const now = performance.now()
  if (interval && now >= nextRead && !refreshing && !s.busy) {
    nextRead += (Math.floor((now - nextRead) / interval) + 1) * interval
    tick()
  }
}
export function start(api, initial) {
  bridge = api
  stats = api.stats
  widgets = api.widgets
  active = true
  s.writable = !!api.canWrite()
  if (initial?.now) receive(initial)
  else s.failure = tr('无法连接服务，请刷新页面或检查服务状态。', 'Dashboard unavailable')
  schedule()
  timer = setInterval(clock, 500)
  document.addEventListener('visibilitychange', visibility)
}
export function stop() {
  active = false
  generation++
  clearInterval(timer)
  clearTimeout(toast)
  document.removeEventListener('visibilitychange', visibility)
  entries.clear()
  pending.clear()
}
