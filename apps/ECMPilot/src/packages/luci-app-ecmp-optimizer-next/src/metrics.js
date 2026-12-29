import { tr } from './lang'
import { s, data, stats, widgets, options, byLine, chartNames, num, pct, hhmm } from './store'

const blue = 'var(--blue)'
const teal = 'var(--teal)'
const orange = 'var(--orange)'
const purple = 'var(--purple)'
const groups = [
  [tr('随机对照', 'Random control'), 'Control', orange],
  [tr('业务优选', 'Live traffic'), 'Optimized', blue],
  [tr('独立复测', 'Retests'), 'Recheck', teal],
]
const finite = Number.isFinite

function line(name, values, color, unit = '%', type = 'line', axis = 0) {
  return { name, values, color, unit, type, axis }
}

// Keep the original bucket boundaries. A rolling query may have partial first and last buckets.
export function history(rows, resource = false, period = s.period) {
  const source = data(resource ? 'resource' : 'target', {}, period)
  const samples = resource ? source.rows : rows.flatMap((t) => t.history)
  const query = source.query
  const points = stats.timeline(samples, query, options.value, resource)
  const step = query.step
  const day = query.dayStart || 0
  const ends = new Map()
  let first = Infinity
  for (const r of samples) {
    const at = day + Math.floor((r.At - day) / step) * step
    first = Math.min(at, first)
    if (r.End > r.At) ends.set(at, Math.max(ends.get(at) || 0, r.End))
  }
  const spans = points.map((_, i) => {
    const at = first + i * step
    const start = Math.max(query.from, at)
    const settled = source.receipt?.end
    const end = Math.min(query.to, ends.get(at) || at + step, settled > start ? settled : Infinity)
    return { start: start * 1000, end: end * 1000 }
  })
  const labels = spans.map(({ start, end }) => {
    const left = widgets.stamp(start / 1000).slice(0, -3)
    const right = widgets.stamp(end / 1000).slice(0, -3)
    return left + tr(' 至 ', ' – ') + (left.slice(0, 5) === right.slice(0, 5) ? right.slice(6) : right)
  })
  return { points, spans, labels, step: step * 1000, source }
}

function frame(title, x, seq, source) {
  const state = source?.error || (source?.loading && !source.loaded ? tr('正在读取', 'Loading') : '')
  return { title, x, seq, labels: x, spans: [], step: 0, state }
}

export function series(idx, rows, port, period, shared) {
  if (idx === 8) return portSeries(rows[0], port, period)
  if (idx === 2) {
    const lines = byLine(rows)
    return frame(chartNames[idx], lines.map((l) => l.key), [
      line(tr('业务收益', 'Traffic gain'), lines.map((l) => l.summary.b), blue, '%', 'group'),
      line(tr('探测收益', 'Probe gain'), lines.map((l) => l.summary.p), teal, '%', 'group'),
    ], data('target'))
  }
  const { points, spans, step, labels, source } = shared || history(rows, idx === 7, period)
  const values = (key) => points.map((p) => p[key])
  let seq
  switch (idx) {
    case 0:
      seq = [
        line(tr('业务收益', 'Traffic gain'), points.map((p) => p.business.pct), blue),
        line(tr('探测收益', 'Probe gain'), points.map((p) => p.probe.pct), teal, '%', 'dash'),
      ]
      break
    case 1:
      seq = [
        line(tr('优选', 'Live'), values('issued'), blue, tr('次', 'count'), 'bar'),
        line(tr('回退', 'Fallback'), values('fallback'), orange, tr('次', 'count'), 'stack'),
        line(tr('命中率', 'Hit rate'), values('hit'), purple, '%', 'line', 1),
      ]
      break
    case 3:
      seq = [
        line(tr('随机 RTT', 'Random RTT'), values('control'), orange, 'ms'),
        line(tr('优选 RTT', 'Live RTT'), values('optimized'), blue, 'ms'),
        line(tr('复测 RTT', 'Retest RTT'), values('recheck'), teal, 'ms', 'dash'),
      ]
      break
    case 4:
      seq = [
        line(tr('库存目标', 'Pool target'), values('stock'), 'var(--muted)', tr('个', 'ports'), 'dash'),
        line(tr('可用', 'Ready'), values('available'), blue, tr('个', 'ports')),
        line(tr('备用', 'Spare'), values('spare'), teal, tr('个', 'ports')),
        line(tr('冷却', 'Cooling'), values('cooling'), orange, tr('个', 'ports')),
        line(tr('待复测', 'Pending'), values('waiting'), purple, tr('个', 'ports')),
      ]
      break
    case 5:
      seq = [
        line(tr('握手成功率', 'Handshake success'), values('success'), blue),
        line(tr('命中率', 'Hit rate'), values('hit'), teal, '%', 'dash'),
      ]
      break
    case 6: {
      const small = points.every((p) => !(p.rx >= 1048576 || p.tx >= 1048576))
      const unit = small ? 'KiB' : 'MiB'
      const amount = (key) => points.map((p) => finite(p[key]) ? p[key] / (small ? 1024 : 1048576) : null)
      seq = [line(tr('发送', 'Sent'), amount('tx'), blue, unit), line(tr('接收', 'Received'), amount('rx'), teal, unit, 'dash')]
      break
    }
    case 7:
      seq = [
        line(tr('单核 CPU', 'Service CPU'), values('cpu'), blue),
        line(tr('内存峰值', 'Peak RSS'), values('rss'), teal, 'MiB', 'line', 1),
      ]
      break
  }
  return { ...frame(chartNames[idx], points.map((p) => p.label), seq, source), labels, spans, step }
}

function portSeries(station, port, period) {
  const source = data('timeline', { target: station.t.name, port: port.n }, period)
  const recent = [...source.rows].sort((a, b) => a.at - b.at)
  const samples = (kind) => recent.map((r) =>
    r.kind === kind && r.ok !== false && !r.retransmit && r.rtt > 0 ? r.rtt : null,
  )
  const seq = [
    line(tr('独立复测', 'Retests'), samples('recheck'), teal, 'ms'),
    line(tr('业务握手', 'Live handshake'), samples('optimized'), blue, 'ms'),
    line(tr('探索', 'Discovery'), samples('explore'), orange, 'ms'),
  ]
  if (recent.some((r) => r.kind === 'summary')) seq.push(line(tr('日均值', 'Daily mean'), samples('summary'), purple, 'ms'))
  const x = recent.map((r) => r.kind === 'summary' ? widgets.stamp(r.at).slice(0, 5) : hhmm(r.at * 1000))
  const labels = recent.map((r) => r.kind === 'summary' ? widgets.stamp(r.at).slice(0, 5) : widgets.stamp(r.at))
  return { ...frame(tr('历史 RTT', 'RTT history'), x, seq, source), labels }
}

export function decaySeries(points, source) {
  return frame(tr('间隔（分钟）', 'Age (min)'), points.map((p) => p.label), [
    line(tr('业务收益', 'Traffic gain'), points.map((p) => p.business.pct), blue),
    line(tr('探测收益', 'Probe gain'), points.map((p) => p.probe.pct), teal, '%', 'dash'),
    line(tr('复测通过率', 'Retest pass rate'), points.map((p) => p.pass), purple, '%', 'line', 1),
  ], source)
}

export function distribution(row) {
  return groups.map(([name, key, color]) => {
    const sample = row?.[key]
    const n = sample?.N
    const bins = n > 0 && sample.Covered === n ? new Map(sample.Bins) : new Map()
    if ([...bins.values()].reduce((a, b) => a + b, 0) !== n) bins.clear()
    const quantiles = ['Min', 'P25', 'Median', 'P75', 'Max', 'P95'].map((q) => n > 0 ? sample[q] : null)
    return { name, color, n, bins, quantiles }
  })
}

// Combine adjacent display bins only. Percentiles always come from the selected endpoint's RPC row.
export function histogram(groups, cumulative, phone, source) {
  const x = [...new Set(groups.flatMap((g) => [...g.bins.keys()]))].filter(finite).sort((a, b) => a - b)
  const stride = Math.max(1, Math.ceil(x.length / (phone ? 18 : 48)))
  const ranges = []
  for (let i = 0; i < x.length; i += stride) ranges.push(x.slice(i, i + stride))
  const seq = groups.map(({ name, n, bins, color }) => {
    let count = 0
    const values = ranges.map((range) => {
      if (!bins.size) return null
      const size = range.reduce((a, rtt) => a + (bins.get(rtt) || 0), 0)
      count += size
      return stats.ratio(cumulative ? count : size, n)
    })
    return line(name, values, color, '%', cumulative ? 'line' : 'group')
  })
  const labels = ranges.map((range) => {
    const end = num(range[range.length - 1], 2)
    if (cumulative) return '≤ ' + end + ' ms'
    return (range.length > 1 ? num(range[0], 2) + ' – ' : '') + end + ' ms'
  })
  const marks = ranges.map((range) => num(range[range.length - 1], 2))
  return { ...frame(cumulative ? tr('累计分布 · ms', 'CDF · ms') : tr('延迟直方图 · ms', 'RTT histogram · ms'), marks, seq, source), labels }
}

export function formatVal(x, unit) {
  if (!finite(x)) return '—'
  if (unit === '%') return pct(x)
  const digits = [tr('次', 'count'), tr('个', 'ports')].includes(unit) ? 0 : unit === 'MiB' ? 3 : 2
  return num(x, digits) + ' ' + unit
}

export function sparkline(values) {
  const valid = values.filter(finite)
  if (valid.length < 2) return []
  const low = Math.min(...valid)
  const span = Math.max(...valid) - low
  const segments = []
  let line = ''
  let first
  values.forEach((value, i) => {
    if (!finite(value)) return
    const x = (1 + 98 * i / (values.length - 1)).toFixed(1)
    const y = span === 0 ? 18 : (33 - 29 * (value - low) / span).toFixed(1)
    if (!line) first = x
    line += (line ? 'L' : 'M') + x + ',' + y
    if (!finite(values[i + 1])) {
      if (first !== x) segments.push({ line, fill: line + 'L' + x + ',36L' + first + ',36Z' })
      line = ''
    }
  })
  return segments
}
