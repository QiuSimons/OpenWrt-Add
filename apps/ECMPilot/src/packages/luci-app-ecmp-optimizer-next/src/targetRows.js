import { tr } from './lang'
import { s, scoped, prefs, byLine } from './store'

export const sortKeys = ['name', 'wan', 'status', 'algo', 'rtt', 'opt', 'b', 'p', 'hit', 'stockN', 'conn']

// The management list contains draft configuration only. Live statistics
// always come from the applied targets, even while their draft is edited.
export function matchingTargets(manage) {
  const rows = manage
    ? s.draft
        .filter((t) => s.wan === tr('全部线路', 'All WANs') || t.wan === s.wan)
        .map((t) => ({ ...t, status: t.state }))
    : scoped.value
  const q = s.q.trim().toLowerCase()
  const matches = rows.filter((t) => {
    if (s.status !== tr('全部状态', 'All states') && s.status !== t.status) return false
    return !q || [t.name, t.domain, t.ip, t.port, t.region, t.tag, t.note, t.wan, t.raw?.name]
      .join(' ').toLowerCase().includes(q)
  })
  const key = s.sortKey
  if (key) matches.sort((a, b) => {
    const x = a[key], y = b[key]
    if (x == null || y == null) return Number(x == null) - Number(y == null)
    return (s.desc ? -1 : 1) * (typeof x === 'number' ? x - y : String(x).localeCompare(String(y), 'zh', { numeric: true }))
  })
  return matches
}

export function targetGroups(rows, manage) {
  if (!prefs.group) return [{ rows }]
  if (!manage) return byLine(rows)
  const groups = new Map()
  for (const row of rows) {
    if (!groups.has(row.wan)) groups.set(row.wan, { key: row.wan, rows: [] })
    groups.get(row.wan).rows.push(row)
  }
  return [...groups.values()]
}

export const endpoint = (t) => (t.ip || tr('待解析', 'Unresolved')) + ':' + t.port
