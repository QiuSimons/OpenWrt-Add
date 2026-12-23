import { tr } from './lang'
// Export the same matched rows and weighting rules as the on-screen totals.
export function exportRows(rows, query, options, snapshot, stats, weights) {
  const { fields, redact, byTarget, byTime, costs } = options
  const groups = stats.groupBy(rows, (r) => JSON.stringify([
    r.WAN, byTarget && r.Target, byTarget && r.Remote, byTime && r.At,
  ]))
  const targets = new Map(snapshot.config.targets.map((t) => [t.name, t]))
  const lines = new Map((snapshot.wans || []).map((w) => [w.wan, w.label]))
  return Array.from(groups.values(), (items) => {
    const first = items[0]
    const site = targets.get(first.Target)
    const matched = site && stats.matches(first, site)
    const title = matched ? site.domain || site.address || site.label || site.name : first.Remote || first.Target
    const total = stats.summary(items, weights)
    const from = byTime ? first.At : query.from
    const to = byTime ? first.End ?? Math.min(query.to, first.At + query.step) : query.to
    const row = {
      开始时间: new Date(from * 1000).toISOString(),
      结束时间: new Date(to * 1000).toISOString(),
      线路: lines.get(first.WAN) || first.WAN,
      目标: byTarget ? title : new Set(items.map((item) => item.Target)).size,
    }
    if (!redact) row.出口地址 = [...new Set(items.map((r) => r.Address).filter(Boolean))].join(' ')
    if (costs) return Object.assign(row, {
      发送字节: total.tx,
      接收字节: total.rx,
      已计量: total.accounted,
      探测次数: total.attempts,
      '覆盖率（%）': total.coverage,
    })
    if (fields.includes(tr('收益', 'Gain'))) Object.assign(row, {
      '业务收益（%）': total.business.pct,
      '业务收益（ms）': total.business.delta,
      '探测收益（%）': total.probe.pct,
      '探测收益（ms）': total.probe.delta,
    })
    if (fields.includes(tr('样本', 'Samples'))) Object.assign(row, {
      业务样本: total.business.n,
      独立复测: total.probe.n,
      随机对照: total.controlN,
      业务覆盖: total.business.coverage,
      探测覆盖: total.probe.coverage,
    })
    if (fields.includes(tr('发放', 'Assignments'))) Object.assign(row, {
      优选分配: total.issued,
      库存不足回退: total.empty,
      未激活回退: total.inactive,
      '命中率（%）': total.hit,
    })
    return row
  })
}

function csvCell(value) {
  let text = String(value ?? '')
  if (typeof value === 'string' && (/^[\s\u0000-\u001f\u007f]*[=+@\-＝＋＠－]/u.test(text) || /^[\r\n\t]/.test(text)))
    text = "'" + text
  return '"' + text.replace(/"/g, '""') + '"'
}

export function download(rows, format) {
  const csv = format === 'CSV'
  const text = csv
    ? '\uFEFF' + [Object.keys(rows[0]), ...rows.map(Object.values)].map((r) => r.map(csvCell).join(',')).join('\r\n')
    : JSON.stringify(rows, null, 2)
  const type = csv ? 'text/csv' : 'application/json'
  const href = URL.createObjectURL(new Blob([text], { type: type + ';charset=utf-8' }))
  const a = document.createElement('a')
  a.href = href
  a.download = 'ecmp-' + Date.now() + '.' + format.toLowerCase()
  a.click()
  setTimeout(() => URL.revokeObjectURL(href), 60000)
}
