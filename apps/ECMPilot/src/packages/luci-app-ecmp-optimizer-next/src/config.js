import { tr } from './lang'
import { computed, ref, watch } from 'vue'
import { s, states, clone, can, isActive, lineName, wanKey, request, tick, say, stats } from './store'

const draftKey = 'ecmp-optimizer.draft.v1'
const controls = /[\u0000-\u001f\u007f-\u009f]/
export const domainOf = (value) => value.trim().toLowerCase().replace(/\.$/, '')
const validText = (value, limit) => !controls.test(value) && Array.from(value).length <= limit

// Upstream NAT is allowed on the WAN. The remote service must be public.
export function wanIP(address) {
  if (typeof address !== 'string') return false
  const parts = address.split('.')
  if (parts.length !== 4 || !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && +p <= 255)) return false
  const [a, b] = parts.map(Number)
  return a > 0 && a < 224 && a !== 127 && !(a === 169 && b === 254)
}

export function goodIP(address) {
  if (!wanIP(address)) return false
  const [a, b, c] = address.split('.').map(Number)
  if (a === 10 || (a === 100 && b >= 64 && b <= 127)) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 192 && (b === 168 || (b === 0 && [0, 2].includes(c)) || (b === 88 && c === 99))) return false
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false
  return !(a === 203 && b === 0 && c === 113)
}

export function goodDomain(domain) {
  return domain.length <= 253 && domain.includes('.') && !/\.\d+$/.test(domain) &&
    domain.split('.').every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
}

// Ordinary intervals must be ordered and disjoint. Preferred exclusions are a union.
function portError(input, preferred, minimum = 1) {
  if (!input) return ''
  const min = preferred ? 61000 : 1024
  const max = preferred ? 65535 : 60999
  const intervals = []
  let last = min - 1
  if (controls.test(input)) return tr('端口列表包含无法识别的特殊字符，请检查后重新输入。', 'Remove control characters')
  for (const part of input.split(',')) {
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(part.trim())
    if (!m) return tr('请用英文逗号分隔端口或区间', 'Separate ports or ranges with commas')
    const first = +m[1], end = +(m[2] ?? m[1])
    if (first < min || end > max || first > end) return tr('端口范围需在 ', 'Port range ') + min + tr(' 至 ', '–') + max + tr(' 之间', '')
    if (!preferred && first <= last) return tr('普通端口请按从小到大排列，且区间不能重叠。', 'Sort ordinary ports and remove overlaps')
    intervals.push([first, end])
    last = end
  }
  let remaining = max - min + 1
  last = min - 1
  for (const [first, end] of intervals.sort((a, b) => a[0] - b[0])) {
    remaining -= Math.max(0, end - Math.max(last, first - 1))
    last = Math.max(last, end)
  }
  if (remaining >= minimum) return ''
  return preferred
    ? tr('至少保留 ', 'Reserve at least ') + minimum + tr(' 个优选端口', ' preferred ports')
    : tr('至少保留 1 个普通端口', 'Reserve at least 1 ordinary port')
}

const fieldLabels = {
  name: tr('标识', 'ID'), label: tr('目标名称', 'Target name'), enabled: tr('启用', 'Enabled'), mode: tr('运行方式', 'Mode'), domain: tr('域名', 'Domain'), address: tr('目标地址', 'Endpoint'),
  port: tr('目标端口', 'Remote port'), wan: tr('线路', 'WAN'), device: tr('设备', 'Device'), strategy: tr('筛选策略', 'Selection'), stock: tr('库存下限', 'Pool floor'), dns: tr('地址策略', 'DNS policy'),
  high_performance: tr('高性能模式', 'High performance'), dns_interval: tr('检查间隔', 'Interval'), region: tr('地区', 'Region'), tags: tr('标签', 'Tags'), note: tr('备注', 'Notes'), exclude_ports: tr('普通端口排除', 'Excluded ordinary ports'),
  exclude_preferred_ports: tr('优选端口排除', 'Excluded preferred ports'), add: tr('新增', 'Add'), delete: tr('删除', 'Delete'),
}
const modeLabels = { live: tr('优选', 'Live'), observe: tr('观察', 'Observe'), pilot: tr('受控验证', 'Pilot') }
const dnsLabels = { notify: tr('变更提醒', 'Notify'), auto: tr('自动更新', 'Auto-update'), fixed: tr('固定 IP', 'Fixed IP') }
const strategyLabels = { auto: tr('自动', 'Auto'), percentile: tr('百分位', 'Top 20%') }
const issueLabels = {
  changed: tr('地址变更', 'Address change'), multiple: tr('多地址', 'Multiple IPs'), invalid: tr('地址不可用', 'Invalid address'), failed: tr('解析失败', 'DNS failed'),
  conflict: tr('地址冲突', 'Address conflict'), awaiting: tr('待复核', 'Pending'), updated: tr('已更新', 'Updated'),
}
export function changeValue(field, value) {
  if (value == null || value === '') return '—'
  if (typeof value === 'boolean') return value ? tr('是', 'Yes') : tr('否', 'No')
  if (Array.isArray(value)) return value.join('、') || '—'
  if (field === 'stock' && !value) return tr('继承', 'Inherit')
  if (field === 'dns_interval') return value + tr(' 分钟', ' min')
  const options = { mode: modeLabels, dns: dnsLabels, strategy: strategyLabels, anchor_mode: stats.anchor.modes }
  return options[field]?.[value] || String(value)
}

export function changeDetail(change) {
  const { target, field, before, after } = change
  const label = key => stats.anchor.labels[key] || fieldLabels[key] || key
  const title = (target === 'main' ? tr('全局设置', 'Settings') : target) + ' · ' + label(field)
  const value = field === 'add' ? after : field === 'delete' ? before : null
  const items = value
    ? Object.entries(value)
        .filter(([k, v]) => k !== 'name' && v !== '' && v != null && (!Array.isArray(v) || v.length))
        .map(([k, v]) => [label(k), changeValue(k, v)])
    : [[tr('当前', 'Current'), changeValue(field, before)], [tr('待应用', 'Pending'), changeValue(field, after)]]
  return { title, items }
}

function validateTarget(t, targets, previous) {
  const errors = {}
  if (!t.wan || !t.device) errors.wan = tr('请选择出口线路', 'Select a WAN')
  if (t.domain && !goodDomain(t.domain)) errors.domain = tr('请输入有效域名', 'Enter a valid domain')
  if (!t.domain && t.dns !== 'fixed') errors.domain = tr('请填写域名或选择固定 IP', 'Enter a domain or select Fixed IP')
  if ((t.dns === 'fixed' || t.address) && !goodIP(t.address)) errors.address = tr('请填写有效公网 IPv4', 'Enter a public IPv4 address')
  if (!Number.isInteger(t.port) || t.port < 1 || t.port > 65535) errors.port = tr('端口范围需在 1 至 65535 之间', 'Port range 1–65535')
  const omit = portError(t.exclude_ports, false)
  if (omit) errors.exclude_ports = omit
  if (targets.some((x) => x !== previous && x.device === t.device && x.port === t.port &&
    (t.address ? x.address === t.address : !x.address && t.domain && x.domain === t.domain)))
    errors.port = tr('同一出口的目标和端口重复', 'Duplicate endpoint on this WAN')
  for (const [key, limit] of Object.entries({ label: 64, region: 32, note: 256 }))
    if (!validText(t[key], limit)) errors[key] = tr('不超过 ', 'Max ') + limit + tr(' 个字符，且不可换行。', ' characters without control characters')
  if (t.tags.length > 16 || t.tags.some((tag) => !tag.trim() || !validText(tag, 24)))
    errors.tags = tr('最多添加 16 个标签，每个不超过 24 个字符。', 'Up to 16 tags, 24 characters each')
  return { ...errors, ...stats.anchor.validate(t, targets, previous) }
}

// Keep the RPC shape in session storage so the classic UI can resume the same draft.
// Draft-only rows get an internal id. Only preview can allocate a real UCI name.
let nextId = 0
let baseRevision = ''
let latestRevision = ''
let persisted = ''
let awaitingCleanSnapshot = false
let applying = false
const preview = ref(null)
const action = ref(null)
export const activeAction = computed(() => action.value)
export const previewChanges = computed(() => preview.value?.changes || [])
export const setupPreview = computed(() => preview.value?.setup)
export const editorErrors = ref({})
export const resolving = ref(false)
export const dnsLocked = computed(() => resolving.value || !can('dns'))
const editorBase = ref('')
export const editorDirty = computed(() => !!s.editor && JSON.stringify(s.editor) !== editorBase.value)
let stopEditor
let lookupId = 0

const modeState = (mode) => mode === 'pilot' ? tr('受控验证', 'Pilot') : modeLabels[mode] || tr('优选', 'Live')
export const stateOptions = computed(() => s.editor?.raw.mode === 'pilot' ? [...states, tr('受控验证', 'Pilot')] : states)
export const lineOptions = computed(() => {
  const list = (s.snapshot.wans || []).map((w) => ({
    value: lineName(w.wan), label: lineName(w.wan) + ' · ' + w.device,
  }))
  const row = s.editor
  if (row?.wan && !list.some((v) => v.value === row.wan))
    list.push({ label: row.wan + ' · ' + row.raw.device, value: row.wan, disabled: true })
  return list
})

function mainView(main) {
  return {
    high_performance: +!!main.high_performance,
    service: main.enabled ? tr('启用', 'Enabled') : tr('停用', 'Disabled'),
    stock: String(main.stock ?? ''),
    dns: String(main.dns_interval ?? ''),
    exclude: main.exclude_preferred_ports || '',
    anchor_limit: main.anchor_limit ?? stats.anchor.limits.anchor_limit.initial,
    anchor_wan_limit: main.anchor_wan_limit ?? stats.anchor.limits.anchor_wan_limit.initial,
  }
}

function rawMain(view) {
  return {
    high_performance: !!view.high_performance,
    enabled: view.service === tr('启用', 'Enabled'),
    stock: +view.stock,
    dns_interval: +view.dns,
    exclude_preferred_ports: view.exclude.trim(),
    anchor_limit: view.anchor_limit,
    anchor_wan_limit: view.anchor_wan_limit,
  }
}

function targetView(raw, id = raw.name || '@' + ++nextId) {
  return {
    raw, id, name: raw.label || raw.name || raw.domain || raw.address,
    wan: lineName(raw.wan), domain: raw.domain || '', port: raw.port, ip: raw.address || '',
    state: raw.enabled ? modeState(raw.mode) : tr('停用', 'Disabled'),
    dns: dnsLabels[raw.dns] || '—',
    method: strategyLabels[raw.strategy] || '—', stock: raw.stock ?? 0,
    omit: raw.exclude_ports || '', region: raw.region || '', note: raw.note || '',
    tag: (raw.tags || []).join(','),
    anchor_enabled: +!!raw.anchor_enabled,
    anchor: raw.anchor || '',
    anchor_mode: raw.anchor_mode || 'idle',
    anchor_key: raw.anchor_key || '',
    anchor_check: raw.anchor_check || '',
  }
}

function blank(wan) {
  const key = wanKey(wan)
  const device = s.snapshot.wans?.find((w) => w.wan === key)?.device || ''
  return {
    name: '', label: '', wan: key || '', device, domain: '', address: '', port: 443,
    enabled: true, mode: 'live', dns: 'notify', strategy: 'auto', stock: 0,
    exclude_ports: '', region: '', note: '', tags: [], ...stats.anchor.defaults,
  }
}

export function observationTarget(wan, address, port, domain) {
  const target = {
    ...blank(lineName(wan)), address, domain, port, mode: 'observe',
    label: domain && domain.length <= 64 ? domain : address, dns: domain ? 'notify' : 'fixed',
  }
  const errors = validateTarget(target, draftConfig.value.targets)
  return { target, error: Object.values(errors)[0] || excludeError.value }
}

export function defaultLine() {
  return lineOptions.value.find((w) => w.value === s.wan)?.value || lineOptions.value[0]?.value || ''
}

function same(a, b) {
  return JSON.stringify(a) === JSON.stringify(b)
}

const draftConfig = computed(() => ({
  main: rawMain(s.conf),
  targets: s.draft.map((t) => t.raw),
}))

export const changes = computed(() => {
  const list = []
  function compare(target, old, next) {
    for (const [field, after] of Object.entries(next)) {
      const before = old[field]
      if (!same(before, after)) list.push({ target, field, before, after })
    }
  }
  if (!s.settings.service || !s.conf.service) return list
  compare('main', rawMain(s.settings), draftConfig.value.main)
  const saved = new Map(s.saved.map((t) => [t.id, t.raw]))
  for (const t of s.draft) {
    if (saved.has(t.id)) compare(t.id, saved.get(t.id), t.raw)
    else list.push({ target: t.raw.name || t.name, field: 'add', after: t.raw })
    saved.delete(t.id)
  }
  for (const [target, before] of saved) list.push({ target, field: 'delete', before })
  return list
})
export const excludeError = computed(() => portError(
  s.conf.exclude, true, Math.max(96, +s.conf.stock, ...s.draft.map((t) => t.stock)),
))

function validConfig(config) {
  return !!config?.main && Array.isArray(config.targets) &&
    config.targets.every((t) => t && typeof t.name === 'string' && Array.isArray(t.tags))
}

function loadDraft(config, revision) {
  baseRevision = revision
  s.conf = mainView(config.main)
  s.draft = clone(config.targets).map((raw) => targetView(raw))
  s.selected = []
  s.conflict = revision !== latestRevision
  if (preview.value?.setup && !applying) {
    s.modal = ''
    say(tr('配置已更新，请重新检查', 'Configuration changed. Check again.'))
  }
  preview.value = null
}

function setBase(config) {
  s.saved = config.targets.map((t) => targetView(t))
  s.settings = mainView(config.main)
}

function serialized() {
  return changes.value.length || s.conflict
    ? JSON.stringify({ revision: baseRevision, config: draftConfig.value })
    : ''
}

export function syncConfig(snapshot, initial = false) {
  if (initial) {
    stopEditor?.()
    lookupId++
    resolving.value = false
    preview.value = action.value = null
    baseRevision = latestRevision = persisted = ''
    s.conflict = s.inputDirty = applying = false
    awaitingCleanSnapshot = false
  }
  const { config, revision } = snapshot
  if (applying || !config?.main || !Array.isArray(config.targets)) return
  // ubus may expose another session's pending values under the unchanged disk
  // revision. Keep an existing clean base, or reload it once the delta clears.
  if (!initial && latestRevision && (snapshot.config_error || snapshot.pending)) return
  if (!initial && latestRevision === revision && !awaitingCleanSnapshot) return
  const readSession = initial || awaitingCleanSnapshot
  awaitingCleanSnapshot = !!snapshot.pending
  const preserve = !initial && (changes.value.length || s.conflict || s.editor || s.inputDirty || action.value)
  latestRevision = revision
  setBase(config)
  if (preserve) {
    s.conflict = true
    return
  }
  loadDraft(config, revision)
  if (readSession && !snapshot.pending && revision && snapshot.features?.manage && s.writable) {
    try {
      const item = JSON.parse(sessionStorage.getItem(draftKey))
      if (item?.revision && validConfig(item.config)) {
        loadDraft(item.config, item.revision)
        persisted = serialized()
      }
    } catch {}
  }
}

function guard(feature = 'manage') {
  if (s.conflict || baseRevision !== s.snapshot.revision) {
    say(tr('配置已变更，请核对草稿', 'Configuration changed. Review draft.'))
    return false
  }
  if (can(feature)) return true
  say(s.snapshot.pending ? tr('系统中有未提交的配置，请先处理后再试。', 'Pending changes') : tr('当前仅可查看', 'Read only'))
  return false
}

function persist() {
  const text = serialized()
  try {
    if (text) sessionStorage.setItem(draftKey, text)
    else sessionStorage.removeItem(draftKey)
    persisted = text
    return true
  } catch {
    say(tr('草稿仅保留在当前页面', 'Draft kept in this page only'))
    return false
  }
}

export function saveDraft(silent = false) {
  if (!guard() || s.editor || s.inputDirty) return false
  for (const key of Object.keys(stats.anchor.limits)) {
    const error = stats.anchor.limitError(key, s.conf[key])
    if (!error) continue
    s.page = 4
    s.sub = 0
    say(stats.anchor.labels[key] + ' · ' + error)
    return false
  }
  if (excludeError.value) {
    s.page = 4
    s.sub = 2
    say(excludeError.value)
    return false
  }
  if (persist() && !silent) say(changes.value.length ? tr('已保存草稿', 'Draft saved') : tr('没有新更改', 'No changes'))
  return true
}

export function beforeSwitch() {
  if (s.busy) {
    say(tr('操作进行中，请稍候', 'Operation in progress'))
    return false
  }
  const dirty = s.inputDirty || editorDirty.value || serialized() !== persisted
  return !dirty || window.confirm(tr('当前有未保存的更改，确认放弃吗？', 'Discard unsaved input?'))
}

export function resetDraft() {
  if (!s.busy && (changes.value.length || s.conflict)) s.modal = tr('重置草稿', 'Reset draft')
}

export function discardDraft() {
  if (s.busy || s.modal !== tr('重置草稿', 'Reset draft') || !s.settings.service) return
  loadDraft({ main: rawMain(s.settings), targets: s.saved.map((t) => t.raw) }, latestRevision)
  persist()
  dismiss()
}

const formKey = {
  label: 'name', address: 'ip', device: 'wan', enabled: 'state',
  mode: 'state', strategy: 'method', exclude_ports: 'omit', tags: 'tag',
}
function showErrors(errors) {
  editorErrors.value = Object.fromEntries(
    Object.entries(errors).map(([key, text]) => [formKey[key] || key, text]),
  )
}

export function edit(target) {
  if (!guard()) return
  const row = target && s.draft.find((t) => t.id === target.id)
  if (target && !row) return say(tr('目标已移出草稿', 'Target removed from draft'))
  stopEditor?.()
  const raw = row ? clone(row.raw) : blank(defaultLine())
  s.fromDetail = s.drawer && s.id === row?.id
  s.id = row?.id ?? -1
  s.editor = { ...targetView(raw, row?.id), name: raw.label }
  s.drawer = true
  editorErrors.value = {}
  editorBase.value = JSON.stringify(s.editor)
  const t = s.editor
  stopEditor = watch(() => ({ ...t }), (next, previous) => {
    for (const field in editorErrors.value)
      if (next[field] !== previous[field]) delete editorErrors.value[field]
    if (next.domain !== previous.domain || next.dns !== previous.dns) {
      cancelLookup()
      const domain = domainOf(t.domain)
      if (t.dns !== dnsLabels.fixed && (domain !== domainOf(previous.domain) || !goodIP(t.ip)))
        t.ip = domain === raw.domain ? raw.address : ''
    }
    s.inputDirty = editorDirty.value
  }, { flush: 'sync' })
}

export function leaveEditor() {
  stopEditor?.()
  stopEditor = null
  cancelLookup()
  s.editor = null
  s.inputDirty = false
  if (!s.fromDetail) s.drawer = false
}

function formTarget(t) {
  const raw = t.raw
  const wan = wanKey(t.wan)
  const device = s.snapshot.wans?.find((w) => w.wan === wan)?.device || (wan === raw.wan ? raw.device : '')
  const tags = t.tag === raw.tags.join(',')
    ? raw.tags
    : t.tag.split(/[,，]/).map((tag) => tag.trim()).filter(Boolean)
  return {
    ...raw, wan, device, port: t.port, stock: t.stock, tags, label: t.name.trim(),
    domain: domainOf(t.domain), address: t.ip.trim(), region: t.region.trim(),
    note: t.note.trim(), exclude_ports: t.omit.trim(),
    anchor_enabled: !!t.anchor_enabled, anchor: t.anchor.trim(), anchor_mode: t.anchor_mode,
    anchor_key: t.anchor_key.trim(), anchor_check: t.anchor_check.trim(),
    enabled: t.state !== tr('停用', 'Disabled'),
    mode: t.state === tr('停用', 'Disabled') ? raw.mode : t.state === tr('受控验证', 'Pilot') ? 'pilot' : t.state === tr('观察', 'Observe') ? 'observe' : 'live',
    strategy: t.method === strategyLabels.percentile ? 'percentile' : 'auto',
    dns: Object.keys(dnsLabels).find((k) => dnsLabels[k] === t.dns),
  }
}

export function saveEditor() {
  if (!guard() || resolving.value || !s.editor) return false
  const t = formTarget(s.editor)
  const i = s.draft.findIndex((v) => v.id === s.editor.id)
  const errors = validateTarget(t, draftConfig.value.targets, s.draft[i]?.raw)
  if (t.stock && portError(s.conf.exclude, true, t.stock)) errors.stock = tr('可用优选端口不足', 'Too few preferred ports')
  showErrors(errors)
  if (Object.keys(errors).length) return false
  const row = targetView(t, s.editor.id)
  if (i < 0) s.draft.push(row)
  else s.draft[i] = row
  leaveEditor()
  saveDraft()
  return true
}

export function importRows(text, wan) {
  const rows = []
  const targets = [...draftConfig.value.targets]
  text.split(/\r?\n/).forEach((line, i) => {
    const raw = line.trim()
    if (!raw) return
    const match = /^([a-z0-9.-]+)(?::(\d+))?(?:@([\d.]+))?$/i.exec(raw)
    if (!match || (goodIP(match[1]) && match[3])) {
      rows.push({ index: i + 1, raw, error: tr('格式不正确，请按示例填写', 'Invalid format') })
      return
    }
    const [, host, port, fixed] = match
    const t = blank(wan)
    if (goodIP(host)) t.address = host
    else {
      t.domain = domainOf(host)
      t.address = fixed || ''
    }
    t.port = +(port || 443)
    t.dns = t.address ? 'fixed' : 'notify'
    const error = Object.values(validateTarget(t, targets))[0]
    if (!error) targets.push(t)
    rows.push({ index: i + 1, raw, t, error })
  })
  return rows
}

export function importDraft(rows) {
  if (!guard() || !rows.length || rows.some((row) => row.error)) return
  s.draft.push(...rows.map((row) => targetView(row.t)))
  dismiss()
  saveDraft()
}

export const addressSelection = ref(null)
const lookupKey = (t) => JSON.stringify([t.name, t.domain, t.dns, t.address, t.wan, t.device, t.port])
export function dnsRecord(row) {
  const source = s.saved.find((t) => t.id === row.id)
  if (source && lookupKey(row.raw) === lookupKey(source.raw)) return s.snapshot.dns?.[row.id]
}
export function dnsStatus(row) {
  if (row.raw.dns === 'fixed') return tr('已固定', 'Pinned')
  const result = dnsRecord(row)
  return issueLabels[result?.issue] || (result?.matches ? tr('一致', 'Matched') : tr('待检查', 'Not checked'))
}

function cancelLookup() {
  lookupId++
  resolving.value = false
  addressSelection.value = null
}

function choices(row, addresses) {
  const previous = s.draft.find((t) => t.id === row.id)?.raw
  const t = s.editor ? formTarget(row) : row.raw
  return [...new Set((addresses || []).filter(goodIP))].map((address) => {
    const errors = validateTarget({ ...t, address }, draftConfig.value.targets, previous)
    return { address, error: errors.port || errors.anchor || errors.anchor_check || '' }
  })
}

export function openAddress(row) {
  const record = dnsRecord(row)
  addressSelection.value = { row, choices: choices(row, record?.addresses), at: record?.at }
  s.modal = tr('地址变更', 'Address change')
}

async function lookup(row) {
  if (dnsLocked.value || !guard('dns')) return
  const editor = s.editor
  const domain = domainOf(row.domain)
  const fail = (message) => {
    if (editor) editorErrors.value.domain = message
    else addressSelection.value.error = message
  }
  if (!goodDomain(domain)) return fail(tr('请输入有效域名', 'Enter a valid domain'))
  const id = ++lookupId
  resolving.value = true
  try {
    const result = await request('resolve', { domain })
    if (!isActive() || id !== lookupId || !guard('dns') || domain !== domainOf(row.domain)) return
    const values = choices(row, result.addresses)
    if (!values.length) return fail(tr('未解析到可用的公网地址', 'No valid addresses'))
    addressSelection.value = { row, choices: values }
    if (editor) s.modal = tr('选择地址', 'Select IP')
  } catch (e) {
    if (isActive() && id === lookupId) fail(e.message)
  } finally {
    if (id === lookupId) resolving.value = false
  }
}

export function lookupEditor() {
  return lookup(s.editor)
}
export function resolveAddress() {
  return lookup(addressSelection.value.row)
}

export function chooseAddress(choice) {
  if (!guard() || resolving.value || choice.error) return
  const row = addressSelection.value.row
  if (s.editor) {
    if (s.editor !== row) return
    row.ip = choice.address
    delete editorErrors.value.ip
    delete editorErrors.value.domain
    dismiss()
    return
  }
  const i = s.draft.findIndex((t) => t.id === row.id)
  if (i < 0 || s.draft[i] !== row) return
  s.draft[i] = targetView({ ...row.raw, address: choice.address }, row.id)
  dismiss()
  saveDraft()
}

export const problem = ref('')

export function dismiss() {
  if (s.busy) return
  if (s.modal === tr('批量导入', 'Import')) s.inputDirty = false
  cancelLookup()
  preview.value = action.value = null
  problem.value = ''
  s.modal = ''
}

function reportError(error) {
  const [scope, index, field] = (error.field || '').replace(/^config\./, '').split('.')
  dismiss()
  if (scope === 'targets' && s.draft[index] && can()) {
    edit(s.draft[index])
    showErrors({ [field]: error.message })
    return
  }
  if (scope === 'main') {
    s.page = 4
    s.sub = index === 'exclude_preferred_ports' ? 2 : 0
  }
  problem.value = error.message
  s.modal = tr('操作未完成', 'Action failed')
}

// Keep write actions serialized across preview, confirmation and the forced readback.
async function invoke(method, data) {
  const service = method === 'command' && !data.action.startsWith('updates_')
  if (!guard(service ? 'commands' : 'manage')) return
  s.busy = true
  applying = method === 'apply'
  try {
    const result = await request(method, data)
    if (!isActive()) return
    if (method === 'apply' || method === 'command') {
      if (!result.ok) throw new Error(tr('操作未完成', 'Action incomplete'))
      if (method === 'command' && data.action === 'anchor_check') stats.anchor.markSubmitted(s.snapshot, data.target)
      if (applying) {
        setBase(data.config)
        loadDraft(data.config, latestRevision)
        persist()
        latestRevision = ''
        s.drawer = false
        s.filter = -1
      }
      applying = false
      await tick(true)
    }
    return isActive() ? result : undefined
  } catch (error) {
    if (!isActive()) return
    applying = false
    if (['conflict', 'pending', 'wan_changed', 'incompatible', 'rolled_back', 'rollback_failed'].includes(error.code)) {
      if (error.code === 'wan_changed') error.message = tr('出口已变化，请重新检查', 'WAN changed. Check again.')
      if (error.code === 'conflict') s.conflict = true
      await tick(true)
    }
    if (isActive()) {
      s.busy = false
      reportError(error)
    }
  } finally {
    if (isActive()) s.busy = applying = false
  }
}

export async function review() {
  if (!saveDraft(true)) return
  if (!changes.value.length) return say(tr('没有新更改', 'No changes'))
  return openPreview(clone(draftConfig.value))
}

// Keep setup outside the editable draft. Cancel, skip and a failed preview
// must never leave an enabled service behind the regular Save & Apply button.
export function reviewSetup(target, address, current, applied) {
  if (!guard() || !current() || changes.value.length || s.editor || s.inputDirty) return
  const { main, targets } = s.snapshot.config
  const prior = targets[0]
  if (target.mode === 'observe') {
    if (targets.length || !target.enabled || target.anchor_enabled || target.name) return
  } else if (target.mode !== 'live' || targets.length !== 1 || !main.enabled ||
      prior.mode !== 'observe' || !prior.enabled || !same({ ...prior, mode: 'live' }, target)) return
  const config = { main: { ...main, enabled: true }, targets: [target] }
  return openPreview(config, { mode: target.mode, address, current, applied })
}

// Preview assigns the first target's UCI name. No other normalization is
// expected from a fully resolved endpoint or a single mode change.
export function matchesSetup(input, output) {
  const target = output.targets[0]
  if (output.targets.length !== 1 || !target.name) return false
  const expected = input.targets[0]
  const equalFields = (a, b) => Object.keys(a).length === Object.keys(b).length &&
    Object.entries(a).every(([key, value]) => same(value, b[key]))
  return equalFields(input.main, output.main) &&
    equalFields({ ...expected, name: expected.name || target.name }, target)
}

async function openPreview(config, setup) {
  const revision = baseRevision
  const input = clone(draftConfig.value)
  const result = await invoke('preview', { revision, config, setup_ipv4: setup?.address })
  if (!result || !guard() || revision !== baseRevision) return
  if (!result.token || !validConfig(result.config) || !Array.isArray(result.changes))
    return say(tr('无法加载完整的变更预览，请重新预览。', 'Incomplete preview'))
  if (!same(input, draftConfig.value)) return say(tr('草稿已更新，请重新预览', 'Draft changed. Review again.'))
  if (setup && (!setup.current() || !matchesSetup(config, result.config)))
    return say(tr('配置或出口线路已变更，请重新检查。', 'Configuration or WAN changed. Check again.'))
  if (!result.changes.length) return say(tr('没有新更改', 'No changes'))
  preview.value = { ...result, revision, input, setup }
  s.modal = tr('变更预览', 'Review changes')
}

export const applyDraft = review

export async function confirmApply() {
  const item = preview.value
  if (!item || !guard() || item.revision !== baseRevision || s.modal !== tr('变更预览', 'Review changes')) return
  if (item.setup && !item.setup.current()) return
  if (!same(item.input, draftConfig.value)) {
    dismiss()
    return say(tr('草稿已更新，请重新预览', 'Draft changed. Review again.'))
  }
  const result = await invoke('apply', {
    revision: item.revision, config: item.config, token: item.token, confirm: true,
    setup_ipv4: item.setup?.address,
  })
  if (result) {
    dismiss()
    item.setup?.applied(item.config)
    say(item.setup && s.failure ? tr('已提交，刷新后核对', 'Submitted. Refresh to verify.') : tr('配置已应用', 'Applied'))
  }
}

export async function openVersions() {
  if (!guard()) return
  s.versions = []
  s.modal = tr('历史配置', 'Saved versions')
  const result = await invoke('versions', {})
  if (result && s.modal === tr('历史配置', 'Saved versions')) {
    if (!Array.isArray(result.rows)) return reportError(new Error(tr('无法读取历史配置，请稍后重试。', 'Saved version is invalid')))
    s.versions = result.rows.slice(0, 10)
  }
}

export async function restoreVersion(row) {
  if (!guard() || changes.value.length || s.modal !== tr('历史配置', 'Saved versions')) return
  const revision = baseRevision
  const result = await invoke('restore', { id: row.id, revision })
  if (!result || !guard() || revision !== baseRevision || changes.value.length) return
  if (!validConfig(result.config)) return reportError(new Error(tr('该历史版本不可用，请选择其他版本。', 'Invalid version')))
  loadDraft(result.config, revision)
  dismiss()
  await review()
}

const checkLabel = tr('映射自检', 'Check mapping')
const updatesOn = tr('自动更新', 'Enable auto-update')
const updatesOff = tr('关闭更新', 'Disable auto-update')
const commandCodes = {
  [updatesOn]: 'updates_on', [updatesOff]: 'updates_off',
  [checkLabel]: 'anchor_check', [tr('复测', 'Retest')]: 'recheck', [tr('重新学习', 'Relearn')]: 'relearn', [tr('重启', 'Restart')]: 'restart', [tr('清空历史', 'Clear history')]: 'clear' }
const explanations = {
  [updatesOn]: tr('每日凌晨四点检查并安装官网正式版。更新期间服务可能重启，面板可能需要重新登录。', 'Check and install stable releases from the official site daily at 04:00. Updates may restart the service and sign you out.'),
  [updatesOff]: tr('停止定时更新，正在安装的版本将继续完成。', 'Stop scheduled updates. An installation in progress will finish.'),
  [checkLabel]: tr('将通过已生效的检测端点验证端口映射，结果稍后显示。', 'Check mapping across the two applied echo endpoints. Results will appear shortly.'),
  [tr('复测', 'Retest')]: tr('将立即安排复测，并遵循当前的探测速率限制。', 'Retest within the current probe budget.'),
  [tr('重新学习', 'Relearn')]: tr('清除学习结果，重新探索。', 'Clear learned results and restart discovery.'),
  [tr('重启', 'Restart')]: tr('重启服务，期间暂停优选。', 'Selection pauses during the restart.'),
  [tr('清空历史', 'Clear history')]: tr('永久删除系统、业务和端口历史。', 'Permanently delete service, traffic and port history.'),
  [tr('优选', 'Live')]: tr('持续启用端口优选。即使延迟改善较小，也会保持启用。', 'Keep selecting even when gains are small.'),
  [tr('观察', 'Observe')]: tr('继续探测并维护端口池，暂不向新连接分配优选端口。', 'Keep probing and port isolation. Pause selection.'),
  [tr('停用', 'Disabled')]: tr('停止探测与端口优化。新连接将恢复默认网络转发。', 'Stop probing and isolation. Restore normal NAT for new connections.'),
  [tr('删除', 'Delete')]: tr('移除该目标，并停止对其执行端口优化。', 'Remove target and stop isolation.'),
}

export function canCommand(id, label) {
  if (label === updatesOn || label === updatesOff)
    return id == null && can() && s.snapshot.auto_update === (label === updatesOff)
  if (!can('commands')) return false
  if (id == null) return label !== checkLabel
  const live = s.snapshot.status?.targets?.[id]
  const target = s.saved.find((t) => t.id === id)?.raw
  const draft = s.draft.find((t) => t.id === id)?.raw
  if (label === checkLabel) return stats.anchor.canCheck(s.snapshot, target, draft)
  return !!(live && target?.enabled && draft &&
    draft.wan === target.wan && draft.device === target.device &&
    draft.address === target.address && draft.port === target.port &&
    live.target === target.address && live.wan === target.wan && live.port === target.port &&
    live.device === target.device)
}

function commandIdentity(id) {
  const live = s.snapshot.status?.targets?.[id]
  return live && JSON.stringify([live.address, live.wan, live.device, live.target, live.port])
}

export function command(label, id, port) {
  if (!canCommand(id, label) || !commandCodes[label]) return
  const row = s.saved.find((t) => t.id === id)
  if ((label === checkLabel || label === tr('重新学习', 'Relearn') || label === tr('复测', 'Retest')) !== !!row) return
  action.value = {
    label, explanation: explanations[label], name: commandCodes[label].startsWith('updates_') ? 'ECMPilot' : row?.name || tr('全部目标', 'All targets'), id, port,
    identity: commandIdentity(id), revision: baseRevision, final: commandCodes[label].startsWith('updates_') || label === checkLabel || label === tr('复测', 'Retest'),
  }
  s.modal = tr('确认操作', 'Confirm action')
}

export function stage(label, ids) {
  if (!guard() || !ids.length || ![tr('优选', 'Live'), tr('观察', 'Observe'), tr('停用', 'Disabled'), tr('删除', 'Delete')].includes(label)) return
  const rows = s.draft.filter((t) => ids.includes(t.id))
  if (rows.length !== ids.length) return say(tr('部分目标已移出草稿', 'Some targets have left the draft'))
  action.value = {
    label, explanation: explanations[label], name: rows.map((t) => t.name).join('、'),
    ids: [...ids], revision: baseRevision,
  }
  s.modal = tr('确认操作', 'Confirm action')
}

function stageChanges({ label, ids }) {
  if (label === tr('删除', 'Delete')) s.draft = s.draft.filter((t) => !ids.includes(t.id))
  else s.draft = s.draft.map((t) => {
    if (!ids.includes(t.id)) return t
    const raw = { ...t.raw, enabled: label !== tr('停用', 'Disabled') }
    if (raw.enabled) raw.mode = label === tr('观察', 'Observe') ? 'observe' : 'live'
    return targetView(raw, t.id)
  })
  s.selected = []
  if (ids.includes(s.id)) s.drawer = false
  dismiss()
  saveDraft()
}

export async function execute() {
  const current = action.value
  if (!current || !guard() || current.revision !== baseRevision) return
  if (current.ids) return stageChanges(current)
  const { id, port, label, revision } = current
  if (!canCommand(id, label) || commandIdentity(id) !== current.identity) {
    dismiss()
    return say(tr('目标或线路已变更，请重新选择', 'Target or WAN changed. Select again.'))
  }
  if (!current.final) {
    current.final = true
    s.modal = tr('确认', 'Confirm ') + label
    return
  }
  const args = { action: commandCodes[label], revision, confirm: true }
  if (id != null) args.target = id
  if (port != null && label !== checkLabel) args.port = port
  const result = await invoke('command', args)
  if (result) {
    dismiss()
    say(tr('已提交', 'Submitted · ') + label)
  }
}
