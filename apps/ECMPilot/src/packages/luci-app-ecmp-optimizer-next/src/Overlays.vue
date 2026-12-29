<script setup>
import { tr } from './lang'
import { computed, h, ref, watch } from 'vue'
import { HelpButton } from './kit'
import { ArrowDown, ArrowUp } from 'lucide-vue-next'
import {
  s, lines, periods, prefs, locked, columns, options, stats, widgets, isActive, readRows, wanKey,
} from './store'
import {
  activeAction, addressSelection, canCommand, changeDetail, changes, chooseAddress, confirmApply,
  defaultLine, discardDraft, dismiss, dnsLocked, dnsRecord, dnsStatus, execute, importDraft, importRows,
  leaveEditor, lineOptions, openAddress, previewChanges, problem, resolveAddress, resolving, restoreVersion, setupPreview,
} from './config'
import { download, exportRows } from './export'
import Trend from './Trend.vue'
import { formatVal } from './metrics'

const bulk = ref('')
const wan = ref('')
const format = ref('CSV')
const range = ref(2)
const group = ref(tr('按目标', 'By target'))
const which = ref(-1)
const step = ref(0)
const kind = ref(tr('收益对照', 'Gains'))
const redact = ref(true)
const fields = ref([])
const order = ref([])
const checked = ref([])
const exporting = ref(false)
const exportError = ref('')
const intervals = [
  { value: 0, label: tr('全时段', 'Entire range') }, { value: 900, label: tr('15 分钟', '15 min') }, { value: 3600, label: tr('1 小时', '1 h') },
  { value: 21600, label: tr('6 小时', '6 h') }, { value: 86400, label: tr('1 天', '1 d') },
]
let exportId = 0

watch(() => s.modal, (modal) => {
  exportId++
  exporting.value = false
  exportError.value = ''
  if (modal === tr('批量导入', 'Import')) {
    bulk.value = ''
    wan.value = defaultLine()
  } else if (modal === tr('导出数据', 'Export data')) {
    wan.value = s.page === 3 ? tr('全部线路', 'All WANs') : s.wan
    range.value = s.period
    which.value = s.page === 1 ? s.filter : -1
    kind.value = s.page === 3 ? tr('探测开销', 'Probe cost') : tr('收益对照', 'Gains')
    step.value = 0
    redact.value = true
    fields.value = [tr('收益', 'Gain'), tr('样本', 'Samples'), tr('发放', 'Assignments')]
  } else if (modal === tr('列设置', 'Columns')) {
    order.value = [...prefs.cols, ...columns.map((_, i) => i).filter((i) => !prefs.cols.includes(i))]
    checked.value = [...prefs.cols]
  }
})
watch(bulk, (text) => {
  if (s.modal === tr('批量导入', 'Import')) s.inputDirty = !!text.trim()
}, { flush: 'sync' })

const metricLink = (topic, text) => h(HelpButton, { topic, text })
const choice = computed(() => s.chart?.spec)
const staged = computed(() => importRows(bulk.value, wan.value))
const subset = computed(() => s.saved.filter((t) => wan.value === tr('全部线路', 'All WANs') || wan.value === t.wan))
const addresses = computed(() => {
  if (s.modal !== tr('待核对地址', 'Review addresses'))
    return s.draft.filter((t) => t.domain && (s.wan === tr('全部线路', 'All WANs') || s.wan === t.wan))
  const issues = ['changed', 'multiple', 'failed', 'invalid', 'conflict']
  return s.saved.filter((t) => issues.includes(dnsRecord(t)?.issue)).map((t) => {
    const draft = s.draft.find((v) => v.id === t.id)
    return draft && dnsRecord(draft) ? draft : { ...t, changed: true }
  })
})
const differences = computed(() => s.modal === tr('变更预览', 'Review changes') ? previewChanges.value : changes.value)
const setupChanged = computed(() => setupPreview.value && !setupPreview.value.current())
const risky = computed(() => differences.value.some((x) => x.field === 'delete' || x.field === 'enabled' && !x.after))
const stopping = computed(() => differences.value.some((x) => x.target === 'main' && x.field === 'enabled' && !x.after))
const costs = computed(() => kind.value === tr('探测开销', 'Probe cost'))
const confirmDanger = computed(() => [tr('停用', 'Disabled'), tr('删除', 'Delete'), tr('清空历史', 'Clear history'), tr('重启', 'Restart'), tr('重新学习', 'Relearn')].includes(activeAction.value?.label))

function resetColumns() {
  order.value = columns.map((_, i) => i)
  checked.value = [...order.value]
}
function saveColumns() {
  prefs.cols = order.value.filter((i) => checked.value.includes(i))
  dismiss()
}
function swap(i, j) {
  const a = order.value
  ;[a[i], a[j]] = [a[j], a[i]]
}

async function exportData() {
  if (exporting.value || !s.snapshot.now || (!costs.value && !fields.value.length)) return
  const id = ++exportId
  const snapshot = s.snapshot
  const query = stats.range(snapshot.now, range.value)
  if (step.value) query.step = step.value
  const args = { ...query, kind: 'target' }
  if (wan.value !== tr('全部线路', 'All WANs')) args.wan = wanKey(wan.value)
  if (which.value !== -1) args.target = which.value
  const selection = {
    fields: fields.value, redact: redact.value, byTarget: group.value === tr('按目标', 'By target'),
    byTime: !!step.value, costs: costs.value,
  }
  const file = format.value
  const weights = options.value
  exporting.value = true
  exportError.value = ''
  try {
    const rows = await readRows('history', args)
    if (!isActive() || s.modal !== tr('导出数据', 'Export data') || id !== exportId) return
    if (!rows.length) throw new Error(tr('没有匹配数据', 'No matching data'))
    download(exportRows(rows, query, selection, snapshot, stats, weights), file)
    dismiss()
  } catch (e) {
    if (isActive() && id === exportId) exportError.value = e.message
  } finally {
    if (isActive() && id === exportId) exporting.value = false
  }
}

function close() {
  if (document.getElementById('ecmp-quick-help')) return
  if (s.modal === tr('批量导入', 'Import') && s.inputDirty && !window.confirm(tr('放弃未导入的内容？', 'Discard unimported entries?'))) return
  dismiss()
}
</script>

<template>
  <n-modal
    to="#ecmp-next"
    :show="!!s.modal"
    @update:show="(v) => !v && close()"
    preset="card"
    :title="s.modal"
    :style="{ width: s.modal === tr('放大图表', 'Chart detail') ? '94vw' : 'min(620px,94vw)' }"
    class="dialog"
    :closable="!s.busy"
    :close-on-esc="!s.busy"
    :mask-closable="!s.busy"
    :auto-focus="false"
  >
    <div class="stack">
      <template v-if="s.modal === tr('统计口径', 'Metrics')">
        <Pairs :items="[
          [metricLink('business', tr('业务收益', 'Traffic gain')), tr('业务优选握手与同期随机对照', 'Live handshakes vs concurrent random probes')],
          [tr('中位收益', 'Median gain'), tr('同窗握手与随机对照的中位数降幅', 'Reduction in paired window medians')],
          [tr('握手异常', 'Handshake anomalies'), tr('成功耗时超过 1 秒、观测到重传或失败，按次去重。', 'Successful handshakes over 1 s, observed retransmissions or failures, counted once per attempt')],
          [metricLink('probe', tr('探测收益', 'Probe gain')), tr('同端口独立复测与同期随机对照', 'Same-port retests vs concurrent random probes')],
          [tr('降幅', 'Reduction'), tr('（随机 RTT − 优选 RTT）÷ 随机 RTT', '(Random RTT − Selected RTT) ÷ Random RTT')],
          [tr('优选 RTT', 'Live RTT'), tr('业务优选握手延迟（ms）', 'Live selected handshake RTT (ms)')],
          [metricLink('hit', tr('命中率', 'Hit rate')), tr('优选分配 ÷（优选分配 + 库存不足回退 + 未激活回退）', 'Issued ÷ (issued + empty + inactive)')],
          [metricLink('p95', 'P95'), tr('有效 RTT 的第 95 百分位', '95th percentile of valid RTTs')],
          [tr('优选分配', 'Issued'), tr('分配总数扣除受控验证', 'Assignments excluding pilot traffic')],
          [tr('跳空命中', 'Recovered after a gap'), tr('跳过空位后成功分配的连接数', 'Connections assigned after skipping gaps')],
          [tr('连续可用', 'Ready before first gap'), tr('首个空位前可发的端口数', 'Ready ports before the next gap')],
          [tr('分组', 'Group by'), tr('按目标、出口及地址分时配对', 'Target, WAN and addresses in the same time window')],
          [tr('统计范围', 'Scope'), tr('连接数与库存为当前实时状态，今日数据按设备本地自然日统计。', 'Current pool and connections. Day starts at router midnight.')],
          [tr('样本缺失', 'Missing'), tr('无有效样本或无法合并时留空', 'Unavailable or incompatible samples are blank')],
        ]" />
        <small>{{ tr('业务收益为同期估计，回退连接不计入对照。', 'Traffic gain is an estimate. Fallbacks are excluded from controls.') }}</small>
      </template>

      <template v-if="s.modal === tr('列设置', 'Columns')">
        <div v-for="(i, k) in order" :key="i" class="row between">
          <n-checkbox
            :disabled="i === 0"
            :checked="checked.includes(i)"
            @update:checked="(v) => (checked = v ? [...checked, i] : checked.filter((x) => x !== i))"
          >{{ columns[i] }}</n-checkbox>
          <div class="row tight">
            <IconBtn :icon="ArrowUp" :disabled="k < 2" :label="tr('上移', 'Move up')" @click="swap(k, k - 1)" />
            <IconBtn :icon="ArrowDown" :label="tr('下移', 'Move down')" :disabled="!k || k === order.length - 1" @click="swap(k, k + 1)" />
          </div>
        </div>
        <div class="row end">
          <n-button @click="resetColumns">{{ tr('重置', 'Reset') }}</n-button>
          <n-button type="primary" @click="saveColumns">{{ tr('保存', 'Save') }}</n-button>
        </div>
      </template>

      <Trend v-if="s.modal === tr('放大图表', 'Chart detail')" v-bind="s.chart" big solo />
      <Matrix
        v-if="s.modal === tr('图表数据', 'Chart data') && choice"
        :headers="[choice.title, ...choice.seq.map((k) => k.name)]"
        :rows="(choice.labels || choice.x).map((label, i) => [label, ...choice.seq.map((a) => formatVal(a.values[i], a.unit))])"
        :pages="10"
      />

      <template v-if="s.modal === tr('导出数据', 'Export data')">
        <div class="two formset">
          <label>{{ tr('格式', 'Format') }}<Pick v-model="format" :label="tr('格式', 'Format')" :disabled="exporting" :options="['CSV', 'JSON']" /></label>
          <label>{{ tr('数据', 'Data') }}<Pick v-model="kind" :label="tr('数据', 'Data')" :disabled="exporting" :options="[tr('收益对照', 'Gains'), tr('探测开销', 'Probe cost')]" /></label>
          <label>{{ tr('时间', 'Time') }}<Pick v-model="range" :label="tr('时间', 'Time')" :disabled="exporting" :options="periods" :index="true" /></label>
          <label>{{ tr('时间粒度', 'Interval') }}<Pick v-model="step" :label="tr('时间粒度', 'Interval')" :disabled="exporting" :options="intervals" /></label>
          <label>{{ tr('线路', 'WAN') }}<Pick
            v-model="wan" :label="tr('线路', 'WAN')" :disabled="exporting" :options="[tr('全部线路', 'All WANs'), ...lines]"
            @update:model-value="which = -1"
          /></label>
          <label>{{ tr('目标', 'Target') }}<Pick
            v-model="which" :label="tr('目标', 'Target')" :filterable="true" :disabled="exporting"
            :options="[{ label: tr('全部目标', 'All targets'), value: -1 }, ...subset.map((t) => ({ label: t.name, value: t.id }))]"
          /></label>
          <label>{{ tr('分组', 'Group by') }}<Pick v-model="group" :label="tr('分组', 'Group by')" :disabled="exporting" :options="[tr('按目标', 'By target'), tr('按线路', 'By WAN')]" /></label>
        </div>
        <div class="row wraprow">
          <n-checkbox
            v-for="f in [tr('收益', 'Gain'), tr('样本', 'Samples'), tr('发放', 'Assignments')]"
            :key="f"
            :checked="fields.includes(f)"
            :disabled="costs || exporting"
            @update:checked="(on) => (fields = on ? [...fields, f] : fields.filter((x) => x !== f))"
          >{{ f }}</n-checkbox>
          <n-checkbox v-model:checked="redact" :disabled="exporting">{{ tr('隐藏出口地址', 'Hide WAN IP') }}</n-checkbox>
        </div>
        <n-alert v-if="exportError" type="error">{{ exportError }}</n-alert>
        <div class="row end">
          <n-button @click="dismiss">{{ tr('取消', 'Cancel') }}</n-button>
          <n-button
            type="primary" :loading="exporting"
            :disabled="!s.snapshot.now || (!costs && !fields.length)"
            @click="exportData"
          >{{ tr('导出', 'Export') }}</n-button>
        </div>
      </template>

      <template v-if="s.modal === tr('批量导入', 'Import')">
        <div class="row">{{ tr('出口线路', 'WAN') }}<Pick v-model="wan" :label="tr('出口线路', 'WAN')" :options="lineOptions" :disabled="locked" /></div>
        <n-input
          v-model:value="bulk"
          type="textarea"
          :disabled="locked"
          :input-props="{ 'aria-label': tr('每行一个目标', 'One target per line'), spellcheck: false }"
          :placeholder="tr('域名:端口\n域名:端口@固定地址\nIPv4:端口', 'host:port\nhost:port@fixed-IP\nIPv4:port')"
          :rows="5"
        />
        <Matrix
          v-if="staged.length"
          :headers="[tr('行', 'Line'), tr('目标', 'Target'), tr('校验', 'Validation')]"
          :rows="staged.map((a) => [a.index, a.raw, a.error || (a.t.dns === 'fixed' ? tr('固定 IP', 'Fixed IP') : tr('变更提醒', 'Notify'))])"
          :pages="10"
        />
        <div class="row end">
          <n-button @click="close">{{ tr('取消', 'Cancel') }}</n-button>
          <n-button
            :disabled="locked || !staged.length || staged.some((a) => a.error)"
            type="primary"
            @click="importDraft(staged)"
          >{{ tr('加入草稿', 'Add to draft') }}</n-button>
        </div>
      </template>

      <template v-if="s.modal === tr('地址检查', 'DNS checks') || s.modal === tr('待核对地址', 'Review addresses')">
        <n-empty v-if="!addresses.length" :description="tr('暂无域名目标', 'No domain targets')" />
        <div v-for="row in addresses" :key="row.id" class="row between wraprow">
          <div style="min-width: 0; overflow-wrap: anywhere">
            <b>{{ row.domain }}</b>
            <div><small>{{ row.wan }} · {{ row.ip || tr('待解析', 'Unresolved') }} · {{ row.dns }}</small></div>
            <small v-if="dnsRecord(row)?.at">{{ widgets.stamp(dnsRecord(row).at) }}</small>
          </div>
          <div class="row">
            <span>{{ dnsStatus(row) }}</span>
            <small v-if="row.changed">{{ tr('草稿已改', 'Edited') }}</small>
            <n-button v-else-if="row.raw.dns !== 'fixed'" size="small" @click="openAddress(row)">{{ tr('查看', 'View') }}</n-button>
          </div>
        </div>
      </template>

      <template v-if="(s.modal === tr('地址变更', 'Address change') || s.modal === tr('选择地址', 'Select IP')) && addressSelection">
        <Pairs :items="[
          [tr('域名', 'Domain'), addressSelection.row.domain],
          [tr('当前地址', 'Current address'), addressSelection.row.ip || tr('待解析', 'Unresolved')],
          ...(addressSelection.at ? [[tr('最近检查', 'Last check'), widgets.stamp(addressSelection.at)]] : []),
        ]" />
        <n-alert v-if="addressSelection.error" type="error">{{ addressSelection.error }}</n-alert>
        <n-empty v-else-if="!addressSelection.choices.length" :description="tr('暂无有效解析结果', 'No valid addresses')" />
        <div v-for="item in addressSelection.choices" :key="item.address" class="row between wraprow">
          <b>{{ item.address }}</b>
          <small v-if="item.error" class="bad">{{ item.error }}</small>
          <n-button
            :disabled="locked || resolving || !!item.error || item.address === addressSelection.row.ip"
            @click="chooseAddress(item)"
          >{{ item.address === addressSelection.row.ip ? tr('当前', 'Current') : s.editor ? tr('选择', 'Select') : tr('加入草稿', 'Add to draft') }}</n-button>
        </div>
        <div class="row end">
          <n-button @click="dismiss">{{ tr('关闭', 'Close') }}</n-button>
          <n-button
            v-if="!s.editor" :disabled="dnsLocked" :loading="resolving" type="primary" @click="resolveAddress"
          >{{ tr('解析', 'Resolve') }}</n-button>
        </div>
      </template>

      <template v-if="s.modal === tr('变更预览', 'Review changes') || s.modal === tr('草稿详情', 'Draft')">
        <n-alert v-if="setupChanged" type="warning">{{ tr('配置或出口线路已变更，请重新检查。', 'Configuration or WAN changed. Check again.') }}</n-alert>
        <n-alert v-else-if="setupPreview?.mode === 'observe'" type="warning">
          {{ tr('观察模式下，系统将主动探测目标，并调整匹配新连接的源端口转发方式。', 'Observation sends active probes and changes source NAT for matching new connections.') }}
        </n-alert>
        <n-alert v-else-if="setupPreview?.mode === 'live'" type="info">
          {{ tr('优选只影响匹配的新连接。', 'Selection applies only to matching new connections.') }}
        </n-alert>
        <n-alert v-if="s.conflict" type="warning">{{ tr('配置已在其他位置更新，请核对草稿后再应用。', 'Configuration changed. Review the draft.') }}</n-alert>
        <n-alert v-if="stopping" type="warning">{{ tr('停止服务后仍会保留回退规则。如需恢复默认转发，请停用对应目标。', 'Stopping preserves fallback rules. Disable the target to restore normal NAT.') }}</n-alert>
        <n-empty v-if="!differences.length" :description="tr('没有新更改', 'No changes')" />
        <div v-for="(entry, i) in differences.map(changeDetail)" :key="i" class="panel">
          <b style="overflow-wrap: anywhere">{{ entry.title }}</b>
          <Pairs :items="entry.items" />
        </div>
        <div class="row between">
          <div class="row"><small>{{ differences.length }} {{ tr('项变更', 'changes') }}</small>
            <HelpButton topic="manage" :text="tr('帮助', 'Help')" />
          </div>
          <div class="row">
            <n-button :disabled="s.busy" @click="dismiss">{{ s.modal === tr('变更预览', 'Review changes') ? tr('取消', 'Cancel') : tr('关闭', 'Close') }}</n-button>
            <n-button
              v-if="s.modal === tr('变更预览', 'Review changes')" :disabled="locked || !differences.length || setupChanged"
              :loading="s.busy" :type="risky ? 'error' : 'primary'" @click="confirmApply"
            >{{ setupPreview?.mode === 'observe' ? tr('开始观察', 'Start observation') :
              setupPreview?.mode === 'live' ? tr('确认优选', 'Enable selection') : tr('确认应用', 'Apply') }}</n-button>
          </div>
        </div>
      </template>

      <template v-if="activeAction">
        <b style="overflow-wrap: anywhere">
          {{ activeAction.name }}{{ activeAction.port ? ' · ' + activeAction.port : '' }} · {{ activeAction.label }}
        </b>
        <span>{{ activeAction.explanation }}</span>
        <small>{{ activeAction.ids ? tr('已建立连接保持原映射。', 'Existing connections keep their mappings.') : tr('立即执行，不随草稿撤销。', 'Immediate action. Resetting the draft cannot undo it.') }}</small>
        <div class="row end">
          <n-button :disabled="s.busy" @click="dismiss">{{ tr('取消', 'Cancel') }}</n-button>
          <n-button
            :key="s.modal"
            :disabled="activeAction.ids ? locked : !canCommand(activeAction.id, activeAction.label)" :loading="s.busy"
            :type="confirmDanger ? 'error' : 'primary'" @click="execute"
          >{{ activeAction.ids ? tr('加入草稿', 'Add to draft') : activeAction.final ? tr('确认', 'Confirm') : tr('继续', 'Continue') }}</n-button>
        </div>
      </template>

      <template v-if="s.modal === tr('重置草稿', 'Reset draft') || s.modal === tr('放弃编辑', 'Discard edits')">
        <span>{{ s.modal === tr('重置草稿', 'Reset draft') ? tr('清除全部未应用的更改？', 'Clear all unapplied changes?') : tr('当前有未保存的更改，确认放弃吗？', 'Discard unsaved input?') }}</span>
        <div class="row end">
          <n-button @click="dismiss">{{ tr('取消', 'Cancel') }}</n-button>
          <n-button type="error" @click="s.modal === tr('重置草稿', 'Reset draft') ? discardDraft() : (leaveEditor(), dismiss())">{{ tr('放弃', 'Discard') }}</n-button>
        </div>
      </template>

      <template v-if="s.modal === tr('历史配置', 'Saved versions')">
        <small v-if="changes.length">{{ tr('请先处理当前草稿', 'Resolve the current draft first') }}</small>
        <small v-if="s.busy && !s.versions.length">{{ tr('正在读取', 'Loading') }}</small>
        <n-empty v-else-if="!s.versions.length" :description="tr('暂无历史配置', 'No saved versions')" />
        <div class="row between" v-for="v in s.versions" :key="v.id">
          {{ widgets.stamp(v.at) }} · {{ v.count }} {{ tr('个目标', 'targets') }}
          <n-button :disabled="locked || !!changes.length" @click="restoreVersion(v)">{{ tr('恢复', 'Restore') }}</n-button>
        </div>
      </template>

      <n-alert v-if="s.modal === tr('操作未完成', 'Action failed')" type="error">{{ problem }}</n-alert>
    </div>
  </n-modal>
</template>
