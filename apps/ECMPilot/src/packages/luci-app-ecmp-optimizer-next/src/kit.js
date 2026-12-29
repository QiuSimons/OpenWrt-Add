import { tr } from './lang'
import { CircleHelp } from 'lucide-vue-next'
import { h, ref, computed, defineComponent } from 'vue'
import { NButton, NSelect, NStatistic, NDataTable, NRadioGroup, NRadioButton, NEmpty, NAlert, NProgress } from 'naive-ui'
import { s, data, stats, widgets } from './store'
export const HelpButton = defineComponent({
  props: { topic: String, label: String, text: String },
  setup(p) {
    return () => {
      const title = tr('帮助', 'Help') + (p.label ? ' · ' + p.label : '')
      return h('button', {
        type: 'button', title, 'aria-label': p.text || title, 'aria-haspopup': 'dialog',
        'data-guide': p.topic, class: p.text ? 'mini-link' : 'help-dot',
        onClick: e => widgets.openHelp(e, p.topic),
      }, p.text || h(CircleHelp, { size: 16, strokeWidth: 1.9, 'aria-hidden': true }))
    }
  },
})

export const IconBtn = defineComponent({
  props: ['icon', 'label', 'active', 'disabled'],
  setup(p) {
    return () =>
      h(
        NButton,
        {
          quaternary: true,
          disabled: p.disabled,
          circle: true,
          title: p.label,
          'aria-label': p.label,
          class: ['ico', { active: p.active }],
        },
        { default: () => h(p.icon, { size: 17, strokeWidth: 1.8, 'aria-hidden': true }) },
      )
  },
})
export const Seg = defineComponent({
  props: { modelValue: [String, Number], options: Array, index: Boolean, label: String },
  emits: ['update:modelValue'],
  setup(p, { emit }) {
    return () =>
      h(
        NRadioGroup,
        {
          value: p.modelValue,
          size: 'small',
          'aria-label': p.label,
          'onUpdate:value': (v) => emit('update:modelValue', v),
        },
        {
          default: () =>
            p.options.map((item, i) =>
              h(NRadioButton, { value: p.index ? i : item, key: item }, { default: () => item }),
            ),
        },
      )
  },
})
export const Pick = defineComponent({
  props: {
    modelValue: [String, Number], options: Array, label: String, width: Number,
    index: Boolean, disabled: Boolean, filterable: Boolean,
  },
  emits: ['update:modelValue'],
  setup(p, { emit }) {
    const opts = computed(() =>
      p.options.map((o, i) => (typeof o === 'object' ? o : { label: String(o), value: p.index ? i : o })),
    )
    return () =>
      h(NSelect, {
        to: '#ecmp-next',
        value: p.modelValue,
        options: opts.value,
        'aria-label': p.label,
        placeholder: p.label,
        disabled: !!p.disabled,
        filterable: !!p.filterable,
        style: { width: p.width ? p.width + 'px' : '100%' },
        'onUpdate:value': (v) => emit('update:modelValue', v),
      })
  },
})
export const Matrix = defineComponent({
  props: { headers: Array, rows: Array, pages: Number, left: Boolean },
  setup(p) {
    const cols = computed(() =>
      p.headers.map((title, i) => ({
        title,
        key: i,
        align: p.left || !i ? 'left' : 'right',
        render: (r) => r[i] ?? '—',
      })),
    )
    return () =>
      h('div', { class: 'matrix' }, [
        h(NDataTable, {
          columns: cols.value,
          data: p.rows,
          bordered: false,
          singleLine: true,
          size: 'small',
          pagination: p.pages ? { pageSize: p.pages } : false,
          'row-key': (r) => p.rows.indexOf(r),
        }),
      ])
  },
})
export const Pairs = defineComponent({
  props: ['items'],
  setup: (p) => () =>
    h(
      'div',
      { class: 'pairs' },
      p.items.map(([a, b]) => h('div', [h('span', a), h('strong', b ?? '—')])),
    ),
})
export const Tile = defineComponent({
  props: ['label', 'value', 'hint', 'color'],
  setup: (p) => () =>
    h('div', { class: 'tile' }, [
      h(
        NStatistic,
        { label: p.label },
        { default: () => h('span', { style: { color: p.color } }, p.value ?? '—') },
      ),
      p.hint ? h('small', p.hint) : null,
    ]),
})
export const Flag = defineComponent({
  props: ['label'],
  setup: (p) => () =>
    h(
      'span',
      {
        class: [
          'flag',
          [tr('优选', 'Live'), tr('运行中', 'Running'), tr('可用', 'Ready'), tr('正常', 'Normal'), tr('通过', 'Passed')].includes(p.label)
            ? 'ok'
            : [tr('保护降速', 'Throttled'), tr('降速中', 'Throttled'), tr('学习', 'Learning'), tr('观察', 'Observe'), tr('待复测', 'Pending'), tr('受控验证', 'Pilot')].includes(p.label)
              ? 'warn'
              : [tr('保护暂停', 'Paused'), tr('数据过期', 'Stale'), tr('离线', 'Offline')].includes(p.label) ? 'problem' : 'off',
        ],
      },
      p.label,
    ),
})

export const HistoryNote = defineComponent({
  setup() {
    return () => {
      const source = data('target')
      const end = s.stamp
      if (!end && source.error) return null
      const at = end && widgets.stamp(end / 1000, end >= s.snapshot.day_start * 1000).slice(0, -3)
      const label = end ? tr('统计至 ', 'Through ') + at : source.loading ? tr('读取历史中', 'Loading history') : tr('暂无历史', 'No history')
      return h('span', { class: ['hint period-end', { caution: source.delayed }] },
        label + (source.delayed ? tr(' · 待汇总', ' · pending') : ''))
    }
  },
})

const eventNames = {
  anchor_check: tr('映射自检', 'Mapping check'),
  reload: tr('配置重载', 'Reload'), pause: tr('保护暂停', 'Paused'), resume: tr('恢复运行', 'Resumed'), probe_limit: tr('探测限速', 'Rate limit'),
  conflict: tr('端口冲突', 'Port conflicts'), empty: tr('库存用尽', 'Empty pools'), recheck: tr('复测', 'Retest'), relearn: tr('重新学习', 'Relearn'),
  restart: tr('服务重启', 'Restart'), clear: tr('清空历史', 'Clear history'), start: tr('开始运行', 'Started'), stop: tr('停止运行', 'Stopped'),
  dns: tr('地址检查', 'DNS checks'), apply: tr('配置应用', 'Applied'), history_error: tr('历史记录保存失败', 'History write failed'), incomplete_accounting: tr('流量统计不完整', 'Partial accounting'),
  invalid_config: tr('配置异常', 'Invalid config'), detach: tr('出口变更', 'WAN changed'),
}
export const Events = defineComponent({
  props: ['target'],
  setup(p) {
    const selected = ref('')
    const source = computed(() => data('event', p.target ? { target: p.target.t.name } : {}))
    const rows = computed(() => source.value.rows.filter((r) => !p.target || stats.matches(r, p.target.t)))
    const types = computed(() => [...new Set(rows.value.map((r) => r.Event))])
    const active = computed(() => types.value.includes(selected.value) ? selected.value : '')
    const entries = computed(() => rows.value.filter((r) => !active.value || active.value === r.Event).map((r) => [
      widgets.stamp(r.At),
      r.Target || tr('全局', 'Global'),
      eventNames[r.Event] || r.Event,
      widgets.reason(r.Detail),
    ]))
    return () => h('div', { class: 'stack' }, [
      h(Pick, {
        width: 154,
        options: [
          { label: tr('全部事件', 'All events'), value: '' },
          ...types.value.map((type) => ({ value: type, label: eventNames[type] || type })),
        ],
        modelValue: active.value,
        label: tr('事件筛选', 'Event filter'),
        'onUpdate:modelValue': (v) => (selected.value = v),
      }),
      source.value.error && h(NAlert, { type: 'error' }, { default: () => source.value.error }),
      entries.value.length
        ? h(Matrix, { headers: [tr('时间', 'Time'), tr('目标', 'Target'), tr('事件', 'Event'), tr('记录', 'Record')], rows: entries.value, pages: 10, left: true })
        : !source.value.error && h(NEmpty, { description: source.value.loading ? tr('正在读取', 'Loading') : tr('暂无事件', 'No events') }),
    ])
  },
})

const archiveLabels = {
  resource: tr('系统资源', 'System'), target: tr('收益与库存', 'Gains and ports'), daily: tr('每日汇总', 'Daily summary'), event: tr('事件', 'Event'),
  ports: tr('端口明细', 'Port records'), summary: tr('端口汇总', 'Port summary'),
}
export const Storage = defineComponent({
  setup() {
    return () => {
      const storage = s.snapshot.storage
      const groups = [[tr('系统与业务', 'System and traffic'), storage?.system], [tr('端口历史', 'Port history'), storage?.ports]]
      const ranges = groups.flatMap(([label, item]) => {
        if (!item) return []
        if (!item.series) return [[label, item]]
        return Object.entries(item.series).map(([key, range]) => [archiveLabels[key] || key, range])
      })
      return h('div', { class: 'stack storage' }, [
        ...groups.map(([label, item]) => {
          const used = stats.ratio(item?.used, item?.cap)
          const text = item ? widgets.size(item.used) + ' / ' + widgets.size(item.cap) : '—'
          return h('div', { class: 'meter' }, [
            h('div', { class: 'row between' }, [h('span', label), h('small', text)]),
            used != null && h(NProgress, {
              type: 'line', percentage: Math.min(100, used), showIndicator: false, color: 'var(--blue)',
            }),
          ])
        }),
        ranges.length ? h('section', { class: 'archive' }, [
          h('h3', tr('归档范围', 'Retention')),
          h(Pairs, {
            items: ranges.map(([label, r]) => [
              label,
              r?.since && r?.until
                ? [h('span', widgets.stamp(r.since)), tr(' 至 ', ' – '), h('span', widgets.stamp(r.until))]
                : '—',
            ]),
          }),
        ]) : null,
      ])
    }
  },
})
