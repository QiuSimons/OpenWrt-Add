<script setup>
import { tr } from './lang'
import { h, computed, ref, watch } from 'vue'
import { NButton, NCheckbox } from 'naive-ui'
import {
  Search, ChevronDown, ChevronRight, ArrowDown, ArrowUp, ArrowUpDown, Columns3,
  Plus, ArrowDownToLine, Globe, AlignJustify,
} from 'lucide-vue-next'
import { s, columns, lines, prefs, locked, num, pct, gain, detail, edit, stage, isPhone } from './store'
import { Flag } from './kit'
import TargetActions from './TargetActions.vue'
import { sortKeys, matchingTargets, targetGroups, endpoint } from './targetRows'

const props = defineProps({ manage: Boolean })
const expanded = ref([])
const groups = computed(() => (prefs.group ? tr('按线路', 'By WAN') : tr('平铺', 'Flat')))
const primary = [0, 1, 2, 6, 7, 9]
const secondary = computed(() => prefs.cols.filter((i) => !primary.includes(i)))
const expandable = computed(() => props.manage || secondary.value.length > 0)
const items = computed(() => matchingTargets(props.manage))
const selected = computed(() => items.value.filter((t) => s.selected.includes(t.id)))
const states = computed(() => [
  tr('全部状态', 'All states'), tr('优选', 'Live'), tr('观察', 'Observe'), tr('停用', 'Disabled'), tr('受控验证', 'Pilot'),
  ...(props.manage ? [] : [tr('学习', 'Learning'), tr('保护暂停', 'Paused'), tr('离线', 'Offline'), tr('未知', 'Unknown')]),
])
const sortOptions = computed(() => [
  { label: tr('默认排序', 'Default'), value: '' },
  ...(props.manage
    ? [['name', tr('目标', 'Target')], ['wan', tr('线路', 'WAN')], ['ip', tr('目标地址', 'Endpoint')], ['status', tr('状态', 'State')]].map(([value, label]) => ({ label, value }))
    : prefs.cols.map((i) => ({ label: columns[i], value: sortKeys[i] }))),
])
const data = computed(() =>
  targetGroups(items.value, props.manage).flatMap(({ key, rows, summary }) => {
    const head = key == null ? [] : [{ id: 'group:' + key, group: { key, rows, summary } }]
    if (key != null && s.folded.includes(key)) return head
    const list = expandable.value && !isPhone.value && s.width < 960
      ? rows.flatMap((t) => expanded.value.includes(t.id) ? [t, { id: 'extra:' + t.id, extra: t }] : [t])
      : rows
    return [...head, ...list]
  }),
)

watch(() => [s.wan, s.q, s.status], () => { s.selected = [] })

function clearFilters() {
  s.wan = tr('全部线路', 'All WANs')
  s.status = tr('全部状态', 'All states')
  s.q = ''
}

function selectAll(on) {
  if (!locked.value) s.selected = on ? items.value.map((t) => t.id) : []
}
function bulk(action) {
  if (!locked.value && selected.value.length) stage(action, selected.value.map((t) => t.id))
}

function click(t) {
  if (!props.manage || s.saved.some((v) => v.id === t.id)) detail(t.id)
  else if (!locked.value) edit(t)
}
function actions(t) {
  return h(TargetActions, { target: t, manage: props.manage })
}
function sort(k) {
  s.desc = s.sortKey === k ? !s.desc : ['rtt', 'opt', 'b', 'p', 'hit', 'stockN', 'conn'].includes(k)
  s.sortKey = k
}
function toggle(a, x) {
  if (a.includes(x)) a.splice(a.indexOf(x), 1)
  else a.push(x)
}
function cell(t, i) {
  switch (i) {
    case 0:
      return h('button', { type: 'button', class: 'name-link', title: [t.domain, endpoint(t)].filter(Boolean).join(' · '), onClick: () => click(t) }, t.name)
    case 1:
      return t.wan
    case 2:
      return h(Flag, { label: t.status })
    case 3:
      return t.algo
    case 4:
      return num(t.rtt, 2)
    case 5:
      return num(t.opt, 2)
    case 6:
    case 7: {
      const x = i === 6 ? t.b : t.p
      return h('b', { class: x == null ? 'hint' : x < 0 ? 'bad' : i === 6 ? 'blue' : 'teal' }, gain(x))
    }
    case 8:
      return pct(t.hit, 1)
    case 9:
      return h('button', { type: 'button', class: 'stock-link', 'aria-label': t.name + tr(' 端口库存', ' port pool'), onClick: () => detail(t.id, 2) }, [
        h('span', { class: t.active && t.stockN === 0 ? 'bad' : '' }, num(t.stockN)),
        h('span', { class: 'hint' }, ' / ' + num(t.cap)),
      ])
    case 10:
      return s.snapshot.features?.connections && t.conn != null
        ? h('button', { type: 'button', class: 'name-link', 'aria-label': t.name + tr(' 在用连接', ' open connections'), onClick: () => detail(t.id) }, num(t.conn))
        : num(t.conn)
  }
}
function extra(t) {
  const vals = props.manage
    ? [
        [tr('域名', 'Domain'), t.domain],
        ...(isPhone.value ? [[tr('地址', 'Address'), endpoint(t)]] : []),
        [tr('地址策略', 'DNS policy'), t.dns],
        [tr('库存下限', 'Pool floor'), t.stock || tr('继承', 'Inherit')],
        [tr('筛选策略', 'Method'), t.method],
        [tr('地区', 'Region'), t.region],
      ]
    : (isPhone.value ? prefs.cols.filter((i) => i > 2) : secondary.value).map((i) => [columns[i], cell(t, i)])
  return h(
    'div',
    { class: 'expansion' },
    vals.map(([k, v]) => h('span', [h('small', k), v || '—'])),
  )
}
function groupTitle(g) {
  const hidden = s.folded.includes(g.key)
  return h(
    'button',
    { type: 'button', class: 'group-line', onClick: () => toggle(s.folded, g.key), 'aria-expanded': !hidden },
    [
      h(hidden ? ChevronRight : ChevronDown, { size: 15 }),
      h('b', g.key),
      h('small', g.rows.length + tr(' 个目标', g.rows.length === 1 ? ' target' : ' targets')),
      ...(!props.manage
        ? [h('span', tr('业务 ', 'Traffic ') + gain(g.summary.b)), h('span', tr('探测 ', 'Probe ') + gain(g.summary.p))]
        : []),
    ],
  )
}
const dataCols = computed(() => {
  const wide = s.width >= 1280,
    narrow = s.width < 960,
    mg = props.manage,
    cols = []
  const add = (key, title, render, width, align = 'left', sortable = false) => {
    const idx = cols.length
    cols.push({
      key,
      title: sortable
        ? () =>
            h('button', { type: 'button', class: ['sort-btn', s.sortKey === key ? 'blue' : ''],
              'aria-label': title + tr('排序', ' sort') + (s.sortKey === key ? (s.desc ? tr(' · 降序', ' · descending') : tr(' · 升序', ' · ascending')) : ''),
              onClick: () => sort(key) }, [
              title,
              h(s.sortKey !== key ? ArrowUpDown : s.desc ? ArrowDown : ArrowUp, { size: 12 }),
            ])
        : title,
      width:
        width && !['check', 'expand', 'more'].includes(key) && wide
          ? width + Math.floor(Math.max(0, s.width - (mg ? 1080 : 1260)) / (mg ? 8 : 11))
          : width,
      align,
      ellipsis: !narrow,
      colSpan: idx === 0 ? (r) => (r.group || r.extra ? cols.length : 1) : undefined,
      render: (r) => (r.group ? groupTitle(r.group) : r.extra ? extra(r.extra) : render(r)),
    })
  }
  if (mg)
    add(
      'check',
      () =>
        h(NCheckbox, {
          disabled: locked.value || !items.value.length,
          checked: !!items.value.length && selected.value.length === items.value.length,
          indeterminate: selected.value.length > 0 && selected.value.length < items.value.length,
          'aria-label': tr('全选', 'Select all'),
          'onUpdate:checked': selectAll,
        }),
      (t) =>
        h(NCheckbox, {
          disabled: locked.value,
          checked: s.selected.includes(t.id),
          'aria-label': tr('选择 ', 'Select ') + t.name,
          'onUpdate:checked': () => !locked.value && toggle(s.selected, t.id),
        }),
      42,
    )
  if (narrow && expandable.value)
    add(
      'expand',
      '',
      (r) =>
        h(
          'button',
          { type: 'button', class: 'dots', onClick: () => toggle(expanded.value, r.id), 'aria-label': tr('展开 ', 'Expand ') + r.name, 'aria-expanded': expanded.value.includes(r.id) },
          [h(expanded.value.includes(r.id) ? ChevronDown : ChevronRight, { size: 15 })],
        ),
      36,
    )
  if (mg) {
    add('name', tr('目标', 'Target'), (r) => cell(r, 0), undefined, 'left', true)
    add('wan', tr('线路', 'WAN'), (r) => r.wan, 75, 'left', true)
    add('ip', tr('目标地址', 'Endpoint'), endpoint, 173, 'left', true)
    if (!narrow) {
      add('dns', tr('地址策略', 'DNS policy'), (r) => r.dns, 114)
      add('method', tr('筛选策略', 'Selection'), (r) => r.method, 98)
      add('stock', tr('库存下限', 'Pool floor'), (r) => r.stock || tr('继承', 'Inherit'), 88)
    }
    add('status', tr('状态', 'State'), (r) => cell(r, 2), 89, 'left', true)
  } else {
    const merge = !wide && !narrow
    const widths = merge
      ? [0, 75, 115, 82, 100, 100, 99, 99, 88, 84, 67]
      : [0, 75, 80, 82, 107, 107, 104, 104, 97, 91, 75]
    const active = prefs.cols.filter(
      (i) =>
        wide ||
        (merge && !(i === 1 || (i === 3 && prefs.cols.includes(2)))) ||
        (narrow && i !== 1 && primary.includes(i)),
    )
    for (const i of active)
      add(
        sortKeys[i],
        columns[i],
        (r) => {
          if (i === 0 && !wide)
            return h('div', { class: 'inline-key' }, [
              cell(r, i),
              prefs.cols.includes(1) ? h('small', r.wan) : null,
            ])
          if (i === 2 && merge && prefs.cols.includes(3))
            return h('div', { class: 'inline-key' }, [cell(r, i), h('small', r.algo)])
          return cell(r, i)
        },
        i === 0 ? undefined : widths[i],
        i >= 4 ? 'right' : 'left',
        true,
      )
  }
  add(
    'more',
    tr('操作', 'More'),
    (r) =>
      h('div', { class: 'row tight end' }, [
        mg
          ? h(
              NButton,
              { text: true, type: 'primary', disabled: locked.value, onClick: () => edit(r) },
              { default: () => tr('编辑', 'Edit') },
            )
          : null,
        actions(r),
      ]),
    mg ? 98 : 62,
    'right',
  )
  return cols
})
const ExpandedRow = (props) => extra(props.item)
const groupTab = (v) => (prefs.group = v === tr('按线路', 'By WAN'))
</script>
<template>
  <section class="panel stack" :class="{ targets: s.saved.length || s.draft.length, 'mobile-table': isPhone }">
    <div v-if="manage" class="row between wraprow">
      <div class="row">
        <h2>{{ tr('目标管理', 'Targets') }}</h2>
        <Pick v-model="s.wan" :label="tr('出口线路', 'WAN')" :width="110" :options="[tr('全部线路', 'All WANs'), ...lines]" />
      </div>
      <div class="row wraprow">
        <n-button v-if="!isPhone" @click="s.modal = tr('导出数据', 'Export data')">{{ tr('导出', 'Export') }}</n-button>
        <n-button @click="s.modal = tr('地址检查', 'DNS checks')"
          ><template #icon><Globe :size="15" /></template>{{ tr('地址检查', 'DNS checks') }}</n-button
        >
        <n-button :disabled="locked" @click="s.modal = tr('批量导入', 'Import')"
          ><template #icon><ArrowDownToLine :size="15" /></template>{{ tr('批量导入', 'Import') }}</n-button
        >
        <n-button :disabled="locked" type="primary" @click="edit()"
          ><template #icon><Plus :size="16" /></template>{{ tr('新增', 'Add') }}</n-button
        >
      </div>
    </div>
    <template v-if="s.saved.length || s.draft.length">
    <div class="row between toolbar wraprow">
      <div class="row">
        <h3>{{ manage ? tr('目标列表', 'Target list') : tr('目标状态', 'Targets') }}</h3>
        <small>{{ items.length }}{{ tr(' 个', '') }}{{ manage ? '' : tr(' · RTT 单位 ms', ' · RTT in ms') }}</small>
      </div>
      <div class="row wraprow controls">
        <n-input v-model:value="s.q" clearable :input-props="{ 'aria-label': tr('搜索目标', 'Search targets') }" :placeholder="tr('目标、IP 或标签', 'Target, IP or tag')" class="query"
          ><template #prefix><Search :size="15" /></template
        ></n-input>
        <Pick
          v-model="s.status"
          :label="tr('状态', 'State')"
          :width="108"
          :options="states"
        />
        <Seg :model-value="groups" :options="[tr('按线路', 'By WAN'), tr('平铺', 'Flat')]" @update:model-value="groupTab" />
        <IconBtn
          v-if="isPhone && manage"
          :icon="ArrowDownToLine"
          :label="tr('导出', 'Export')"
          @click="s.modal = tr('导出数据', 'Export data')"
        />
        <Seg
          v-if="isPhone"
          :model-value="prefs.cards ? tr('卡片', 'Cards') : tr('紧凑', 'Compact')"
          :options="[tr('紧凑', 'Compact'), tr('卡片', 'Cards')]"
          @update:model-value="(v) => (prefs.cards = v === tr('卡片', 'Cards'))"
        />
        <IconBtn
          v-else
          :icon="AlignJustify"
          :label="tr('紧凑模式', 'Compact mode')"
          :active="prefs.compact"
          @click="prefs.compact = !prefs.compact"
        />
        <n-button v-if="!manage && !isPhone" @click="s.modal = tr('列设置', 'Columns')"
          ><template #icon><Columns3 :size="15" /></template>{{ tr('列设置', 'Columns') }}</n-button
        >
        <IconBtn v-if="!manage && isPhone" :icon="Columns3" :label="tr('列设置', 'Columns')" @click="s.modal = tr('列设置', 'Columns')" />
        <Pick
          v-if="s.width < (manage ? 960 : 1280)" :label="tr('排序', ' sort')"
          :model-value="s.sortKey || ''"
          :options="sortOptions"
          :width="109"
          @update:model-value="sort"
        />
        <IconBtn
          v-if="s.width < (manage ? 960 : 1280) && s.sortKey"
          :icon="s.desc ? ArrowDown : ArrowUp"
          :label="tr('切换顺序', 'Reverse order')"
          @click="s.desc = !s.desc"
        />
      </div>
    </div>
    <div v-if="manage" class="row">
      <n-checkbox
        v-if="isPhone"
        :disabled="locked || !items.length"
        :checked="!!selected.length && selected.length === items.length"
        :indeterminate="selected.length > 0 && selected.length < items.length"
        @update:checked="selectAll"
        >{{ tr('全选', 'Select all') }}</n-checkbox
      >
      <span class="hint">{{ tr('已选', 'Selected') }} {{ selected.length }}{{ tr(' 个', '') }}</span>
      <n-dropdown
        to="#ecmp-next"
        trigger="click"
        :options="[tr('优选', 'Live'), tr('观察', 'Observe'), tr('停用', 'Disabled'), tr('删除', 'Delete')].map((key) => ({ label: key, key }))"
        @select="bulk"
        ><n-button :disabled="locked || !selected.length">{{ tr('批量操作', 'Bulk actions') }}</n-button></n-dropdown
      >
    </div>
    <n-empty v-if="!data.length" :description="tr('没有匹配的目标', 'No matching targets')" class="target-empty">
      <template #extra><n-button size="small" @click="clearFilters">{{ tr('清除筛选', 'Clear filters') }}</n-button></template>
    </n-empty>
    <n-data-table
      v-else-if="!isPhone"
      class="main-table fullbleed"
      :data="data"
      :columns="dataCols"
      :row-key="(r) => r.id"
      :bordered="false"
      :row-class-name="(r) => (r.group ? 'grouprow' : r.extra ? 'extrarow' : '')"
      size="small"
    />
    <div v-else :class="['phone-list', { cardmode: prefs.cards }]">
      <template v-for="r in data" :key="r.id">
        <button v-if="r.group" type="button" class="group-line" :aria-expanded="!s.folded.includes(r.group.key)" @click="toggle(s.folded, r.group.key)">
          <component :is="s.folded.includes(r.group.key) ? ChevronRight : ChevronDown" :size="15" />{{
            r.group.key
          }}<small>{{ r.group.rows.length }}{{ tr(' 个', '') }}</small>
          <span v-if="!manage">{{ tr('业务', 'Traffic') }} {{ gain(r.group.summary.b) }}</span>
          <span v-if="!manage">{{ tr('探测', 'Probes') }} {{ gain(r.group.summary.p) }}</span>
        </button>
        <div v-else-if="!r.extra" class="mobile-target">
          <div class="row between">
            <n-checkbox
              v-if="manage"
              :disabled="locked"
              :checked="s.selected.includes(r.id)"
              :aria-label="tr('选择 ', 'Select ') + r.name"
              @update:checked="!locked && toggle(s.selected, r.id)"
            />
            <button type="button" class="name-link" @click="click(r)">{{ r.name }}</button>
            <small v-if="manage || prefs.cols.includes(1)">{{ r.wan }}</small>
            <Flag v-if="manage || prefs.cols.includes(2)" :label="r.status" />
            <div class="row end tight push">
              <button v-if="!prefs.cards && expandable" type="button" class="dots"
                :aria-label="tr('展开 ', 'Expand ') + r.name" :aria-expanded="expanded.includes(r.id)" @click="toggle(expanded, r.id)">
                <component :is="expanded.includes(r.id) ? ChevronDown : ChevronRight" :size="17" />
              </button>
              <TargetActions :target="r" :manage="manage" />
            </div>
          </div>
          <ExpandedRow v-if="prefs.cards || expanded.includes(r.id)" :item="r" />
          <div v-else-if="!manage" class="row between hint">
            <span v-if="prefs.cols.includes(6)">{{ tr('业务', 'Traffic') }} <b :class="r.b < 0 ? 'bad' : 'blue'">{{ gain(r.b) }}</b></span>
            <span v-if="prefs.cols.includes(7)">{{ tr('探测', 'Probes') }} <b :class="r.p < 0 ? 'bad' : 'teal'">{{ gain(r.p) }}</b></span>
            <button v-if="prefs.cols.includes(9)" type="button" @click="detail(r.id, 2)">
              {{ tr('库存', 'Pool') }} {{ num(r.stockN) }} / {{ num(r.cap) }}
            </button>
          </div>
          <small v-else>{{ endpoint(r) }}</small>
        </div>
      </template>
    </div>
    </template>
  </section>
</template>
