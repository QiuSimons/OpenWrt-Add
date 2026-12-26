<script setup>
import { computed, ref } from 'vue'
import { ArrowRight, Search } from 'lucide-vue-next'
import { tr } from './lang'
import { s, data, num, widgets } from './store'

const props = defineProps({ target: Object })
defineEmits(['select'])
const query = ref('')
const source = computed(() => {
  const { raw, live } = props.target
  if (s.stale || s.failure || !raw.enabled || !live.address || live.wan !== raw.wan ||
      live.device !== raw.device || live.target !== raw.address || live.port !== raw.port) return null
  return data('connections', { target: props.target.id }, 0)
})
const rows = computed(() => source.value?.rows || [])
const preferred = computed(() => rows.value.filter(row => row.port >= 61000).length)
const visible = computed(() => {
  const q = query.value.trim()
  return rows.value.filter(row => row.source.includes(q) || String(row.port).includes(q))
})
</script>

<template>
  <section v-if="source" class="panel stack live-connections">
    <div class="row between wraprow">
      <div class="row wraprow">
        <h3>{{ tr('在用连接', 'Open connections') }}</h3>
        <small v-if="source.loaded && !source.error">
          <span class="teal">{{ tr('优选', 'Preferred') }} {{ preferred }}</span>
          · {{ tr('普通', 'Ordinary') }} {{ rows.length - preferred }}
          <template v-if="target.conn > 512"> · {{ tr('仅列 512 条', 'First 512 only') }}</template>
        </small>
      </div>
      <n-input v-if="rows.length || query" v-model:value="query" clearable size="small"
        :placeholder="tr('地址或端口', 'Address or port')" :input-props="{ 'aria-label': tr('查找在用连接', 'Find connection') }">
        <template #prefix><Search :size="14" /></template>
      </n-input>
    </div>
    <n-alert v-if="source.error" type="error">{{ source.error }}</n-alert>
    <small v-else-if="!source.loaded" role="status">{{ tr('正在读取', 'Loading') }}</small>
    <small v-else-if="!visible.length">{{ rows.length ? tr('无匹配连接', 'No matching connections') : tr('暂无在用连接', 'No open connections') }}</small>
    <div v-else class="flow-list" role="table" :aria-label="tr('在用连接', 'Open connections')">
      <div class="flow-row flow-head" role="row">
        <span role="columnheader">{{ tr('发起地址', 'Source') }}</span>
        <span role="columnheader">{{ tr('出口端口', 'WAN port') }}</span>
        <span role="columnheader">{{ tr('端口类型', 'Type') }}</span>
        <span role="columnheader">{{ tr('握手 RTT', 'Handshake RTT') }}</span>
        <span role="columnheader">{{ tr('握手时间', 'Handshake time') }}</span>
      </div>
      <div v-for="row in visible" :key="row.source + '-' + row.port" class="flow-row" role="row">
        <span role="cell" class="flow-source">{{ row.source }}<ArrowRight :size="14" aria-hidden="true" /></span>
        <span role="cell">
          <button v-if="row.port >= 61000" type="button" class="blue" :aria-label="tr('端口历史 ', 'Port history ') + row.port"
            @click="$emit('select', row.port)">{{ row.port }}</button>
          <b v-else>{{ row.port }}</b>
        </span>
        <span role="cell"><Flag :label="row.port >= 61000 ? tr('优选', 'Preferred') : tr('普通', 'Ordinary')" /></span>
        <span role="cell" class="flow-delay">
          <b v-if="row.rtt > 0">{{ num(row.rtt, 2) }} ms</b>
          <small v-else-if="row.retransmit">{{ tr('握手重传', 'Retransmitted') }}</small>
          <small v-else-if="row.previous > 0">{{ tr('同端口历史', 'Port history') }} {{ num(row.previous, 2) }} ms</small>
          <small v-else>{{ tr('未采集', 'Not captured') }}</small>
        </span>
        <small role="cell" class="flow-time">{{ row.at || row.previousAt ? widgets.stamp(row.at || row.previousAt) : '—' }}</small>
      </div>
    </div>
  </section>
</template>
