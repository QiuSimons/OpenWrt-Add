<script setup>
import { tr } from './lang'
import { computed } from 'vue'
import { MoreHorizontal } from 'lucide-vue-next'
import { s, locked, command, canCommand, edit, detail, stage } from './store'

const props = defineProps({ target: Object, manage: Boolean, inDetail: Boolean })
const draft = computed(() => s.draft.find((t) => t.id === props.target.id))
const active = computed(() => s.saved.find((t) => t.id === props.target.id))
const options = computed(() => {
  const entries = []
  const add = (key, disabled = false) => entries.push({ key, label: key, disabled })
  const disabled = locked.value || !draft.value
  if (!props.inDetail) {
    add(tr('详情', 'Details'), !active.value)
    add(tr('编辑', 'Edit'), disabled)
    add(tr('复测', 'Retest'), !canCommand(props.target.id))
  }
  add(tr('重新学习', 'Relearn'), !canCommand(props.target.id))
  for (const label of [tr('优选', 'Live'), tr('观察', 'Observe'), tr('停用', 'Disabled')]) {
    if (label !== draft.value?.state) add(label, disabled)
  }
  if (props.manage) add(tr('删除', 'Delete'), disabled)
  return entries
})

function choose(key) {
  if (!options.value.some((item) => item.key === key && !item.disabled)) return
  const id = props.target.id
  if (key === tr('详情', 'Details')) detail(id)
  else if (key === tr('编辑', 'Edit')) edit(draft.value)
  else if (key === tr('复测', 'Retest') || key === tr('重新学习', 'Relearn')) command(key, id)
  else stage(key, [id])
}
</script>

<template>
  <n-dropdown to="#ecmp-next" trigger="click" :options="options" @select="choose">
    <button class="dots" type="button" :aria-label="target.name + tr(' 操作', ' actions')" aria-haspopup="menu">
      <MoreHorizontal :size="18" />
    </button>
  </n-dropdown>
</template>
