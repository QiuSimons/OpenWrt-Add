import { createApp } from 'vue'
import {
  NConfigProvider,
  NCard,
  NGrid,
  NGi,
  NStatistic,
  NButton,
  NSelect,
  NInput,
  NInputNumber,
  NDataTable,
  NForm,
  NFormItem,
  NDrawer,
  NDrawerContent,
  NModal,
  NCheckbox,
  NDropdown,
  NAlert,
  NRadioGroup,
  NRadioButton,
  NTabs,
  NTabPane,
  NEmpty,
  NDivider,
  NProgress,
  NMenu,
} from 'naive-ui'
import App from './App.vue'
import { HelpButton, IconBtn, Seg, Pick, Matrix, Pairs, Tile, Events, Flag } from './kit'
import { start, stop, beforeSwitch, saveDraft, applyDraft, resetDraft, switchUI } from './store'

export function mount(root, bridge, initial) {
  const app = createApp(App)
  const components = {
    NConfigProvider,
    NCard,
    NGrid,
    NGi,
    NStatistic,
    NButton,
    NSelect,
    NInput,
    NInputNumber,
    NDataTable,
    NForm,
    NFormItem,
    NDrawer,
    NDrawerContent,
    NModal,
    NCheckbox,
    NDropdown,
    NAlert,
    NRadioGroup,
    NRadioButton,
    NTabs,
    NTabPane,
    NEmpty,
    NDivider,
    NProgress,
    NMenu,
    HelpButton,
    IconBtn,
    Seg,
    Pick,
    Matrix,
    Pairs,
    Tile,
    Events,
    Flag,
  }
  for (const [k, c] of Object.entries(components)) app.component(k, c)
  let mounted = false, closed = false
  const close = () => {
    if (closed) return
    closed = true
    stop()
    window.removeEventListener('pagehide', close)
    if (mounted) {
      try { app.unmount() } catch (e) { console.error('ECMP', e) }
    }
  }
  // Vue may still be patching the root when a child throws.
  app.config.errorHandler = err => queueMicrotask(() => {
    if (!closed) {
      close()
      bridge.failed(err, beforeSwitch)
    }
  })
  try {
    start(bridge, initial)
    app.mount(root)
    mounted = true
    window.addEventListener('pagehide', close)
    return { close, saveDraft, applyDraft, resetDraft, switchUI }
  } catch (e) {
    close()
    throw e
  }
}
