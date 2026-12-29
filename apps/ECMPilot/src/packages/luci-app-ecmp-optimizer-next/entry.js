// Loaded by LuCI. The classic branch must remain independent from the Vue bundle.
const modeKey = 'ecmp-optimizer.mode'
function mode() {
	const forced = new URL(location.href).searchParams.get('ecmp_ui')
	if (forced === 'classic' || forced === 'next') return forced
	try { return sessionStorage.getItem(modeKey) || 'next' } catch { return 'next' }
}
function changeMode(name) {
	try { sessionStorage.setItem(modeKey, name) } catch {}
	const url = new URL(location.href)
	url.searchParams.set('ecmp_ui', name)
	location.replace(url.href)
}
function openNext(panel, setup = false) {
	const manager = panel.manager
	if (manager.busy) return widgets.toast(tr('操作进行中，请稍候', 'Operation in progress'))
	let saved
	try { saved = JSON.parse(sessionStorage.getItem('ecmp-optimizer.draft.v1')) } catch {}
	const edited = panel.root.querySelector('dialog[data-editor][open]')
	const unsaved = (manager.dirty || manager.conflict) && JSON.stringify(manager.draft) !== JSON.stringify(saved?.config)
	if ((edited || unsaved) && !window.confirm(tr('当前有未保存的更改，确认放弃吗？', 'Discard unsaved input?'))) return
	if (setup) {
		try { sessionStorage.setItem('ecmp-optimizer.setup.v1', JSON.stringify({ revision: panel.snapshot.revision, open: true })) } catch {}
	}
	panel.stop()
	changeMode('next')
}

function setupButton(panel) {
	if (panel.can() && !panel.manager.dirty && !panel.failure)
		return button(tr('新版向导', 'New UI setup'), () => openNext(panel, true), 'ghost')
}

function asset(tag, attrs) {
	return new Promise((resolve, reject) => {
		const node = h(tag, attrs)
		node.onload = resolve
		node.onerror = reject
		document.head.append(node)
	})
}
if (mode() !== 'classic') return view.extend({
	load() {
		const styles = asset('link', { rel: 'stylesheet', href: L.resource('ecmp/next-STYLE_HASH.css') })
		const script = asset('script', { src: L.resource('ecmp/next-BUNDLE_HASH.js') })
		this.assets = Promise.all([styles, script]).then(() => true, () => false)
		return request('snapshot').catch(() => null)
	},
	render(initial) {
		const host = h('div', { id: 'ecmp-next' })
		const classic = () => {
			this.panel?.close()
			changeMode('classic')
		}
		const fallback = (text, allow) => host.replaceChildren(h('div', { role: 'status' }, text, ' ',
			button(tr('经典版', 'Classic'), () => { if (!allow || allow()) classic() }, 'cbi-button cbi-button-action')))
		const failed = (err, allow) => {
			console.error('ECMP', err)
			this.panel?.close()
			fallback(tr('新版界面暂无法加载，请刷新页面或切换至经典版。', 'New UI unavailable'), allow)
		}
		fallback(tr('加载中', 'Loading'))
		this.assets.then(ok => {
			if (!ok || !window.ECMPNext?.mount) return failed(new Error('Missing assets'))
			const bridge = { stats, widgets, request, canWrite: () => L.hasViewPermission(), switchUI: classic, failed }
			this.panel = window.ECMPNext.mount(host, bridge, initial)
		}).catch(failed)
		return host
	},
	handleSave() { return this.panel?.saveDraft() },
	handleSaveApply() { return this.panel?.applyDraft() },
	handleReset() { return this.panel?.resetDraft() },
	addFooter() { return null }
})
