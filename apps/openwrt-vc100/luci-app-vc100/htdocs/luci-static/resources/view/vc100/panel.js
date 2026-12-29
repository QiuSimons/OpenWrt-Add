'use strict';
'require view';
'require uci';
'require poll';
'require vc100.common as vc';

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,
	load: function() { return uci.load('vc100'); },
	render: function() {
		var status = E('p', {}, _('Checking service...'));
		var iframe = E('iframe', { title: _('VC100 control panel'), style: 'display:none;width:100%;height:calc(100vh - 220px);min-height:520px;box-sizing:border-box;border:0;border-radius:0;padding:0;margin:0', referrerpolicy: 'no-referrer' });
		var wrap = E('div', { style: 'position:relative' }, [status, iframe]);
		var url;
		var mixed = false;
		try {
			url = vc.panelUrl();
			mixed = window.location.protocol === 'https:' && new URL(url).protocol === 'http:';
		} catch (error) {
			vc.error(error);
		}
		var loaded = false;
		function refresh() {
			return vc.info().then(function(info) {
				if (!info.running || !url || mixed) {
					iframe.style.display = 'none';
					status.style.display = '';
					if (!info.running)
						status.textContent = _('Controller is stopped. Enable it in Settings and apply.');
					else if (mixed)
						status.textContent = _('HTTPS LuCI requires an HTTPS panel URL.');
					else
						status.textContent = _('Invalid control panel URL');
					return;
				}
				status.style.display = 'none';
				iframe.style.display = 'block';
				if (!loaded) {
					iframe.src = url;
					loaded = true;
				}
			}).catch(function() {
				iframe.style.display = 'none';
				status.textContent = _('Service status unavailable. Check the LuCI RPC service.');
				status.style.display = '';
			});
		}
		poll.add(refresh, 5);
		refresh();
		return E('div', {}, [E('h2', {}, _('VC100 control panel')),
			E('div', { style: 'display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px' }, [
				E('button', { class: 'btn', disabled: vc.readOnly() || null, click: function() { return vc.showToken().catch(vc.error); } }, _('Show administrator token')),
				E('button', { class: 'btn', disabled: (!url || mixed) || null, click: function() { if (url && !mixed) iframe.src = url; } }, _('Reload panel')),
				E('button', { class: 'btn', click: function() { if (wrap.requestFullscreen) wrap.requestFullscreen().catch(vc.error); } }, _('Fullscreen'))
			]),
			wrap]);
	}
});
