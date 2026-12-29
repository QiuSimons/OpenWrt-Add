'use strict';
'require view';
'require poll';
'require ui';
'require vc100.common as vc';

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,
	render: function() {
		var request = 0;
		var clearedThrough = null;
		var clearing = false;
		var output = E('textarea', {
			id: 'log_textarea', class: 'cbi-input-textarea', readonly: 'readonly', wrap: 'off', rows: 25,
			style: 'width:100%;height:600px;font-family:var(--font-mono,monospace);font-size:12px;line-height:1.4;box-sizing:border-box;resize:vertical'
		});
		var error = E('p', { class: 'alert-message warning', style: 'display:none' });
		function refresh() {
			if (document.hidden || clearing) return Promise.resolve();
			var current = ++request;
			return vc.logs().then(function(result) {
				if (current !== request) return;
				var lines = (result.logs || '').split('\n');
				if (clearedThrough !== null) {
					var boundary = lines.lastIndexOf(clearedThrough);
					if (boundary >= 0) lines = lines.slice(boundary + 1);
					else clearedThrough = null;
				}
				var atBottom = !output.value || output.scrollHeight - output.scrollTop - output.clientHeight < 50;
				output.value = lines.join('\n');
				if (atBottom) output.scrollTop = output.scrollHeight;
				error.style.display = 'none';
			}).catch(function(err) {
				if (current !== request) return;
				error.textContent = _('Failed to fetch logs') + ': ' + (err.message || err);
				error.style.display = '';
			});
		}
		var clear = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-remove',
			click: ui.createHandlerFn(this, function() {
				clearing = true;
				request++;
				return vc.logs().then(function(result) {
					var lines = (result.logs || '').split('\n');
					clearedThrough = lines[lines.length - 1];
					output.value = '';
					output.scrollTop = 0;
					error.style.display = 'none';
				}).catch(vc.error).finally(function() { clearing = false; });
			})
		}, _('Clear logs'));
		poll.add(refresh, 3);
		refresh();
		return E('div', { class: 'cbi-section' }, [
			E('h3', {}, _('Logs')),
			E('div', { class: 'cbi-section-node' }, [
				E('div', { style: 'margin-bottom:10px' }, [clear]), error, output
			])
		]);
	}
});
