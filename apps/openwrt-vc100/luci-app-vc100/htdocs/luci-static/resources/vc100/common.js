'use strict';
'require baseclass';
'require rpc';
'require uci';
'require ui';

var info = rpc.declare({ object: 'vc100', method: 'info', expect: {} });
var logs = rpc.declare({ object: 'vc100', method: 'logs', expect: {} });
var token = rpc.declare({ object: 'vc100', method: 'token', expect: {} });
var reload = rpc.declare({ object: 'vc100', method: 'reload', expect: {} });

return baseclass.extend({
	info: info,
	saveSnapshot: rpc.declare({ object: 'vc100', method: 'save', expect: {} }),
	logs: logs,
	readOnly: function() { return !L.hasViewPermission(); },
	reloadService: function() {
		return reload().then(function(result) {
			if (!result.ok) throw new Error(_('Failed to reload service'));
		});
	},
	parsePanelUrl: function(value) {
		var url;
		try {
			url = new URL(value);
		} catch (error) {
			throw new Error(_('Invalid control panel URL'));
		}
		if (!/^https?:$/.test(url.protocol) || url.username || url.password || url.hash)
			throw new Error(_('Use an HTTP(S) URL without credentials or fragments'));
		return url.href;
	},
	panelUrl: function() {
		var custom = uci.get('vc100', 'config', 'panel_url');
		if (custom)
			return this.parsePanelUrl(custom);
		var host = uci.get('vc100', 'config', 'http_host') || '0.0.0.0';
		if (host === '0.0.0.0')
			host = window.location.hostname;
		if (host.indexOf(':') !== -1 && host.charAt(0) !== '[')
			host = '[' + host + ']';
		return 'http://' + host + ':' + (uci.get('vc100', 'config', 'http_port') || '36431') + '/';
	},
	showToken: function() {
		return token().then(function(result) {
			if (!result.token) throw new Error(_('No token yet. Start the controller first.'));
			var input = E('input', { type: 'password', readonly: '', value: result.token, style: 'width:100%;font-family:monospace' });
			ui.showModal(_('Administrator token'), [
				E('p', {}, _('Use this token to sign in to the original VC100 control panel.')),
				input,
				E('div', { class: 'right', style: 'margin-top:1em' }, [
					E('button', { class: 'btn', click: function() { input.type = input.type === 'password' ? 'text' : 'password'; } }, _('Show / hide')),
					' ', E('button', { class: 'btn', click: ui.hideModal }, _('Close'))
				])
			]);
		});
	},
	error: function(error) {
		ui.addNotification(null, E('p', {}, error.message || String(error)), 'error');
	}
});
