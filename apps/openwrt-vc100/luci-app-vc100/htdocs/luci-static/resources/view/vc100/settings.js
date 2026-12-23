'use strict';
'require view';
'require form';
'require uci';
'require poll';
'require ui';
'require vc100.common as vc';

return view.extend({
	load: function() {
		return uci.load('vc100');
	},
	render: function() {
		var m = new form.Map('vc100', _('VC100'), _('Standalone wireless controller with its original embedded Web interface.'));
		var statusSection = m.section(form.TypedSection, '_status');
		var s = m.section(form.NamedSection, 'config', 'vc100');
		s.anonymous = true;
		s.tab('general', _('General settings'));
		s.tab('advanced', _('Advanced settings'));
		var o;
		o = s.taboption('general', form.Flag, 'enabled', _('Enable controller'));
		o.rmempty = false;
		o.description = _('Connected routers may switch to thin mode and disable DHCP.');
		o = s.taboption('general', form.Value, 'http_host', _('Web listening IPv4'));
		o.datatype = 'ip4addr';
		o.rmempty = false;
		o.placeholder = '0.0.0.0';
		o = s.taboption('general', form.Value, 'http_port', _('Web port'));
		o.datatype = 'port';
		o.rmempty = false;
		o.placeholder = '36431';
		o = s.taboption('general', form.Value, 'advertise', _('Controller IPv4 advertised to APs'));
		o.datatype = 'ip4addr';
		o.placeholder = _('Automatic');
		o.description = _('Set this when automatic selection chooses the wrong interface, or for APs on another subnet.');
		o = s.taboption('general', form.Value, 'admin_token', _('Administrator token'));
		o.password = true;
		o.description = _('Leave empty to use the token automatically generated in the data directory.');
		o.validate = function(section, value) { return !value || value.length >= 8 ? true : _('Use at least 8 characters'); };
		o = s.taboption('advanced', form.Value, 'listen_host', _('CAPWAP listening IPv4'));
		o.datatype = 'ip4addr';
		o.rmempty = false;
		o.placeholder = '0.0.0.0';
		o = s.taboption('advanced', form.Value, 'listen_port', _('CAPWAP UDP port'));
		o.datatype = 'port';
		o.rmempty = false;
		o.placeholder = '5246';
		o = s.taboption('advanced', form.Value, 'data_dir', _('Data directory'));
		o.rmempty = false;
		o.placeholder = '/etc/vc100/data';
		o.validate = function(section, value) {
			if (value.charAt(0) !== '/' || value === '/' ||
			    value.split('/').indexOf('..') !== -1 || /[\x00-\x1f]/.test(value))
				return _('Use an absolute directory path without parent traversal');
			return true;
		};
		o.description = _('Stores ac.db, certificates and token. Use persistent storage; changing this path does not migrate data.');
		o = s.taboption('advanced', form.Value, 'history_dir', _('History directory'));
		o.placeholder = _('Same as data directory');
		o.rmempty = false;
		o.cfgvalue = function(section) { return uci.get('vc100', section, 'history_dir') || ''; };
		o.validate = function(section, value) {
			if (!value) return true;
			if (value.charAt(0) !== '/' || value === '/' ||
			    value.split('/').indexOf('..') !== -1 || /[\x00-\x1f]/.test(value))
				return _('Use an absolute directory path without parent traversal');
			return true;
		};
		o.description = _('Stores history.db. /tmp loses history on reboot; leave empty to use the data directory. Changing this path does not migrate history.');
		o = s.taboption('advanced', form.Value, 'history_max_mb', _('History limit (MB)'));
		o.datatype = 'and(uinteger,min(1))';
		o.default = '256';
		o.rmempty = false;
		o.description = _('Oldest history is deleted above this limit. For tmpfs, reserve at least 64 MB extra and leave memory for the controller and system.');
		o = s.taboption('advanced', form.ListValue, 'log_level', _('Log level'));
		['debug', 'info', 'warn', 'error'].forEach(function(level) { o.value(level, level); });
		o = s.taboption('advanced', form.Flag, 'metrics', _('Enable Prometheus metrics'));
		o.rmempty = false;
		o = s.taboption('advanced', form.Value, 'panel_url', _('Control panel URL override'));
		o.placeholder = 'https://vc100.example.com/';
		o.description = _('Optional reverse proxy URL. HTTPS LuCI requires an HTTPS panel.');
		o.validate = function(section, value) {
			if (!value) return true;
			try {
				vc.parsePanelUrl(value);
				return true;
			} catch (error) {
				return error.message;
			}
		};
		var status = E('strong', {}, _('Checking service...'));
		var memory = E('span', { style: 'font-size:12px;color:var(--text-color-medium,#888)' });
		var controls = E('div', { class: 'cbi-section' }, [
			E('h3', {}, _('Status')),
			E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, _('Running status')),
				E('div', { class: 'cbi-value-field', style: 'display:flex;align-items:center;gap:12px;flex-wrap:wrap' }, [
					E('span', {}, [status, memory]),
					E('button', { type: 'button', class: 'btn cbi-button-action', disabled: vc.readOnly() || null,
						click: ui.createHandlerFn(this, function() { return vc.reloadService().then(refresh).catch(vc.error); })
					}, _('Reload service'))
				])
			])
		]);
		statusSection.render = function() { return controls; };
		function refresh() {
			return vc.info().then(function(info) {
				if (info.running)
					status.textContent = _('VC100 is running');
				else if (info.enabled)
					status.textContent = _('VC100 is stopped');
				else
					status.textContent = _('Disabled');
				status.style.color = info.running ? '#16c653' : '';
				memory.textContent = '';
				if (info.running && info.memory_kb)
					memory.textContent = ' (' + _('Memory usage: %s MB').format((info.memory_kb / 1024).toFixed(1)) + ')';
			}).catch(function() {
				status.textContent = _('Status unavailable');
				status.style.color = '';
				memory.textContent = '';
			});
		}
		poll.add(refresh, 5);
		return m.render().then(function(node) { refresh(); return node; });
	}
});
