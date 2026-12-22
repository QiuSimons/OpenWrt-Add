'use strict';
'require view';
'require form';
'require uci';
'require poll';
'require ui';
'require vc100.common as vc';

return view.extend({
	load: function() {
		return Promise.all([uci.load('vc100'), vc.info()]);
	},
	render: function(data) {
		var initial = data[1];
		var m = new form.Map('vc100', _('VC100'), _('Standalone wireless controller with its original embedded Web interface.'));
		var statusSection = m.section(form.TypedSection, '_status');
		var s = m.section(form.NamedSection, 'config', 'vc100');
		s.anonymous = true;
		s.tab('general', _('General settings'));
		s.tab('storage', _('Storage'));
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
		var current = uci.get('vc100', 'config', 'storage') || 'flash';
		var mode = s.taboption('storage', form.Flag, 'storage', _('Enable flash protection'));
		mode.enabled = mode.default = 'flash';
		mode.disabled = 'direct';
		mode.rmempty = false;
		if (!initial.flash_available && current !== 'flash') mode.readonly = true;
		mode.description = initial.flash_available
			? _('Uses /tmp for live data and saves snapshots to flash. Reboots or power failures lose data that has not been saved.')
			: _('Requires vc100-storage.');
		mode.validate = function(section, value) {
			if (value === 'direct' && initial.flash_store) return _('Back up the flash data before switching back.');
			if (value === 'flash' && !initial.flash_available && current !== 'flash') return _('Requires vc100-storage.');
			return true;
		};
		o = s.taboption('storage', form.ListValue, 'db_max_mb', _('Database limit (MiB)'));
		['32', '64', '128', '256', '512'].forEach(function(size) { o.value(size, size); });
		o.value('auto', _('Auto'));
		o.default = 'auto';
		o.depends('storage', 'flash');
		o.retain = true;
		o.description = _('Oldest history is pruned only above 100%, then reduced below 75%; checked daily and before snapshots.');
		o = s.taboption('storage', form.Value, 'data_dir', _('Data directory'));
		o.rmempty = false;
		o.placeholder = '/etc/vc100/data';
		o.validate = function(section, value) {
			if (mode.formvalue(section) === 'flash' && value !== (uci.get('vc100', section, 'data_dir') || '/etc/vc100/data'))
				return _('The data directory cannot be changed while flash protection is enabled.');
			if (value.charAt(0) !== '/' || value === '/' ||
			    value.split('/').indexOf('..') !== -1 || /[\x00-\x1f]/.test(value))
				return _('Use an absolute directory path without parent traversal');
			return true;
		};
		o.description = _('Direct mode stores data here. Flash protection migrates from here once; live data stays in RAM and snapshots go to /etc/vc100/flash.');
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
		var storagePhase = E('strong', {});
		var storageRam = E('span', {});
		var save = E('button', { type: 'button', class: 'btn cbi-button-action', disabled: true,
			click: ui.createHandlerFn(this, function() {
				return vc.saveSnapshot().then(function(result) {
					if (!result.ok) throw new Error(_('Failed to request snapshot'));
					storagePhase.textContent = _('Snapshot requested');
				}).catch(vc.error);
			})
		}, _('Save snapshot now'));
		var reload = E('button', { type: 'button', class: 'btn cbi-button-action', disabled: vc.readOnly() || null,
			click: ui.createHandlerFn(this, function() { return vc.reloadService().then(refresh).catch(vc.error); })
		}, _('Reload service'));
		var fields = E('div', {}, [
			E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, _('Running status')),
				E('div', { class: 'cbi-value-field', style: 'display:flex;align-items:center;gap:12px;flex-wrap:wrap' }, [E('span', {}, [status, memory]), reload])
			]),
			E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, _('Persistence status')),
				E('div', { class: 'cbi-value-field', style: 'display:flex;align-items:center;gap:12px;flex-wrap:wrap' }, [storagePhase, save])
			]),
			E('div', { class: 'cbi-value' }, [
				E('label', { class: 'cbi-value-title' }, _('Database usage')),
				E('div', { class: 'cbi-value-field' }, storageRam)
			])
		]);
		var controls = E('div', { class: 'cbi-section' }, [
			E('h3', {}, _('Status')),
			fields
		]);
		statusSection.render = function() { return controls; };
		function refresh() {
			return vc.info().then(function(info) {
				initial = info;
				save.hidden = !info.phase;
				fields.hidden = !info.phase;
				var phases = { migrating: _('Migrating data to RAM'), restoring: _('Restoring'), pending: _('Unsaved changes'), saving: _('Saving'),
					synced: _('Synced'), error: _('Storage error; check logs') };
				storagePhase.textContent = phases[info.phase] || '';
				storagePhase.style.color = info.phase === 'error' || info.db_used_kb > info.db_limit * 1024 * 0.85 ? '#c43' : '';
				storageRam.textContent = info.db_limit ? _('%s / %s MiB').format((info.db_used_kb / 1024).toFixed(1), info.db_limit) : '-';
				save.disabled = vc.readOnly() || !info.running || !info.phase || ['saving', 'restoring', 'migrating'].indexOf(info.phase) !== -1;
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
				fields.hidden = true;
				save.disabled = true;
				status.style.color = '';
				memory.textContent = '';
			});
		}
		poll.add(refresh, 30);
		return m.render().then(function(node) { refresh(); return node; });
	}
});
