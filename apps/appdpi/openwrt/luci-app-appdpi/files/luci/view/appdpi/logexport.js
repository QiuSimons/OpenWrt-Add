'require fs';
'require uci';
'require ui';
'require view';
'require appdpi.ui as aui';

/*
 * 日志外发。
 *
 * 引擎的外发参数只有启动时才读（--log-* 是命令行参数，SIGHUP 只重读策略、
 * 通道与对象库），所以改完必须重启采集进程，已累积的统计会清零。页面上要说
 * 清这件事，否则用户改一个开关就把一天的统计弄丢了还不知道为什么。
 *
 * 六类记录各自有独立的开关与间隔，参数名容易误解：--log-ip 的取值是「每隔
 * 多少秒发一次」，不是目标地址；目标地址只有 --log-syslog 一个。
 *
 * 0 不是关闭：flow/dns 的 0 是即时外发，快照类的 0 按默认 5 秒处理；关闭一律
 * 由「启用」复选框控制。
 */

/* 六类记录：uci 键、显示名、说明 */
const KINDS = [
	[ 'ip',     _('LAN IP Snapshot'),  _('Traffic summary per device.') ],
	[ 'flow',   _('Session Log'),      _('One record per connection.') ],
	[ 'app',    _('Application Usage'), _('Per-device application traffic.') ],
	[ 'domain', _('Domain Ranking'),   _('Per-device domain visits.') ],
	[ 'peer',   _('Peer Overview'),    _('External peers seen per device.') ],
	[ 'dns',    _('DNS Queries'),      _('Individual DNS requests.') ]
];

return view.extend({
	load: function () {
		return aui.loadUci();
	},

	get: function (name, dflt) {
		const v = uci.get('appdpi', 'log', name);
		return (v === null || v === undefined || v === '')
			? dflt : v;
	},

	render: function () {
		const self = this;
		const out = [];

		out.push(aui.styleLink());

		/* 标题与说明同一张卡片：Footstrap 下卡片有边框，标题单独露在外面时
		 * 下面那块说明像是另一页的内容 */
		out.push(E('div', { 'class': 'cbi-section' }, [
			aui.head(_('Log Export'), null),
			E('p', { 'class': 'cbi-section-descr' }, [
				_('Send records collected by the engine to an external log server or to local files.'),
				' ',
				_('The six record types are independent; you can enable only some of them.')
			])
		]));

		/* ---- 目标 ---- */
		const target = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:22em',
			'value': self.get('syslog', ''),
			'placeholder': '192.168.1.10:514'
		});
		const dir = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:22em',
			'value': self.get('dir', ''),
			'placeholder': '/etc/appdpi/state/log'
		});
		const keep = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:6em',
			'value': self.get('keep', '7')
		});
		const http = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:26em',
			'value': self.get('http', ''),
			'placeholder': 'http://192.168.1.10:8080/v1/ingest'
		});
		const spool = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:22em',
			'value': self.get('spool', ''),
			'placeholder': '/etc/appdpi/state/log-spool'
		});
		const spoolMax = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:6em',
			'value': self.get('spool_max_mb', '64')
		});
		const spoolMerge = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:6em',
			'value': self.get('spool_merge_mb', '1')
		});
		const token = E('input', {
			'type': 'password', 'class': 'cbi-input-text', 'style': 'width:18em',
			'value': self.get('token', ''),
			'placeholder': _('Optional Bearer token')
		});
		const gzip = E('select', { 'class': 'cbi-input-select' }, [
			E('option', { 'value': '1', 'selected': self.get('gzip', '1') === '1' }, [ 'gzip' ]),
			E('option', { 'value': '0', 'selected': self.get('gzip', '1') === '0' }, [ _('No compression') ])
		]);

		out.push(E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Delivery') ]),
			E('div', { 'class': 'cbi-section-node' }, [
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('SYSLOG Target') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					target,
					E('div', { 'class': 'cbi-section-descr' }, [
						_('Log server address, as host or host:port. Port 514 is used when omitted. Leave empty to send nothing over the network.')
					])
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('HTTP Target') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					http,
					E('div', { 'class': 'cbi-section-descr' }, [
						_('Reliable HTTP batch delivery. Use http://host[:port][/path]; HTTPS/TLS is not supported in this build. Takes precedence over SYSLOG when set.')
					])
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Spool Directory') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					spool,
					E('div', { 'class': 'cbi-section-descr' }, [
						_('Local queue for HTTP delivery; must survive a reboot. Empty uses <Local Directory>/spool, or /tmp/appdpi-log-spool.')
					])
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Spool Disk Limit (MB)') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					spoolMax,
					E('div', { 'class': 'cbi-section-descr' }, [
						_('Oldest spool files are dropped when the queue exceeds this limit. 0 means unlimited.')
					])
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Merged File Size Limit (MB)') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					spoolMerge,
					E('div', { 'class': 'cbi-section-descr' }, [
						_('When a record type has at least 256 spool files, adjacent files are merged up to this size; the merged files are then sent normally. 0 disables auto merge; maximum 16 MB.')
					])
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Bearer Token') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					token,
					E('div', { 'class': 'cbi-section-descr' }, [
						_('Optional Authorization: Bearer token for the HTTP endpoint.')
					])
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('HTTP Compression') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					gzip,
					E('div', { 'class': 'cbi-section-descr' }, [
						_('gzip reduces bandwidth; the receiver must support Content-Encoding: gzip.')
					])
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Local Directory') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					dir,
					E('div', { 'class': 'cbi-section-descr' }, [
						_('Directory for local files. Leave empty to send over the network only, without writing anything to disk — that is the default. Files are appended continuously, so the directory needs enough free space.')
					])
				])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Local Retention (days)') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					keep,
					E('div', { 'class': 'cbi-section-descr' }, [
						_('Days to keep local files; one file per day, older ones are deleted. Default 7, 0 keeps them forever. Only applies when a local directory is set.')
					])
				])
			])
			])
		]));

		/* ---- 六类记录 ---- */
		const boxes = {};
		const switches = {};
		const statsEls = {};
		/* 事件类（flow/dns）的 0 表示即时外发；其余四类快照的 0 按默认 5 秒处理。
		 * 未配置时的默认输入值：快照 5 秒、事件 1 秒。 */
		const eventClass = { flow: 1, dns: 1 };
		const defaultSeconds = { ip: 5, app: 5, domain: 5, peer: 5, flow: 1, dns: 1 };

		/* 新配置有独立的 *_enabled；旧配置没有这个键时，按秒数非 0 迁移，
		 * 避免升级后把原来开着的类别悄悄关掉。 */
		const enabledOf = function (k) {
			const flag = uci.get('appdpi', 'log', k[0] + '_enabled');
			if (flag === null || flag === undefined || flag === '')
				return parseInt(uci.get('appdpi', 'log', k[0]) || '0', 10) > 0;
			return flag === '1' || flag === 1 || flag === true;
		};

		const rows = KINDS.map(function (k) {
			const key = k[0];
			const isEvent = eventClass[key] === 1;
			const fallback = defaultSeconds[key];
			const parsed = parseInt(self.get(key, String(fallback)), 10);
			const cur = Number.isNaN(parsed)
				? fallback
				: (!isEvent && parsed === 0 ? fallback : parsed);
			const box = E('input', {
				'type': 'number', 'class': 'cbi-input-text',
				'style': 'width:6em', 'min': '0', 'value': String(cur)
			});
			/* 快照类填 0 也按默认 5 秒处理：离开输入框和保存时都归一，避免旧配置或手填 0 落回 15 秒。 */
			box.addEventListener('change', function () {
				if (!isEvent && Number(box.value) === 0)
					box.value = String(fallback);
			});
			const on = E('input', {
				'type': 'checkbox', 'class': 'cbi-input-checkbox',
				'name': 'appdpi-log-' + key + '-enabled'
			});
			on.checked = enabledOf(k);
			box.disabled = !on.checked;
			on.addEventListener('change', function () {
				box.disabled = !on.checked;
			});
			boxes[key] = box;
			switches[key] = on;
			const stats = E('span', {
				'class': 'appdpi-log-http-stats',
				'title': _('HTTP delivery only')
			}, [ '—' ]);
			statsEls[key] = stats;
			const hint = isEvent
				? _('Events are still produced one by one; 0 sends immediately, N batches every N seconds without dropping records.') + ' ' + _('Immediate delivery may increase CPU usage and connection counts on both appdpi and the log receiver.')
				: _('0 uses the default 5 seconds.');
			return E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ k[1] ]),
				E('div', { 'class': 'cbi-value-field' }, [
					on, ' ', E('span', {}, [ _('Enable') ]), ' ',
					box, ' ', E('span', {}, [ _('seconds') ]), ' ', stats,
					E('div', { 'class': 'cbi-section-descr' }, [
						k[2] + ' ' + hint
					])
				])
			]);
		});

		/* HTTP 送达统计：每个类型显示 成功/总请求 与上次成功时间。
		 * 只读 status.json 的 log 段，不重画表单；关闭自动刷新时仍显示首屏值。 */
		const parseStatus = function (raw) {
			if (!raw) return null;
			if (typeof raw === 'object') return raw;
			try { return JSON.parse(String(raw)); }
			catch (e) { return null; }
		};
		const applyStats = function (doc) {
			const log = doc && doc.log;
			KINDS.forEach(function (k) {
				const el = statsEls[k[0]];
				const c = log && log[k[0]];
				if (!el) return;
				if (!c || c.sink !== 'http' ||
				    c.http_attempts === null || c.http_attempts === undefined ||
				    c.http_ok === null || c.http_ok === undefined) {
					el.textContent = '—';
					el.title = _('HTTP delivery only');
					return;
				}
				const ok = Number(c.http_ok) || 0;
				const total = Number(c.http_attempts) || 0;
				const last = Number(c.http_last_ok) || 0;
				el.textContent = _('Delivered') + ' ' + ok + ' / ' + total + ' ' +
					_('requests') + ' · ' + _('Last success:') + ' ' +
					(last ? aui.fmtStamp(last) : '—');
				el.title = _('HTTP POST batches only; numbers reset when the capture process restarts.');
			});
		};
		const refreshStats = function () {
			return aui.paths().then(function (p) {
				/* 用视图注入的 fs，而不是全局 readFile：测试和真机都能
				 * 读同一份快照，也不会把 devices/ips 一起读进来。
				 * cgi-download 被 ACL 拒时退回 ubus 的 fs.read。 */
				const viaUbus = function () {
					return Promise.resolve(fs.read(p.status)).catch(function () {
						return null;
					});
				};
				const r = (typeof fs.read_direct === 'function')
					? Promise.resolve(fs.read_direct(p.status, 'text'))
						.catch(viaUbus)
					: viaUbus();
				return Promise.resolve(r).catch(function () { return null; });
			}).then(function (raw) {
				applyStats(parseStatus(raw));
			}).catch(function () {
				applyStats(null);
			});
		};

		const rowsEl = E('div', { 'class': 'cbi-section-node' }, rows);
		out.push(E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Record Types and Intervals') ]),
			E('p', { 'class': 'cbi-section-descr' }, [
				_('Select Enable for each record type, then set its interval. For Session Log and DNS Queries, 0 sends immediately and N batches every N seconds without dropping records. For the other four types, 0 uses the default 5 seconds.'),
				' ',
				_('HTTP delivery statistics reset when the capture process restarts.')
			]),
			rowsEl
		]));
		refreshStats();
		aui.poll(refreshStats, rowsEl);

		/* ---- 保存 ---- */
		const save = function (ev) {
			ev.preventDefault();
			const t = target.value.trim();
			const d = dir.value.trim();
			const h = http.value.trim();
			const sp = spool.value.trim();
			const sm = String(spoolMax.value || '').trim();
			const smg = String(spoolMerge.value || '').trim() || '1';
			const tok = token.value.trim();
			const gz = gzip.value;

			/* 目标写错时引擎只会一直发包失败，页面看不出来，所以先挡一道：
			 * 只接受 host、host:port、[v6]:port 三种形状 */
			if (t && !/^[A-Za-z0-9_.\-:\[\]]+$/.test(t)) {
				aui.toast(E('p', {}, [
					_('The target address contains unsupported characters. Use host or host:port, for example 192.168.1.10:514.')
				]), 'warning');
				return;
			}
			if (d && d.charAt(0) !== '/') {
				aui.toast(E('p', {}, [
					_('The local directory must be an absolute path.')
				]), 'warning');
				return;
			}
			if (h && /^https:\/\//i.test(h)) {
				aui.toast(E('p', {}, [
					_('HTTPS is not supported in this build. Use http:// or terminate TLS in front of applog.')
				]), 'warning');
				return;
			}
			if (h && !/^http:\/\/[A-Za-z0-9_.:\\[\]-]+(\/[^\s]*)?$/.test(h)) {
				aui.toast(E('p', {}, [
					_('Use an HTTP URL such as http://192.168.1.10:8080/v1/ingest.')
				]), 'warning');
				return;
			}
			if (sp && sp.charAt(0) !== '/') {
				aui.toast(E('p', {}, [
					_('The spool directory must be an absolute path.')
				]), 'warning');
				return;
			}
			if (!/^\d+$/.test(sm || '64')) {
				aui.toast(E('p', {}, [
					_('Spool limit must be a non-negative integer (MB).')
				]), 'warning');
				return;
			}
			if (!/^\d+$/.test(smg) || Number(smg) > 16) {
				aui.toast(E('p', {}, [
					_('Merged file limit must be an integer between 0 and 16 (MB).')
				]), 'warning');
				return;
			}
			/* 保留天数：非负整数，空表示回默认 7 */
			const k = String(keep.value || '').trim();
			if (k && !/^\d+$/.test(k)) {
				aui.toast(E('p', {}, [
					_('Retention must be a non-negative integer.') + ' ' + k
				]), 'warning');
				return;
			}

			/* 秒数先校验，避免搬完目录才发现输入非法 */
			const secs = {};
			let secondsOk = true;
			KINDS.forEach(function (k) {
				const key = k[0];
				const raw = String(boxes[key].value || '').trim();
				let v = parseInt(raw, 10);
				if (!/^\d+$/.test(raw) || !(v >= 0))
					secondsOk = false;
				if (eventClass[key] !== 1 && v === 0) {
					v = defaultSeconds[key];
					boxes[key].value = String(v);
				}
				secs[key] = v;
			});
			if (!secondsOk) {
				aui.toast(E('p', {}, [
					_('Intervals must be integers greater than or equal to 0.')
				]), 'warning');
				return;
			}

			/* 目录变了就先检查目标、再把旧文件搬过去，最后才落 UCI。
			 * 反过来写的话，搬移失败会留下"配置指向新目录、文件还在老目录"
			 * 的状态：新记录写进新目录看着正常，历史却断在老目录里 */
			const oldDir = (uci.get('appdpi', 'log', 'dir') || '');
			const moveDir = function () {
				if (!d || d === oldDir)
					return Promise.resolve(null);
				/* 预计占用按保留天数估：一天几十 KB 到几 MB，取 200 KB/天 */
				const need = (parseInt(k, 10) > 0 ? parseInt(k, 10) : 7) * 200 * 1024;
				return aui.execJson([ '/usr/bin/appdpi',
					'storage', 'check', '--path', d, '--need', String(need), '--json'
				], { fs: fs }).then(function (ck) {
					if (!ck || !ck.ok)
						throw new Error((ck && ck.reason) || _('The directory is not usable.'));
					if (!oldDir)
						return null;
					return fs.exec('/usr/bin/appdpi', [
						'storage', 'migrate', '--from', oldDir, '--to', d,
						'--kind', 'log', '--json'
					]).then(function (mv) {
						let m = null;
						try { m = JSON.parse((mv && mv.stdout || '').trim()); }
						catch (e) { m = null; }
						if (mv && mv.code !== 0)
							throw new Error((m && m.error) || _('Moving the existing files failed.'));
						if (m && m.moved)
							aui.toast(E('p', {}, [
								_('Moved') + ' ' + String(m.moved) + ' ' +
									_('files to the new directory')
							]));
						return null;
					});
				});
			};

			return moveDir().then(function () {
			uci.set('appdpi', 'log', 'syslog', t);
			uci.set('appdpi', 'log', 'dir', d);
			uci.set('appdpi', 'log', 'keep', k === '' ? '7' : k);
			uci.set('appdpi', 'log', 'http', h);
			uci.set('appdpi', 'log', 'spool', sp);
			uci.set('appdpi', 'log', 'spool_max_mb', sm || '64');
			uci.set('appdpi', 'log', 'spool_merge_mb', smg);
			uci.set('appdpi', 'log', 'token', tok);
			uci.set('appdpi', 'log', 'gzip', gz);
			KINDS.forEach(function (k) {
				uci.set('appdpi', 'log', k[0], String(secs[k[0]]));
				uci.set('appdpi', 'log', k[0] + '_enabled',
					switches[k[0]].checked ? '1' : '0');
			});

			return uci.save().then(function () {
				/* 不调 uci.apply()：它内部固定 rollback=true，落盘后要靠 1 秒内的
				 * confirm 保住，confirm 没成功就整体回滚——表现是点了按钮当时
				 * 看着生效，稍后配置又变回原样。直接调 RPC 并明确关闭回滚。 */
				return uci.callApply(30, false);
			}).then(function () {
				/* apply 之后顶栏指示器不会自己更新（LuCI 只在页面 init 时查一次
				 * changes），不补这一下，保存成功也挂着「未保存的配置」。 */
				return uci.changes().then(function (ch) {
					ui.changes.renderChangeIndicator(ch);
				});
			}).then(function () {
				/* 外发参数是启动参数，reload 不生效，只能 restart */
				return fs.exec('/etc/init.d/appdpi', [ 'restart' ]);
			}).then(function (res) {
				if (res && res.code !== 0) {
					aui.toast(E('p', {}, [
						_('Saved, but restarting the capture process failed:') + ' ' + (res.stderr || '')
					]), 'warning');
					return;
				}
				aui.toast(E('p', {}, [
					_('Saved and the capture process restarted. Statistics accumulate again from now on.')
				]));
			}).catch(function (e) {
				aui.toast(E('p', {}, [
					_('Not saved:') + ' ' + (e && e.message ? e.message : e)
				]), 'error');
			});
			});
		};

		/* 动作栏与系统页「保存 / 复位」那条同构：直接挂在页面下、不在卡片里，
		 * 主题给的 8px 内边距与右对齐才占满整行 */
		/* 只留一个主操作：改动必须重启采集进程才生效，这一点按钮文案已经说明，
		 * 「放弃修改」在多一个按钮的同时还暗示了「保存」可以不重启 */
		out.push(E('div', { 'class': 'cbi-page-actions' }, [
			E('button', {
				'class': 'cbi-button cbi-button-save',
				'click': save
			}, [ _('Save and Apply') ])
		]));

		return aui.page(out);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
