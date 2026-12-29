'use strict';
/*
 * Vantage Live Demo - Static browser LuCI runtime shim.
 *
 * Runs the real, unmodified luci-theme-vantage and luci-app-vantage assets
 * directly from static files (e.g. GitHub Pages) with zero backend.
 * All data is synthetic RFC 5737 / RFC 3849 / RFC 7042 data from demo-data.js.
 */
(function() {

	var version = document.documentElement.dataset.demoVersion;
	var SCENARIOS = [
		{ id: 'home', label: 'Home + 2 APs' },
		{ id: 'multiwan', label: 'Dual-WAN' },
		{ id: 'wired', label: 'Wired + 3 APs' },
		{ id: 'siderouter', label: 'Side Router' }
	];

	var params = new URLSearchParams(window.location.search);
	var scenario = params.get('scenario') || 'home';
	if (!SCENARIOS.some(function(s) { return s.id === scenario; })) scenario = 'home';

	var rawPage = (params.get('page') || 'dashboard').replace(/^\/+|\/+$/g, '');
	if (rawPage === 'admin' || rawPage === '') rawPage = 'dashboard';
	if (rawPage.indexOf('admin/') === 0) rawPage = rawPage.slice(6);

	var segs = rawPage.split('/').filter(Boolean);
	if (!segs.length) segs = [ 'dashboard' ];
	var dp = [ 'admin' ].concat(segs);
	var pageKey = segs.join('/');

	var baseUrl = new URL('./', window.location.href);
	var resBase = new URL('./luci-static/resources', baseUrl).pathname.replace(/\/+$/, '');
	var mediaBase = new URL('./luci-static/vantage', baseUrl).pathname.replace(/\/+$/, '');

	/* Hydrate saved Appearance / Customize values onto <html> before menu-vantage runs. */
	function hydrateLookAttrs() {
		if (!window.VantageDemoData || typeof window.VantageDemoData.savedLook !== 'function') return;
		var look = window.VantageDemoData.savedLook();
		/* The landing page and login can change the colour and backdrop between visits. */
		try {
			look.theme = localStorage.getItem('vantage.theme') || look.theme;
			look.login = localStorage.getItem('vantage.login') || look.login;
		} catch (e) {}
		var root = document.documentElement;
		var keys = [ 'theme', 'login', 'backdrop', 'power', 'unfocused', 'units', 'rates', 'text', 'brand', 'chart', 'path', 'providers' ];
		keys.forEach(function(k) {
			if (typeof look[k] === 'string' && look[k]) root.setAttribute('data-vt-look-' + k, look[k]);
		});
		var layouts = [];
		[ 'wide', 'mid', 'narrow', 'wide_wired', 'mid_wired', 'narrow_wired' ].forEach(function(k) {
			var v = look['layout_' + k];
			if (typeof v === 'string' && v) layouts.push(k + '=' + v);
		});
		if (layouts.length) root.setAttribute('data-vt-look-layout', layouts.join(';'));

		/* Re-apply theme, text, power, units, backdrop attributes immediately so first paint matches. */
		var theme = look.theme || root.getAttribute('data-theme') || 'auto';
		var dark = theme === 'dark' || (theme !== 'light' && !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches));
		root.setAttribute('data-theme', theme);
		root.setAttribute('data-darkmode', dark ? 'true' : 'false');
		var tc = document.querySelector('meta[name="theme-color"]');
		if (tc) tc.setAttribute('content', dark ? '#0d0e10' : '#e9ecef');
		if (look.backdrop) root.setAttribute('data-vt-backdrop', look.backdrop);
		if (look.power) root.setAttribute('data-vt-power', look.power);
		if (look.unfocused) root.setAttribute('data-vt-unfocused', look.unfocused);
		if (look.units) root.setAttribute('data-vt-units', look.units);
		if (look.rates) root.setAttribute('data-vt-rates', look.rates);
		if (look.text) {
			root.setAttribute('data-vt-text', look.text);
			if (window.vantageText && typeof window.vantageText.apply === 'function') window.vantageText.apply();
		}
	}
	hydrateLookAttrs();

	/* Translations & LuCI String.format (including %1024.1mB / %1000.2m). */
	window._ = function(s) { return s; };
	window.N_ = function(n, s, p) { return n === 1 ? s : p; };

	function formatMetric(val, base, prec, suffix) {
		var units = base === 1024 ? [ '', 'Ki', 'Mi', 'Gi', 'Ti', 'Pi' ] : [ '', 'k', 'M', 'G', 'T', 'P' ];
		var n = Number(val) || 0, u = 0;
		while (Math.abs(n) >= base && u < units.length - 1) { n /= base; u++; }
		var p = prec != null ? prec : (u === 0 ? 0 : 2);
		return n.toFixed(p) + ' ' + units[u] + (suffix || '');
	}

	function sprintf(fmt, args) {
		var i = 0;
		return String(fmt).replace(/%(?:(\d+)\$)?(?:(1000|1024))?(?:\.(\d+))?([%sdifuhm])([A-Za-z\/]*)/g, function(all, pos, base, prec, kind, tail) {
			if (kind === '%') return '%' + tail;
			var idx = pos ? (+pos - 1) : i++;
			var v = args[idx];
			if (kind === 'm') {
				return formatMetric(v, base === '1024' ? 1024 : 1000, prec != null ? +prec : 2, tail);
			}
			var out;
			if (kind === 's' || kind === 'h') out = v == null ? '' : String(v);
			else if (kind === 'd' || kind === 'i' || kind === 'u') out = String(Math.trunc(+v || 0));
			else if (kind === 'f') out = (+v || 0).toFixed(prec != null ? +prec : 6);
			else out = String(v == null ? '' : v);
			return out + tail;
		});
	}

	String.format = function(fmt) {
		return sprintf(fmt, Array.prototype.slice.call(arguments, 1));
	};
	if (!String.prototype.format) {
		String.prototype.format = function() {
			return sprintf(this, arguments);
		};
	}

	/* DOM helpers (strictly text-node safe; never assigns innerHTML). */
	function appendContent(el, content) {
		if (content == null || content === false) return;
		if (Array.isArray(content)) {
			for (var i = 0; i < content.length; i++) appendContent(el, content[i]);
		} else if (content instanceof Node) {
			el.appendChild(content);
		} else if (content !== '') {
			el.appendChild(document.createTextNode(String(content)));
		}
	}

	window.E = function(tag, attrs, content) {
		var el = document.createElement(tag);
		if (attrs && typeof attrs === 'object') {
			Object.keys(attrs).forEach(function(k) {
				var v = attrs[k];
				if (typeof v === 'function') {
					el.addEventListener(k, v);
				} else if (v != null && v !== false) {
					if (k === 'hidden') el.hidden = true;
					else if (k === 'disabled') el.disabled = true;
					else if (k === 'checked') el.checked = true;
					else if (k === 'selected') el.selected = true;
					else if (k === 'open') el.open = true;
					else el.setAttribute(k, v === true ? '' : String(v));
				}
			});
		}
		if (Array.isArray(content) || content instanceof Node) appendContent(el, content);
		else if (content != null && content !== false) el.textContent = String(content);
		return el;
	};

	var domMod = {
		create: window.E,
		content: function(el, content) {
			while (el.firstChild) el.removeChild(el.firstChild);
			appendContent(el, content);
			return el;
		},
		append: function(el, content) {
			appendContent(el, content);
			return el;
		},
		attr: function(el, key, val) {
			if (!el) return null;
			if (arguments.length === 2) return el.getAttribute(key);
			if (val == null) el.removeAttribute(key);
			else el.setAttribute(key, String(val));
			return el;
		},
		isEmpty: function(el) { return !el || !el.childNodes.length; },
		elem: function(e) { return e instanceof Node; },
		parent: function(el, sel) { return el && el.closest ? el.closest(sel) : null; }
	};

	/* LuCI Class system (invokes __init__ on instantiation). */
	function makeClass(baseProto, props) {
		function C() {
			if (typeof this.__init__ === 'function') this.__init__.apply(this, arguments);
		}
		C.prototype = Object.create(baseProto || Object.prototype);
		Object.assign(C.prototype, props || {});
		C.prototype.constructor = C;
		C.prototype.super = function(name, args) {
			var fn = baseProto && baseProto[name];
			return typeof fn === 'function' ? fn.apply(this, args || []) : undefined;
		};
		C.extend = function(more) { return makeClass(C.prototype, more); };
		return C;
	}
	var BaseClass = makeClass(Object.prototype, {});
	var ViewClass = BaseClass.extend({
		load: function() { return Promise.resolve(); },
		render: function() { return E('div'); }
	});

	/* RPC shim backed by VantageDemoData. */
	var rpcMod = {
		declare: function(opts) {
			return function() {
				var paramsObj = {};
				var names = opts.params || [];
				for (var i = 0; i < names.length; i++) paramsObj[names[i]] = arguments[i];
				return Promise.resolve().then(function() {
					var res = window.VantageDemoData.call(scenario, opts.object, opts.method, paramsObj);
					if (!Array.isArray(res)) {
						if (opts.reject) throw new Error('invalid ubus result');
						return null;
					}
					if (opts.reject && res[0] !== 0) throw new Error('ubus code ' + res[0]);
					var data = res.length > 1 ? res[1] : res[0];
					if (opts.expect) {
						var ek = Object.keys(opts.expect);
						if (ek.length === 1) {
							var k = ek[0], want = opts.expect[k];
							if (data != null && k !== '') data = data[k];
							if (data == null || Object.prototype.toString.call(data) !== Object.prototype.toString.call(want)) data = want;
						}
					}
					if (opts.filter) return opts.filter(data);
					return data;
				});
			};
		}
	};

	/* Live polling engine + LuCI #indicators status badge. */
	var pollActive = true;
	var pollEntries = [];
	var pollTickTimer = null;

	function updatePollIndicator() {
		var box = document.getElementById('indicators');
		if (!box) return;
		var badge = box.querySelector('[data-indicator="poll-status"]');
		if (!badge) {
			badge = E('span', {
				'data-indicator': 'poll-status',
				'data-clickable': 'true',
				'tabindex': '0',
				'role': 'button',
				'click': function() {
					if (pollActive) pollMod.stop(); else pollMod.start();
				},
				'keydown': function(ev) {
					if (ev.key === 'Enter' || ev.key === ' ') {
						ev.preventDefault();
						if (pollActive) pollMod.stop(); else pollMod.start();
					}
				}
			}, [ 'Refreshing' ]);
			box.appendChild(badge);
		}
		badge.setAttribute('data-style', pollActive ? 'active' : 'inactive');
		badge.textContent = pollActive ? 'Refreshing' : 'Paused';
	}

	function tickPolls() {
		if (!pollActive || document.hidden) return;
		var now = Date.now();
		pollEntries.forEach(function(e) {
			if (e.busy) return;
			if (now - e.last >= e.interval * 1000) {
				e.last = now;
				e.busy = true;
				Promise.resolve().then(e.fn).catch(function() {}).then(function() { e.busy = false; });
			}
		});
	}

	var pollMod = {
		active: function() { return pollActive; },
		start: function() {
			pollActive = true;
			updatePollIndicator();
			if (!pollTickTimer) pollTickTimer = window.setInterval(tickPolls, 500);
		},
		stop: function() {
			pollActive = false;
			updatePollIndicator();
		},
		add: function(fn, interval) {
			var sec = Math.max(1, Number(interval) || 5);
			pollEntries.push({ fn: fn, interval: sec, last: Date.now(), busy: false });
			updatePollIndicator();
			if (!pollTickTimer) pollTickTimer = window.setInterval(tickPolls, 500);
		},
		remove: function(fn) {
			pollEntries = pollEntries.filter(function(e) { return e.fn !== fn; });
		}
	};

	/* Realistic OpenWrt 25.12 LuCI menu tree. */
	function node(title, order, action, children) {
		return {
			title: title,
			order: order || 50,
			action: action || { type: 'firstchild' },
			satisfied: true,
			children: children || {}
		};
	}

	var MENU_TREE = node('', 0, { type: 'firstchild' }, {
		admin: node('Administration', 0, { type: 'firstchild' }, {
			dashboard: node('Dashboard', 5, { type: 'view', path: 'vantage/overview' }),
			status: node('Status', 10, { type: 'firstchild' }, {
				overview: node('Overview', 1, { type: 'view', path: 'status/index' }),
				routes: node('Routes', 2, { type: 'view', path: 'status/routes' }),
				nftables: node('Firewall', 3, { type: 'view', path: 'status/nftables' }),
				processes: node('Processes', 4, { type: 'view', path: 'status/processes' }),
				realtime: node('Realtime Graphs', 5, { type: 'view', path: 'status/realtime' }),
				wireguard: node('WireGuard', 6, { type: 'view', path: 'wireguard/status' })
			}),
			system: node('System', 20, { type: 'firstchild' }, {
				system: node('System', 1, { type: 'view', path: 'system/system' }),
				admin: node('Administration', 2, { type: 'view', path: 'system/admin' }),
				startup: node('Startup', 3, { type: 'view', path: 'system/startup' }),
				crontab: node('Scheduled Tasks', 4, { type: 'view', path: 'system/crontab' }),
				flash: node('Backup / Flash Firmware', 5, { type: 'view', path: 'system/flash' }),
				vantage_updater: node('Vantage Updates', 6, { type: 'view', path: 'vantage/updater' }),
				reboot: node('Reboot', 9, { type: 'view', path: 'system/reboot' })
			}),
			network: node('Network', 30, { type: 'firstchild' }, {
				network: node('Interfaces', 1, { type: 'view', path: 'network/interfaces' }),
				wireless: node('Wireless', 2, { type: 'view', path: 'network/wireless' }),
				dhcp: node('DHCP', 3, { type: 'view', path: 'network/dhcp' }),
				dns: node('DNS', 4, { type: 'view', path: 'network/dns' }),
				vantage_aps: node('Access points', 5, { type: 'view', path: 'vantage/aps' }),
				firewall: node('Firewall', 6, { type: 'firstchild' }, {
					overview: node('Overview', 1, { type: 'view', path: 'vantage/firewall' }),
					zones: node('General Settings', 2, { type: 'view', path: 'firewall/zones' }),
					forwards: node('Port Forwards', 3, { type: 'view', path: 'firewall/forwards' }),
					rules: node('Traffic Rules', 4, { type: 'view', path: 'firewall/rules' })
				}),
				diagnostics: node('Diagnostics', 7, { type: 'view', path: 'network/diagnostics' })
			}),
			services: node('Services', 40, { type: 'firstchild' }, {
				upnp: node('UPnP', 1, { type: 'view', path: 'upnp/upnp' })
			}),
			logout: node('Logout', 90, { type: 'call', module: 'luci.controller.admin.index', function: 'action_logout' })
		})
	});

	function resolveNodeSpec(pathSegs) {
		var cur = MENU_TREE;
		for (var i = 0; i < pathSegs.length; i++) {
			cur = cur && cur.children && cur.children[pathSegs[i]];
		}
		if (cur && cur.action && cur.action.type === 'firstchild' && cur.children) {
			var kids = Object.keys(cur.children).map(function(k) { return Object.assign({ name: k }, cur.children[k]); })
				.sort(function(a, b) { return (a.order || 50) - (b.order || 50); });
			if (kids.length) {
				dp.push(kids[0].name);
				segs.push(kids[0].name);
				pageKey = segs.join('/');
				cur = kids[0];
			}
		}
		return cur || { title: 'Dashboard', action: { type: 'view', path: 'vantage/overview' } };
	}

	var currentSpec = resolveNodeSpec(dp);
	document.body.setAttribute('data-page', dp.join('-'));
	document.title = (currentSpec.title || 'Dashboard') + ' · Vantage Demo';

	var uiMod = {
		menu: {
			load: function() { return Promise.resolve(MENU_TREE); },
			getChildren: function(n) {
				if (!n || !n.children) return [];
				return Object.keys(n.children).map(function(k) {
					return Object.assign({ name: k }, n.children[k]);
				}).filter(function(c) {
					return c.satisfied !== false;
				}).sort(function(a, b) {
					return (a.order || 50) - (b.order || 50) || a.name.localeCompare(b.name);
				});
			}
		},
		addNotification: function(title, children, cls) {
			var mc = document.getElementById('maincontent');
			if (!mc) return null;
			var msg = E('div', { 'class': 'alert-message ' + (cls || 'notice') }, [
				title ? E('h4', {}, [ title ]) : '',
				E('div', {}, Array.isArray(children) ? children : [ children || '' ])
			]);
			mc.insertBefore(msg, mc.firstChild);
			return msg;
		},
		showModal: function(title, children) {
			var ov = document.getElementById('modal_overlay');
			if (!ov) {
				ov = E('div', { 'id': 'modal_overlay' });
				document.body.appendChild(ov);
			}
			domMod.content(ov, [
				E('div', { 'class': 'modal', 'role': 'dialog', 'aria-modal': 'true' }, [
					title ? E('h4', {}, [ title ]) : '',
					E('div', {}, Array.isArray(children) ? children : [ children || '' ])
				])
			]);
			document.body.classList.add('modal-overlay-active');
			return ov;
		},
		hideModal: function() {
			var ov = document.getElementById('modal_overlay');
			if (ov) domMod.content(ov, []);
			document.body.classList.remove('modal-overlay-active');
		}
	};

	var fsMod = {
		exec_direct: function(cmd, args, fmt) {
			if (cmd === '/usr/sbin/nft') {
				var data = window.VantageDemoData.nftRuleset(scenario);
				return Promise.resolve(fmt === 'json' ? data : JSON.stringify(data));
			}
			return Promise.resolve(null);
		}
	};

	/* Synthetic LuCI view.status.nftables renderer so real vantage-theme.nftflow
	   gets full human-readable rule conditions AND a working Rules table tab! */
	function renderExprBadge(e) {
		if (!e || typeof e !== 'object') return null;
		if (e.match) {
			var m = e.match;
			var lhs = '';
			if (m.left && m.left.meta) lhs = m.left.meta.key;
			else if (m.left && m.left.ct) lhs = 'ct ' + m.left.ct.key;
			else if (m.left && m.left.payload) lhs = m.left.payload.protocol + ' ' + m.left.payload.field;
			var rhs = '';
			if (m.right && m.right.set) rhs = m.right.set.join(', ');
			else if (Array.isArray(m.right)) rhs = m.right.join(', ');
			else if (m.right != null) rhs = String(m.right);
			var op = m.op && m.op !== '==' ? ' ' + m.op + ' ' : ' ';
			return E('span', { 'class': 'ifacebadge' }, [
				E('var', {}, [ lhs ]),
				op,
				E('strong', {}, [ rhs ])
			]);
		}
		if (e.flow) {
			return E('span', { 'class': 'ifacebadge' }, [ 'flow add ', E('strong', {}, [ e.flow.flowtable || '@ft' ]) ]);
		}
		if (e.masquerade !== undefined) {
			return E('span', { 'class': 'ifacebadge' }, [ E('strong', {}, [ 'masquerade' ]) ]);
		}
		if (e.dnat) {
			return E('span', { 'class': 'ifacebadge' }, [
				'dnat to ', E('strong', {}, [ String(e.dnat.addr || '') + (e.dnat.port ? ':' + e.dnat.port : '') ])
			]);
		}
		if (e.accept !== undefined) return E('span', { 'class': 'ifacebadge' }, [ E('strong', {}, [ 'accept' ]) ]);
		if (e.drop !== undefined) return E('span', { 'class': 'ifacebadge' }, [ E('strong', {}, [ 'drop' ]) ]);
		if (e.reject !== undefined) return E('span', { 'class': 'ifacebadge' }, [ E('strong', {}, [ 'reject' ]) ]);
		if (e.jump) return E('span', { 'class': 'ifacebadge' }, [ 'jump ', E('strong', {}, [ e.jump.target ]) ]);
		return null;
	}

	var nftViewBuiltin = {
		renderRule: function(spec, rule) {
			var conds = [], acts = [];
			(rule.expr || []).forEach(function(e) {
				if (e.counter) return;
				var isAct = !!(e.accept !== undefined || e.drop !== undefined || e.reject !== undefined || e.jump || e.goto || e.masquerade !== undefined || e.dnat || e.snat || e.redirect || e.flow);
				var badge = renderExprBadge(e);
				if (!badge) return;
				if (isAct) acts.push(badge);
				else conds.push(badge);
			});
			if (rule.comment) {
				conds.push(E('span', { 'class': 'nft-comment' }, [ ' /* ' + rule.comment + ' */' ]));
			}
			var cnt = (rule.expr || []).find(function(e) { return e.counter; });
			if (cnt && cnt.counter) {
				conds.push(E('span', { 'class': 'nft-counter' }, [ ' (' + cnt.counter.packets + ' pkts, ' + String.format('%1024.1mB', cnt.counter.bytes) + ')' ]));
			}
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, conds.length ? conds : [ E('em', {}, [ 'any packet' ]) ]),
				E('td', { 'class': 'td' }, acts)
			]);
		}
	};

	var cache = Object.create(null);
	var builtins = {
		baseclass: BaseClass,
		view: ViewClass,
		dom: domMod,
		rpc: rpcMod,
		poll: pollMod,
		ui: uiMod,
		fs: fsMod,
		'view.status.nftables': nftViewBuiltin
	};

	function demoUrl(segsList) {
		var clean = segsList.join('/').replace(/^\/+|\/+$/g, '');
		var qs = 'scenario=' + encodeURIComponent(scenario);
		if (clean === 'admin/logout') return './login.html?' + qs;
		if (!clean || clean === 'admin' || clean === 'admin/dashboard') return './?' + qs;
		var sub = clean.indexOf('admin/') === 0 ? clean.slice(6) : clean;
		return './?page=' + encodeURIComponent(sub) + '&' + qs;
	}

	window.L = {
		env: {
			resource: resBase,
			media: mediaBase,
			resource_version: 'demo-' + version,
			sessionid: 'demo0001',
			lang: 'en',
			dispatchpath: dp,
			nodespec: currentSpec
		},
		resource: function(p) { return resBase + '/' + String(p || '').replace(/^\/+/, ''); },
		url: function() {
			var parts = [];
			for (var i = 0; i < arguments.length; i++) {
				if (arguments[i] != null && arguments[i] !== '') parts.push(String(arguments[i]));
			}
			return demoUrl(parts);
		},
		bind: function(fn, ctx) {
			var bound = Array.prototype.slice.call(arguments, 2);
			return function() {
				return fn.apply(ctx, bound.concat(Array.prototype.slice.call(arguments)));
			};
		},
		resolveDefault: function(p, def) {
			return Promise.resolve(p).catch(function() { return def; });
		},
		require: function(name) {
			if (builtins[name]) return Promise.resolve(builtins[name]);
			if (cache[name]) return cache[name];
			var url = resBase + '/' + name.replace(/\./g, '/') + '.js';
			cache[name] = fetch(url).then(function(r) {
				if (!r.ok) throw new Error('Failed to load ' + url + ' (' + r.status + ')');
				return r.text();
			}).then(function(src) {
				var reqs = [], names = [], re = /^'require ([\w.-]+)(?: as (\w+))?';$/gm, m;
				while ((m = re.exec(src))) {
					reqs.push(window.L.require(m[1]));
					names.push(m[2] || m[1]);
				}
				return Promise.all(reqs).then(function(vals) {
					var exported = Function.apply(null, names.concat([ src ])).apply(null, vals);
					return typeof exported === 'function' ? new exported() : exported;
				});
			});
			return cache[name];
		}
	};

	/* Render authentic LuCI Status -> Overview sections so menu-vantage.js enhances Memory, Storage, and Wireless live! */
	function renderStatusOverview(fx) {
		var mem = fx.info.memory;
		var usedBytes = mem.total - mem.free;
		var availPct = Math.round((mem.available / mem.total) * 100);
		var usedPct = Math.round((usedBytes / mem.total) * 100);
		var bufPct = Math.round((mem.buffered / mem.total) * 100);
		var cachePct = Math.round((mem.cached / mem.total) * 100);
		var fmtBar = function(v, t) {
			return String.format('%1024.2mB', v) + ' / ' + String.format('%1024.2mB', t) + ' (' + Math.round((v / t) * 100) + '%)';
		};
		var mkBarRow = function(label, v, t) {
			var title = fmtBar(v, t);
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '33%' }, [ label ]),
				E('td', { 'class': 'td left' }, [
					E('div', { 'class': 'cbi-progressbar', 'title': title }, [
						E('div', { 'style': 'width:' + Math.round((v / t) * 100) + '%' })
					])
				])
			]);
		};
		var upSec = fx.info.uptime || 0;
		var upStr = Math.floor(upSec / 86400) + 'd ' + Math.floor((upSec % 86400) / 3600) + 'h ' + Math.floor((upSec % 3600) / 60) + 'm';
		var loadStr = (fx.info.load || [ 0, 0, 0 ]).map(function(x) { return (x / 65536).toFixed(2); }).join(', ');

		var radioBoxes = Object.keys(fx.wifi || {}).map(function(rk) {
			var r = fx.wifi[rk];
			var iface = (r.interfaces && r.interfaces[0]) || {};
			var iw = iface.iwinfo || {};
			var ch = (iw.channel || 36) + ' (' + ((iw.frequency || 5180) / 1000).toFixed(3) + ' GHz)';
			return E('div', { 'class': 'ifacebox' }, [
				E('div', { 'class': 'ifacebox-head' }, [ E('strong', {}, [ rk + ' · ' + (iw.ssid || 'Home') ]) ]),
				E('div', { 'class': 'ifacebox-body' }, [
					E('span', {}, [
						E('span', { 'class': 'nowrap' }, [ E('strong', {}, [ 'Channel: ' ]), ch ]),
						E('br'),
						E('span', { 'class': 'nowrap' }, [ E('strong', {}, [ 'Bitrate: ' ]), ((iw.bitrate || 866700) / 1000).toFixed(0) + ' Mbit/s' ]),
						E('br'),
						E('span', { 'class': 'nowrap' }, [ E('strong', {}, [ 'TX Power: ' ]), (iw.txpower || 20) + ' dBm' ])
					])
				])
			]);
		});

		var leases = Object.keys(fx.hints || {}).slice(0, 8).map(function(mac) {
			var h = fx.hints[mac];
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'data-title': 'Hostname' }, [ h.name || '?' ]),
				E('td', { 'class': 'td', 'data-title': 'IPv4 address' }, [ (h.ipaddrs && h.ipaddrs[0]) || '—' ]),
				E('td', { 'class': 'td', 'data-title': 'MAC address' }, [ mac ]),
				E('td', { 'class': 'td', 'data-title': 'Lease time remaining' }, [ '11h 42m 10s' ])
			]);
		});

		var sections = [
			E('h2', {}, [ 'Status' ]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'System' ]),
				E('div', {}, [
					E('table', { 'class': 'table' }, [
						E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '33%' }, [ 'Hostname' ]), E('td', { 'class': 'td left' }, [ fx.board.hostname ]) ]),
						E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '33%' }, [ 'Model' ]), E('td', { 'class': 'td left' }, [ fx.board.model ]) ]),
						E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '33%' }, [ 'Architecture' ]), E('td', { 'class': 'td left' }, [ fx.board.system ]) ]),
						E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '33%' }, [ 'Firmware Version' ]), E('td', { 'class': 'td left' }, [ fx.board.release.description ]) ]),
						E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '33%' }, [ 'Kernel Version' ]), E('td', { 'class': 'td left' }, [ fx.board.kernel ]) ]),
						E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '33%' }, [ 'Uptime' ]), E('td', { 'class': 'td left' }, [ upStr ]) ]),
						E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td left', 'width': '33%' }, [ 'Load Average' ]), E('td', { 'class': 'td left' }, [ loadStr ]) ])
					])
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'Memory' ]),
				E('div', {}, [
					E('table', { 'class': 'table' }, [
						mkBarRow('Total Available', mem.available, mem.total),
						mkBarRow('Used', usedBytes, mem.total),
						mkBarRow('Buffered', mem.buffered, mem.total),
						mkBarRow('Cached', mem.cached, mem.total)
					])
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'Storage' ]),
				E('div', {}, [
					E('table', { 'class': 'table' }, [
						mkBarRow('Disk space (/overlay)', 38 * 1024 * 1024, 128 * 1024 * 1024),
						mkBarRow('Temp space (/tmp)', 6.4 * 1024 * 1024, 256 * 1024 * 1024)
					])
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'Network' ]),
				E('div', {}, [
					E('table', { 'class': 'table' }, fx.ifaces.filter(function(i) { return i.interface !== 'loopback'; }).map(function(i) {
						var ip4 = (i['ipv4-address'] && i['ipv4-address'][0]) ? (i['ipv4-address'][0].address + '/' + i['ipv4-address'][0].mask) : '—';
						return E('tr', { 'class': 'tr' }, [
							E('td', { 'class': 'td', 'data-title': 'Interface' }, [ i.interface.toUpperCase() ]),
							E('td', { 'class': 'td', 'data-title': 'Protocol' }, [ i.proto || 'static' ]),
							E('td', { 'class': 'td', 'data-title': 'IPv4 address' }, [ ip4 ]),
							E('td', { 'class': 'td', 'data-title': 'Device' }, [ i.l3_device || i.device || '—' ])
						]);
					}))
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'DHCP Leases' ]),
				E('div', {}, [
					E('table', { 'class': 'table' }, [
						E('tr', { 'class': 'tr table-titles' }, [
							E('th', { 'class': 'th' }, [ 'Hostname' ]),
							E('th', { 'class': 'th' }, [ 'IPv4 address' ]),
							E('th', { 'class': 'th' }, [ 'MAC address' ]),
							E('th', { 'class': 'th' }, [ 'Lease time remaining' ])
						])
					].concat(leases))
				])
			])
		];

		if (radioBoxes.length) {
			sections.push(E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'Wireless' ]),
				E('div', { 'class': 'network-status-table' }, radioBoxes)
			]));
		}

		return E('div', { 'class': 'cbi-map' }, sections);
	}

	/* Render LuCI Status -> Firewall (nftables) table so vantage-theme.nftflow enhances it with the Flow view! */
	function renderNftablesPage() {
		var rs = window.VantageDemoData.nftRuleset(scenario);
		var items = (rs && rs.nftables) || [];
		var chains = {};
		items.forEach(function(it) {
			if (it.chain) {
				var k = it.chain.family + ':' + it.chain.table + ':' + it.chain.name;
				chains[k] = { info: it.chain, rules: [] };
			} else if (it.rule) {
				var rk = it.rule.family + ':' + it.rule.table + ':' + it.rule.chain;
				if (chains[rk]) chains[rk].rules.push(it.rule);
			}
		});

		var tableEl = E('div', { 'class': 'nft-table' }, [
			E('h3', {}, [ 'IPv4/IPv6 traffic table "fw4"' ])
		].concat(Object.keys(chains).map(function(k) {
			var c = chains[k];
			var rows = c.rules.map(function(r) { return nftViewBuiltin.renderRule(null, r); });
			return E('div', { 'class': 'nft-chain cbi-section' }, [
				E('h4', {}, [
					'Chain ' + c.info.name,
					c.info.hook ? ' (hook ' + c.info.hook + ', policy ' + (c.info.policy || 'accept') + ')' : ''
				]),
				E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, [ 'Rule matches' ]),
						E('th', { 'class': 'th' }, [ 'Action' ])
					])
				].concat(rows.length ? rows : [
					E('tr', { 'class': 'tr' }, [ E('td', { 'class': 'td', 'colspan': '2' }, [ E('em', {}, [ 'No rules in this chain.' ]) ]) ])
				]))
			]);
		})));

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, [ 'Firewall Status' ]),
			E('div', { 'class': 'cbi-map-descr' }, [ 'Follow a packet through the firewall, or switch to the rules table.' ]),
			E('div', { 'id': 'nft-tables' }, [ tableEl ])
		]);
	}

	/* Render crisp read-only demo views for any other clicked LuCI menu page. */
	function renderGenericDemoPage(fx) {
		var title = currentSpec.title || 'OpenWrt Page';
		var notice = E('div', { 'class': 'alert-message notice' }, [
			E('h4', {}, [ 'Sample page' ]),
			E('p', {}, [
				'This is a layout preview. Explore these interactive pages instead. ',
				E('a', { 'href': L.url('admin', 'dashboard') }, [ 'Dashboard' ]), ' · ',
				E('a', { 'href': L.url('admin', 'network', 'firewall', 'overview') }, [ 'Firewall Overview' ]), ' · ',
				E('a', { 'href': L.url('admin', 'status', 'nftables') }, [ 'Firewall Flow' ]), ' · ',
				E('a', { 'href': L.url('admin', 'status', 'overview') }, [ 'Status Overview' ])
			])
		]);

		var body;
		if (pageKey === 'network/vantage_aps') {
			body = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'Access points on this dashboard' ]),
				E('div', { 'class': 'cbi-section-descr' }, [ 'Paired OpenWrt access points read over SSH by luci-app-vantage-aps.' ]),
				E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, [ 'Access point' ]),
						E('th', { 'class': 'th' }, [ 'Model' ]),
						E('th', { 'class': 'th' }, [ 'Address' ]),
						E('th', { 'class': 'th' }, [ 'Status' ]),
						E('th', { 'class': 'th' }, [ 'Clients' ])
					])
				].concat((fx.aps || []).map(function(ap) {
					return E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, [ ap.name || ap.id ]),
						E('td', { 'class': 'td' }, [ ap.report ? ap.report.model : '—' ]),
						E('td', { 'class': 'td' }, [ ap.addr ]),
						E('td', { 'class': 'td' }, [ ap.state === 'ok' ? 'Online' : 'Offline' ]),
						E('td', { 'class': 'td' }, [ ap.report ? String(ap.report.stations.length) : '—' ])
					]);
				})))
			]);
		} else if (pageKey === 'system/vantage_updater') {
			var pkgs = [
				[ 'luci-theme-vantage', version, 'Up to date' ],
				[ 'luci-app-vantage', version, 'Up to date' ],
				[ 'luci-app-vantage-aps', version, 'Up to date' ],
				[ 'luci-app-vantage-traffic', version, 'Up to date' ],
				[ 'luci-app-vantage-tailscale', version, 'Up to date' ],
				[ 'luci-app-vantage-updater', version, 'Up to date' ]
			];
			body = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'Installed Vantage packages' ]),
				E('div', { 'class': 'cbi-section-descr' }, [ 'Signed repository upgrades via apk / opkg (luci-app-vantage-updater).' ]),
				E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, [ 'Package' ]),
						E('th', { 'class': 'th' }, [ 'Installed' ]),
						E('th', { 'class': 'th' }, [ 'Status' ])
					])
				].concat(pkgs.map(function(p) {
					return E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, [ p[0] ]),
						E('td', { 'class': 'td' }, [ p[1] ]),
						E('td', { 'class': 'td' }, [ p[2] ])
					]);
				})))
			]);
		} else {
			body = E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, [ 'Interfaces (' + fx.board.hostname + ')' ]),
				E('table', { 'class': 'table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, [ 'Interface' ]),
						E('th', { 'class': 'th' }, [ 'Device' ]),
						E('th', { 'class': 'th' }, [ 'Protocol' ]),
						E('th', { 'class': 'th' }, [ 'IPv4 address' ])
					])
				].concat(fx.ifaces.filter(function(i) { return i.interface !== 'loopback'; }).map(function(i) {
					var ip4 = (i['ipv4-address'] && i['ipv4-address'][0]) ? (i['ipv4-address'][0].address + '/' + i['ipv4-address'][0].mask) : '—';
					return E('tr', { 'class': 'tr' }, [
						E('td', { 'class': 'td' }, [ i.interface.toUpperCase() ]),
						E('td', { 'class': 'td' }, [ i.l3_device || i.device || '—' ]),
						E('td', { 'class': 'td' }, [ i.proto || 'static' ]),
						E('td', { 'class': 'td' }, [ ip4 ])
					]);
				})))
			]);
		}

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, [ title ]),
			notice,
			body
		]);
	}

	/* Keep the map clear until someone needs the demo controls. */
	function mountDemoBar() {
		var bar = E('aside', { 'class': 'vt-demo-bar', 'aria-label': 'Demo controls' });
		var selected = SCENARIOS.find(function(s) { return s.id === scenario; });
		var toggle = E('button', {
			'type': 'button', 'class': 'vt-demo-toggle', 'aria-expanded': 'false',
			'aria-controls': 'demo-panel', 'title': 'Switch demo network or page',
			'click': function() { show(panel.hidden); }
		}, [
			E('span', { 'class': 'vt-demo-dot', 'aria-hidden': 'true' }),
			E('strong', {}, [ 'Demo' ]),
			E('span', { 'class': 'vt-demo-current' }, [ selected.label ])
		]);

		var select = E('select', {
			'class': 'vt-demo-select',
			'change': function() {
				var url = new URL(window.location.href);
				url.hash = '';
				url.searchParams.delete('show');
				url.searchParams.set('scenario', select.value);
				window.location.href = url.href;
			}
		}, SCENARIOS.map(function(s) {
			return E('option', { 'value': s.id, 'selected': s.id === scenario }, [ s.label ]);
		}));
		var pages = [
			[ 'dashboard', 'Dashboard' ],
			[ 'network/firewall/overview', 'Firewall overview' ],
			[ 'status/nftables', 'nftables flow' ],
			[ 'status/overview', 'LuCI status' ],
			[ 'logout', 'Login screen' ]
		];
		var panel = E('div', { 'id': 'demo-panel', 'class': 'vt-demo-body', 'hidden': true }, [
			E('label', { 'class': 'vt-demo-group' }, [ 'Demo network', select ]),
			E('nav', { 'class': 'vt-demo-links', 'aria-label': 'Demo pages' }, pages.map(function(p) {
				return E('a', {
					'href': L.url.apply(L, [ 'admin' ].concat(p[0].split('/'))),
					'aria-current': pageKey === p[0] ? 'page' : null
				}, [ p[1] ]);
			})),
			E('div', { 'class': 'vt-demo-actions' }, [
				E('a', { 'href': '../#scenarios' }, [ 'Back to site' ]),
				E('button', {
					'type': 'button',
					'title': 'Reset names, icons, appearance and layout',
					'click': function() {
						window.VantageDemoData.reset();
						window.location.reload();
					}
				}, [ 'Reset demo' ])
			])
		]);

		function show(open) {
			panel.hidden = !open;
			toggle.setAttribute('aria-expanded', String(open));
		}
		document.addEventListener('click', function(ev) {
			if (!panel.hidden && !bar.contains(ev.target)) show(false);
		});
		bar.addEventListener('keydown', function(ev) {
			if (ev.key === 'Escape' && !panel.hidden) {
				ev.stopPropagation();
				show(false);
				toggle.focus();
			}
		});
		bar.addEventListener('focusout', function(ev) {
			if (ev.relatedTarget && !bar.contains(ev.relatedTarget)) show(false);
		});
		bar.appendChild(toggle);
		bar.appendChild(panel);
		document.body.appendChild(bar);
	}

	function hideSkeletons() {
		document.querySelectorAll('.vt-view-loading, .vt-skeleton').forEach(function(el) {
			el.hidden = true;
		});
	}

	/* Seed smooth 4-minute history so the Throughput chart, CPU sparkline and Uplink sparkline
	   are alive from frame 1 instead of empty until several polls elapse. */
	function seedDemoHistory() {
		if (pageKey !== 'dashboard') return;
		var SC_KEY = 'vantage.demo.hist.scenario';
		var now = Date.now();
		var prevScenario = null;
		try { prevScenario = sessionStorage.getItem(SC_KEY); } catch (e) {}
		if (prevScenario === scenario) {
			try { if (sessionStorage.getItem('vantage.hist.v1')) return; } catch (e) {}
		}
		var net = {};
		var cpu = [];
		var mem = [];
		var points = 90;
		var stepMs = 2500;
		var isMulti = scenario === 'multiwan';
		var isWired = scenario === 'wired';
		var isSide = scenario === 'siderouter';
		var primaryKey = isSide ? 'up:lan' : 'up:wan';
		net[primaryKey] = [];
		if (isMulti) net['up:wanb'] = [];
		if (!isWired) {
			net.radio0 = [];
			net.radio1 = [];
			net.radio2 = [];
		}

		for (var i = points; i >= 1; i--) {
			var t = now - i * stepMs;
			var p = i * 0.24;
			var wave = 0.72 + 0.28 * Math.sin(p) + 0.14 * Math.cos(p * 1.9);
			var wanRx = Math.round((isMulti ? 265 : 195) * 1e6 * wave);
			var wanTx = Math.round((isMulti ? 48 : 34) * 1e6 * (0.78 + 0.22 * Math.cos(p * 1.3)));
			net[primaryKey].push([ t, wanRx, wanTx ]);
			if (isMulti) {
				net['up:wanb'].push([ t, Math.round(92e6 * (0.7 + 0.3 * Math.cos(p * 0.9))), Math.round(24e6 * (0.75 + 0.25 * Math.sin(p * 1.4))) ]);
			}
			if (!isWired) {
				net.radio0.push([ t, Math.round(1.8e6 * wave), Math.round(6.2e6 * wave) ]);
				net.radio1.push([ t, Math.round(16e6 * wave), Math.round(96e6 * wave) ]);
				net.radio2.push([ t, Math.round(24e6 * (0.76 + 0.24 * Math.cos(p))), Math.round(138e6 * wave) ]);
			}
			cpu.push([ t, Math.round(14 + 5 * Math.sin(p * 0.8) + 2 * Math.cos(p * 2.1)) ]);
			mem.push([ t, 36 ]);
		}

		try {
			sessionStorage.setItem('vantage.hist.v1', JSON.stringify({
				sid: 'demo0001',
				net: net,
				cpu: cpu,
				mem: mem,
				clients: {}
			}));
			sessionStorage.setItem(SC_KEY, scenario);
			localStorage.setItem('vantage.cpu.v1', JSON.stringify({
				pct: 16,
				cores: [ 19, 13, 21, 12 ],
				t: now
			}));
		} catch (e) {}
	}

	function boot() {
		mountDemoBar();
		document.querySelector('.vt-brand').href = L.url('admin', 'dashboard');
		document.getElementById('vt-host').href = L.url('admin', 'status', 'overview');
		document.querySelector('a[aria-label="Log out"]').href = L.url('admin', 'logout');
		updatePollIndicator();
		seedDemoHistory();

		var viewEl = document.getElementById('view');
		if (!viewEl) {
			var mc = document.getElementById('maincontent');
			viewEl = E('div', { 'id': 'view' });
			if (mc) mc.appendChild(viewEl);
		}

		/* Start real Vantage theme shell first. */
		var shellReady = window.L.require('menu-vantage').catch(function(err) {
			if (window.console) console.error('vantage demo: menu-vantage failed', err);
		});

		/* Mount active page view. */
		var viewPromise;
		if (pageKey === 'dashboard') {
			viewPromise = window.L.require('view.vantage.overview').then(function(view) {
				window.__vantageDemoView = view;
				return Promise.resolve(view.load()).then(function(data) {
					var root = view.render(data);
					domMod.content(viewEl, [ root ]);
					hideSkeletons();
					/* Trigger one warm-up tick once >= 1s has elapsed so live uplink, radio, and client rates populate immediately. */
					window.setTimeout(function() {
						if (pollActive && !document.hidden) {
							if (typeof view.refreshFast === 'function') view.refreshFast();
							if (typeof view.refresh === 'function') view.refresh();
						}
					}, 1300);
					return new Promise(function(resolve) {
						requestAnimationFrame(function() {
							if (typeof view.doLayout === 'function') view.doLayout();
							if (typeof view.drawWires === 'function') view.drawWires();
							requestAnimationFrame(function() { resolve(true); });
						});
					});
				});
			});
		} else if (pageKey === 'network/firewall/overview') {
			viewPromise = window.L.require('view.vantage.firewall').then(function(view) {
				return Promise.resolve(view.load()).then(function(data) {
					var root = view.render(data);
					domMod.content(viewEl, [ root ]);
					hideSkeletons();
				});
			});
		} else if (pageKey === 'status/nftables') {
			viewPromise = Promise.resolve().then(function() {
				domMod.content(viewEl, [ renderNftablesPage() ]);
				hideSkeletons();
			});
		} else if (pageKey === 'status/overview') {
			viewPromise = Promise.resolve().then(function() {
				var fx = window.VantageDemoData.snapshot(scenario);
				domMod.content(viewEl, [ renderStatusOverview(fx) ]);
				hideSkeletons();
			});
		} else {
			viewPromise = Promise.resolve().then(function() {
				var fx = window.VantageDemoData.snapshot(scenario);
				domMod.content(viewEl, [ renderGenericDemoPage(fx) ]);
				hideSkeletons();
			});
		}

		window.__vantageDemoReady = Promise.all([ shellReady, viewPromise ]).then(function(views) {
			if (pageKey === 'dashboard') {
				var show = params.get('show');
				if (show === 'search') document.getElementById('vt-search-btn').click();
				if (show === 'appearance' || show === 'colors') document.getElementById('vt-look').click();
				if (show === 'colors') {
					var tab = document.getElementById('vt-tab-colors');
					tab.click();
					tab.focus();
				}
				if (show === 'clients') window.__vantageDemoView.visitClients();
			}
			return views;
		}).catch(function(err) {
			hideSkeletons();
			if (window.console) console.error('vantage demo: view error', err);
			domMod.content(viewEl, [
				E('div', { 'class': 'alert-message warning' }, [
					E('h4', {}, [ 'Demo failed to load' ]),
					E('p', {}, [ String(err && err.message || err) ])
				])
			]);
		});
	}

	if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
	else boot();
})();
