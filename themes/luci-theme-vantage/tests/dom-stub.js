'use strict';
/* Shared DOM stub for Node unit tests: replaces the per-file FNode / PNode
   copies with one consistent element tree supporting E(), dom.content(),
   patch(), focus() visibility checks, parent tracking and real move semantics. */
const fs = require('fs');
const path = require('path');

const RES = path.join(__dirname, '..', 'luci-app-vantage', 'htdocs', 'luci-static', 'resources');

function textNode(s) {
	const data = String(s);
	return { nodeType: 3, data, textContent: data, html() { return JSON.stringify(this.data); } };
}

class FNode {
	constructor(tag) {
		this.tag = tag;
		this.attrs = {};
		this.childNodes = [];
		this.on = {};
		this.text = null;
		this.parent = null;
		this._hidden = undefined;
		this.style = {
			setProperty(k, v) { this[k] = v; },
			removeProperty(k) { delete this[k]; }
		};
		const self = this;
		this.classList = {
			add(c) { const l = (self.attrs.class || '').split(' ').filter(Boolean); if (!l.includes(c)) l.push(c); self.attrs.class = l.join(' '); },
			remove(c) { self.classList.toggle(c, false); },
			toggle(c, on) { const l = (self.attrs.class || '').split(' ').filter(x => x && x !== c); if (on) l.push(c); self.attrs.class = l.join(' '); },
			contains(c) { return (self.attrs.class || '').split(' ').includes(c); }
		};
	}
	get nodeType() { return 1; }
	get tagName() { return this.tag.toUpperCase(); }
	get parentNode() { return this.parent || null; }
	set parentNode(p) { this.parent = p || null; }
	get isConnected() {
		if (this._connected !== undefined) return this._connected;
		if (!this.parent) return false;
		for (let p = this.parent; p; p = p.parent) if (p._connected === false) return false;
		return true;
	}
	set isConnected(v) { this._connected = !!v; }
	get hidden() { return this._hidden === true || 'hidden' in this.attrs; }
	set hidden(v) { this._hidden = !!v; if (v) this.attrs.hidden = ''; else delete this.attrs.hidden; }
	get firstChild() { return this.childNodes[0] || null; }
	get children() { return this.childNodes.filter(n => n instanceof FNode); }
	getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
	getAttributeNames() { return Object.keys(this.attrs); }
	setAttribute(k, v) { this.attrs[k] = String(v); }
	removeAttribute(k) { delete this.attrs[k]; }
	appendChild(n) {
		if (n instanceof FNode) {
			if (n.parent) n.parent.removeChild(n);
			n.parent = this;
		}
		this.childNodes.push(n);
		return n;
	}
	insertBefore(n, ref) {
		if (n instanceof FNode) {
			if (n.parent) n.parent.removeChild(n);
			n.parent = this;
		}
		const i = this.childNodes.indexOf(ref);
		this.childNodes.splice(i < 0 ? this.childNodes.length : i, 0, n);
		return n;
	}
	removeChild(n) {
		const i = this.childNodes.indexOf(n);
		if (i >= 0) this.childNodes.splice(i, 1);
		if (n instanceof FNode && n.parent === this) n.parent = null;
		return n;
	}
	replaceChild(n, o) {
		const i = this.childNodes.indexOf(o);
		if (n instanceof FNode) {
			if (n.parent) n.parent.removeChild(n);
			n.parent = this;
		}
		if (i >= 0) {
			if (o instanceof FNode && o.parent === this) o.parent = null;
			this.childNodes[i] = n;
		}
		return o;
	}
	addEventListener(t, f) { this.on[t] = f; }
	removeEventListener(t, f) { if (!f || this.on[t] === f) delete this.on[t]; }
	get textContent() {
		if (this.text != null) return this.text;
		return this.childNodes.map(n => typeof n === 'string' ? n : n instanceof FNode ? n.textContent : n && n.data != null ? n.data : '').join('');
	}
	set textContent(v) {
		this.childNodes.forEach(c => { if (c instanceof FNode && c.parent === this) c.parent = null; });
		this.text = String(v);
		this.childNodes = [];
	}
	all() { return [ this ].concat(...this.children.map(c => c.all())); }
	find(cls) { return this.all().filter(n => (n.attrs.class || '').split(' ').includes(cls)); }
	querySelectorAll(sel) {
		const parts = sel.split(',').map(s => s.trim()).filter(Boolean);
		return this.all().slice(1).filter(n => parts.some(p => {
			if (/^\.[\w-]+$/.test(p)) return n.classList.contains(p.slice(1));
			const m = /^(\w+)?(?:\[([\w-]+)\])?$/.exec(p);
			return !!m && (!m[1] || m[1] === n.tag) && (!m[2] || m[2] in n.attrs);
		}));
	}
	querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
	contains(n) { return this.all().includes(n); }
	focus() {
		for (let p = this; p; p = p.parent) if (p._hidden === true) return;
		FNode.focused = this;
		if (global.document) global.document.activeElement = this;
	}
	getBoundingClientRect() {
		for (let p = this; p; p = p.parent)
			if (p._hidden === true || p._connected === false)
				return { left: 0, right: 0, top: 0, bottom: 0, width: 0, height: 0 };
		return { left: 0, right: 0, top: 0, bottom: 100, width: 0, height: 100 };
	}
	get disabled() { return this.off === true || 'disabled' in this.attrs; }
	set disabled(v) { this.off = !!v; if (!v) delete this.attrs.disabled; }
	html() {
		const a = Object.keys(this.attrs).sort().map(k => ' ' + k + '=' + JSON.stringify(this.attrs[k])).join('');
		const body = this.childNodes.map(n => typeof n === 'string' ? JSON.stringify(n) : n.html()).join('');
		return '<' + this.tag + a + '>' + (this.text != null ? JSON.stringify(this.text) : '') + body + '</' + this.tag + '>';
	}
}

function append(n, ch) {
	[].concat(ch).forEach(c => {
		if (c instanceof FNode) n.appendChild(c);
		else if (c != null) n.childNodes.push(String(c));
	});
}

const fdom = {
	content(el, ch) {
		if (Array.isArray(el.childNodes))
			el.childNodes.forEach(c => { if (c instanceof FNode && c.parent === el) c.parent = null; });
		el.childNodes = [];
		el.text = null;
		append(el, ch);
	}
};

function makeE(useTextNodes, skipEmptyText) {
	return (tag, attrs, children) => {
		const n = new FNode(tag);
		for (const [ k, v ] of Object.entries(attrs || {})) {
			if (typeof v === 'function') n.on[k] = v;
			else if (v != null) n.setAttribute(k, v);
		}
		if (Array.isArray(children)) {
			if (useTextNodes) {
				for (const c of children) {
					if (c instanceof FNode) n.appendChild(c);
					else if (c != null && (!skipEmptyText || c !== '')) n.childNodes.push(textNode(c));
				}
			} else append(n, children);
		} else if (children != null) n.innerHTML = String(children);
		return n;
	};
}

function withFakeDom(fn) {
	const saved = { E: global.E, document: global.document, window: global.window, L: global.L };
	global.L = { url: (...p) => '/cgi-bin/luci/' + p.join('/'), ...saved.L };
	global.E = makeE(false, false);
	global.document = {
		createElementNS: (ns, tag) => new FNode(tag),
		createTextNode: textNode,
		activeElement: null,
		documentElement: { getAttribute() { return null; }, setAttribute() {} },
		addEventListener() {}
	};
	global.window = {
		matchMedia: () => ({ matches: true }),
		location: { hash: '', pathname: '/cgi-bin/luci/admin/dashboard', search: '' },
		history: { replaceState() {} },
		localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
		setTimeout() { return 0; },
		clearTimeout() {}
	};
	try { return fn(); }
	finally {
		for (const k of Object.keys(saved))
			if (saved[k] === undefined) delete global[k];
			else global[k] = saved[k];
	}
}

function withPatchDom(fn, opts) {
	opts = opts || {};
	const saved = { E: global.E, document: global.document, L: global.L, now: Date.now };
	global.E = makeE(true, !!opts.skipEmptyText);
	global.document = {
		createElementNS: (ns, tag) => new FNode(tag),
		createTextNode: textNode,
		activeElement: null
	};
	global.L = {
		url: (...p) => '/cgi-bin/luci/' + p.join('/'),
		resolveDefault: (p, d) => Promise.resolve(p).then(v => v == null ? d : v, () => d)
	};
	try { return fn(); }
	finally {
		for (const k of [ 'E', 'document', 'L' ])
			if (saved[k] === undefined) delete global[k];
			else global[k] = saved[k];
		if (opts.restoreNow) Date.now = saved.now;
	}
}

/* Concatenated dashboard UI sources (overview.js + extracted vantage/*.js modules)
   for static source-level checks across modularized files. */
function dashboardSources() {
	const files = [ path.join(RES, 'view/vantage/overview.js') ];
	const dir = path.join(RES, 'vantage');
	for (const name of fs.readdirSync(dir).sort())
		if (name.endsWith('.js')) files.push(path.join(dir, name));
	return files.map(f => fs.readFileSync(f, 'utf8')).join('\n');
}

module.exports = { FNode, PNode: FNode, textNode, append, fdom, withFakeDom, withPatchDom, dashboardSources };
