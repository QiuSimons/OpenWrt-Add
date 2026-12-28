'use strict';
/* The demo menu writes this preference too. Read it before the first paint. */
(function() {
	const root = document.documentElement;
	const system = matchMedia('(prefers-color-scheme: dark)');
	let mode = 'auto';

	function apply() {
		const dark = mode === 'dark' || (mode === 'auto' && system.matches);
		root.dataset.theme = mode;
		root.dataset.darkmode = String(dark);
		const meta = document.querySelector('meta[name="theme-color"]');
		if (window.vantagePalette) window.vantagePalette.apply();
		else if (meta) meta.content = dark ? '#0d0e10' : '#f7f8fa';
		for (const button of document.querySelectorAll('[data-switch-theme]')) {
			button.title = dark ? 'Switch to light mode' : 'Switch to dark mode';
			button.setAttribute('aria-label', button.title);
		}
	}
	function sync() {
		try { mode = localStorage.getItem('vantage.theme'); } catch (e) {}
		if (mode !== 'dark' && mode !== 'light') mode = 'auto';
		apply();
	}
	sync();
	document.addEventListener('DOMContentLoaded', () => {
		apply();
		for (const button of document.querySelectorAll('[data-switch-theme]')) {
			button.addEventListener('click', () => {
				mode = root.dataset.darkmode === 'true' ? 'light' : 'dark';
				try { localStorage.setItem('vantage.theme', mode); } catch (e) {}
				apply();
			});
		}
	});
	window.addEventListener('pageshow', sync);
	window.addEventListener('storage', e => {
		if (!e.key || [ 'vantage.theme', 'vantage.palette', 'vantage.colors' ].includes(e.key)) sync();
	});
	system.addEventListener('change', apply);
})();
