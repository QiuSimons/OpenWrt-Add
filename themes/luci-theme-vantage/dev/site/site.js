'use strict';

const $ = selector => document.querySelector(selector);
const menu = $('#nav-toggle');
function toggleMenu(open) {
	menu.setAttribute('aria-expanded', String(open));
	menu.querySelector('use').setAttribute('href', open ? '#close' : '#menu');
}
menu.addEventListener('click', () => {
	const open = menu.getAttribute('aria-expanded') !== 'true';
	toggleMenu(open);
	if (open) $('#main-nav a').focus();
});
document.addEventListener('click', e => {
	if (!menu.contains(e.target)) toggleMenu(false);
});
document.addEventListener('keydown', e => {
	if (e.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
		toggleMenu(false);
		menu.focus();
	}
});
document.addEventListener('focusin', e => {
	if (!e.target.closest('.top-in')) toggleMenu(false);
});

const root = document.documentElement;
const phone = matchMedia('(max-width: 560px)');
/* Let the browser request the right size before this script runs. The
   theme switch can override the system colour scheme afterwards. */
function preview() {
	const dark = root.dataset.darkmode === 'true';
	$('#hero-phone-light').media = dark ? 'not all' : phone.media;
	$('#hero-desktop-light').media = dark ? 'not all' : 'all';
	$('#hero-preview-img').alt = phone.matches ? 'Health checks and client cards on a phone' : 'Vantage dashboard with live traffic, system health and Wi-Fi radios';
}
new MutationObserver(preview).observe(root, { attributes: true, attributeFilter: [ 'data-darkmode' ] });
phone.addEventListener('change', preview);
preview();

const tabs = Array.from(document.querySelectorAll('.tabs button'));
function selectTab(tab) {
	for (const button of tabs) {
		const active = button === tab;
		button.tabIndex = active ? 0 : -1;
		button.setAttribute('aria-selected', String(active));
		document.getElementById(button.getAttribute('aria-controls')).hidden = !active;
	}
}
tabs.forEach((tab, index) => {
	tab.addEventListener('click', () => selectTab(tab));
	tab.addEventListener('keydown', e => {
		const next = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 }[e.key];
		if (next == null) return;
		e.preventDefault();
		const target = tabs[(next + tabs.length) % tabs.length];
		selectTab(target);
		target.focus();
	});
});

const dialog = $('#media');
const image = $('#media img');
/* WebKit can request the video in a hidden dialog even with preload=none. */
let video;
function showMedia(shot) {
	image.hidden = !shot;
	$('#media-title').textContent = shot ? shot.alt : 'Vantage 1.5 in 27 seconds';
	if (shot) image.src = shot.currentSrc || shot.src;
	else if (!video) {
		video = document.importNode($('#tour').content.querySelector('video'), true);
		video.poster = video.dataset.poster;
		dialog.appendChild(video);
	}
	if (video) video.hidden = !!shot;
	dialog.showModal();
	if (!shot) video.play().catch(() => {});
}
$('#video-h').addEventListener('click', () => showMedia(null));
image.addEventListener('click', () => image.classList.toggle('zoom'));
dialog.addEventListener('close', () => {
	if (video) video.pause();
	image.classList.remove('zoom');
	dialog.scrollTo(0, 0);
});
dialog.addEventListener('click', e => {
	if (e.target === dialog) dialog.close();
});
for (const panel of document.querySelectorAll('.panel')) {
	const shots = panel.querySelectorAll('.preview img');
	const views = panel.querySelectorAll('.views button');
	const link = panel.querySelector('.preview');
	const first = link.getAttribute('href');
	views.forEach((button, index) => {
		button.addEventListener('click', () => {
			views.forEach((item, i) => {
				item.setAttribute('aria-pressed', String(i === index));
				shots[i].hidden = i !== index;
			});
			link.href = shots[index].dataset.demo || first;
			link.setAttribute('aria-label', 'Open demo from ' + button.textContent);
		});
	});
	panel.querySelector('.enlarge').addEventListener('click', () => showMedia(panel.querySelector('.preview img:not([hidden])')));
}

const command = $('#install-cmd');
const defaults = { apk: command.textContent, opkg: $('#opkg-command').textContent };
$('#opkg').hidden = true;
const status = $('#copy-cmd-status');
function renderCommand() {
	const manager = $('input[name="release"]:checked').value;
	const addons = Array.from(document.querySelectorAll('.addons-picker input:checked'), input => input.value);
	command.textContent = [ defaults[manager], ...addons ].join(' ');
	$('#cmd-label').textContent = manager === 'apk' ? 'OpenWrt 25.12' : 'OpenWrt 24.10';
	$('#install-i18n-note').textContent = (manager === 'apk' ? 'apk add' : 'opkg install') + ' luci-i18n-vantage-<lang> luci-i18n-vantage-theme-<lang>';
	status.textContent = '';
}
$('.installer').addEventListener('change', renderCommand);
window.addEventListener('pageshow', renderCommand);

/* Retain the README tour link and the previous install bookmarks. */
function openSection() {
	if (location.hash === '#video-h') showMedia(null);
	if (location.hash === '#apk' || location.hash === '#opkg') {
		$('#os-' + location.hash.slice(1)).checked = true;
		$('#install').scrollIntoView();
	}
	renderCommand();
}
window.addEventListener('hashchange', openSection);
openSection();
$('#copy-cmd-btn').addEventListener('click', async () => {
	try {
		await navigator.clipboard.writeText(command.textContent);
		status.textContent = 'Commands copied.';
	} catch (e) {
		const range = document.createRange();
		range.selectNodeContents(command);
		const selection = window.getSelection();
		selection.removeAllRanges();
		selection.addRange(range);
		status.textContent = 'Commands selected. Use your browser’s copy command.';
	}
});
