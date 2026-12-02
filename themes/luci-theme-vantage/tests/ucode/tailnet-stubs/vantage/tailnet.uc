// Test double for luci-app-vantage-tailscale's vantage.tailnet
// (tests/tailscale.test.js): read() counts its calls and when they were
// made (global.READS, by the uloop double's clock); tile() answers which
// reading it was made of
'use strict';

function read() {
	global.READS ??= [];
	push(global.READS, global.NOW);
	return { n: length(global.READS) };
}

function tile(r) {
	return { v: 1, title: 'T', reading: r.n, at: global.READS[r.n - 1] };
}

export { read, tile };
