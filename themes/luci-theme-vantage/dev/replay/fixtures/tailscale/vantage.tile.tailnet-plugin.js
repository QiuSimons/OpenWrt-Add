'use strict';
/* luci-app-vantage-tailscale's rpcd plugin stand-in (#188): the tile the
   plugin makes of status.json, a status in the shape tailscaled's
   LocalAPI answers (documentation addresses, invented names). The replay
   cannot run ucode: tile.json is the plugin's answer for it, kept so by
   tests/tailscale.test.js. With the package as --app-dir (its ACL group)
   and this directory as --fixtures, the dashboard shows the tile. */
const fs = require('fs');
const path = require('path');

exports.OBJECT = 'vantage.tile.tailnet';
exports.POLICY = { status: {} };
exports.call = (store, method) => {
	if (method !== 'status') return { result: [ 3 ] };
	return { result: [ 0, JSON.parse(fs.readFileSync(path.join(__dirname, 'tile.json'), 'utf8')) ] };
};
