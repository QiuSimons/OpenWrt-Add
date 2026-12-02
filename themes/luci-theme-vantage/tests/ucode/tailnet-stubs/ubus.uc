// Test double for ucode's ubus module (tests/tailscale.test.js): the
// service's one connection; what it publishes is kept in global.PUBLISHED
// for the uloop double, which calls it, and a connection is refused
// where -D NO_UBUS is set.
'use strict';

function connect() {
	if (global.NO_UBUS)
		return null;

	return {
		publish: function(name, methods) {
			global.PUBLISHED ??= [];
			push(global.PUBLISHED, { name, methods });
			return true;
		}
	};
}

export { connect };
