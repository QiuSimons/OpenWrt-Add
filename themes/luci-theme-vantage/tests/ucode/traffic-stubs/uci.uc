// Test double for ucode's uci module (tests/traffic.test.js): the two
// options the traffic plugin may read, vantage_theme.appearance.power
// and .rates, from global STUB.power and STUB.rates; each read is counted
// in STUB.uci. Fails closed: a cursor made with arguments, any other read
// and every other method stop the run.
'use strict';

function cursor(...args) {
	if (length(args))
		die(sprintf('uci stub: cursor%J', args));

	return {
		get: function(...a) {
			if (a[0] != 'vantage_theme' || a[1] != 'appearance' || (a[2] != 'power' && a[2] != 'rates') || length(a) != 3)
				die(sprintf('uci stub: get%J', a));

			global.STUB.uci++;

			return global.STUB[a[2]];
		}
	};
}

export { cursor };
