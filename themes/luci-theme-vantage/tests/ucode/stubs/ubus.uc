// Test double for ucode's ubus module: replies from global STUB.ubus,
// keyed 'object method', or false when the bus is unavailable.
// Fails closed: any call but network.wireless status or service list
// stops the run.
'use strict';

function connect() {
	if (global.STUB.ubus === false)
		return null;
	if (global.STUB.bus_open)
		die('ubus stub: second connection');

	global.STUB.bus_open = true;
	return {
		call: function(obj, method, args) {
			let ok = (obj == 'network.wireless' && method == 'status') || (obj == 'service' && method == 'list');
			if (!global.STUB.bus_open || !ok)
				die(sprintf('ubus stub: call %J %J', obj, method));

			return global.STUB.ubus?.[`${obj} ${method}`];
		},
		disconnect: function() {
			if (!global.STUB.bus_open)
				die('ubus stub: already disconnected');
			global.STUB.bus_open = false;
		}
	};
}

export { connect };
