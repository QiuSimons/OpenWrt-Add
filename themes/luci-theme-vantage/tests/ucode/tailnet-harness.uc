// Runs luci-app-vantage-tailscale's vantage.tailnet outside its service,
// for tests/tailscale.test.js:
//
//   ucode -L <module dir> -D CASES=<cases.json> tests/ucode/tailnet-harness.uc
//       tile() over each case, what read() hands it ({ status } or
//       { error }); one JSON array of the answers
//   ucode -L <module dir> tests/ucode/tailnet-harness.uc
//       tile(read()) once: the service's refresh, against the socket of
//       the module copy's SOCK
'use strict';

import { readfile } from 'fs';
import { read, tile } from 'vantage.tailnet';

if (global.CASES)
	print(sprintf('%J', map(json(readfile(global.CASES)), (c) => tile(c))), '\n');
else
	print(sprintf('%J', tile(read())), '\n');
