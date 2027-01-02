// ucode -L luci-app-daeuniverse/root/usr/share/ucode scripts/test_api.uc
import { parse_api_config, render_api_file } from 'daeuniverse_api';

// Dashboard switching intentionally regenerates managed API blocks.
let source = "global { log_level: warn }\nexperimental {\n" +
    " native_api { enabled: true listen: '127.0.0.1:9527' ui: '/old' }\n" +
    " clash_api { enabled: false }\n}\n";
let settings = parse_api_config(source);
settings.ui = '/new';
let result = render_api_file('honk', settings, source);
if (index(result, 'global { log_level: warn }') < 0 || index(result, 'clash_api') >= 0)
    die('Expected only the managed API blocks to be replaced');
let parsed = parse_api_config(result);
if (parsed.ui != '/new' || !parsed.enabled || parsed.listen != '127.0.0.1:9527')
    die('Regenerated API does not match requested settings');
if (render_api_file('honk', parsed, result) != result) die('Not idempotent');

let dae = "# api { ignored }\napi { enabled: true listen: '127.0.0.1:9527' ui: '/a#b}c' direct_stats: false }";
let cfg = parse_api_config(dae);
if (cfg.ui != '/a#b}c' || cfg.format != 'dae') die('Quoted braces or comments parsed as syntax');
let roundtrip = parse_api_config(render_api_file('dae', cfg, dae));
if (roundtrip.ui != cfg.ui || roundtrip.extra_lines.direct_stats != 'false') die('Lost dae scalar');
print('API replacement tests passed\n');
