// node --test scripts/test_luci.js — use the actual LuCI handler, not a copy.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

function load(name, deps) {
    const root = path.join(__dirname, "../luci-app-daeuniverse/root/www/luci-static/resources");
    const code = fs.readFileSync(path.join(root, name + ".js"), "utf8");
    const base = { extend: object => object };
    return vm.runInNewContext("String.prototype.format = function() { return this.toString() }; (function(){" + code + "})()", {
        view: base, baseclass: base, _: text => text, E: () => null, ...deps
    });
}

async function apply(staged, selected, valid = true) {
    const calls = [];
    const options = { core: "honk", dashboard: "doona", ...staged };
    const changes = Object.keys(staged).map(k => ["set", "config", k, staged[k]]);
    const page = load("view/daeuniverse/global", {
        uci: { get: (_, sid, key) => options[key], changes: async () => ({ daeuniverse: changes }) },
        ui: { changes: { apply() { calls.push("apply"); } } },
        daeu: {
            callPrepareCoreSwitch: async core => { calls.push("check " + core); return { success: valid }; },
            switchDashboardAndWait: async (panel, defer, core) => {
                assert.equal(defer, true); calls.push("sync " + core + "/" + panel);
            },
            applyTabVisibility() {}, msgText: () => "invalid", showNotification: () => calls.push("notice")
        }
    });
    page._sectionId = "config";
    page._coreOption = { formvalue: () => selected.core || options.core };
    page.handleSave = async () => {
        calls.push("save");
        for (const [k, value] of Object.entries(selected)) {
            options[k] = value; changes.push(["set", "config", k, value]);
        }
    };
    await page.handleSaveApply(null, "1");
    return calls;
}

test("direct and staged changes take the same path", async () => {
    const edit = { core: "dae", dashboard: "zashboard" };
    const expected = ["check dae", "save", "sync dae/zashboard", "apply"];
    assert.deepEqual(await apply({}, edit), expected);
    assert.deepEqual(await apply(edit, {}), expected);
    assert.deepEqual(await apply({dashboard: "none"}, {}), ["save", "sync honk/none", "apply"]);
});

test("no side effects on invalid core or unrelated changes", async () => {
    assert.deepEqual(await apply({core: "dae"}, {}, false), ["check dae", "notice"]);
    assert.deepEqual(await apply({advanced: "1"}, {}), ["save", "apply"]);
});

test("dashboard ignores stale polls and disposes the frame", async () => {
    const calls = [], responses = [];
    let poll, detach;
    const E = () => ({style: {}, appendChild() {}, addEventListener() {}, querySelector() { return null; }});
    const daeu = {
        getConfiguredCore: () => "honk", coreLabel: x => x,
        callDashboardInfo: () => new Promise(resolve => responses.push(resolve)),
        addElementPoll(fn, _, interval, cleanup) { poll = fn; detach = cleanup; }
    };
    const deps = { E, daeu, ui: { hideModal() {} }, window: {location: {hostname: "router", protocol: "http:"}},
        document: {}, L: {resource: x => x, url: (...parts) => parts.join("/")}, uci: {sections: () => [], get: () => "doona"} };
    deps.dash = load("daeuniverse/dashprofiles", deps);
    deps.downloads = load("daeuniverse/dashboarddownload", deps);
    deps.frames = {create: () => ({wrapper: E(), iframe: E(), scaleButton: E(),
        update: data => calls.push(data && data.port), dispose: () => calls.push("dispose")})};
    const page = load("view/daeuniverse/dashboard", deps);
    page.render();
    const second = poll();
    const info = {configured: true, has_ui: true, running: true};
    responses[1]({...info, port: "9527"}); await second;
    responses[0]({...info, port: "9000"}); await Promise.resolve();
    const last = poll(); detach(); responses[2](info); await last;
    assert.deepEqual(calls, ["9527", "dispose"]);
});

test("frame does not navigate after detach or while the service is stopped", async () => {
    let resolveFetch, resized, removed;
    const deps = {
        window: {innerWidth: 1000, addEventListener: (_, fn) => { resized = fn; },
            removeEventListener: (_, fn) => { removed = fn; }},
        localStorage: {getItem: () => null},
        E: (_, attrs) => ({...attrs, style: {}, addEventListener() {}}),
        dash: {buildUrl: () => "http://router/ui/"},
        fetch: () => new Promise(resolve => { resolveFetch = resolve; }),
        setTimeout, clearTimeout
    };
    const frame = load("daeuniverse/dashboardframe", deps).create("doona");
    frame.update({running: false});
    assert.equal(resolveFetch, undefined);
    frame.update({running: true});
    frame.dispose();
    resolveFetch({ok: true});
    await new Promise(resolve => setTimeout(resolve, 90));
    assert.equal(frame.iframe.src, "about:blank");
    assert.equal(removed, resized);
});

test("clear logs uses the full RPC reply and rejects stale log reads", async () => {
    let reply, clear, textarea, resolveRead;
    const notices = [];
    const rpc = { declare: ({ method, expect }) => async () => {
        if (method === "get_log") return new Promise(resolve => { resolveRead = resolve; });
        assert.equal(method, "clear_log");
        // LuCI projects the first named expect field instead of returning the object.
        const [key] = Object.keys(expect || {});
        return key ? reply[key] ?? expect[key] : reply;
    } };
    const daeu = load("daeuniverse/common", { rpc, editor: {}, uci: { load: async () => {}, sections: () => [], get: () => "dae" },
        navigation: { tabs: [], update() {} } });
    daeu.addElementPoll = () => {};
    daeu.showNotification = (_, node, type) => notices.push([type, node.text]);
    function E(tag, attrs, text) {
        if (tag === "p") return { text: attrs };
        const el = { ...attrs, text, style: {} };
        if (tag === "textarea") textarea = el;
        if (tag === "button" && text === "Clear logs") clear = el;
        return el;
    }
    load("view/daeuniverse/log", { daeu, E, document: { addEventListener() {} } }).render();
    textarea.value = "old";
    reply = { success: true };
    clear.click();
    await new Promise(setImmediate);
    assert.deepEqual(notices, [["info", "Logs cleared successfully."]]);
    assert.equal(clear.disabled, false);
    resolveRead({ log: "stale" });
    await new Promise(setImmediate);
    assert.equal(textarea.value, "");
    textarea.value = "new";
    reply = { success: false, message: "read-only" };
    clear.click();
    await new Promise(setImmediate);
    assert.deepEqual(notices[1], ["error", "Failed to clear logs: read-only"]);
    assert.equal(textarea.value, "new");
    assert.equal(clear.disabled, false);
    reply = { success: false, code: "log_clear_failed", message: "Unable to clear log file" };
    await clear.click();
    assert.deepEqual(notices[2], ["error", "Failed to clear logs"]);
});

test("global editor reloads only after a successful write, including Save then Apply", async () => {
    const calls = [];
    const uci = { load: async () => {}, sections: () => [{core: "dae"}], changes: async () => ({}),
        get: (_, sid, key) => ({core: "honk", enabled: "1"})[key] };
    const rpc = { declare: ({method}) => async () => { calls.push(method); return {success: true}; } };
    const daeu = load("daeuniverse/common", { rpc, uci, editor: {}, navigation: {tabs: [], update() {}} });
    daeu.showNotification = () => {};
    const page = load("view/daeuniverse/global", { daeu, uci, form: {} });
    const option = { depends() {}, isActive: () => true };
    let content = "original", onChange;
    const map = { save(cb) { option.write("config", content); return cb(); } };
    daeu.bindConfigSave(map, "honk");
    daeu.bindCodeMirrorToMap = (_, fn) => { onChange = fn; };
    page.addEditor(map, { option: () => option }, "config", "honk", []);
    map._loadedConfig["/etc/daeuniverse/honk/config.dae"] = content;
    page._sectionId = "config"; page._configMap = map; page.handleSave = () => map.save();
    onChange?.("edited"); onChange?.("original");
    await page.handleSaveApply();
    assert.deepEqual(calls, []);
    content = "new";
    await page.handleSave();
    await page.handleSaveApply();
    await page.handleSaveApply();
    assert.deepEqual(calls, ["save_config", "reload"]);
});

test("layout refresh only reloads an enabled service", async () => {
    for (const enabled of [false, true]) {
        let button;
        const calls = [];
        const daeu = { isServiceEnabled: () => enabled, callReload: async () => calls.push("reload"),
            callConvertHonkLayout: async () => ({success: true, changed: true, layout: "merged", backup_dir: "backup"}) };
        const page = load("view/daeuniverse/global", { daeu, ui: {showModal() {}},
            E(tag, attrs, text) { if (tag === "button") button = { ...attrs, text }; return {style: {}}; },
            window: { location: { reload: () => calls.push("refresh") } } });
        Object.assign(page, { _initialCore: "honk", _layoutStatus: {supported: true}, _layoutButtons: [],
            _configMap: {}, _coreOption: {formvalue: () => "honk"}, checkLayoutEdits: async () => {} });
        await page.convertLayout("merge");
        assert.equal(button.text, enabled ? "Reload and Refresh" : "Refresh Page");
        await button.click({ currentTarget: button });
        assert.deepEqual(calls, enabled ? ["reload", "refresh"] : ["refresh"]);
    }
});

test("dashboard update waits for activation before reporting success", async () => {
    let poll, status, resolve, reject;
    const deps = {
        E(tag, attrs) {
            const el = { ...attrs, style: {}, addEventListener() {} };
            if (attrs?.class === "alert-message") status = el;
            return el;
        },
        poll: { add(fn) { poll = fn; }, remove() {} }, ui: { hideModal() {} },
        document: { body: { contains: () => true } },
        daeu: { callDownloadDashboard: async () => ({success: true, task_id: "id"}),
            callDownloadStatus: async () => ({status: "SUCCESS"}) }
    };
    const downloads = load("daeuniverse/dashboarddownload", deps);
    const update = downloads.create("doona", {githubRelease: "url"}, true,
        () => new Promise((ok, fail) => { resolve = ok; reject = fail; }));
    for (const success of [false, true]) {
        update.button.onclick(); await Promise.resolve(); await poll();
        assert.equal(update.button.disabled, true);
        assert.equal(status.style.display, "none");
        if (success) resolve({pending: false});
        else reject({saved: true, message: "restart failed"});
        await Promise.resolve();
        assert.equal(update.button.disabled, false);
        assert.equal(status.innerText, success ? "Installation completed successfully!" : "restart failed");
    }
});
