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
