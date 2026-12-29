// Run the LuCI module with platform mocks; no browser or router is required.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "../openwrt/luci-app-flowcone/htdocs/luci-static/resources/view/flowcone.js"), "utf8");
let options, sections, poller, removed, actions;
let actionReply, notifications;
const uciValues = new Map();
function element(tag, attrs, children) { return { tag, attrs, children }; }
class MapMock {
    constructor() { options = new Map(); sections = []; }
    section() {
        const section = { option(type, name) {
            const option = { enabled: "1", disabled: "0", depends() {}, section,
                isActive() { return true; }, formvalue() { return this.value; } };
            options.set(name, option);
            return option;
        }, getOption(name) { return options.get(name); } };
        sections.push(section);
        return section;
    }
    render() { return { options, sections }; }
}
const context = {
    form: { Map: MapMock },
    rpc: { declare(spec) { return async (action) => {
        if (spec.method !== "action") return {};
        actions.push(action);
        if (actionReply instanceof Error) throw actionReply;
        return actionReply;
    }; } },
    poll: { add(fn) { poller = fn; }, remove(fn) { removed = fn; } },
    uci: { get(pkg, section, key) { return uciValues.get(`${pkg}/${section}/${key}`); },
        set(pkg, section, key, value) { uciValues.set(`${pkg}/${section}/${key}`, value); } },
    view: { extend(value) { return value; } },
    ui: { addNotification(id, content, kind) { notifications.push(kind); } },
    dom: { content(el, children) { el.children = children; } },
    fs: {}, widgets: {}, E: element, _: (value) => value,
    document: { body: { contains() { return false; } } },
};
const moduleView = vm.runInNewContext("(function() {" + source + "})()", context);
let checks = 0;
function check(name, values, valid) {
    const option = options.get(name);
    for (const value of values) {
        assert.equal(option.validate("config", value) === true, valid, `${name}=${value}`);
        checks++;
    }
}
async function main() {
    moduleView.render([{}, null, null, null]);
    assert.equal(options.get("nat6").readonly, true);
    moduleView.render([{}, null, null, {}]);
    assert.equal(options.get("nat6").readonly, undefined);
    check("min_port", ["1", "1024", "65535"], true);
    check("min_port", ["0", "-1", "65536", "1.5", "x", ""], false);
    check("max_port", ["1", "65535"], true);
    check("max_port", ["0", "65536", "NaN"], false);
    for (const field of ["min_port", "max_port", "timeout", "interval"]) {
        check(field, ["00120", "120"], true);
        check(field, ["120.5", "120.0", "1e3", "0x80", " 120", "120 "], false);
    }
    options.get("max_port").value = "100";
    check("min_port", ["101"], false);
    options.get("min_port").value = "100";
    check("max_port", ["99"], false);
    check("timeout", ["120", "604800"], true);
    check("timeout", ["119", "604801", "NaN", ""], false);
    check("interval", ["1", "3600"], true);
    check("interval", ["0", "3601", "NaN"], false);
    check("bypass_mark", ["", "0", "0x100/0xff00", "4294967295/4294967295", "0Xff", "0/0"], true);
    check("bypass_mark", ["1/0", "0x100/0xff", "1/2/3", "0x", "4294967296", "-1", "1e3", "1/"], false);
    check("mark", ["", "1", "0xffffffff", "4294967295"], true);
    check("mark", ["0", "0x0", "0x100000000", "4294967296", "NaN", "1/1"], false);
    const nat6 = options.get("nat6");
    assert.equal(nat6.cfgvalue(), "0");
    nat6.write("config", true);
    assert.equal(nat6.cfgvalue(), "1");
    nat6.write("config", "0");
    assert.equal(nat6.cfgvalue(), "0");
    actions = [];
    const status = sections[0].render();
    assert.equal(typeof poller, "function");
    await poller();
    assert.equal(removed, poller);
    const buttons = [];
    function walk(node) {
        if (!node || typeof node !== "object") return;
        if (node.tag === "button") buttons.push(node);
        if (Array.isArray(node)) node.forEach(walk);
        if (node.children) walk(node.children);
    }
    walk(status);
    assert.equal(buttons.length, 1);
    for (const [reply, kind] of [
        [{ success: true }, "info"], [{ success: false, error: "failed" }, "error"],
        [{}, "error"], [null, "error"], [{ success: "false" }, "error"],
        [new Error("RPC unavailable"), "error"],
    ]) {
        actionReply = reply;
        actions = [];
        notifications = [];
        const target = {};
        buttons[0].attrs.click({ target });
        assert.equal(target.disabled, true);
        await new Promise(resolve => setImmediate(resolve));
        assert.deepEqual(actions, ["reload"]);
        assert.deepEqual(notifications, [kind], `reload response ${String(reply)}`);
        assert.equal(target.disabled, false);
        assert.equal(target.innerText, "Reload Service");
    }
    console.log(`LuCI mocked validators: ${checks} passed; NAT6, polling cleanup and reload passed`);
}
main().catch(error => { console.error(error); process.exitCode = 1; });
