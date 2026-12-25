//! OpenWrt fw4 integration: rule text, liveness sets and persistence files.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use super::nft::{
    SET_FWD4, SET_FWD6, SET_V4, SET_V6, generate_forward_rule_v4, generate_forward_rule_v6,
    generate_srcnat_rule_v4, generate_srcnat_rule_v6, nft_apply, nft_output, nft_ruleset_text,
    set_definitions,
};

pub(crate) const FW4_USER_PATH: &str = "/etc/firewall4.user";
pub(crate) const FW4_NFTABLES_D_DIR: &str = "/usr/share/nftables.d";
pub(crate) const FW4_CHAIN_PRE_SRCNAT_DIR: &str = "/usr/share/nftables.d/chain-pre/srcnat";
pub(crate) const FW4_CHAIN_PRE_SRCNAT_FILE: &str =
    "/usr/share/nftables.d/chain-pre/srcnat/10-flowcone.nft";
pub(crate) const FW4_CHAIN_PRE_FORWARD_DIR: &str = "/usr/share/nftables.d/chain-pre/forward";
pub(crate) const FW4_CHAIN_PRE_FORWARD_FILE: &str =
    "/usr/share/nftables.d/chain-pre/forward/10-flowcone.nft";

pub(crate) const SET_DEFS_DIR: &str = "/etc/nftables.d";
pub(crate) const SET_DEFS_FILE: &str = "/etc/nftables.d/flowcone.nft";

pub(crate) const FLOWCONE_TAG_START: &str = "# --- flowcone start ---";
pub(crate) const FLOWCONE_TAG_END: &str = "# --- flowcone end ---";

// Only a literal protocol match before this flow action restricts the packet.
fn skip_values(words: &[String], allowed: &[&str]) -> Option<usize> {
    let mut index = usize::from(words.first().is_some_and(|word| word == "!="));
    let braced = words.get(index).is_some_and(|word| word == "{");
    if braced {
        index += 1;
    }
    let mut count = 0;
    loop {
        if !allowed.contains(&words.get(index)?.as_str()) {
            return None;
        }
        index += 1;
        count += 1;
        if words.get(index).is_some_and(|word| word == ",") {
            index += 1;
        } else {
            break;
        }
    }
    if count == 0 || braced && !words.get(index).is_some_and(|word| word == "}") {
        return None;
    }
    Some(index + usize::from(braced))
}

fn tcp_guarded(mut words: &[String]) -> bool {
    while let [key, rest @ ..] = words {
        let next = rest.first().map(String::as_str);
        match (key.as_str(), next) {
            ("meta", Some("l4proto")) => {
                let rhs = &rest[1..];
                let rhs = if rhs.first().is_some_and(|v| v == "==") {
                    &rhs[1..]
                } else {
                    rhs
                };
                return rhs.first().is_some_and(|v| v == "tcp" || v == "6");
            }
            ("ct", Some("state")) => {
                let Some(skip) =
                    skip_values(&rest[1..], &["invalid", "established", "related", "new"])
                else {
                    return false;
                };
                words = &rest[1 + skip..];
            }
            ("ct", Some("direction")) if rest.len() >= 2 => words = &rest[2..],
            ("meta", Some("nfproto")) => {
                let Some(skip) =
                    skip_values(&rest[1..], &["ipv4", "ipv6", "arp", "bridge", "netdev"])
                else {
                    return false;
                };
                words = &rest[1 + skip..];
            }
            ("iifname" | "oifname", Some(value)) if value.starts_with('"') => words = &rest[1..],
            ("counter", Some("packets")) if rest.len() >= 4 && rest[2] == "bytes" => {
                words = &rest[4..];
            }
            ("counter", _) => words = rest,
            _ => return false,
        }
    }
    false
}

// nft scopes flowtable names to their parent table. A single unguarded
// insertion can send UDP past both TC hooks.
fn unsafe_hardware_flowtable(text: &str, matches_wan: impl Fn(&str) -> bool) -> bool {
    text.split("\ntable ").any(|table| {
        let mut hardware = Vec::new();
        let mut tcp_only = std::collections::HashMap::new();
        let mut unknown = false;
        let mut current = None;
        let mut device = false;
        let mut offload = false;
        for line in table.lines() {
            let line = line.trim();
            if current.is_none() && !line.contains("flow") {
                continue;
            }
            let words = tokens(&strip_rule_comments(line));
            match words.first().map(String::as_str) {
                Some("flowtable") => {
                    current = words.get(1).cloned();
                    device = false;
                    offload = false;
                }
                Some("}") => current = None,
                Some("devices") if current.is_some() => {
                    device |= words
                        .iter()
                        .skip(1)
                        .filter(|w| !matches!(w.as_str(), "{" | "}" | "," | ";" | "="))
                        .any(|w| matches_wan(w));
                }
                Some("flags") if current.is_some() => {
                    offload |= words.iter().skip(1).any(|w| w == "offload");
                }
                _ => {
                    for (i, word) in words.iter().enumerate() {
                        if word != "flow"
                            || !matches!(
                                words.get(i + 1).map(String::as_str),
                                Some("add" | "offload")
                            )
                        {
                            continue;
                        }
                        let Some(target) = words.get(i + 2).and_then(|w| w.strip_prefix('@'))
                        else {
                            unknown = true;
                            continue;
                        };
                        *tcp_only.entry(target.to_owned()).or_insert(true) &=
                            tcp_guarded(&words[..i]);
                    }
                }
            }
            if device
                && offload
                && let Some(name) = current.take()
            {
                hardware.push(name);
            }
        }
        hardware
            .iter()
            .any(|name| unknown || tcp_only.get(name) != Some(&true))
    })
}

// fw4 can list the ports below a bridge or VLAN instead of the WAN itself.
fn wan_devices(root: &Path, iface: &str) -> std::io::Result<Vec<String>> {
    let mut devices = vec![iface.to_owned()];
    let mut i = 0;
    while i < devices.len() {
        for entry in fs::read_dir(root.join(&devices[i]))? {
            let name = entry?.file_name();
            if let Some(link) = name.to_str().and_then(|name| {
                name.strip_prefix("lower_")
                    .or_else(|| name.strip_prefix("upper_"))
            }) && !devices.iter().any(|dev| dev == link)
            {
                devices.push(link.to_owned());
            }
        }
        i += 1;
    }
    Ok(devices)
}

pub(crate) fn hardware_offloads_wan(iface: &str) -> Option<bool> {
    let text = nft_output(&["-t", "list", "ruleset"])?;
    if !text.contains("offload") {
        return Some(false);
    }
    let devices = wan_devices(Path::new("/sys/class/net"), iface);
    Some(unsafe_hardware_flowtable(&text, |pattern| {
        devices.as_ref().map_or(true, |names| {
            names
                .iter()
                .any(|name| discovery::iface_matches(pattern, name) != Some(false))
        })
    }))
}

const HARDWARE_SPLIT_COMMENT: &str = "flowcone-hw-split";

fn rule_handle(line: &str) -> Option<u64> {
    let (_, handle) = line.rsplit_once("# handle ")?;
    handle.trim().parse().ok()
}

fn brace_delta(line: &str) -> i32 {
    let mut delta = 0;
    let mut quoted = false;
    let mut escaped = false;
    for ch in line.chars() {
        if quoted {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quoted = false;
            }
            continue;
        }
        match ch {
            '"' => quoted = true,
            '#' => break,
            '{' => delta += 1,
            '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn without_handle(line: &str) -> String {
    let line = line.trim();
    match line.rsplit_once(" # handle ") {
        Some((rule, _)) => rule.trim().to_string(),
        None => line.to_string(),
    }
}

fn is_mixed_offload(tokens: &[String]) -> bool {
    tokens.len() == 10
        && tokens[..8] == ["meta", "l4proto", "{", "tcp", ",", "udp", "}", "flow"]
        && matches!(tokens[8].as_str(), "add" | "offload")
        && tokens[9] == "@ft"
}

fn is_tcp_offload(tokens: &[String]) -> bool {
    tokens.len() == 6
        && tokens[..4] == ["meta", "l4proto", "tcp", "flow"]
        && matches!(tokens[4].as_str(), "add" | "offload")
        && tokens[5] == "@ft"
}

#[derive(Debug, Default)]
struct FlowtableText {
    devices: Vec<String>,
    hardware: bool,
    attributes: Vec<String>,
}

#[derive(Debug, Default)]
struct Fw4OffloadScan {
    ft: Option<FlowtableText>,
    forward: Vec<(u64, Vec<String>, bool)>,
    ft_refs: usize,
    split_handles: Vec<u64>,
}

fn scan_fw4_offload(text: &str) -> Fw4OffloadScan {
    enum Block {
        Flowtable(String, FlowtableText),
        Chain(String),
    }
    let mut out = Fw4OffloadScan::default();
    let mut active = false;
    let mut depth = 0i32;
    let mut block: Option<Block> = None;

    for raw in text.lines() {
        let trimmed = raw.trim();
        if !active {
            if trimmed.starts_with("table ") {
                let words = tokens(&strip_rule_comments(trimmed));
                if words.len() >= 3 && words[..3] == ["table", "inet", "fw4"] {
                    active = true;
                    depth = brace_delta(raw);
                    block = None;
                }
            }
            continue;
        }
        let before = depth;
        let delta = brace_delta(raw);
        if before == 1 {
            let words = tokens(&strip_rule_comments(trimmed));
            match words.first().map(String::as_str) {
                Some("flowtable") if words.len() >= 2 => {
                    block = Some(Block::Flowtable(words[1].clone(), FlowtableText::default()));
                }
                Some("chain") if words.len() >= 2 => block = Some(Block::Chain(words[1].clone())),
                _ if trimmed.starts_with('}') => {
                    active = false;
                    depth = 0;
                    continue;
                }
                _ => {}
            }
        } else if before >= 2
            && let Some(block) = &mut block
        {
            match block {
                Block::Flowtable(name, info) => {
                    if before == 2 && !trimmed.starts_with('}') {
                        let line = without_handle(raw);
                        let words = tokens(&strip_rule_comments(&line));
                        if words.first().map(String::as_str) == Some("devices") {
                            info.devices.extend(
                                words
                                    .iter()
                                    .skip(1)
                                    .filter(|word| {
                                        !matches!(word.as_str(), "=" | "{" | "}" | "," | ";")
                                    })
                                    .cloned(),
                            );
                        }
                        if words.first().map(String::as_str) == Some("flags")
                            && words.iter().skip(1).any(|word| word == "offload")
                        {
                            info.hardware = true;
                        }
                        info.attributes.push(line);
                    } else if before == 2 && name == "ft" {
                        out.ft = Some(std::mem::take(info));
                    }
                }
                Block::Chain(name) => {
                    if before == 2
                        && delta == 0
                        && !trimmed.starts_with('}')
                        && let Some(handle) = rule_handle(trimmed)
                    {
                        let words = tokens(&strip_rule_comments(trimmed));
                        let marker =
                            trimmed.contains(&format!("comment \"{HARDWARE_SPLIT_COMMENT}\""));
                        if words.iter().any(|word| word == "@ft") {
                            out.ft_refs += 1;
                        }
                        if name == "forward" {
                            if marker && is_tcp_offload(&words) {
                                out.split_handles.push(handle);
                            }
                            out.forward.push((handle, words, marker));
                        }
                    }
                }
            }
        }
        depth = before + delta;
        if depth == 1 {
            block = None;
        }
        if depth == 0 {
            active = false;
            block = None;
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum HardwarePlan {
    NotApplicable,
    AlreadySplit,
    Rewrite { handle: u64 },
    Unsupported,
}

fn plan_hardware_offload(scan: &Fw4OffloadScan, wan: &[String]) -> HardwarePlan {
    let Some(ft) = &scan.ft else {
        return HardwarePlan::NotApplicable;
    };
    let on_wan = ft.devices.iter().any(|device| {
        wan.iter()
            .any(|name| discovery::iface_matches(device, name) == Some(true))
    });
    if !ft.hardware || !on_wan {
        return HardwarePlan::NotApplicable;
    }
    let Some((handle, words, marker)) = scan.forward.first() else {
        return HardwarePlan::Unsupported;
    };
    if scan.ft_refs != 1 {
        return HardwarePlan::Unsupported;
    }
    if *marker && is_tcp_offload(words) {
        return if scan.split_handles.len() == 1 {
            HardwarePlan::AlreadySplit
        } else {
            HardwarePlan::Unsupported
        };
    }
    if is_mixed_offload(words) && !*marker {
        HardwarePlan::Rewrite { handle: *handle }
    } else {
        HardwarePlan::Unsupported
    }
}

fn hardware_split_script(handle: u64, attributes: &[String]) -> String {
    let mut script = format!(
        "delete rule inet fw4 forward handle {handle}\n\
         delete flowtable inet fw4 ft\n\
         add flowtable inet fw4 ft {{\n"
    );
    for line in attributes {
        script.push('\t');
        script.push_str(line);
        script.push('\n');
    }
    script.push_str("}\n");
    script.push_str(&format!(
        "insert rule inet fw4 forward meta l4proto tcp flow offload @ft comment \"{HARDWARE_SPLIT_COMMENT}\"\n"
    ));
    script
}

/// Narrow OpenWrt's standard mixed hardware rule to TCP when FlowCone can
/// safely own it. Restores the stock rule on shutdown. No files are changed.
pub(crate) fn prepare_hardware_offload_wan(iface: &str) -> Result<Option<bool>, String> {
    let Some(text) = nft_ruleset_text() else {
        return Ok(None);
    };
    let Ok(devices) = wan_devices(Path::new("/sys/class/net"), iface) else {
        return Ok(hardware_offloads_wan(iface));
    };
    let scan = scan_fw4_offload(&text);
    match plan_hardware_offload(&scan, &devices) {
        HardwarePlan::AlreadySplit => Ok(hardware_offloads_wan(iface)),
        HardwarePlan::Rewrite { handle } => {
            let Some(ft) = scan.ft.as_ref() else {
                return Ok(hardware_offloads_wan(iface));
            };
            match nft_apply(&hardware_split_script(handle, &ft.attributes)) {
                Ok(()) => {
                    println!(
                        "flowcone: hardware offload on {iface}: TCP stays offloaded, UDP uses FlowCone"
                    );
                    Ok(hardware_offloads_wan(iface))
                }
                Err(e) => Err(e),
            }
        }
        HardwarePlan::NotApplicable | HardwarePlan::Unsupported => Ok(hardware_offloads_wan(iface)),
    }
}

pub(crate) fn restore_hardware_offload_wan() {
    let Some(text) = nft_ruleset_text() else {
        return;
    };
    let scan = scan_fw4_offload(&text);
    if scan.split_handles.is_empty() {
        return;
    }
    let mut script = String::new();
    for handle in scan.split_handles {
        script.push_str(&format!(
            "replace rule inet fw4 forward handle {handle} meta l4proto {{ tcp, udp }} flow offload @ft\n"
        ));
    }
    if let Err(e) = nft_apply(&script) {
        eprintln!("flowcone: warning: could not restore original hardware offload rule: {e}");
    }
}

#[cfg(test)]
fn hardware_offloads_device(text: &str, iface: &str) -> bool {
    unsafe_hardware_flowtable(text, |pattern| {
        discovery::iface_matches(pattern, iface) != Some(false)
    })
}

#[cfg(test)]
#[test]
fn hardware_offload_is_scoped_to_one_flowtable() {
    let rules = "flowtable lan {
 devices = { lan0 }
 flags offload
}
flowtable wan {
 devices = { wan0 }
}";
    assert!(hardware_offloads_device(rules, "lan0"));
    assert!(!hardware_offloads_device(rules, "wan0"));
}

#[cfg(test)]
#[test]
fn test_wan_devices_follow_vlan_and_bridge_links() {
    let root = std::env::temp_dir().join(format!("flowcone-wan-links-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    for name in ["wan", "wan.2", "eth0"] {
        fs::create_dir_all(root.join(name)).unwrap();
    }
    fs::write(root.join("wan/upper_wan.2"), []).unwrap();
    fs::write(root.join("wan/lower_eth0"), []).unwrap();
    fs::write(root.join("wan.2/lower_wan"), []).unwrap();
    let devices = wan_devices(&root, "wan").unwrap();
    assert_eq!(devices.len(), 3);
    assert!(devices.iter().any(|device| device == "wan.2"));
    assert!(devices.iter().any(|device| device == "eth0"));
    fs::remove_dir_all(root).unwrap();
}

#[cfg(test)]
#[test]
fn test_tcp_guard_accepts_established_related_lists() {
    for rule in [
        "ct state established,related meta l4proto tcp flow add @ft",
        "ct state { established, related } meta nfproto ipv4 meta l4proto tcp flow add @ft",
        "ct state established,related meta l4proto 6 flow offload @ft",
    ] {
        let text = format!(
            "flowtable ft {{\n devices = {{ wan }}\n flags offload\n}}\nchain forward {{\n{rule} # handle 1\n}}"
        );
        assert!(!hardware_offloads_device(&text, "wan"), "{rule}");
    }
    for rule in [
        "ct state established,related meta l4proto != tcp flow add @ft",
        "ct state established,unknown meta l4proto tcp flow add @ft",
        "ct state established,related flow add @ft meta l4proto tcp",
    ] {
        let text = format!(
            "flowtable ft {{\n devices = {{ wan }}\n flags offload\n}}\nchain forward {{\n{rule} # handle 1\n}}"
        );
        assert!(hardware_offloads_device(&text, "wan"), "{rule}");
    }
}

/// Strip `comment "..."` literals and unquoted `# ...` tail comments so rule
/// classifiers never match text inside comments.
fn strip_rule_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.char_indices().peekable();
    let mut in_quotes = false;
    while let Some((idx, ch)) = chars.next() {
        if in_quotes {
            out.push(ch);
            if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == '"' {
            in_quotes = true;
            out.push(ch);
            continue;
        }
        if line[idx..].starts_with("comment \"") {
            let prev_ok =
                idx == 0 || line[..idx].ends_with(|c: char| c.is_whitespace() || c == ';');
            if prev_ok {
                for _ in 0.."comment \"".len() - 1 {
                    chars.next();
                }
                let mut esc = false;
                for (_, qch) in chars.by_ref() {
                    if esc {
                        esc = false;
                    } else if qch == '\\' {
                        esc = true;
                    } else if qch == '"' {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(ch);
    }
    out
}

#[path = "discovery.rs"]
mod discovery;
use discovery::{Scope, family_scope, oif_scope, source_scope, tokens, udp_rule_scope};

/// Classify global UDP source coverage along reachable postrouting paths.
/// Unsupported predicates and possibly shadowing verdicts stay unknown.
fn ipv6_masq_scope(nft_output: &str, wan_iface: &str) -> Scope {
    struct Chain {
        family: String,
        table: String,
        name: String,
        root: bool,
        rules: Vec<Vec<String>>,
    }
    let mut chains: Vec<Chain> = Vec::new();
    let mut family = String::new();
    let mut table = String::new();
    let mut current = None;
    for line in nft_output.lines() {
        let words = tokens(&strip_rule_comments(line.trim()));
        match words.first().map(String::as_str) {
            Some("table") if words.len() >= 3 => {
                family = words[1].clone();
                table = words[2].clone();
                current = None;
            }
            Some("chain") if words.len() >= 2 => {
                current = Some(chains.len());
                chains.push(Chain {
                    family: family.clone(),
                    table: table.clone(),
                    name: words[1].clone(),
                    root: false,
                    rules: Vec::new(),
                });
            }
            Some("}") => current = None,
            _ => {
                let Some(index) = current else {
                    continue;
                };
                if words.windows(2).any(|w| w == ["hook", "postrouting"])
                    && words.windows(2).any(|w| w == ["type", "nat"])
                {
                    chains[index].root = true;
                    continue;
                }
                // FlowCone's fallback masquerade is not evidence of user policy.
                if table != "flowcone" && !line.contains("comment \"flowcone") {
                    chains[index].rules.push(words);
                }
            }
        }
    }
    // Start at NAT postrouting hooks; chain names do not establish reachability.
    let mut scopes: Vec<Scope> = chains
        .iter()
        .map(|c| {
            if c.table != "flowcone" && c.root {
                family_scope(&[], &c.family)
            } else {
                Scope::None
            }
        })
        .collect();
    // Propagate inherited source and interface restrictions through jump/goto cycles.
    let mut changed = true;
    let mut result = Scope::None;
    while changed {
        changed = false;
        for (i, chain) in chains.iter().enumerate() {
            if scopes[i] == Scope::None {
                continue;
            }
            let mut remaining = scopes[i];
            for words in &chain.rules {
                let (udp_scope, nat_statement) = udp_rule_scope(words);
                let scope = remaining
                    .intersect(udp_scope)
                    .intersect(family_scope(words, &chain.family))
                    .intersect(oif_scope(words, wan_iface))
                    .intersect(source_scope(words));
                if nat_statement {
                    result = result.union(scope);
                }
                for target in words
                    .windows(2)
                    .filter(|w| matches!(w[0].as_str(), "jump" | "goto"))
                {
                    if let Some(j) = chains.iter().position(|c| {
                        c.family == chain.family && c.table == chain.table && c.name == target[1]
                    }) {
                        let next = scopes[j].union(scope);
                        changed |= next != scopes[j];
                        scopes[j] = next;
                    }
                }
                // Overlapping verdicts may terminate traversal before a later NAT rule.
                if matches!(scope, Scope::Global | Scope::Unknown)
                    && (udp_scope == Scope::Unknown
                        || nat_statement
                        || words.iter().any(|w| {
                            matches!(
                                w.as_str(),
                                "return" | "accept" | "drop" | "reject" | "queue" | "jump" | "goto"
                            )
                        }))
                {
                    remaining = remaining.intersect(Scope::Unknown);
                }
            }
        }
    }
    result
}

/// Detect proven global IPv6 masquerade in ip6 or inet tables for this WAN.
pub(crate) fn parse_has_ipv6_masq(nft_output: &str, wan_iface: &str) -> bool {
    ipv6_masq_scope(nft_output, wan_iface) == Scope::Global
}

pub(crate) fn is_ipv6_masq_enabled(wan_iface: &str) -> bool {
    if let Some(text) = nft_output(&["-t", "list", "ruleset"]) {
        return parse_has_ipv6_masq(&text, wan_iface);
    }
    nft_output(&["list", "ruleset"]).is_some_and(|text| parse_has_ipv6_masq(&text, wan_iface))
}

pub(crate) fn write_atomic_if_changed(path: &str, content: &str) -> bool {
    if let Ok(existing) = fs::read_to_string(path)
        && existing == content
    {
        return true;
    }
    let tmp_path = format!("{}.tmp.{}", path, std::process::id());
    if fs::write(&tmp_path, content).is_err() {
        return false;
    }
    if let Ok(meta) = fs::metadata(path) {
        let _ = fs::set_permissions(&tmp_path, meta.permissions());
    }
    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return false;
    }
    true
}

pub(crate) fn strip_fw4_user_block(content: &str) -> String {
    let mut result = content.to_string();
    while let (Some(start), Some(end)) = (
        result.find(FLOWCONE_TAG_START),
        result.find(FLOWCONE_TAG_END),
    ) {
        if start < end {
            let before = &result[..start];
            let after = &result[end + FLOWCONE_TAG_END.len()..];
            if after.is_empty() {
                let mut trimmed = before.trim_end().to_string();
                if !trimmed.is_empty() {
                    trimmed.push('\n');
                }
                result = trimmed;
            } else {
                result = format!("{}{}", before.trim_end(), after);
            }
        } else {
            break;
        }
    }
    result
}

pub(crate) fn clean_firewall4_user_file() {
    if let Ok(current) = fs::read_to_string(FW4_USER_PATH) {
        let cleaned = strip_fw4_user_block(&current);
        if cleaned != current {
            let _ = write_atomic_if_changed(FW4_USER_PATH, &cleaned);
        }
    }
}

pub(crate) fn write_fw4_set_definitions() -> bool {
    let _ = fs::create_dir_all(SET_DEFS_DIR);
    write_atomic_if_changed(SET_DEFS_FILE, &set_definitions())
}

pub(crate) fn clean_fw4_set_definitions() {
    let _ = fs::remove_file(SET_DEFS_FILE);
}

/// Ensures liveness timeout sets exist in the kernel `inet fw4` table in one
/// transaction.
pub(crate) fn ensure_fw4_sets() -> bool {
    let Some(table_text) = nft_output(&["-t", "list", "table", "inet", "fw4"]) else {
        return false;
    };
    let mut script = String::new();
    for (set, family) in [
        (SET_V4, "ipv4_addr"),
        (SET_V6, "ipv6_addr"),
        (SET_FWD4, "ipv4_addr"),
        (SET_FWD6, "ipv6_addr"),
    ] {
        if !table_text.contains(&format!("set {set} ")) {
            script.push_str(&format!(
                "add set inet fw4 {} {{ type {}; flags interval,timeout; }}\n",
                set, family
            ));
        }
    }
    nft_apply(&script).is_ok()
}

pub(crate) fn build_fw4_insert_script(
    iface: &str,
    enable_v4: bool,
    enable_v6: bool,
    mark: u32,
    bypass_mask: u32,
    bypass_val: u32,
) -> String {
    let mut script = String::new();
    if enable_v4 {
        script.push_str(&format!(
            "insert rule inet fw4 srcnat {}\n",
            generate_srcnat_rule_v4(iface, bypass_mask, bypass_val)
        ));
    }
    if enable_v6 {
        script.push_str(&format!(
            "insert rule inet fw4 srcnat {}\n",
            generate_srcnat_rule_v6(iface, bypass_mask, bypass_val)
        ));
    }
    if enable_v4 {
        script.push_str(&format!(
            "insert rule inet fw4 forward {}\n",
            generate_forward_rule_v4(iface, mark)
        ));
    }
    if enable_v6 {
        script.push_str(&format!(
            "insert rule inet fw4 forward {}\n",
            generate_forward_rule_v6(iface, mark)
        ));
    }
    script
}

fn remove_persisted(path: &str) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

pub(crate) fn update_chain_pre_files(
    iface: &str,
    enable_v4: bool,
    enable_v6: bool,
    mark: u32,
    bypass_mask: u32,
    bypass_val: u32,
) -> bool {
    let mut ok = fs::create_dir_all(FW4_CHAIN_PRE_SRCNAT_DIR).is_ok();
    ok &= fs::create_dir_all(FW4_CHAIN_PRE_FORWARD_DIR).is_ok();

    let mut srcnat_lines = Vec::new();
    if enable_v4 {
        srcnat_lines.push(generate_srcnat_rule_v4(iface, bypass_mask, bypass_val));
    }
    if enable_v6 {
        srcnat_lines.push(generate_srcnat_rule_v6(iface, bypass_mask, bypass_val));
    }
    if !srcnat_lines.is_empty() {
        ok &= write_atomic_if_changed(FW4_CHAIN_PRE_SRCNAT_FILE, &(srcnat_lines.join("\n") + "\n"));
    } else {
        ok &= remove_persisted(FW4_CHAIN_PRE_SRCNAT_FILE);
    }

    let mut fwd_lines = Vec::new();
    if enable_v4 {
        fwd_lines.push(generate_forward_rule_v4(iface, mark));
    }
    if enable_v6 {
        fwd_lines.push(generate_forward_rule_v6(iface, mark));
    }
    if !fwd_lines.is_empty() {
        ok &= write_atomic_if_changed(FW4_CHAIN_PRE_FORWARD_FILE, &(fwd_lines.join("\n") + "\n"));
    } else {
        ok &= remove_persisted(FW4_CHAIN_PRE_FORWARD_FILE);
    }
    ok
}

#[cfg(test)]
#[test]
#[ignore = "requires an isolated network namespace with nft and no fw4 table"]
fn remove_fw4_sets_preserves_unrelated_sets() {
    nft_apply(
        "create table inet fw4\n\
         add set inet fw4 flowcone_v4 { type ipv4_addr; }\n\
         add set inet fw4 flowcone_fwd6 { type ipv6_addr; }\n\
         add set inet fw4 flowcone_v4_other { type ipv4_addr; }\n",
    )
    .unwrap();
    remove_fw4_sets();
    let table = nft_output(&["list", "table", "inet", "fw4"]).unwrap();
    assert!(table.contains("set flowcone_v4_other "), "{table}");
    assert!(!table.contains("set flowcone_v4 "), "{table}");
    assert!(!table.contains("set flowcone_fwd6 "), "{table}");
    nft_apply("delete table inet fw4\n").unwrap();
    remove_fw4_sets();
}

pub(crate) fn remove_fw4_sets() {
    let Some(table_text) = nft_output(&["-t", "list", "table", "inet", "fw4"]) else {
        return;
    };
    let mut script = String::new();
    for set in [SET_V4, SET_V6, SET_FWD4, SET_FWD6] {
        if table_text.contains(&format!("set {set} ")) {
            script.push_str(&format!("delete set inet fw4 {}\n", set));
        }
    }
    let _ = nft_apply(&script);
}

pub(crate) fn clean_chain_pre_files() {
    let _ = fs::remove_file(FW4_CHAIN_PRE_SRCNAT_FILE);
    let _ = fs::remove_file(FW4_CHAIN_PRE_FORWARD_FILE);
}

pub(crate) fn use_chain_pre() -> bool {
    Path::new(FW4_NFTABLES_D_DIR).is_dir() && auto_includes_enabled()
}

pub(crate) fn auto_includes_enabled() -> bool {
    match Command::new("uci")
        .args(["get", "firewall.@defaults[0].auto_includes"])
        .output()
    {
        Ok(out) if out.status.success() => !matches!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "0" | "no" | "false" | "off" | "disabled"
        ),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_has_ipv6_masq_ignores_nat6_partial_and_comments() {
        let partial = "\
table ip6 nat {
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                oif \"eth1\" meta l4proto != udp masquerade comment \"flowcone-nat6-partial\"
        }
}";
        assert!(!parse_has_ipv6_masq(partial, "eth1"));

        let flowcone_own = "\
table inet fw4 {
        chain srcnat {
                type nat hook postrouting priority srcnat; policy accept;
                jump srcnat_wan
        }
        chain srcnat_wan {
                meta nfproto ipv6 ip6 saddr fc00::/7 oifname \"wan\" counter masquerade comment \"flowcone\"
        }
}";
        assert!(!parse_has_ipv6_masq(flowcone_own, "eth1"));

        let flowcone_table = "\
table ip6 flowcone {
        chain postrouting {
                meta nfproto ipv6 ip6 saddr != fe80::/10 oifname \"wan\" counter masquerade comment \"flowcone\"
        }
}";
        assert!(!parse_has_ipv6_masq(flowcone_table, "eth1"));

        // Negated oifname or comment mentioning ipv6 must not match.
        let comment_with_ipv6 = "\
table inet fw4 {
        chain srcnat {
                type nat hook postrouting priority srcnat; policy accept;
                oifname != \"eth1\" masquerade
                oifname \"eth1\" ip protocol udp masquerade comment \"allow ipv6 bypass\"
        }
}";
        assert!(!parse_has_ipv6_masq(comment_with_ipv6, "eth1"));
    }

    #[test]
    fn test_parse_has_ipv6_masq() {
        let v4_only = "\
table inet fw4 {
        chain srcnat {
                type nat hook postrouting priority srcnat; policy accept;
                jump srcnat_wan
        }
        chain srcnat_wan {
                meta nfproto ipv4 masquerade comment \"!fw4: Masquerade IPv4 wan traffic\"
        }
}";
        assert!(!parse_has_ipv6_masq(v4_only, "eth1"));

        let v6_masq = "\
table inet fw4 {
        chain srcnat {
                type nat hook postrouting priority srcnat; policy accept;
                jump srcnat_wan
        }
        chain srcnat_wan {
                meta nfproto ipv4 masquerade comment \"!fw4: Masquerade IPv4 wan traffic\"
                meta nfproto ipv6 masquerade comment \"!fw4: Masquerade IPv6 wan traffic\"
        }
}";
        assert!(parse_has_ipv6_masq(v6_masq, "eth1"));
        for name in ["srcnat", "postrouting", "srcnat_wan", "srcnat_wan6"] {
            let unreachable = format!("table ip6 nat {{\nchain {name} {{\nmasquerade\n}}\n}}");
            assert!(!parse_has_ipv6_masq(&unreachable, "eth1"));
        }

        let ip6_nat = "\
table ip6 nat {
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                oif \"eth1\" masquerade
        }
}";
        assert!(parse_has_ipv6_masq(ip6_nat, "eth1"));

        let inet_unqualified_masq = "\
table inet nat {
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                oif \"eth0\" masquerade
        }
}";
        assert!(parse_has_ipv6_masq(inet_unqualified_masq, "eth0"));
        assert!(!parse_has_ipv6_masq(inet_unqualified_masq, "eth1"));

        // Masquerade on another interface (e.g. VPN) must not trigger WAN v6
        // masq
        let other_iface_masq = "\
table inet fw4 {
        chain srcnat {
                type nat hook postrouting priority srcnat; policy accept;
                oifname \"vpn0\" counter packets 0 bytes 0 masquerade comment \"!fw4: Masquerade VPN traffic vpn0\"
                oifname \"eth1\" jump srcnat_wan
        }
        chain srcnat_wan {
                meta nfproto ipv4 masquerade comment \"!fw4: Masquerade IPv4 wan traffic\"
        }
}";
        assert!(!parse_has_ipv6_masq(other_iface_masq, "eth1"));

        // Custom WAN goto chain in table inet filter
        let custom_goto = "\
table inet myfw {
        chain post {
                type nat hook postrouting priority srcnat; policy accept;
                oifname \"pppoe-wan\" goto wan_snat
        }
        chain wan_snat {
                snat ip6 to 2001:db8::1
        }
}";
        assert!(parse_has_ipv6_masq(custom_goto, "pppoe-wan"));
        assert!(!parse_has_ipv6_masq(custom_goto, "eth1"));

        // Standard Linux iptables-nft uppercase POSTROUTING detection
        let linux_postrouting_masq = "\
table ip6 nat {
        chain POSTROUTING {
                type nat hook postrouting priority srcnat; policy accept;
                masquerade
        }
}";
        assert!(parse_has_ipv6_masq(linux_postrouting_masq, "eth1"));

        // Escaped quotes and empty comment string in comment stripping
        assert_eq!(
            strip_rule_comments("oifname \"eth1\" comment \"\\\"ipv6\\\"\" masquerade"),
            "oifname \"eth1\"  masquerade"
        );
        assert_eq!(
            strip_rule_comments("oifname \"eth1\" comment \"\" masquerade"),
            "oifname \"eth1\"  masquerade"
        );

        // `oifname ==` and brace set `{ ... }`, without bleeding into `iifname`
        let oif_eq_set = "\
table inet nat {
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                oifname == { \"eth1.10\", \"eth1\" } masquerade
        }
}";
        assert!(parse_has_ipv6_masq(oif_eq_set, "eth1"));
        assert!(!parse_has_ipv6_masq(oif_eq_set, "eth2"));

        let brace_no_bleed = "\
table inet nat {
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                oifname { \"vpn0\", \"tun0\" } iifname \"eth1\" masquerade
        }
}";
        assert!(!parse_has_ipv6_masq(brace_no_bleed, "eth1"));

        // Dual-WAN fw4: WAN1 uses IPv6 masq in srcnat_wan, WAN2 uses IPv4-only
        // in srcnat_wan2
        let dual_wan_fw4 = "\
table inet fw4 {
        chain srcnat {
                type nat hook postrouting priority srcnat; policy accept;
                oifname \"eth1\" jump srcnat_wan
                oifname \"eth2\" jump srcnat_wan2
        }
        chain srcnat_wan {
                masquerade
        }
        chain srcnat_wan2 {
                meta nfproto ipv4 masquerade
        }
}";
        assert!(parse_has_ipv6_masq(dual_wan_fw4, "eth1"));
        assert!(!parse_has_ipv6_masq(dual_wan_fw4, "eth2"));

        // `snat ip to ...` in inet table is IPv4-only
        let inet_snat4 = "\
table inet nat {
        chain postrouting {
                type nat hook postrouting priority srcnat; policy accept;
                oifname \"eth1\" snat ip to 203.0.113.1
        }
}";
        assert!(!parse_has_ipv6_masq(inet_snat4, "eth1"));
    }

    #[test]
    fn test_ipv6_source_scope_and_dispatch() {
        for (source, expected) in [
            ("", Scope::Global),
            ("ip6 saddr fc00::/7", Scope::UlaOnly),
            ("ip6 saddr { fc00::/8, fd00::/8 }", Scope::UlaOnly),
            ("ip6 saddr != fc00::/7", Scope::Global),
            ("ip6 saddr != { fe80::/10, fc00::/7 }", Scope::Global),
            ("ip6 saddr { 2000::/4, 3000::/4 }", Scope::Global),
            ("ip6 saddr 2001:db8::/32", Scope::Unknown),
            ("ip6 saddr @dynamic_sources", Scope::Unknown),
            ("ip6 saddr != @dynamic_sources", Scope::Unknown),
            ("ip6 saddr & ffff:: == 2000::", Scope::Unknown),
        ] {
            let ruleset = format!(
                "table ip6 nat {{\nchain postrouting {{\ntype nat hook postrouting priority srcnat;\n{source} oifname wan masquerade\n}}\n}}"
            );
            assert_eq!(ipv6_masq_scope(&ruleset, "wan"), expected, "{source}");
            let dispatched = format!(
                "table inet fw4 {{\nchain srcnat {{\ntype nat hook postrouting priority srcnat;\n{source} oifname wan jump srcnat_wan\n}}\nchain srcnat_wan {{\ngoto nested\n}}\nchain nested {{\nmeta nfproto ipv6 masquerade\n}}\n}}"
            );
            assert_eq!(
                ipv6_masq_scope(&dispatched, "wan"),
                expected,
                "dispatch {source}"
            );
            for target in ["srcnat", "postrouting", "srcnat_wan"] {
                let hooked = format!(
                    "table inet fw4 {{\nchain actual_hook {{\ntype nat hook postrouting priority srcnat;\n{source} oifname wan jump {target}\n}}\nchain {target} {{\nmeta nfproto ipv6 masquerade\n}}\n}}"
                );
                assert_eq!(
                    ipv6_masq_scope(&hooked, "wan"),
                    expected,
                    "hook -> {target}: {source}"
                );
            }
        }
    }

    #[test]
    fn test_ipv6_masq_requires_full_udp_coverage() {
        for (condition, expected) in [
            ("meta l4proto tcp", Scope::None),
            ("tcp dport 443", Scope::Unknown),
            ("meta l4proto != udp", Scope::None),
            ("meta l4proto { tcp, udp }", Scope::Global),
            ("meta l4proto != tcp", Scope::Global),
            ("meta l4proto 17", Scope::Global),
            ("meta l4proto udp counter packets 1 bytes 52", Scope::Global),
            ("udp dport 443", Scope::Unknown),
            ("udp sport != { 546, 547 }", Scope::Unknown),
            ("th dport 443", Scope::Unknown),
            ("ip6 daddr 2001:db8::/32", Scope::Unknown),
            ("meta mark 42", Scope::Unknown),
            ("ip6 saddr fc00::/7 meta l4proto tcp", Scope::None),
            ("ip6 saddr fc00::/7 udp dport 443", Scope::UlaOnly),
        ] {
            let direct = format!(
                "table ip6 nat {{\nchain post {{\ntype nat hook postrouting priority srcnat;\n{condition} masquerade\n}}\n}}"
            );
            assert_eq!(
                ipv6_masq_scope(&direct, "wan"),
                expected,
                "direct: {condition}"
            );
            let dispatched = format!(
                "table ip6 nat {{\nchain post {{\ntype nat hook postrouting priority srcnat;\n{condition} jump snat\n}}\nchain snat {{\nmasquerade\n}}\n}}"
            );
            assert_eq!(
                ipv6_masq_scope(&dispatched, "wan"),
                expected,
                "dispatch: {condition}"
            );
        }
        for (earlier, expected) in [
            ("return", Scope::Unknown),
            ("accept", Scope::Unknown),
            ("meta l4proto udp return", Scope::Unknown),
            ("udp dport 443 return", Scope::Unknown),
            ("goto bypass", Scope::Unknown),
            ("jump bypass", Scope::Unknown),
            ("meta l4proto vmap { 17 : accept }", Scope::Unknown),
            ("ip6 nexthdr != tcp return", Scope::Unknown),
            ("ip6 nexthdr { tcp, udp } return", Scope::Unknown),
            ("ip6 saddr fc00::/7 return", Scope::Global),
            ("meta l4proto tcp return", Scope::Global),
            ("oifname other accept", Scope::Global),
        ] {
            let ruleset = format!(
                "table ip6 nat {{\nchain post {{\ntype nat hook postrouting priority srcnat;\n{earlier}\nmasquerade\n}}\nchain bypass {{\nreturn\n}}\n}}"
            );
            assert_eq!(
                ipv6_masq_scope(&ruleset, "wan"),
                expected,
                "shadow: {earlier}"
            );
        }
    }

    #[test]
    fn test_ipv6_oif_negative_wildcard_and_family() {
        for (rule, yes) in [
            (r#"oifname != "lan" masquerade"#, true),
            (r#"oifname != { "lan", "wan" } masquerade"#, false),
            (r#"oifname "wan*" masquerade"#, true),
            (r#"oifname "wan\\*" masquerade"#, false),
            (r#"oifname "wan" oifname != "wan" masquerade"#, false),
            (r#"oifname @wan_devices masquerade"#, false),
            (r#"meta nfproto != ipv6 masquerade"#, false),
            (r#"meta nfproto != ipv4 masquerade"#, true),
            (r#"meta nfproto { ipv4, ipv6 } masquerade"#, true),
        ] {
            let ruleset = format!(
                "table inet nat {{\nchain postrouting {{\ntype nat hook postrouting priority srcnat;\n{rule}\n}}\n}}"
            );
            assert_eq!(parse_has_ipv6_masq(&ruleset, "wan"), yes, "{rule}");
        }
        for iface in ["wan+", "wan;", "wan*", r"wan\", r"w\an", "网口", "wan\u{1}"] {
            let rendered = generate_srcnat_rule_v6(iface, 0, 0);
            let rule = format!("{} masquerade", tokens(&rendered)[..2].join(" "));
            let ruleset = format!(
                "table ip6 nat {{\nchain postrouting {{\ntype nat hook postrouting priority srcnat;\n{rule}\n}}\n}}"
            );
            // Generated rules are intentionally excluded from policy detection.
            let ruleset = ruleset.replace("comment \"flowcone\"", "");
            assert!(parse_has_ipv6_masq(&ruleset, iface), "{iface:?}");
            assert!(!parse_has_ipv6_masq(&ruleset, "other"), "{iface:?}");
        }
    }

    #[test]
    fn test_strip_fw4_user_block() {
        let original = "#!/bin/sh\n# custom rule\n# --- flowcone start ---\ninjected\n# --- flowcone end ---\n# footer\n";
        let stripped = strip_fw4_user_block(original);
        assert_eq!(stripped, "#!/bin/sh\n# custom rule\n# footer\n");

        let eof_block = "#!/bin/sh\n# --- flowcone start ---\ninjected\n# --- flowcone end ---";
        assert_eq!(strip_fw4_user_block(eof_block), "#!/bin/sh\n");

        let no_block = "#!/bin/sh\necho hi\n";
        assert_eq!(strip_fw4_user_block(no_block), no_block);
    }

    #[test]
    fn test_live_rules_use_sets_and_new_state() {
        let r4 = generate_srcnat_rule_v4("eth1", 0, 0);
        assert!(r4.contains("ip saddr @flowcone_v4"));
        assert!(r4.contains("255.0.0.0/8"));
        assert!(!r4.contains("255.255.255.255"));
        let r6_srcnat = generate_srcnat_rule_v6("eth1", 0, 0);
        assert!(r6_srcnat.contains("ip6 saddr @flowcone_v6"));
        assert!(r6_srcnat.contains("udp sport != { 546, 547 }"));
        assert!(r6_srcnat.contains("ip6 daddr != ff00::/8"));
        assert!(r6_srcnat.contains("ip6 daddr != fe80::/10"));
        let r6 = generate_forward_rule_v6("eth1", 0x40000000);
        assert!(r6.contains("ct state new"));
        assert!(r6.contains("ip6 saddr @flowcone_fwd6"));
        assert!(r6.contains("iifname \"eth1\""));
    }

    #[test]
    fn test_set_definitions_parse() {
        let defs = set_definitions();
        assert!(defs.contains("set flowcone_v4"));
        assert!(defs.contains("set flowcone_v6"));
        assert!(defs.contains("set flowcone_fwd4"));
        assert!(defs.contains("set flowcone_fwd6"));
        assert!(defs.contains("flags interval,timeout"));
    }

    const STOCK_OFFLOAD: &str = "table inet fw4 {
	flowtable ft { # handle 3
		hook ingress priority filter
		devices = { lan, wan }
		counter
		flags offload
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		meta l4proto { tcp, udp } flow add @ft # handle 4
		counter packets 0 bytes 0 comment \"after\" # handle 5
	}
}
";

    #[test]
    fn test_stock_hardware_offload_split_plan() {
        let scan = scan_fw4_offload(STOCK_OFFLOAD);
        let wan = vec!["br-lan.10".to_string(), "wan".to_string()];
        assert_eq!(scan.ft_refs, 1);
        assert_eq!(
            plan_hardware_offload(&scan, &wan),
            HardwarePlan::Rewrite { handle: 4 }
        );
        let ft = scan.ft.unwrap();
        let script = hardware_split_script(4, &ft.attributes);
        assert!(script.contains("delete rule inet fw4 forward handle 4"));
        assert!(script.contains("delete flowtable inet fw4 ft"));
        assert!(script.contains("flags offload"));
        assert!(script.contains("insert rule inet fw4 forward meta l4proto tcp flow offload @ft"));
        assert!(script.contains(HARDWARE_SPLIT_COMMENT));
    }

    #[test]
    fn test_hardware_split_recognizes_only_exact_marked_rule() {
        let split = STOCK_OFFLOAD.replace(
            "meta l4proto { tcp, udp } flow add @ft # handle 4",
            "meta l4proto tcp flow add @ft comment \"flowcone-hw-split\" # handle 7",
        );
        let scan = scan_fw4_offload(&split);
        assert_eq!(scan.split_handles, vec![7]);
        assert_eq!(
            plan_hardware_offload(&scan, &["wan".to_string()]),
            HardwarePlan::AlreadySplit
        );
        assert!(!hardware_offloads_device(&split, "wan"));
        // A foreign marker or a rule with extra predicates is not ours.
        let foreign = STOCK_OFFLOAD.replace(
            "meta l4proto { tcp, udp } flow add @ft # handle 4",
            "iifname \"wan\" meta l4proto tcp flow add @ft comment \"flowcone-hw-split\" # handle 7",
        );
        assert_eq!(
            plan_hardware_offload(&scan_fw4_offload(&foreign), &["wan".to_string()]),
            HardwarePlan::Unsupported
        );
        let tcp_only = STOCK_OFFLOAD.replace(
            "meta l4proto { tcp, udp } flow add @ft # handle 4",
            "meta l4proto tcp flow add @ft # handle 7",
        );
        assert_eq!(
            plan_hardware_offload(&scan_fw4_offload(&tcp_only), &["wan".to_string()]),
            HardwarePlan::Unsupported
        );
    }

    #[test]
    fn test_hardware_split_refuses_nonstandard_or_ambiguous_rules() {
        let wan = vec!["wan".to_string()];
        let before = STOCK_OFFLOAD.replace(
            "		meta l4proto { tcp, udp } flow add @ft # handle 4",
            "		counter # handle 6
		meta l4proto { tcp, udp } flow add @ft # handle 4",
        );
        assert_eq!(
            plan_hardware_offload(&scan_fw4_offload(&before), &wan),
            HardwarePlan::Unsupported
        );
        let extra_ref = STOCK_OFFLOAD.replace(
            "		counter packets 0 bytes 0 comment \"after\" # handle 5",
            "		meta l4proto tcp flow add @ft # handle 5",
        );
        let scan = scan_fw4_offload(&extra_ref);
        assert_eq!(scan.ft_refs, 2);
        assert_eq!(
            plan_hardware_offload(&scan, &wan),
            HardwarePlan::Unsupported
        );
        let custom = STOCK_OFFLOAD.replace(
            "meta l4proto { tcp, udp } flow add @ft # handle 4",
            "iifname \"wan\" meta l4proto { tcp, udp } flow add @ft # handle 4",
        );
        assert_eq!(
            plan_hardware_offload(&scan_fw4_offload(&custom), &wan),
            HardwarePlan::Unsupported
        );
        let other_wan = vec!["wan0".to_string()];
        assert_eq!(
            plan_hardware_offload(&scan_fw4_offload(STOCK_OFFLOAD), &other_wan),
            HardwarePlan::NotApplicable
        );
        let software = STOCK_OFFLOAD.replace("		flags offload\n", "");
        assert_eq!(
            plan_hardware_offload(&scan_fw4_offload(&software), &wan),
            HardwarePlan::NotApplicable
        );
        let other_family = STOCK_OFFLOAD.replace("table inet fw4", "table ip fw4");
        assert_eq!(
            plan_hardware_offload(&scan_fw4_offload(&other_family), &wan),
            HardwarePlan::NotApplicable
        );
    }
}
