//! Cold-path helpers for the text emitted by nft list ruleset.
//! Unsupported expressions remain unknown; they never authorize global NAT66.
use std::net::Ipv6Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Scope {
    None,
    UlaOnly,
    Unknown,
    Global,
}

impl Scope {
    pub(super) fn intersect(self, other: Self) -> Self {
        use Scope::*;
        match (self, other) {
            (None, _) | (_, None) => None,
            (UlaOnly, _) | (_, UlaOnly) => UlaOnly,
            (Unknown, _) | (_, Unknown) => Unknown,
            _ => Global,
        }
    }

    pub(super) fn union(self, other: Self) -> Self {
        use Scope::*;
        match (self, other) {
            (Global, _) | (_, Global) => Global,
            (Unknown, _) | (_, Unknown) => Unknown,
            (UlaOnly, _) | (_, UlaOnly) => UlaOnly,
            _ => None,
        }
    }
}

// Keep quoted strings intact, including escapes, so punctuation and keywords in
// interface names cannot be mistaken for expressions.
pub(super) fn tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        let mut word = String::from(ch);
        if ch == '"' {
            for next in chars.by_ref() {
                word.push(next);
                if next == '"' {
                    break;
                }
            }
        } else if !"{},;".contains(ch) {
            while let Some(&next) = chars.peek() {
                if next.is_whitespace() || "{},;".contains(next) {
                    break;
                }
                word.push(chars.next().unwrap());
            }
        }
        out.push(word);
    }
    out
}

// Return the comparison's operands and the position after it. Named sets and
// arithmetic/concatenated expressions deliberately do not parse as literals.
fn operands(words: &[String], start: usize) -> Option<(bool, Vec<&str>, usize)> {
    let mut i = start;
    let negative = words.get(i).is_some_and(|w| w == "!=");
    if negative || words.get(i).is_some_and(|w| w == "==") {
        i += 1;
    }
    let mut values = Vec::new();
    if words.get(i)? == "{" {
        i += 1;
        loop {
            let word = words.get(i)?;
            i += 1;
            if word == "}" {
                break;
            }
            if word != "," {
                values.push(word.as_str());
            }
        }
    } else {
        values.push(words.get(i)?.as_str());
        i += 1;
    }
    if values.is_empty() {
        return Option::None;
    }
    Some((negative, values, i))
}

pub(super) fn iface_matches(value: &str, iface: &str) -> Option<bool> {
    let raw = if value.starts_with('"') {
        value.strip_prefix('"')?.strip_suffix('"')?
    } else {
        value
    };
    if raw.starts_with('@') {
        return None;
    }
    if let Some(prefix) = raw.strip_suffix('*') {
        // nft's escaped-final-star evaluator removes all backslashes. Other
        // strings preserve them verbatim (including non-final stars).
        if prefix.ends_with('\\') {
            return Some(iface == format!("{}*", prefix.replace('\\', "")));
        }
        return Some(iface.starts_with(prefix));
    }
    Some(raw == iface)
}

pub(super) fn oif_scope(words: &[String], iface: &str) -> Scope {
    let mut scope = Scope::Global;
    for (i, word) in words.iter().enumerate() {
        if word != "oifname" && word != "oif" {
            continue;
        }
        let Some((negative, values, _)) = operands(words, i + 1) else {
            return Scope::Unknown;
        };
        let mut matched = false;
        let mut unknown = false;
        for value in values {
            let hit = if word == "oif" && value.chars().all(|c| c.is_ascii_digit()) {
                None // Resolving numeric ifindices requires a link snapshot.
            } else {
                iface_matches(value, iface)
            };
            match hit {
                Some(hit) => matched |= hit,
                None => unknown = true,
            }
        }
        let condition = if unknown && !matched {
            Scope::Unknown
        } else if matched != negative {
            Scope::Global
        } else {
            Scope::None
        };
        scope = scope.intersect(condition);
    }
    scope
}

fn address_range(value: &str) -> Option<(u128, u128)> {
    if let Some((lo, hi)) = value.split_once('-') {
        let lo = u128::from(lo.parse::<Ipv6Addr>().ok()?);
        let hi = u128::from(hi.parse::<Ipv6Addr>().ok()?);
        return (lo <= hi).then_some((lo, hi));
    }
    let (addr, prefix) = match value.split_once('/') {
        Some((addr, prefix)) => (addr, prefix.parse::<u32>().ok()?),
        None => (value, 128),
    };
    if prefix > 128 {
        return None;
    }
    let addr = u128::from(addr.parse::<Ipv6Addr>().ok()?);
    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
    Some((addr & mask, (addr & mask) | !mask))
}

fn source_condition(negative: bool, values: Vec<&str>) -> Scope {
    let mut ranges = Vec::new();
    for value in values {
        let Some(range) = address_range(value) else {
            return Scope::Unknown;
        };
        ranges.push(range);
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::new();
    for (lo, hi) in ranges {
        if let Some(last) = merged.last_mut()
            && lo <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(hi);
        } else {
            merged.push((lo, hi));
        }
    }
    let (gua_lo, gua_hi) = address_range("2000::/3").unwrap();
    let (ula_lo, ula_hi) = address_range("fc00::/7").unwrap();
    let covers_gua = merged.iter().any(|&(lo, hi)| lo <= gua_lo && hi >= gua_hi);
    let overlaps_gua = merged.iter().any(|&(lo, hi)| lo <= gua_hi && hi >= gua_lo);
    if (!negative && covers_gua) || (negative && !overlaps_gua) {
        return Scope::Global;
    }
    if !negative && merged.iter().all(|&(lo, hi)| lo >= ula_lo && hi <= ula_hi) {
        return Scope::UlaOnly;
    }
    Scope::Unknown
}

pub(super) fn source_scope(words: &[String]) -> Scope {
    let mut scope = Scope::Global;
    for i in 0..words.len().saturating_sub(1) {
        if words[i] == "ip6" && words[i + 1] == "saddr" {
            let condition = operands(words, i + 2)
                .map(|(negative, values, _)| source_condition(negative, values))
                .unwrap_or(Scope::Unknown);
            scope = scope.intersect(condition);
        }
    }
    scope
}

// Prove coverage of UDP, not just of the IPv6 source address space. Everything
// outside the supported predicates is local/unknown, including port matches.
// The bool records a NAT statement rather than a jump target named "snat".
pub(super) fn udp_rule_scope(words: &[String]) -> (Scope, bool) {
    let mut scope = Scope::Global;
    let mut i = 0;
    while i < words.len() {
        let word = words[i].as_str();
        let key = if word == "meta" {
            i += 1;
            words.get(i).map(String::as_str).unwrap_or("")
        } else {
            word
        };
        match key {
            "oif" | "oifname" | "nfproto" | "l4proto" => {
                if let Some((negative, values, end)) = operands(words, i + 1) {
                    if key == "l4proto" {
                        let protocols: Option<Vec<u8>> = values
                            .iter()
                            .map(|value| match *value {
                                "udp" => Some(17),
                                "tcp" => Some(6),
                                "icmp" => Some(1),
                                "ipv6-icmp" | "icmpv6" => Some(58),
                                "sctp" => Some(132),
                                "udplite" => Some(136),
                                "dccp" => Some(33),
                                "esp" => Some(50),
                                "ah" => Some(51),
                                "gre" => Some(47),
                                "comp" => Some(108),
                                _ => value.parse::<u8>().ok(),
                            })
                            .collect();
                        scope = scope.intersect(match protocols {
                            Some(p) if p.contains(&17) != negative => Scope::Global,
                            Some(_) => Scope::None,
                            None => Scope::Unknown,
                        });
                    }
                    i = end;
                    continue;
                }
                scope = scope.intersect(Scope::Unknown);
            }
            "ip6" if words.get(i + 1).is_some_and(|w| w == "saddr") => {
                if let Some((_, _, end)) = operands(words, i + 2) {
                    i = end;
                    continue;
                }
                scope = scope.intersect(Scope::Unknown);
            }
            // A bare protocol word can be an operand of an unsupported
            // expression (e.g. ip6 nexthdr != tcp), not a header predicate.
            "tcp" | "icmp" | "icmpv6" | "sctp" | "dccp" | "udplite" => {
                scope = scope.intersect(Scope::Unknown);
            }
            "counter" => {
                i += 1;
                if words.get(i).is_some_and(|w| w == "packets")
                    && words.get(i + 1).is_some_and(|w| w.parse::<u64>().is_ok())
                    && words.get(i + 2).is_some_and(|w| w == "bytes")
                    && words.get(i + 3).is_some_and(|w| w.parse::<u64>().is_ok())
                {
                    i += 4;
                }
                continue;
            }
            "jump" | "goto" => {
                i += 2;
                continue;
            }
            // NAT is terminal; the remaining tokens are its output modifiers.
            "masquerade" | "snat" => return (scope, true),
            "return" | "accept" | "drop" | "reject" | "queue" => {}
            _ => scope = scope.intersect(Scope::Unknown),
        }
        i += 1;
    }
    (scope, false)
}

pub(super) fn family_scope(words: &[String], family: &str) -> Scope {
    if family == "ip" {
        return Scope::None;
    }
    if family != "ip6" && family != "inet" {
        return Scope::Unknown;
    }
    let mut scope = Scope::Global;
    for (i, word) in words.iter().enumerate() {
        if word == "ip" && words.get(i.wrapping_sub(1)).is_none_or(|w| w != "snat") {
            return Scope::None;
        }
        if word == "snat" && words.get(i + 1).is_some_and(|w| w == "ip") {
            return Scope::None;
        }
        if word != "nfproto" {
            continue;
        }
        let condition = match operands(words, i + 1) {
            Some((negative, values, _)) if values.iter().all(|v| matches!(*v, "ipv4" | "ipv6")) => {
                if values.contains(&"ipv6") != negative {
                    Scope::Global
                } else {
                    Scope::None
                }
            }
            _ => Scope::Unknown,
        };
        scope = scope.intersect(condition);
    }
    scope
}
