//! nftables integration.
//!
//! Live exemption rules reference timeout sets refreshed by the daemon.
//! If the daemon exits, the elements expire and normal firewall rules resume.

use std::process::{Command, Stdio};

mod fw4;
mod netlink;
mod nft;

pub(crate) use fw4::*;
pub(crate) use nft::*;

#[derive(Clone, Copy)]
pub(crate) struct FirewallConfig<'a> {
    pub iface: &'a str,
    pub enable_v4: bool,
    pub enable_v6: bool,
    pub is_v6_masq: bool,
    pub mark: u32,
    pub bypass_mask: u32,
    pub bypass_val: u32,
    pub verbose: bool,
}

/// Only installed rules own liveness sets. fw4 may also cover external NAT6 chains.
enum InstalledRules {
    Inactive,
    Fw4 {
        chain_pre: bool,
        nat6: Vec<GenericTable>,
    },
    Generic(Vec<GenericTable>),
    Standalone,
}

impl InstalledRules {
    fn description(&self) -> Option<&'static str> {
        Some(match self {
            Self::Inactive => return None,
            Self::Fw4 {
                chain_pre: true, ..
            } => "fw4 chain-pre includes",
            Self::Fw4 {
                chain_pre: false, ..
            } => "live fw4 rules (reload is recovered by SIGHUP)",
            Self::Generic(_) => "existing nftables chains",
            Self::Standalone => "standalone table inet flowcone",
        })
    }

    fn generic_tables(&self) -> &[GenericTable] {
        match self {
            Self::Fw4 { nat6, .. } | Self::Generic(nat6) => nat6,
            Self::Standalone | Self::Inactive => &[],
        }
    }

    // Suspension and renewal must select the same sets in the same tables.
    fn targets(&self, v4: bool, v6: bool) -> impl Iterator<Item = LivenessTable<&str>> {
        let primary = match self {
            Self::Fw4 { .. } => Some("fw4"),
            Self::Standalone => Some("flowcone"),
            Self::Generic(_) | Self::Inactive => None,
        };
        primary
            .into_iter()
            .map(move |table| LivenessTable {
                family: "inet",
                table,
                src_v4: v4,
                fwd_v4: v4,
                src_v6: v6,
                fwd_v6: v6,
            })
            .chain(self.generic_tables().iter().map(move |t| LivenessTable {
                family: t.family.as_str(),
                table: t.table.as_str(),
                src_v4: v4 && t.src_v4,
                fwd_v4: v4 && t.fwd_v4,
                src_v6: v6 && t.src_v6,
                fwd_v6: v6 && t.fwd_v6,
            }))
    }
}

pub(crate) struct FirewallManager {
    rules: InstalledRules,
    paused_v4: bool,
    paused_v6: bool,
    liveness_nl: netlink::NetlinkLivenessClient,
}

impl FirewallManager {
    pub(crate) fn new() -> Self {
        Self {
            rules: InstalledRules::Inactive,
            paused_v4: false,
            paused_v6: false,
            liveness_nl: netlink::NetlinkLivenessClient::new(),
        }
    }

    fn commit_rules(&mut self, next: InstalledRules, verbose: bool) {
        let old = std::mem::replace(&mut self.rules, next);
        cleanup_obsolete_generic_sets(old.generic_tables(), self.rules.generic_tables());
        if let Some(name) = self.rules.description()
            && (verbose || old.description() != Some(name))
        {
            println!("flowcone: firewall rules persisted via {name}");
        }
    }

    /// Sync firewall rules with the current address/protocol state.
    /// Returns true only if the kernel transaction succeeded.
    pub(crate) fn sync_rules(&mut self, cfg: &FirewallConfig<'_>) -> bool {
        let FirewallConfig {
            iface,
            enable_v4,
            enable_v6,
            is_v6_masq,
            mark,
            bypass_mask,
            bypass_val,
            verbose,
        } = *cfg;

        let Some(text) = nft_ruleset_text() else {
            eprintln!("flowcone: cannot enumerate nft rules, deferring sync");
            return false;
        };
        let base_chains = parse_nft_base_chains(&text);
        let deletes = build_delete_script(&find_all_flowcone_rules(&text));
        let has_table = |name: &str| {
            text.lines()
                .any(|line| line.split('{').next().is_some_and(|s| s.trim() == name))
        };

        if has_table("table inet fw4") {
            let nat6_chains = nat6_postrouting_chains(&base_chains);
            let generic_tables = collect_generic_tables(&nat6_chains, &[], false, enable_v6);
            if !ensure_fw4_sets() {
                eprintln!("flowcone: error: could not create fw4 liveness sets");
                return false;
            }
            if !ensure_generic_sets(&generic_tables) {
                cleanup_obsolete_generic_sets(&generic_tables, self.rules.generic_tables());
                eprintln!("flowcone: error: could not create NAT6 liveness sets");
                return false;
            }
            let mut body =
                build_fw4_insert_script(iface, enable_v4, enable_v6, mark, bypass_mask, bypass_val);
            body.push_str(&build_generic_insert_script(
                iface,
                &nat6_chains,
                &[],
                false,
                enable_v6,
                mark,
                bypass_mask,
                bypass_val,
            ));
            let ok = nft_apply_with_fallback(&deletes, &body, "fw4 and NAT6 rule sync");
            if ok {
                let native_includes = use_chain_pre();
                let set_file_ok = native_includes && write_fw4_set_definitions();
                let chain_pre_ok = set_file_ok
                    && update_chain_pre_files(
                        iface,
                        enable_v4,
                        enable_v6,
                        mark,
                        bypass_mask,
                        bypass_val,
                    );
                clean_firewall4_user_file();
                if !chain_pre_ok {
                    if native_includes {
                        eprintln!("flowcone: error: could not persist fw4 chain-pre rules");
                    }
                    clean_chain_pre_files();
                    clean_fw4_set_definitions();
                }
                self.commit_rules(
                    InstalledRules::Fw4 {
                        chain_pre: chain_pre_ok,
                        nat6: generic_tables,
                    },
                    verbose,
                );
            } else {
                cleanup_obsolete_generic_sets(&generic_tables, self.rules.generic_tables());
                eprintln!("flowcone: error: fw4 firewall sync failed");
            }
            if ok && verbose {
                println!(
                    "flowcone: synced inet fw4 rules (iface {}, v4={}, v6={}, masq6={}, mark {:#x})",
                    iface, enable_v4, enable_v6, is_v6_masq, mark
                );
            }
            return ok;
        }

        let postrouting_nat_chains: Vec<&NftBaseChain> = base_chains
            .iter()
            .filter(|c| {
                !(c.family == "inet" && c.table == "flowcone")
                    && c.hook == "postrouting"
                    && c.chain_type == "nat"
            })
            .collect();
        let forward_filter_chains: Vec<&NftBaseChain> = base_chains
            .iter()
            .filter(|c| {
                !(c.family == "inet" && c.table == "flowcone")
                    && c.hook == "forward"
                    && c.chain_type == "filter"
            })
            .collect();

        let mut body = String::new();
        if has_table("table inet flowcone") {
            body.push_str("delete table inet flowcone\n");
        }

        let standalone = postrouting_nat_chains.is_empty() && forward_filter_chains.is_empty();
        let mut generic_tables = Vec::new();
        if standalone {
            body.push_str(&generate_standalone_script(cfg));
        } else {
            generic_tables = collect_generic_tables(
                &postrouting_nat_chains,
                &forward_filter_chains,
                enable_v4,
                enable_v6,
            );
            if !ensure_generic_sets(&generic_tables) {
                cleanup_obsolete_generic_sets(&generic_tables, self.rules.generic_tables());
                eprintln!("flowcone: error: could not create generic firewall timeout sets");
                return false;
            }
            body.push_str(&build_generic_insert_script(
                iface,
                &postrouting_nat_chains,
                &forward_filter_chains,
                enable_v4,
                enable_v6,
                mark,
                bypass_mask,
                bypass_val,
            ));
        }

        let ok = nft_apply_with_fallback(&deletes, &body, "Linux firewall rule sync");
        if ok {
            let rules = if !enable_v4 && !enable_v6 {
                InstalledRules::Inactive
            } else if standalone {
                InstalledRules::Standalone
            } else {
                InstalledRules::Generic(generic_tables)
            };
            self.commit_rules(rules, verbose);
        } else {
            cleanup_obsolete_generic_sets(&generic_tables, self.rules.generic_tables());
            eprintln!("flowcone: error: Linux firewall rule sync failed");
        }

        if ok && verbose {
            println!(
                "flowcone: synced Linux firewall rules (iface {}, v4={}, v6={}, srcnat chains={}, forward chains={})",
                iface,
                enable_v4,
                enable_v6,
                postrouting_nat_chains.len(),
                forward_filter_chains.len()
            );
        }
        ok
    }

    /// Revoke source and forward exemptions before disabling BPF.
    /// Existing conntrack entries retain their NAT decisions.
    pub(crate) fn suspend_liveness(&mut self, v4: bool, v6: bool) -> bool {
        self.suspend_liveness_with(v4, v6, nft_apply)
    }

    fn suspend_liveness_with(
        &mut self,
        v4: bool,
        v6: bool,
        mut apply: impl FnMut(&str) -> Result<(), String>,
    ) -> bool {
        let mut script = String::new();
        for target in self.rules.targets(v4, v6) {
            for (enabled, name) in [
                (target.src_v4, SET_V4),
                (target.fwd_v4, SET_FWD4),
                (target.src_v6, SET_V6),
                (target.fwd_v6, SET_FWD6),
            ] {
                if enabled {
                    script.push_str(&format!(
                        "flush set {} {} {name}\n",
                        target.family, target.table
                    ));
                }
            }
        }
        if !script.is_empty()
            && let Err(e) = apply(&script)
        {
            eprintln!("flowcone: error: could not suspend firewall liveness: {e}");
            return false;
        }
        // Publish the mask only after the whole kernel transaction succeeds.
        self.paused_v4 |= v4;
        self.paused_v6 |= v6;
        true
    }

    pub(crate) fn resume_liveness(&mut self) {
        self.paused_v4 = false;
        self.paused_v6 = false;
    }

    pub(crate) fn refresh_liveness(
        &mut self,
        enable_v4: bool,
        enable_v6: bool,
        is_v6_masq: bool,
        verbose: bool,
    ) -> bool {
        let mut targets = self
            .rules
            .targets(enable_v4 && !self.paused_v4, enable_v6 && !self.paused_v6)
            .peekable();
        let mut ok = targets.peek().is_some();
        for target in targets {
            // A failed primary refresh must not starve the remaining tables.
            ok &= refresh_table_liveness(&mut self.liveness_nl, target, is_v6_masq, verbose);
        }
        ok
    }

    /// Decide from the committed rules, not a second table lookup. If a reload
    /// removed the table, the first refresh must fail so the reactor retries.
    pub(crate) fn needs_liveness(&self, enable_v4: bool, enable_v6: bool) -> bool {
        (enable_v4 || enable_v6) && self.rules.targets(enable_v4, enable_v6).next().is_some()
    }

    pub(crate) fn remove_rules(&mut self, verbose: bool) {
        restore_hardware_offload_wan();
        clean_chain_pre_files();
        clean_firewall4_user_file();
        clean_fw4_set_definitions();
        delete_all_injected_rules(verbose);
        remove_generic_sets(self.rules.generic_tables(), verbose);
        self.rules = InstalledRules::Inactive;

        remove_fw4_sets();

        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "flowcone"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output();

        if verbose {
            println!("flowcone: cleaned firewall rules");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires an isolated network namespace with nft and no fw4 table"]
    fn missing_fw4_does_not_starve_nat6() {
        nft_apply(
            "add table ip6 fc_nat6\n\
             add set ip6 fc_nat6 flowcone_v6 { type ipv6_addr; flags interval,timeout; }\n",
        )
        .unwrap();
        let mut manager = FirewallManager::new();
        manager.rules = InstalledRules::Fw4 {
            chain_pre: false,
            nat6: vec![GenericTable {
                family: "ip6".into(),
                table: "fc_nat6".into(),
                src_v4: false,
                fwd_v4: false,
                src_v6: true,
                fwd_v6: false,
            }],
        };
        assert!(!manager.refresh_liveness(false, true, false, false));
        let set = nft_output(&["list", "set", "ip6", "fc_nat6", SET_V6]).unwrap();
        assert!(set.contains("elements ="), "{set}");
        assert!(manager.suspend_liveness_with(false, true, |script| {
            assert_eq!(
                script,
                "flush set inet fw4 flowcone_v6\n\
                 flush set inet fw4 flowcone_fwd6\n\
                 flush set ip6 fc_nat6 flowcone_v6\n"
            );
            Ok(())
        }));
        nft_apply("delete table ip6 fc_nat6\n").unwrap();
    }

    #[test]
    #[ignore = "requires an empty isolated network namespace with nft and CAP_NET_ADMIN"]
    fn lost_table_after_sync_requires_refresh_and_resync() {
        assert!(nft_ruleset_text().unwrap().trim().is_empty());
        let mut manager = FirewallManager::new();
        let cfg = FirewallConfig {
            iface: "fc-test",
            enable_v4: true,
            enable_v6: true,
            is_v6_masq: false,
            mark: flowcone_common::DEFAULT_FLOWCONE_MARK,
            bypass_mask: 0,
            bypass_val: 0,
            verbose: false,
        };
        assert!(manager.sync_rules(&cfg));
        nft_apply("delete table inet flowcone\n").unwrap();
        // Only an attempted refresh can trigger the reactor's resync timer.
        assert!(manager.needs_liveness(true, true));
        assert!(!manager.refresh_liveness(true, true, false, false));
        assert!(manager.sync_rules(&cfg));
        assert!(manager.refresh_liveness(true, true, false, false));
        for set in [SET_V4, SET_V6, SET_FWD4, SET_FWD6] {
            let text = nft_output(&["list", "set", "inet", "flowcone", set]).unwrap();
            assert!(text.contains("elements ="), "{text}");
        }
        nft_apply("delete table inet flowcone\n").unwrap();
    }

    #[test]
    fn test_suspend_failure_preserves_pause_state() {
        let mut manager = FirewallManager::new();
        manager.rules = InstalledRules::Standalone;
        manager.paused_v6 = true;
        let mut calls = 0;
        assert!(!manager.suspend_liveness_with(true, false, |script| {
            calls += 1;
            assert_eq!(
                script,
                "flush set inet flowcone flowcone_v4\nflush set inet flowcone flowcone_fwd4\n"
            );
            Err("transaction rejected".into())
        }));
        assert_eq!(calls, 1);
        assert!(!manager.paused_v4);
        assert!(manager.paused_v6);
        assert!(manager.suspend_liveness_with(true, false, |_| Ok(())));
        assert!(manager.paused_v4 && manager.paused_v6);
        manager.resume_liveness();
        assert!(!manager.paused_v4 && !manager.paused_v6);
        let mut empty = FirewallManager::new();
        assert!(empty.suspend_liveness_with(true, true, |_| panic!("no rules to flush")));
    }

    #[test]
    #[ignore = "requires an isolated network namespace with CAP_NET_ADMIN"]
    fn test_suspend_generic_kernel_transaction_and_refresh_masks() {
        const TABLE: &str = "flowcone_pause_test";
        let mut manager = FirewallManager::new();
        manager.rules = InstalledRules::Generic(vec![GenericTable {
            family: "inet".into(),
            table: TABLE.into(),
            src_v4: true,
            fwd_v4: true,
            src_v6: true,
            fwd_v6: true,
        }]);
        nft_apply("add table inet flowcone_pause_test\nadd set inet flowcone_pause_test flowcone_v4 { type ipv4_addr; flags interval,timeout; }\nadd set inet flowcone_pause_test flowcone_fwd4 { type ipv4_addr; flags interval,timeout; }\n").unwrap();
        assert!(manager.refresh_liveness(true, false, false, true));
        let set_live = |set: &str| {
            nft_output(&["list", "set", "inet", TABLE, set])
                .unwrap()
                .contains("elements =")
        };
        // The late missing IPv6 set must reject both earlier IPv4 flushes.
        assert!(!manager.suspend_liveness(true, true));
        assert!(!manager.paused_v4 && !manager.paused_v6);
        assert!(set_live(SET_V4) && set_live(SET_FWD4));
        assert!(ensure_generic_sets(manager.rules.generic_tables()));
        assert!(manager.refresh_liveness(true, true, false, true));
        assert!(manager.suspend_liveness(true, false));
        assert!(!set_live(SET_V4) && !set_live(SET_FWD4));
        nft_apply("flush set inet flowcone_pause_test flowcone_v6\nflush set inet flowcone_pause_test flowcone_fwd6\n").unwrap();
        assert!(manager.refresh_liveness(true, true, false, true));
        assert!(!set_live(SET_V4) && !set_live(SET_FWD4));
        assert!(set_live(SET_V6) && set_live(SET_FWD6));
        manager.resume_liveness();
        assert!(manager.refresh_liveness(true, true, false, true));
        assert!(set_live(SET_V4) && set_live(SET_FWD4));
        nft_apply("delete table inet flowcone_pause_test\n").unwrap();
    }

    #[test]
    #[ignore = "requires an isolated network namespace with CAP_NET_ADMIN"]
    fn test_refresh_missing_tables_reports_failure_without_probe() {
        let mut manager = FirewallManager::new();
        for rules in [
            InstalledRules::Fw4 {
                chain_pre: true,
                nat6: Vec::new(),
            },
            InstalledRules::Fw4 {
                chain_pre: false,
                nat6: Vec::new(),
            },
            InstalledRules::Standalone,
        ] {
            manager.rules = rules;
            assert!(!manager.refresh_liveness(true, false, false, true));
            // No active family means no kernel state is required.
            assert!(manager.refresh_liveness(false, false, false, true));
        }
    }
}
