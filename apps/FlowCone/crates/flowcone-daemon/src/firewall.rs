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

pub(crate) struct FirewallManager {
    generic_tables: Vec<GenericTable>,
    last_layer: u8,
    liveness_nl: netlink::NetlinkLivenessClient,
}

impl FirewallManager {
    pub(crate) fn new() -> Self {
        Self {
            generic_tables: Vec::new(),
            last_layer: u8::MAX,
            liveness_nl: netlink::NetlinkLivenessClient::new(),
        }
    }

    fn report_layer(&mut self, layer: u8, name: &str, verbose: bool) {
        if self.last_layer != layer || verbose {
            self.last_layer = layer;
            println!("flowcone: firewall rules persisted via {}", name);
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
        check_hardware_offload_warning();

        let deletes = nft_ruleset_text()
            .map(|text| build_delete_script(&find_all_flowcone_rules(&text)))
            .unwrap_or_default();

        if has_table_inet_fw4() {
            let base_chains = get_existing_base_chains();
            let nat6_chains = nat6_postrouting_chains(&base_chains);
            let generic_tables = collect_generic_tables(&nat6_chains, &[], false, enable_v6);
            if !ensure_fw4_sets() {
                eprintln!("flowcone: error: could not create fw4 liveness sets");
                return false;
            }
            if !ensure_generic_sets(&generic_tables) {
                cleanup_obsolete_generic_sets(&generic_tables, &self.generic_tables);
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
                let old_generic = std::mem::replace(&mut self.generic_tables, generic_tables);
                cleanup_obsolete_generic_sets(&old_generic, &self.generic_tables);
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
                if native_includes && (!set_file_ok || !chain_pre_ok) {
                    eprintln!("flowcone: error: could not persist fw4 chain-pre rules");
                }
                if chain_pre_ok {
                    self.report_layer(1, "fw4 chain-pre includes", verbose);
                } else {
                    clean_chain_pre_files();
                    clean_fw4_set_definitions();
                    self.report_layer(2, "live fw4 rules (reload is recovered by SIGHUP)", verbose);
                }
            } else {
                cleanup_obsolete_generic_sets(&generic_tables, &self.generic_tables);
                eprintln!("flowcone: error: fw4 firewall sync failed");
            }
            if verbose {
                println!(
                    "flowcone: synced inet fw4 rules (iface {}, v4={}, v6={}, masq6={}, mark {:#x})",
                    iface, enable_v4, enable_v6, is_v6_masq, mark
                );
            }
            return ok;
        }

        let base_chains = get_existing_base_chains();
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
        if nft_table_exists("inet", "flowcone") {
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
                cleanup_obsolete_generic_sets(&generic_tables, &self.generic_tables);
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
            let old_tables = std::mem::take(&mut self.generic_tables);
            if standalone {
                cleanup_obsolete_generic_sets(&old_tables, &[]);
                if enable_v4 || enable_v6 {
                    self.report_layer(4, "standalone table inet flowcone", verbose);
                } else {
                    self.last_layer = u8::MAX;
                }
            } else {
                cleanup_obsolete_generic_sets(&old_tables, &generic_tables);
                self.generic_tables = generic_tables;
                if enable_v4 || enable_v6 {
                    self.report_layer(3, "existing nftables chains", verbose);
                } else {
                    self.last_layer = u8::MAX;
                }
            }
        } else {
            cleanup_obsolete_generic_sets(&generic_tables, &self.generic_tables);
            eprintln!("flowcone: error: Linux firewall rule sync failed");
        }

        if verbose {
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

    pub(crate) fn refresh_liveness(
        &mut self,
        enable_v4: bool,
        enable_v6: bool,
        is_v6_masq: bool,
        verbose: bool,
    ) -> bool {
        match self.last_layer {
            1 | 2 => {
                let mut ok = refresh_fw4_liveness(
                    &mut self.liveness_nl,
                    enable_v4,
                    enable_v6,
                    is_v6_masq,
                    verbose,
                );
                if !self.generic_tables.is_empty() {
                    ok &= refresh_generic_liveness(
                        &mut self.liveness_nl,
                        &self.generic_tables,
                        is_v6_masq,
                        verbose,
                    );
                }
                ok
            }
            3 => refresh_generic_liveness(
                &mut self.liveness_nl,
                &self.generic_tables,
                is_v6_masq,
                verbose,
            ),
            4 => refresh_standalone_liveness(
                &mut self.liveness_nl,
                enable_v4,
                enable_v6,
                is_v6_masq,
                verbose,
            ),
            _ => false,
        }
    }

    pub(crate) fn liveness_supported(&self, enable_v4: bool, enable_v6: bool) -> bool {
        if !enable_v4 && !enable_v6 {
            return false;
        }
        match self.last_layer {
            1 | 2 => has_table_inet_fw4(),
            3 => generic_liveness_supported(&self.generic_tables),
            4 => nft_table_exists("inet", "flowcone"),
            _ => false,
        }
    }

    pub(crate) fn remove_rules(&mut self, verbose: bool) {
        clean_chain_pre_files();
        clean_firewall4_user_file();
        clean_fw4_set_definitions();
        delete_all_injected_rules(verbose);
        remove_generic_sets(&self.generic_tables, verbose);
        self.generic_tables.clear();
        self.last_layer = u8::MAX;

        if has_table_inet_fw4() {
            remove_fw4_sets();
        }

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
