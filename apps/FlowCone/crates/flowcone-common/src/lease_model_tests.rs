//! Finite, sequentially consistent models of the lease protocol.
//! Each step represents a load, a lease CAS, or a map operation; schedules keep
//! each actor's program order. These are specification counterexample tests,
//! not verification of BPF instruction ordering, helpers, or the full program.

use super::{
    LEASE_ACTIVE, LEASE_LONG_LIVED, LEASE_PENDING, LEASE_RETIRED, lease_phase, lease_seen,
    lease_state, lease_with_phase, pack_lease,
};

// Production has no generation counter. Retirement is terminal while a node
// is linked; close -> GP1 -> unlink -> GP2 -> open excludes every old pointer
// before allocator reuse. RCU alone does not preserve a HASH allocation identity.
const LEASE_GENERATION_STEP: u32 = 8;

fn schedules(lengths: [usize; 3], mut visit: impl FnMut(&[usize])) -> usize {
    fn walk(
        lengths: [usize; 3],
        positions: &mut [usize; 3],
        order: &mut [usize; 12],
        depth: usize,
        count: &mut usize,
        visit: &mut impl FnMut(&[usize]),
    ) {
        if positions == &lengths {
            *count += 1;
            visit(&order[..depth]);
            return;
        }
        for actor in 0..3 {
            if positions[actor] < lengths[actor] {
                positions[actor] += 1;
                order[depth] = actor;
                walk(lengths, positions, order, depth + 1, count, visit);
                positions[actor] -= 1;
            }
        }
    }
    assert!(lengths.iter().sum::<usize>() <= 12);
    let mut count = 0;
    walk(
        lengths,
        &mut [0; 3],
        &mut [0; 12],
        0,
        &mut count,
        &mut visit,
    );
    count
}

fn cas(word: &mut u64, expected: u64, new: u64) -> bool {
    if *word != expected {
        return false;
    }
    *word = new;
    true
}

fn expired(word: u64, now: u32, timeout: u32) -> bool {
    lease_phase(word) == LEASE_ACTIVE && now.saturating_sub(lease_seen(word)) > timeout
}

#[test]
fn refresh_and_retirement_have_one_winner() {
    let mut old_lost_refreshes = 0;
    let count = schedules([2, 2, 0], |order| {
        for conditional in [false, true] {
            let mut word = pack_lease(0, LEASE_ACTIVE);
            let mut pc = [0; 2];
            let mut snapshots = [0; 2];
            let mut refreshed = false;
            let mut retired = false;
            for &actor in order {
                let phase = pc[actor];
                pc[actor] += 1;
                match (actor, phase) {
                    (0, 0) | (1, 0) => snapshots[actor] = word,
                    (0, 1) => {
                        if conditional {
                            refreshed = lease_phase(snapshots[0]) == LEASE_ACTIVE
                                && cas(&mut word, snapshots[0], pack_lease(100, LEASE_ACTIVE));
                        } else {
                            word = pack_lease(100, LEASE_ACTIVE);
                            refreshed = true;
                        }
                    }
                    (1, 1) if expired(snapshots[1], 100, 20) => {
                        retired = if conditional {
                            cas(
                                &mut word,
                                snapshots[1],
                                lease_with_phase(snapshots[1], LEASE_RETIRED),
                            )
                        } else {
                            word = lease_with_phase(word, LEASE_RETIRED);
                            true
                        };
                    }
                    _ => {}
                }
            }
            if conditional {
                assert!(!(refreshed && retired), "{order:?}");
            } else if refreshed && retired {
                old_lost_refreshes += 1;
            }
        }
    });
    assert_eq!(count, 6);
    assert!(old_lost_refreshes > 0);
}

#[test]
fn inbound_only_game_traffic_keeps_the_authoritative_clock_alive() {
    let ob_seen = 0;
    let mut ib = pack_lease(0, LEASE_ACTIVE);
    let mut old_ob_only_gc_would_expire = false;
    for now in 1..=1_000 {
        // A packet every second, but a lazy write only every five seconds.
        if now - lease_seen(ib) >= 5 {
            let before = ib;
            assert!(cas(&mut ib, before, pack_lease(now, LEASE_ACTIVE)));
        }
        if now % 7 == 0 {
            old_ob_only_gc_would_expire |= now - ob_seen > 20;
            assert!(!expired(ib, now, 20));
        }
    }
    assert!(old_ob_only_gc_would_expire);
    assert_eq!(ob_seen, 0);
    assert_eq!(lease_seen(ib), 1_000);
}

#[test]
fn outbound_cache_is_published_only_after_inbound_refresh_succeeds() {
    let mut old_fresh_cache_over_dead_ib = 0;
    let count = schedules([3, 2, 2], |order| {
        for ib_first in [false, true] {
            let mut ib = pack_lease(0, LEASE_ACTIVE);
            let mut ob = pack_lease(0, LEASE_ACTIVE);
            let mut snapshots = [0; 3];
            let mut ob_snapshot = ob;
            let mut pc = [0; 3];
            let mut out_refreshed = false;
            for &actor in order {
                let phase = pc[actor];
                pc[actor] += 1;
                match (actor, phase) {
                    (0, 0) => {
                        ob_snapshot = ob;
                        snapshots[0] = ib;
                        if !ib_first {
                            ob = pack_lease(30, LEASE_ACTIVE);
                        }
                    }
                    (0, 1) => {
                        out_refreshed = lease_phase(snapshots[0]) == LEASE_ACTIVE
                            && cas(&mut ib, snapshots[0], pack_lease(30, LEASE_ACTIVE));
                    }
                    (0, 2) if ib_first && out_refreshed => {
                        cas(&mut ob, ob_snapshot, pack_lease(30, LEASE_ACTIVE));
                    }
                    (1, 0) | (2, 0) => snapshots[actor] = ib,
                    (1, 1) if lease_phase(snapshots[1]) == LEASE_ACTIVE => {
                        // Never regress the clock after another direction wins.
                        let seen = lease_seen(snapshots[1]).max(35);
                        cas(&mut ib, snapshots[1], pack_lease(seen, LEASE_ACTIVE));
                    }
                    (2, 1) if expired(snapshots[2], 35, 20) => {
                        cas(
                            &mut ib,
                            snapshots[2],
                            lease_with_phase(snapshots[2], LEASE_RETIRED),
                        );
                    }
                    _ => {}
                }
                if ib_first {
                    assert!(lease_seen(ob) <= lease_seen(ib), "{order:?}");
                    if lease_seen(ob) == 30 {
                        assert_eq!(lease_phase(ib), LEASE_ACTIVE, "{order:?}");
                    }
                }
            }
            if !ib_first && lease_seen(ob) == 30 && lease_phase(ib) == LEASE_RETIRED {
                old_fresh_cache_over_dead_ib += 1;
            }
        }
    });
    assert_eq!(count, 210);
    assert!(old_fresh_cache_over_dead_ib > 0);
}

#[test]
fn collector_must_snapshot_lease_before_the_port_it_validates() {
    let mut old_new_generation_claims = 0;
    let count = schedules([3, 4, 0], |order| {
        for lease_first in [false, true] {
            let initial = pack_lease(0, LEASE_ACTIVE);
            let mut word = initial;
            let mut port = 10;
            let mut lease_snapshot = initial;
            let mut port_snapshot = 0;
            let mut stale_owns = false;
            let mut pc = [0; 2];
            for &actor in order {
                let phase = pc[actor];
                pc[actor] += 1;
                match (actor, phase) {
                    (0, 0) if lease_first => lease_snapshot = word,
                    (0, 0) => port_snapshot = port,
                    (0, 1) if lease_first => port_snapshot = port,
                    (0, 1) => lease_snapshot = word,
                    (0, 2)
                        if port_snapshot == 10 && lease_phase(lease_snapshot) == LEASE_ACTIVE =>
                    {
                        if cas(
                            &mut word,
                            lease_snapshot,
                            lease_with_phase(lease_snapshot, LEASE_RETIRED),
                        ) {
                            // The collector owns old IB port 10, not new port 20.
                            if lease_first {
                                assert_eq!(lease_state(lease_snapshot), LEASE_ACTIVE, "{order:?}");
                            } else if lease_state(lease_snapshot) == LEASE_GENERATION_STEP {
                                old_new_generation_claims += 1;
                            }
                        }
                    }
                    (1, 0) => {
                        stale_owns =
                            cas(&mut word, initial, lease_with_phase(initial, LEASE_PENDING));
                    }
                    (1, 1) if stale_owns => port = 0,
                    (1, 2) if stale_owns => word = pack_lease(100, LEASE_GENERATION_STEP),
                    (1, 3) if stale_owns => port = 20,
                    _ => {}
                }
            }
        }
    });
    assert_eq!(count, 35);
    assert!(old_new_generation_claims > 0);
}

#[test]
fn half_published_inbound_requires_excluding_the_pending_publisher() {
    // This historical concurrent-collector submodel motivates GP1. Production
    // now drains all admitted publishers before reclaiming abandoned Pending.
    let mut old_dangling_publications = 0;
    let count = schedules([3, 3, 0], |order| {
        for guard_pending in [false, true] {
            let mut ob = None;
            let mut ib = None;
            let mut ib_snapshot = None;
            let mut ob_snapshot = None;
            let mut pc = [0; 2];
            for &actor in order {
                let phase = pc[actor];
                pc[actor] += 1;
                match (actor, phase) {
                    (0, 0) => ob = Some(pack_lease(0, LEASE_PENDING)),
                    (0, 1) => ib = Some(pack_lease(0, LEASE_ACTIVE)),
                    (0, 2) => ob = Some(pack_lease(0, LEASE_ACTIVE)),
                    (1, 0) => ib_snapshot = ib,
                    (1, 1) => ob_snapshot = ob,
                    (1, 2) => {
                        let pending = ob_snapshot.is_some_and(|w| lease_phase(w) == LEASE_PENDING);
                        if !(guard_pending && pending)
                            && let Some(before) = ib_snapshot
                            && expired(before, 100, 20)
                            && ib == Some(before)
                        {
                            // Only the CAS winner unlinks IB. An ACTIVE OB is
                            // claimed first; PENDING belongs to its publisher.
                            ib = None;
                            if ob_snapshot.is_some_and(|w| lease_phase(w) == LEASE_ACTIVE)
                                && ob == ob_snapshot
                            {
                                ob = None;
                            }
                        }
                    }
                    _ => {}
                }
            }
            let dangling = ob.is_some_and(|w| lease_phase(w) == LEASE_ACTIVE) && ib.is_none();
            if guard_pending {
                assert!(!dangling, "{order:?}");
            } else if dangling {
                old_dangling_publications += 1;
            }
        }
    });
    assert_eq!(count, 20);
    assert!(old_dangling_publications > 0);
}

#[test]
fn claim_excludes_duplicate_key_deletion_when_allocations_are_distinct() {
    let mut old_new_generation_deletes = 0;
    let count = schedules([3, 3, 1], |order| {
        for require_claim in [false, true] {
            // This submodel assumes distinct allocations. RCU only preserves
            // addressability, not this identity assumption; the same-slot
            // counterexample and gated reuse protocol are tested below.
            let mut nodes = [pack_lease(0, LEASE_ACTIVE); 2];
            let mut table = Some(0);
            let mut snapshots = [None; 2];
            let mut owns = [false; 2];
            let mut pc = [0; 3];
            for &actor in order {
                let phase = pc[actor];
                pc[actor] += 1;
                if actor == 2 {
                    if table.is_none() {
                        table = Some(1); // BPF_NOEXIST insertion of a new node.
                    }
                    continue;
                }
                match phase {
                    0 => snapshots[actor] = table,
                    1 => {
                        if let Some(node) = snapshots[actor]
                            && node == 0
                        {
                            let before = pack_lease(0, LEASE_ACTIVE);
                            owns[actor] = !require_claim
                                || cas(
                                    &mut nodes[node],
                                    before,
                                    lease_with_phase(before, LEASE_RETIRED),
                                );
                        }
                    }
                    2 if owns[actor] => {
                        if table == Some(1) {
                            if require_claim {
                                panic!("old claimant deleted a new generation: {order:?}");
                            }
                            old_new_generation_deletes += 1;
                        }
                        table = None;
                    }
                    _ => {}
                }
            }
        }
    });
    assert_eq!(count, 140);
    assert!(old_new_generation_deletes > 0);
}

#[test]
fn a_retired_but_fresh_entry_must_not_take_the_ordinary_hit_path() {
    let retired = pack_lease(100, LEASE_RETIRED);
    let now = 101_u32;
    let lazy_interval = 5;
    let old_age_only_hit = now.wrapping_sub(lease_seen(retired)) < lazy_interval;
    let active_hit = lease_phase(retired) == LEASE_ACTIVE && old_age_only_hit;
    assert!(old_age_only_hit);
    assert!(!active_hit);
}

#[test]
fn same_second_promotion_invalidates_an_old_short_timeout_snapshot() {
    let mut old_long_flow_retirements = 0;
    let count = schedules([2, 1, 0], |order| {
        for atomic_class in [false, true] {
            let mut word = pack_lease(100, LEASE_ACTIVE);
            let mut short_meta = true;
            let mut snapshot = word;
            let mut gc_short = true;
            let mut promoted = false;
            let mut retired = false;
            let mut pc = [0; 2];
            for &actor in order {
                let phase = pc[actor];
                pc[actor] += 1;
                match (actor, phase) {
                    (0, 0) => {
                        snapshot = word;
                        gc_short = if atomic_class {
                            lease_state(snapshot) & LEASE_LONG_LIVED == 0
                        } else {
                            short_meta
                        };
                    }
                    (0, 1) => {
                        let timeout = if gc_short { 5 } else { 120 };
                        if expired(snapshot, 106, timeout) {
                            retired = cas(
                                &mut word,
                                snapshot,
                                lease_with_phase(snapshot, LEASE_RETIRED),
                            );
                        }
                    }
                    (1, 0) if lease_phase(word) == LEASE_ACTIVE => {
                        // The packet need not change a seconds-resolution clock.
                        if atomic_class {
                            let before = word;
                            promoted = cas(
                                &mut word,
                                before,
                                pack_lease(
                                    lease_seen(before),
                                    lease_state(before) | LEASE_LONG_LIVED,
                                ),
                            );
                        } else {
                            promoted = true;
                        }
                        short_meta = false;
                    }
                    _ => {}
                }
            }
            if atomic_class {
                assert!(!(promoted && retired), "{order:?}");
            } else if promoted && retired {
                old_long_flow_retirements += 1;
            }
        }
    });
    assert_eq!(count, 3);
    assert!(old_long_flow_retirements > 0);
}

#[test]
fn a_delayed_metadata_clear_cannot_hide_the_new_nodes_timeout_class() {
    let short_flag = 1_u32;
    let mut metadata = short_flag;
    let old_pm_snapshot = metadata;
    // An old caller pauses after its own lease CAS. A replacement then
    // publishes the same port/meta bits, but is a fresh short-lived node.
    let mut new_lease = pack_lease(100, LEASE_ACTIVE);
    assert_eq!(metadata, old_pm_snapshot);
    metadata &= !short_flag; // Old pm-only CAS cannot identify the new node.
    let old_meta_based_needs_promotion = metadata & short_flag != 0;
    let lease_based_needs_promotion = lease_state(new_lease) & LEASE_LONG_LIVED == 0;
    assert!(!old_meta_based_needs_promotion);
    assert!(lease_based_needs_promotion);
    let before = new_lease;
    assert!(cas(
        &mut new_lease,
        before,
        pack_lease(100, lease_state(before) | LEASE_LONG_LIVED)
    ));
    assert_ne!(lease_state(new_lease) & LEASE_LONG_LIVED, 0);
}

#[test]
fn generation_wrap_replaces_the_node_instead_of_reviving_its_state() {
    let maximum_generation = !(super::LEASE_PHASE_MASK | LEASE_LONG_LIVED);
    let stale_snapshot = pack_lease(7, maximum_generation);
    let mut old_node = stale_snapshot;
    assert!(cas(
        &mut old_node,
        stale_snapshot,
        lease_with_phase(stale_snapshot, LEASE_PENDING)
    ));
    // Abstract distinct allocations only. Production additionally closes
    // admission and drains pointers after unlink before permitting node reuse.
    let new_node = pack_lease(8, LEASE_ACTIVE);
    assert!(!cas(
        &mut old_node,
        stale_snapshot,
        lease_with_phase(stale_snapshot, LEASE_RETIRED)
    ));
    assert_eq!(lease_phase(old_node), LEASE_PENDING);
    assert_eq!(lease_phase(new_node), LEASE_ACTIVE);
}

#[test]
fn two_grace_periods_exclude_same_slot_reuse_without_stopping_existing_readers() {
    // R: lookup, inspect, return. A: gate admission, insert, return.
    // C: close, GP1 completion, retire+unlink, GP2 completion, open.
    // A HASH allocator may recycle the exact same slot immediately on insert.
    let mut missing_gp1_counterexamples = 0;
    let mut missing_gp2_counterexamples = 0;
    let mut safe_schedules = 0;
    schedules([3, 3, 5], |order| {
        for (gp1, gp2) in [(true, true), (false, true), (true, false)] {
            let mut pc = [0; 3];
            let mut closed = false;
            let mut linked = true;
            let mut generation = 0;
            let mut word = pack_lease(0, LEASE_RETIRED);
            let mut reader_live = false;
            let mut held_generation = None;
            let mut allocator_live = false;
            let mut admitted = false;
            let mut bad_observation = false;
            let mut valid = true;
            for &actor in order {
                let step = pc[actor];
                pc[actor] += 1;
                match (actor, step) {
                    (0, 0) => {
                        // Established readers ignore the gate and may begin
                        // after GP1, immediately before the unlink.
                        reader_live = true;
                        held_generation = linked.then_some(generation);
                    }
                    (0, 1) => {
                        bad_observation |= held_generation
                            .is_some_and(|g| g != generation && lease_phase(word) == LEASE_ACTIVE);
                    }
                    (0, 2) => reader_live = false,
                    (1, 0) => {
                        admitted = !closed;
                        allocator_live = admitted;
                    }
                    (1, 1) if admitted && !linked => {
                        // Same address and key, completely different identity.
                        generation += 1;
                        linked = true;
                        word = pack_lease(1, LEASE_ACTIVE);
                    }
                    (1, 2) => allocator_live = false,
                    (2, 0) => closed = true,
                    (2, 1) => {
                        // A completed GP drains all pre-existing invocations.
                        // Discard schedules placing its completion too early.
                        if gp1 && (allocator_live || reader_live) {
                            valid = false;
                            break;
                        }
                    }
                    (2, 2) => {
                        word = lease_with_phase(word, LEASE_RETIRED);
                        linked = false;
                    }
                    (2, 3) => {
                        if gp2 && (reader_live || allocator_live) {
                            valid = false;
                            break;
                        }
                    }
                    (2, 4) => closed = false,
                    _ => {}
                }
            }
            if !valid {
                continue;
            }
            match (gp1, gp2) {
                (true, true) => {
                    safe_schedules += 1;
                    assert!(!bad_observation, "same-slot ABA: {order:?}");
                }
                (false, true) => missing_gp1_counterexamples += usize::from(bad_observation),
                (true, false) => missing_gp2_counterexamples += usize::from(bad_observation),
                _ => unreachable!(),
            }
        }
    });
    assert!(safe_schedules > 0);
    assert!(
        missing_gp1_counterexamples > 0,
        "GP2 cannot repair an allocator admitted before close"
    );
    assert!(
        missing_gp2_counterexamples > 0,
        "GP1 cannot drain a reader starting just before unlink"
    );
}
