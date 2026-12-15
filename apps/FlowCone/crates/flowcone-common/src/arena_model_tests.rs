//! Sequentially consistent models of arena ownership and delayed reuse.
//! Header transitions and identity checks are atomic model steps. Tokens may be
//! arbitrary, generations do not wrap, and grace periods drain earlier readers.
//! CPU ordering, instruction atomicity and verifier acceptance are outside this model.

#[cfg(test)]
mod tests {
    extern crate std;
    use self::std::{
        collections::{HashSet, VecDeque},
        vec,
        vec::Vec,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    enum Phase {
        Free,
        Initializing,
        Occupied,
        Retired,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct Slot {
        phase: Phase,
        generation: u8,
        endpoint: u8,
        writes: u8,
    }
    impl Slot {
        fn free() -> Self {
            Self {
                phase: Phase::Free,
                generation: 0,
                endpoint: 0,
                writes: 0,
            }
        }
        fn claim(&mut self, endpoint: u8) -> bool {
            // Bitmap hints cannot grant ownership; the FREE transition does.
            if self.phase != Phase::Free {
                return false;
            }
            self.generation += 1;
            self.phase = Phase::Initializing;
            self.endpoint = endpoint;
            self.writes = 0;
            true
        }
        fn validate(self, token: u64, endpoint: u8) -> bool {
            self.phase == Phase::Occupied
                && self.generation as u64 == token
                && self.endpoint == endpoint
        }
        fn stage_b(&mut self, generation: u8, gp_complete: bool) -> bool {
            if gp_complete && self.phase == Phase::Retired && self.generation == generation {
                self.phase = Phase::Free;
                true
            } else {
                false
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct Life {
        slot: Slot,
        reader: u8, // snapshot hint, validate, delayed write, leave CS
        captured_token: u64,
        accepted: bool,
        held_generation: u8,
        held_endpoint: u8,
        gc: u8,        // retire g1, GP, free g1, delayed duplicate g1 stage B
        allocator: u8, // claim, initialize/publish canonical, publish OB hint
        hint: u64,
    }

    fn lifecycle_states(arbitrary_hint: u64, requested_endpoint: u8) -> (usize, bool) {
        let start = Life {
            slot: Slot {
                phase: Phase::Occupied,
                generation: 1,
                endpoint: 1,
                writes: 0,
            },
            reader: 0,
            captured_token: 0,
            accepted: false,
            held_generation: 0,
            held_endpoint: 0,
            gc: 0,
            allocator: 0,
            hint: arbitrary_hint,
        };
        let mut seen = HashSet::from([start.clone()]);
        let mut todo = VecDeque::from([start]);
        let mut duplicate_after_reuse = false;
        while let Some(s) = todo.pop_front() {
            let mut next = Vec::new();
            if s.reader < 4 {
                let mut n = s.clone();
                match s.reader {
                    0 => {
                        // HASH reuse can yield a token from another generation or endpoint.
                        n.captured_token = s.hint;
                    }
                    1 => {
                        n.accepted = s.slot.validate(s.captured_token, requested_endpoint);
                        if n.accepted {
                            n.held_generation = s.slot.generation;
                            n.held_endpoint = s.slot.endpoint;
                            assert_eq!(
                                n.held_endpoint, requested_endpoint,
                                "wrong NAT destination"
                            );
                        }
                    }
                    2 if s.accepted => {
                        // A delayed reader must still address its original generation.
                        assert_eq!(
                            s.slot.generation, s.held_generation,
                            "old reader writes new generation"
                        );
                        assert_eq!(s.slot.endpoint, s.held_endpoint);
                        assert!(matches!(s.slot.phase, Phase::Occupied | Phase::Retired));
                        n.slot.writes += 1;
                    }
                    _ => {}
                }
                n.reader += 1;
                next.push(n);
            }
            if s.gc < 4 {
                let mut n = s.clone();
                let allowed = match s.gc {
                    0 => {
                        assert_eq!(s.slot.generation, 1);
                        assert_eq!(s.slot.phase, Phase::Occupied);
                        n.slot.phase = Phase::Retired;
                        true
                    }
                    // A reader inside its CS blocks GP completion regardless of
                    // whether endpoint validation succeeds; this is conservative.
                    1 => s.reader == 0 || s.reader == 4,
                    2 => {
                        assert!(n.slot.stage_b(1, true));
                        true
                    }
                    3 => {
                        let before = n.slot;
                        let removed = n.slot.stage_b(1, true);
                        assert!(!removed, "duplicate old stage B frees again");
                        assert_eq!(before, n.slot);
                        if before.generation == 2 {
                            duplicate_after_reuse = true;
                        }
                        true
                    }
                    _ => false,
                };
                if allowed {
                    n.gc += 1;
                    next.push(n);
                }
            }
            if s.allocator < 3 {
                let mut n = s.clone();
                let allowed = match s.allocator {
                    0 => n.slot.claim(2),
                    1 => {
                        assert_eq!(s.slot.phase, Phase::Initializing);
                        assert!(!s.slot.validate(2, 2), "half publication routed");
                        n.slot.phase = Phase::Occupied;
                        true
                    }
                    2 => {
                        n.hint = 2;
                        true
                    }
                    _ => false,
                };
                if allowed {
                    n.allocator += 1;
                    next.push(n);
                }
            }
            for n in next {
                if seen.insert(n.clone()) {
                    todo.push_back(n);
                }
            }
        }
        (seen.len(), duplicate_after_reuse)
    }

    #[test]
    fn canonical_validation_and_gp_exhaustive_interleavings() {
        let mut count = 0;
        for token in [0, 1, 2, 3, u64::MAX] {
            for endpoint in [1, 2, 3] {
                let (states, duplicate) = lifecycle_states(token, endpoint);
                count += states;
                assert!(
                    duplicate,
                    "must explore stale duplicate batch after new allocation"
                );
            }
        }
        assert!(count > 0);
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct Alloc {
        slots: [Slot; 2],
        pc: [u8; 2],
        owns: [Option<usize>; 2],
        bits: [bool; 2],
    }

    #[test]
    fn false_zero_bitmap_cannot_grant_ownership_two_contending_creators() {
        let start = Alloc {
            slots: [Slot::free(); 2],
            pc: [0, 0],
            owns: [None, None],
            bits: [false; 2],
        };
        let mut todo = vec![start.clone()];
        let mut seen = HashSet::from([start]);
        let mut finished = 0;
        while let Some(s) = todo.pop() {
            assert!(
                !(s.owns[0].is_some() && s.owns[0] == s.owns[1]),
                "bitmap handed out duplicate owner"
            );
            if s.pc == [4, 4] {
                assert_ne!(s.owns[0], s.owns[1]);
                assert!(s.slots.iter().all(|v| v.phase == Phase::Occupied));
                finished += 1;
            }
            for actor in 0..2 {
                let mut n = s.clone();
                match s.pc[actor] {
                    0 | 1 => {
                        let index = s.pc[actor] as usize;
                        // Deliberately ignore advisory bit: false zero may occur
                        // even for Initializing/Occupied slots. Header CAS wins.
                        if n.slots[index].claim(actor as u8 + 1) {
                            n.owns[actor] = Some(index);
                            n.pc[actor] = 2;
                        } else {
                            n.pc[actor] += 1;
                        }
                    }
                    2 => {
                        let index = s.owns[actor].expect("two free slots guarantee ownership");
                        assert_eq!(s.slots[index].phase, Phase::Initializing);
                        n.slots[index].phase = Phase::Occupied;
                        n.pc[actor] = 3;
                    }
                    3 => {
                        n.bits[s.owns[actor].unwrap()] = true;
                        n.pc[actor] = 4;
                    }
                    _ => continue,
                }
                if seen.insert(n.clone()) {
                    todo.push(n);
                }
            }
        }
        assert!(finished >= 2);
        let mut occupied = Slot {
            phase: Phase::Occupied,
            generation: 7,
            endpoint: 9,
            writes: 0,
        };
        let before = occupied;
        assert!(!occupied.claim(3));
        assert_eq!(
            occupied, before,
            "false zero cannot overwrite canonical owner"
        );
    }

    #[test]
    fn unrelated_free_port_can_publish_while_old_slot_waits_for_gp() {
        let mut old = Slot {
            phase: Phase::Retired,
            generation: 1,
            endpoint: 1,
            writes: 0,
        };
        let mut other = Slot::free();
        let old_reader_active = true;
        assert!(!old.stage_b(1, !old_reader_active));
        assert!(other.claim(2), "there is no global admission gate");
        other.phase = Phase::Occupied;
        assert!(other.validate(1, 2));
        assert_eq!(old.phase, Phase::Retired);
    }

    #[test]
    fn pending_publication_requires_ownership_and_drain_evidence() {
        let mut slot = Slot::free();
        assert!(slot.claim(1));
        let pending_generation = slot.generation;
        // Age/missing OB is not evidence that a publisher has exited.
        assert!(!slot.stage_b(pending_generation, true));
        assert_eq!(slot.phase, Phase::Initializing);
        assert!(!slot.validate(pending_generation as u64, 1));
        // INITIALIZING needs publisher completion or recovery after a grace period.
        slot.phase = Phase::Occupied;
        assert!(slot.validate(pending_generation as u64, 1));
    }

    #[test]
    fn bitmap_clear_then_fresh_owner_repair_all_interleavings() {
        // Release completed, but the old occupancy bit remains.
        // Allocator: claim -> publish canonical -> set bit.
        // Releaser: clear -> fresh owner test and OR repair.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        struct Repair {
            alloc: u8,
            release: u8,
            phase: Phase,
            bit: bool,
        }
        let start = Repair {
            alloc: 0,
            release: 0,
            phase: Phase::Free,
            bit: true,
        };
        let mut todo = vec![start];
        let mut seen = HashSet::from([start]);
        let mut finished = 0;
        while let Some(s) = todo.pop() {
            if s.alloc == 3 && s.release == 2 {
                assert!(s.bit, "finished owner publication must restore occupancy");
                assert_eq!(s.phase, Phase::Occupied);
                finished += 1;
            }
            if s.alloc < 3 {
                let mut n = s;
                match s.alloc {
                    0 => {
                        assert_eq!(s.phase, Phase::Free);
                        n.phase = Phase::Initializing;
                    }
                    1 => n.phase = Phase::Occupied,
                    2 => n.bit = true,
                    _ => unreachable!(),
                }
                n.alloc += 1;
                if seen.insert(n) {
                    todo.push(n);
                }
            }
            if s.release < 2 {
                let mut n = s;
                if s.release == 0 {
                    n.bit = false;
                } else if s.phase != Phase::Free {
                    n.bit = true;
                }
                n.release += 1;
                if seen.insert(n) {
                    todo.push(n);
                }
            }
        }
        assert!(finished > 0);
    }

    #[test]
    fn bitmap_unchanged_bit_skip_preserves_concurrent_publication() {
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        struct State {
            alloc: u8,
            repair: u8,
            release: u8,
            owner: u8,
            bit: bool,
        }
        fn walk(s: State, seen: &mut HashSet<State>) -> usize {
            if !seen.insert(s) {
                return 0;
            }
            if s.alloc == 2 && s.repair == 6 && s.release == 3 {
                assert!(s.owner == 2 && s.bit);
                return 1;
            }
            let mut schedules = 0;
            if s.alloc < 2 && (s.alloc != 0 || s.owner == 0) {
                let mut n = s;
                if s.alloc == 0 {
                    n.owner = 2;
                } else {
                    n.bit = true;
                }
                n.alloc += 1;
                schedules += walk(n, seen);
            }
            if s.release < 3 {
                let mut n = s;
                match s.release {
                    0 => n.owner = 0,
                    1 => n.bit = false,
                    2 => n.bit |= s.owner != 0,
                    _ => unreachable!(),
                }
                n.release += 1;
                schedules += walk(n, seen);
            }
            if s.repair < 6 {
                let mut n = s;
                match s.repair {
                    0 => n.repair = if s.owner != 0 { 1 } else { 3 },
                    1 => n.repair = if s.bit { 6 } else { 2 },
                    2 => {
                        n.bit = true;
                        n.repair = 6;
                    }
                    3 => n.repair = if s.bit { 4 } else { 6 },
                    4 => {
                        n.bit = false;
                        n.repair = 5;
                    }
                    5 => {
                        n.bit |= s.owner != 0;
                        n.repair = 6;
                    }
                    _ => unreachable!(),
                }
                schedules += walk(n, seen);
            }
            schedules
        }
        for bit in [false, true] {
            assert!(
                walk(
                    State {
                        alloc: 0,
                        repair: 0,
                        release: 0,
                        owner: 1,
                        bit
                    },
                    &mut HashSet::new()
                ) > 0
            );
        }
    }

    #[test]
    fn counterexample_stage_b_without_generation_frees_successor() {
        let mut slot = Slot {
            phase: Phase::Retired,
            generation: 1,
            endpoint: 1,
            writes: 0,
        };
        assert!(slot.stage_b(1, true));
        assert!(slot.claim(2));
        slot.phase = Phase::Occupied;
        slot.phase = Phase::Retired; // successor has itself retired
        let before = slot;
        assert!(!slot.stage_b(1, true));
        assert_eq!(slot, before);
        // Broken duplicate batch only checks Retired, ignoring generation.
        if slot.phase == Phase::Retired {
            slot.phase = Phase::Free;
        }
        assert_eq!(slot.generation, 2);
        assert_eq!(
            slot.phase,
            Phase::Free,
            "counterexample must expose erroneous free"
        );
    }

    #[test]
    fn counterexample_reuse_without_gp_allows_old_reader_write() {
        let mut slot = Slot {
            phase: Phase::Occupied,
            generation: 1,
            endpoint: 1,
            writes: 0,
        };
        assert!(slot.validate(1, 1));
        let held_generation = slot.generation;
        slot.phase = Phase::Retired;
        assert!(!slot.stage_b(1, false));
        slot.phase = Phase::Free; // BROKEN: skips GP
        assert!(slot.claim(2));
        slot.phase = Phase::Occupied;
        slot.writes += 1; // old stable-array pointer still addresses same slot
        assert_ne!(slot.generation, held_generation);
        assert_eq!(slot.endpoint, 2);
        assert_eq!(slot.writes, 1);
    }

    #[test]
    fn counterexample_bare_ob_token_misroutes_after_hash_reuse() {
        let slot = Slot {
            phase: Phase::Occupied,
            generation: 2,
            endpoint: 2,
            writes: 0,
        };
        let requested_endpoint = 1;
        let token_from_recycled_ob_pointer = 2;
        let broken_route = slot.generation as u64 == token_from_recycled_ob_pointer;
        assert!(broken_route);
        assert_ne!(slot.endpoint, requested_endpoint);
        assert!(!slot.validate(token_from_recycled_ob_pointer, requested_endpoint));
    }

    #[test]
    fn counterexample_blind_pending_cleanup_destroys_live_publication() {
        let mut slot = Slot::free();
        assert!(slot.claim(1));
        let pending_generation = slot.generation;
        assert!(!slot.stage_b(pending_generation, true));
        // BROKEN: missing OB/elapsed age alone is used to declare publisher dead.
        slot.phase = Phase::Free;
        assert!(slot.claim(2));
        slot.phase = Phase::Occupied;
        // The still-running original publisher writes its old payload.
        slot.endpoint = 1;
        assert_ne!(slot.generation, pending_generation);
        assert_eq!(slot.endpoint, 1, "live g1 publisher corrupted g2 payload");
    }

    #[test]
    fn counterexample_repair_before_clear_loses_new_owner_bit() {
        let mut bit = true;
        let snapshot_owner = false; // taken before competing claim
        let mut slot = Slot::free();
        assert!(slot.claim(2));
        slot.phase = Phase::Occupied;
        assert!(bit); // new allocator publishes its occupancy bit
        if !snapshot_owner {
            bit = false;
        } // BROKEN stale pre-clear check
        assert!(!bit);
        assert_eq!(slot.phase, Phase::Occupied);
    }
}
