//! Bounded, sequentially consistent models of the B5 publication contract.
//!
//! Each event is a linearization point: a successful NOEXIST insertion, an
//! owner-authorized deletion, a bitmap RMW, or one fresh map lookup. Every
//! interleaving preserves each actor's program order. IB and reserved lookups
//! are separate events; a lookup result can become stale before its repair OR.
//! These are abstract map/bitmap operations, independent of production helpers.
//!
//! The final-state specification is physical IB presence => occupied bit,
//! including bindings whose reservation epoch has become stale. Reserved ports
//! must also finish occupied. Transient false-zero and conservative false-one
//! are allowed. Only a quiescent demand-reclaim suffix requires empty,
//! unreserved ports to become free; cache leases do not promise immediate cleanup.
//!
//! Boundary: this tests an SC protocol, not weak-memory code generation, BPF
//! verifier acceptance, map-pointer lifetime, epoch wraparound, or B3 deletion
//! ownership. DeleteOwner represents B3's already-authorized deletion of that
//! generation; it cannot delete a replacement. NOEXIST is an atomic map contract.
//! Architecture-specific ordering must establish this event order separately.
//! The small, bounded actor programs are regression coverage, not an unbounded
//! proof. This file also compiles directly with rustc --test, without Cargo.

const MAX_ACTORS: usize = 4;
const MAX_EVENTS: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    owner: u8,
    epoch: u8,
}

#[derive(Clone, Copy, Debug)]
enum Event {
    // A successful cache/picked preclaim is tentative, not map ownership.
    Preclaim,
    // A fallback candidate may cease to be free before its NOEXIST insertion.
    ReadFree,
    ReadReservation,
    Insert,
    PublishBinding,
    DeleteOwner(u8),
    Clear,
    LookupIb,
    LookupReserved,
    Repair,
    ClearIfObservedFree,
    Reserve,
    PublishReservation,
    Unreserve,
}

#[derive(Clone, Copy, Debug)]
struct Local {
    candidate: bool,
    reservation_allowed: bool,
    epoch: u8,
    inserted: bool,
    cache_lease: bool,
    observed_ib: bool,
    observed_reserved: bool,
}

impl Local {
    const EMPTY: Self = Self {
        candidate: true,
        reservation_allowed: true,
        epoch: 0,
        inserted: false,
        cache_lease: false,
        observed_ib: false,
        observed_reserved: false,
    };
}

#[derive(Clone, Copy, Debug)]
struct State {
    ib: Option<Binding>,
    bit: bool,
    reserved: bool,
    epoch: u8,
    locals: [Local; MAX_ACTORS],
    // Separate ownership accounting detects overwrites and double ownership.
    live_claims: u8,
    successful: u8,
    conflicts: u8,
    transient_false_zero: bool,
}

impl State {
    const EMPTY: Self = Self {
        ib: None,
        bit: false,
        reserved: false,
        epoch: 0,
        locals: [Local::EMPTY; MAX_ACTORS],
        live_claims: 0,
        successful: 0,
        conflicts: 0,
        transient_false_zero: false,
    };

    fn with_old_owner() -> Self {
        Self {
            ib: Some(Binding { owner: 4, epoch: 0 }),
            bit: true,
            live_claims: 1 << 3,
            ..Self::EMPTY
        }
    }

    fn step(mut self, actor: usize, event: Event) -> Self {
        let local = &mut self.locals[actor];
        let owner = actor as u8 + 1;
        match event {
            Event::Preclaim => {
                local.candidate = !self.bit;
                local.cache_lease = local.candidate;
                if local.candidate {
                    self.bit = true;
                }
            }
            Event::ReadFree => local.candidate = !self.bit,
            Event::ReadReservation => {
                local.reservation_allowed = !self.reserved;
                local.epoch = self.epoch;
            }
            Event::Insert => {
                local.inserted = false;
                local.cache_lease = false;
                if local.candidate && local.reservation_allowed {
                    if self.ib.is_none() {
                        assert_eq!(self.live_claims, 0, "insertion overwrote an owner");
                        self.ib = Some(Binding {
                            owner,
                            epoch: local.epoch,
                        });
                        self.live_claims |= 1 << actor;
                        self.successful |= 1 << actor;
                        local.inserted = true;
                    } else {
                        self.conflicts |= 1 << actor;
                    }
                }
            }
            Event::PublishBinding => {
                // A late publication after deletion may leave a false-one.
                if local.inserted {
                    self.bit = true;
                }
            }
            Event::DeleteOwner(expected) => {
                if self.ib.is_some_and(|binding| binding.owner == expected) {
                    self.ib = None;
                    self.live_claims &= !(1 << (expected - 1));
                }
            }
            Event::Clear => self.bit = false,
            Event::LookupIb => local.observed_ib = self.ib.is_some(),
            Event::LookupReserved => local.observed_reserved = self.reserved,
            Event::Repair => {
                if local.observed_ib || local.observed_reserved {
                    self.bit = true;
                }
            }
            Event::ClearIfObservedFree => {
                if !local.observed_ib && !local.observed_reserved {
                    self.bit = false;
                }
            }
            Event::Reserve => self.reserved = true,
            Event::PublishReservation => self.bit = true,
            Event::Unreserve => {
                assert!(self.reserved);
                self.reserved = false;
                // A symbolic new generation, independent of bit packing.
                self.epoch += 1;
            }
        }
        assert!(
            self.live_claims.count_ones() <= 1,
            "two live NOEXIST owners"
        );
        assert_eq!(
            self.live_claims,
            self.ib.map_or(0, |binding| 1 << (binding.owner - 1)),
            "physical IB and owner accounting diverged"
        );
        self.transient_false_zero |= (self.ib.is_some() || self.reserved) && !self.bit;
        self
    }
}

type Trace = [Option<(usize, Event)>; MAX_EVENTS];

#[derive(Default, Debug)]
struct Outcomes {
    schedules: u64,
    missing_ib_bit: u64,
    missing_reserved_bit: u64,
    conservative_false_ones: u64,
    cache_only_false_ones: u64,
    insertion_conflicts: u64,
    actor_zero_insertions: u64,
    stale_epoch_bindings: u64,
    transient_false_zeros: u64,
    reclaimed_false_ones: u64,
    retained_reserved_bits: u64,
    first_bad: Option<Trace>,
}

const RECLAIM: &[Event] = &[
    Event::Clear,
    Event::LookupIb,
    Event::LookupReserved,
    Event::Repair,
];

impl Outcomes {
    fn observe(&mut self, state: State, trace: Trace) {
        self.schedules += 1;
        let bad_ib = state.ib.is_some() && !state.bit;
        let bad_reserved = state.reserved && !state.bit;
        self.missing_ib_bit += u64::from(bad_ib);
        self.missing_reserved_bit += u64::from(bad_reserved);
        if (bad_ib || bad_reserved) && self.first_bad.is_none() {
            self.first_bad = Some(trace);
        }
        let false_one = state.ib.is_none() && !state.reserved && state.bit;
        self.conservative_false_ones += u64::from(false_one);
        self.cache_only_false_ones +=
            u64::from(false_one && state.locals.iter().any(|local| local.cache_lease));
        self.insertion_conflicts += u64::from(state.conflicts != 0);
        self.actor_zero_insertions += u64::from(state.successful & 1 != 0);
        self.stale_epoch_bindings +=
            u64::from(state.ib.is_some_and(|binding| binding.epoch != state.epoch));
        self.transient_false_zeros += u64::from(state.transient_false_zero);

        // All actor publications have completed. A fair demand-reclaim pass
        // should remove a conservative false-one but preserve real occupancy.
        let mut reclaimed = state;
        for &event in RECLAIM {
            reclaimed = reclaimed.step(MAX_ACTORS - 1, event);
        }
        assert_eq!(reclaimed.ib, state.ib);
        assert_eq!(reclaimed.bit, state.ib.is_some() || state.reserved);
        self.reclaimed_false_ones += u64::from(false_one && !reclaimed.bit);
        self.retained_reserved_bits += u64::from(state.reserved && reclaimed.bit);
    }

    fn assert_safe(&self) {
        assert!(self.schedules > 0);
        assert_eq!(self.missing_ib_bit, 0, "{self:?}");
        assert_eq!(self.missing_reserved_bit, 0, "{self:?}");
    }
}

fn enumerate(initial: State, actors: &[&[Event]]) -> Outcomes {
    assert!(actors.len() < MAX_ACTORS);
    assert!(actors.iter().map(|actor| actor.len()).sum::<usize>() <= MAX_EVENTS);
    fn visit(
        state: State,
        actors: &[&[Event]],
        positions: &mut [usize; MAX_ACTORS],
        trace: &mut Trace,
        depth: usize,
        outcomes: &mut Outcomes,
    ) {
        let mut done = true;
        for actor in 0..actors.len() {
            let position = positions[actor];
            if let Some(&event) = actors[actor].get(position) {
                done = false;
                positions[actor] += 1;
                trace[depth] = Some((actor, event));
                visit(
                    state.step(actor, event),
                    actors,
                    positions,
                    trace,
                    depth + 1,
                    outcomes,
                );
                trace[depth] = None;
                positions[actor] -= 1;
            }
        }
        if done {
            outcomes.observe(state, *trace);
        }
    }
    let mut outcomes = Outcomes::default();
    visit(
        initial,
        actors,
        &mut [0; MAX_ACTORS],
        &mut [None; MAX_EVENTS],
        0,
        &mut outcomes,
    );
    outcomes
}

const EXACT: &[Event] = &[Event::ReadReservation, Event::Insert, Event::PublishBinding];
const CACHED: &[Event] = &[
    Event::Preclaim,
    Event::ReadReservation,
    Event::Insert,
    Event::PublishBinding,
];
const FALLBACK: &[Event] = &[
    Event::ReadFree,
    Event::ReadReservation,
    Event::Insert,
    Event::PublishBinding,
];

#[test]
fn old_precheck_and_preclaim_only_protocols_have_counterexamples() {
    let precheck = enumerate(
        State::EMPTY,
        &[
            EXACT,
            &[
                Event::LookupIb,
                Event::LookupReserved,
                Event::ClearIfObservedFree,
            ],
        ],
    );
    assert!(precheck.missing_ib_bit > 0, "{precheck:?}");
    assert!(precheck.first_bad.is_some());

    let preclaim_only = enumerate(
        State::EMPTY,
        &[
            &[Event::Preclaim, Event::ReadReservation, Event::Insert],
            RECLAIM,
        ],
    );
    assert!(preclaim_only.missing_ib_bit > 0, "{preclaim_only:?}");
    assert!(preclaim_only.first_bad.is_some());

    // Even with a post-clear IB lookup, a reserved check before clear is stale.
    let old_reserved_check = enumerate(
        State::EMPTY,
        &[
            &[Event::Reserve, Event::PublishReservation],
            &[
                Event::LookupReserved,
                Event::ClearIfObservedFree,
                Event::LookupIb,
                Event::Repair,
            ],
        ],
    );
    assert!(old_reserved_check.missing_reserved_bit > 0);
    assert!(old_reserved_check.first_bad.is_some());
}

#[test]
fn postinsert_publication_survives_multiple_clearers_reuse_and_noexist_races() {
    let delete_old = &[
        Event::DeleteOwner(4),
        Event::Clear,
        Event::LookupIb,
        Event::LookupReserved,
        Event::Repair,
    ];
    for allocator in [CACHED, EXACT, FALLBACK] {
        let clearers = enumerate(State::EMPTY, &[allocator, RECLAIM, RECLAIM]);
        clearers.assert_safe();
        assert!(clearers.actor_zero_insertions > 0);
        assert!(clearers.transient_false_zeros > 0);

        let contention = enumerate(State::EMPTY, &[allocator, EXACT, RECLAIM]);
        contention.assert_safe();
        // Bitmap claims and stale free observations cannot confer ownership.
        assert!(contention.insertion_conflicts > 0, "{contention:?}");

        let reuse = enumerate(State::with_old_owner(), &[allocator, delete_old, RECLAIM]);
        reuse.assert_safe();
        assert!(reuse.actor_zero_insertions > 0, "reuse was not exercised");
    }
}

#[test]
fn reserved_publication_and_epoch_changes_survive_fresh_lookup_interleavings() {
    let reservation_cycle = &[
        Event::Reserve,
        Event::PublishReservation,
        Event::Unreserve,
        Event::Clear,
        Event::LookupIb,
        Event::LookupReserved,
        Event::Repair,
    ];
    for allocator in [CACHED, EXACT] {
        let reserved = enumerate(
            State::EMPTY,
            &[
                allocator,
                &[Event::Reserve, Event::PublishReservation],
                RECLAIM,
            ],
        );
        reserved.assert_safe();
        assert!(reserved.retained_reserved_bits > 0);

        let epoch_change = enumerate(State::EMPTY, &[allocator, reservation_cycle, RECLAIM]);
        epoch_change.assert_safe();
        // A reservation snapshot can age before insertion. Any physical IB,
        // including that stale-epoch binding, still requires an occupied bit.
        assert!(epoch_change.stale_epoch_bindings > 0, "{epoch_change:?}");
    }
}

#[test]
fn delayed_or_and_cache_false_ones_are_allowed_and_reclaimable_on_demand() {
    let delete_inserted = &[
        Event::DeleteOwner(1),
        Event::Clear,
        Event::LookupIb,
        Event::LookupReserved,
        Event::Repair,
    ];
    let delayed = enumerate(State::EMPTY, &[EXACT, delete_inserted, RECLAIM]);
    delayed.assert_safe();
    assert!(delayed.conservative_false_ones > 0, "{delayed:?}");
    assert_eq!(
        delayed.reclaimed_false_ones,
        delayed.conservative_false_ones
    );

    let cache_lease = enumerate(State::EMPTY, &[&[Event::Preclaim]]);
    cache_lease.assert_safe();
    assert_eq!(cache_lease.cache_only_false_ones, 1);
    assert_eq!(cache_lease.reclaimed_false_ones, 1);

    let reserved = enumerate(
        State::EMPTY,
        &[&[Event::Reserve, Event::PublishReservation]],
    );
    reserved.assert_safe();
    assert_eq!(reserved.conservative_false_ones, 0);
    assert_eq!(reserved.retained_reserved_bits, 1);
}
