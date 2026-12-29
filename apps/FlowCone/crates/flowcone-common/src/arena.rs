//! Stable mapping slots and index tokens.
//! Retired slots remain allocated until their readers pass a grace period.

use crate::{BindingValue4, BindingValue6, FragKey4, FragKey6, FragValue4, FragValue6};

pub const ARENA_READ_CAS: u32 = 0;
pub const ARENA_READ_X86_TSO: u32 = 1;
pub const ARENA_READ_STANDARD_ACQUIRE: u32 = 2;

pub const ARENA_FREE: u64 = 0;
pub const ARENA_INITIALIZING: u64 = 1;
pub const ARENA_ACTIVE: u64 = 2;
pub const ARENA_RETIRED: u64 = 3;
pub const ARENA_GENERATION_MAX: u64 = (1u64 << 46) - 1;
const ARENA_PHASE_MASK: u64 = 3;
const HEADER_PHASE_SHIFT: u32 = 16;
const HEADER_GENERATION_SHIFT: u32 = 18;
const TOKEN_GENERATION_SHIFT: u32 = 16;
const TOKEN_PHASE_SHIFT: u32 = 62;

/// Encode a canonical slot header. Generation zero denotes unpublished storage.
#[inline(always)]
pub const fn arena_header(generation: u64, phase: u64, reserved: u16) -> u64 {
    ((generation & ARENA_GENERATION_MAX) << HEADER_GENERATION_SHIFT)
        | ((phase & ARENA_PHASE_MASK) << HEADER_PHASE_SHIFT)
        | reserved as u64
}

#[inline(always)]
pub const fn arena_generation(header: u64) -> u64 {
    header >> HEADER_GENERATION_SHIFT
}

#[inline(always)]
pub const fn arena_phase(header: u64) -> u64 {
    (header >> HEADER_PHASE_SHIFT) & ARENA_PHASE_MASK
}

#[inline(always)]
pub const fn arena_reserved(header: u64) -> u16 {
    header as u16
}

#[inline(always)]
pub const fn arena_header_with_phase(header: u64, phase: u64) -> u64 {
    (header & !(ARENA_PHASE_MASK << HEADER_PHASE_SHIFT))
        | ((phase & ARENA_PHASE_MASK) << HEADER_PHASE_SHIFT)
}

/// Commit an initialized slot after its unique index exists. A competing caller may
/// already have committed the exact same generation and metadata.
#[inline(always)]
pub fn commit_indexed_slot(initializing: u64, cas: impl FnOnce(u64, u64) -> u64) -> Option<u64> {
    debug_assert_eq!(arena_phase(initializing), ARENA_INITIALIZING);
    let active = arena_header_with_phase(initializing, ARENA_ACTIVE);
    let observed = cas(initializing, active);
    (observed == initializing || observed == active).then_some(active)
}

/// Generation exhaustion quarantines the slot to prevent ABA on wraparound.
#[inline(always)]
pub const fn arena_next_generation(header: u64) -> Option<u64> {
    let generation = arena_generation(header);
    if generation == ARENA_GENERATION_MAX {
        None
    } else {
        Some(generation + 1)
    }
}

/// Encode an index hint; the arena supplies the binding identity.
#[inline(always)]
pub const fn arena_token(index: u16, generation: u64, phase: u64) -> u64 {
    ((phase & ARENA_PHASE_MASK) << TOKEN_PHASE_SHIFT)
        | ((generation & ARENA_GENERATION_MAX) << TOKEN_GENERATION_SHIFT)
        | index as u64
}

#[inline(always)]
pub const fn arena_token_index(token: u64) -> u16 {
    token as u16
}

#[inline(always)]
pub const fn arena_token_generation(token: u64) -> u64 {
    (token >> TOKEN_GENERATION_SHIFT) & ARENA_GENERATION_MAX
}

#[inline(always)]
pub const fn arena_token_phase(token: u64) -> u64 {
    token >> TOKEN_PHASE_SHIFT
}

#[inline(always)]
pub const fn arena_token_with_phase(token: u64, phase: u64) -> u64 {
    (token & !(ARENA_PHASE_MASK << TOKEN_PHASE_SHIFT))
        | ((phase & ARENA_PHASE_MASK) << TOKEN_PHASE_SHIFT)
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortArena4 {
    pub header: u64,
    pub binding: BindingValue4,
    pub wan_ip: u32,
    pub config_identity: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortArena6 {
    pub header: u64,
    pub binding: BindingValue6,
    pub wan_ip: [u8; 16],
    pub config_identity: u32,
    /// Unfolded LAN-to-WAN pseudo-header delta for this generation.
    pub outbound_csum_diff: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragArena4 {
    pub header: u64,
    pub lease: u64,
    pub key: FragKey4,
    pub value: FragValue4,
    pub _pad: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragArena6 {
    pub header: u64,
    pub lease: u64,
    pub key: FragKey6,
    pub value: FragValue6,
    pub _pad: u32,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for PortArena4 {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for PortArena6 {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragArena4 {}
#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragArena6 {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        GcRequest, LEASE_ACTIVE, LEASE_LONG_LIVED, LEASE_PUBLISH_DONE, LEASE_RETIRED, lease_seen,
        lease_state, lease_with_phase, pack_lease,
    };
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn frozen_arena_and_request_layouts() {
        assert_eq!((size_of::<PortArena4>(), align_of::<PortArena4>()), (32, 8));
        assert_eq!(offset_of!(PortArena4, header), 0);
        assert_eq!(offset_of!(PortArena4, binding), 8);
        assert_eq!(offset_of!(PortArena4, wan_ip), 24);
        assert_eq!(offset_of!(PortArena4, config_identity), 28);
        assert_eq!((size_of::<PortArena6>(), align_of::<PortArena6>()), (64, 8));
        assert_eq!(offset_of!(PortArena6, binding), 8);
        assert_eq!(offset_of!(PortArena6, wan_ip), 40);
        assert_eq!(offset_of!(PortArena6, config_identity), 56);
        assert_eq!(offset_of!(PortArena6, outbound_csum_diff), 60);
        assert_eq!((size_of::<FragArena4>(), align_of::<FragArena4>()), (48, 8));
        assert_eq!(offset_of!(FragArena4, header), 0);
        assert_eq!(offset_of!(FragArena4, lease), 8);
        assert_eq!(offset_of!(FragArena4, key), 16);
        assert_eq!(offset_of!(FragArena4, value), 32);
        assert_eq!(offset_of!(FragArena4, _pad), 44);
        assert_eq!((size_of::<FragArena6>(), align_of::<FragArena6>()), (88, 8));
        assert_eq!(offset_of!(FragArena6, lease), 8);
        assert_eq!(offset_of!(FragArena6, key), 16);
        assert_eq!(offset_of!(FragArena6, value), 60);
        assert_eq!(offset_of!(FragArena6, _pad), 84);
        assert_eq!((size_of::<GcRequest>(), align_of::<GcRequest>()), (48, 8));
        assert_eq!(offset_of!(GcRequest, ip), 0);
        assert_eq!(offset_of!(GcRequest, port), 16);
        assert_eq!(offset_of!(GcRequest, external_port), 18);
        assert_eq!(offset_of!(GcRequest, family), 20);
        assert_eq!(offset_of!(GcRequest, now), 24);
        assert_eq!(offset_of!(GcRequest, timeout), 28);
        assert_eq!(offset_of!(GcRequest, token), 32);
        assert_eq!(offset_of!(GcRequest, operation), 40);
        assert_eq!(offset_of!(GcRequest, _pad), 44);
        let request = GcRequest::default();
        assert_eq!(request.token, 0);
        assert_eq!(request.operation, crate::GC_OP_RETIRE);
        fn pod<T: aya::Pod>() {}
        pod::<PortArena4>();
        pod::<PortArena6>();
        pod::<FragArena4>();
        pod::<FragArena6>();
        pod::<GcRequest>();
    }

    #[test]
    fn arena_encodings_keep_every_field_disjoint() {
        for bit in 0..46 {
            let generation = 1u64 << bit;
            for phase in [ARENA_FREE, ARENA_INITIALIZING, ARENA_ACTIVE, ARENA_RETIRED] {
                for reserved in [0, 1, 0x8000, u16::MAX] {
                    let header = arena_header(generation, phase, reserved);
                    assert_eq!(arena_generation(header), generation);
                    assert_eq!(arena_phase(header), phase);
                    assert_eq!(arena_reserved(header), reserved);
                    let retired = arena_header_with_phase(header, ARENA_RETIRED);
                    assert_eq!(arena_generation(retired), generation);
                    assert_eq!(arena_reserved(retired), reserved);
                    assert_eq!(arena_phase(retired), ARENA_RETIRED);
                }
                for index in [0, 1, 0x8000, u16::MAX] {
                    let token = arena_token(index, generation, phase);
                    assert_ne!(token, 0, "slot zero remains identifiable by its generation");
                    assert_eq!(arena_token_index(token), index);
                    assert_eq!(arena_token_generation(token), generation);
                    assert_eq!(arena_token_phase(token), phase);
                    let retired = arena_token_with_phase(token, ARENA_RETIRED);
                    assert_eq!(arena_token_index(retired), index);
                    assert_eq!(arena_token_generation(retired), generation);
                    assert_eq!(arena_token_phase(retired), ARENA_RETIRED);
                }
            }
        }
        let all = arena_header(ARENA_GENERATION_MAX, ARENA_RETIRED, u16::MAX);
        assert_eq!(all, u64::MAX);
        assert_eq!(
            arena_token(u16::MAX, ARENA_GENERATION_MAX, ARENA_RETIRED),
            u64::MAX
        );
    }

    #[test]
    fn indexed_publication_can_be_completed_by_either_cpu() {
        use core::cell::Cell;
        let init = arena_header(7, ARENA_INITIALIZING, 3);
        let active = arena_header_with_phase(init, ARENA_ACTIVE);
        let header = Cell::new(init);
        let commit = || {
            commit_indexed_slot(init, |old, new| {
                let seen = header.get();
                if seen == old {
                    header.set(new);
                }
                seen
            })
        };
        // The index is visible but its publisher has not returned from insert.
        assert_eq!(commit(), Some(active)); // competitor
        assert_eq!(commit(), Some(active)); // publisher resumes
        for stale in [
            arena_header(7, ARENA_RETIRED, 3),
            arena_header(8, ARENA_INITIALIZING, 3),
        ] {
            header.set(stale);
            assert_eq!(commit(), None);
            assert_eq!(header.get(), stale);
        }
    }

    #[test]
    fn arena_generation_exhaustion_never_wraps() {
        assert_eq!(arena_next_generation(0), Some(1));
        assert_eq!(
            arena_next_generation(arena_header(ARENA_GENERATION_MAX - 1, ARENA_FREE, 0)),
            Some(ARENA_GENERATION_MAX)
        );
        assert_eq!(
            arena_next_generation(arena_header(ARENA_GENERATION_MAX, ARENA_FREE, 0)),
            None
        );
    }

    #[test]
    fn publisher_completion_preserves_existing_lease_encoding() {
        for timestamp in [0, 1, u32::MAX] {
            let state = LEASE_ACTIVE | LEASE_LONG_LIVED | LEASE_PUBLISH_DONE;
            let retired = lease_with_phase(pack_lease(timestamp, state), LEASE_RETIRED);
            assert_eq!(lease_seen(retired), timestamp);
            assert_eq!(
                lease_state(retired),
                LEASE_RETIRED | LEASE_LONG_LIVED | LEASE_PUBLISH_DONE
            );
        }
    }
}
