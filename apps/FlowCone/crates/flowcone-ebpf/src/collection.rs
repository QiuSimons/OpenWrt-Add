//! Controlled unlinking between two grace periods with allocation admission closed.
//! Existing traffic may refresh/retire, but no map node can be allocated or
//! replaced until the daemon drains every pointer acquired before this batch.
use aya_ebpf::programs::SkBuffContext;
use flowcone_common::{
    BINDING_GATE_CLOSED, DEFAULT_SHORT_LIVED_TIMEOUT_SEC, EndpointKey4, EndpointKey6, GC_KEEP,
    GC_PORT_REMOVED, GC_REMOVED, GC_RETRY, GcRequest, LEASE_ACTIVE, LEASE_LONG_LIVED,
    LEASE_PENDING, LEASE_RETIRED, binding_matches_reserved, lease_phase, lease_seen, lease_state,
    lease_with_phase,
};

use crate::engine::{atomic_cmpxchg_u64, port_reserved_state, release_port_v4, release_port_v6};
use crate::{
    BINDING_GATE, INBOUND_BINDINGS_V4, INBOUND_BINDINGS_V6, OUTBOUND_BINDINGS_V4,
    OUTBOUND_BINDINGS_V6, RESERVED_V4, RESERVED_V6,
};

/// BPF has no portable acquire-load instruction on older supported kernels.
/// A no-op cmpxchg provides acquired observation only on the cold GC path, so
/// Pending/publication stores cannot be read before a newly installed IB node.
#[inline(always)]
unsafe fn acquire_lease(ptr: *mut u64) -> u64 {
    unsafe { atomic_cmpxchg_u64(ptr, 0, 0) }
}

#[inline(always)]
fn expired(now: u32, seen: u32, timeout: u32) -> bool {
    let age = now.wrapping_sub(seen);
    age > timeout && (age as i32) >= 0
}

macro_rules! family_collector {
    ($collect:ident, $clean_ob:ident, $ob:ident, $ib:ident, $reserved:ident,
     $release:ident, $key:ty, $make_key:expr, $matches:expr) => {
        /// Only the closed-gate batch unlinks nodes. GP1 has drained every
        /// publisher; Pending/port-zero values are now abandoned publications.
        #[inline(always)]
        fn $clean_ob(key: &$key, port: u16, now: u32, timeout: u32, own_ib: bool) -> u32 {
            let Some(ob) = $ob.get_ptr_mut(key) else {
                return GC_KEEP;
            };
            let lease_ptr = unsafe { core::ptr::addr_of_mut!((*ob).last_seen).cast::<u64>() };
            let snapshot = unsafe { acquire_lease(lease_ptr) };
            let ob_port = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*ob).port)) };
            if u16::from_be(ob_port) != port {
                return GC_KEEP;
            }
            let phase = lease_phase(snapshot);
            let limit = if lease_state(snapshot) & LEASE_LONG_LIVED == 0 {
                DEFAULT_SHORT_LIVED_TIMEOUT_SEC
            } else {
                timeout
            };
            if phase == LEASE_ACTIVE
                && port != 0
                && !own_ib
                && !expired(now, lease_seen(snapshot), limit)
            {
                return GC_KEEP;
            }
            if phase != LEASE_RETIRED {
                if phase != LEASE_ACTIVE && phase != LEASE_PENDING {
                    return GC_RETRY;
                }
                let retired = lease_with_phase(snapshot, LEASE_RETIRED);
                if unsafe { atomic_cmpxchg_u64(lease_ptr, snapshot, retired) } != snapshot {
                    return GC_RETRY;
                }
            }
            if $ob.remove(key).is_ok() {
                GC_REMOVED
            } else {
                GC_RETRY
            }
        }

        #[inline(never)]
        fn $collect(request: &GcRequest) -> u32 {
            let key: $key = ($make_key)(request);
            let port = request.external_port;
            if port == 0 {
                // This request never identifies an IB. It can only clean the
                // still-unpublished OB at this endpoint after GP1.
                return $clean_ob(&key, 0, request.now, request.timeout, false);
            }
            let Some(ib) = $ib.get_ptr_mut(&port) else {
                return $clean_ob(&key, port, request.now, request.timeout, false);
            };
            let ib_lease_ptr = unsafe { core::ptr::addr_of_mut!((*ib).last_seen).cast::<u64>() };
            let snapshot = unsafe { acquire_lease(ib_lease_ptr) };
            if !($matches)(ib, &key) {
                // This port belongs to another endpoint. Never touch its IB.
                return $clean_ob(&key, port, request.now, request.timeout, false);
            }
            let phase = lease_phase(snapshot);
            if phase == LEASE_ACTIVE {
                let meta = unsafe { (*ib).reserved_meta() };
                let limit = if lease_state(snapshot) & LEASE_LONG_LIVED == 0 {
                    DEFAULT_SHORT_LIVED_TIMEOUT_SEC
                } else {
                    request.timeout
                };
                let reserved = port_reserved_state(&$reserved, port);
                if binding_matches_reserved(reserved, meta)
                    && !expired(request.now, lease_seen(snapshot), limit)
                {
                    // Preserve the paired ACTIVE OB using the authoritative
                    // IB clock, including inbound-only traffic. A tombstone
                    // alone can be detached while this IB remains live.
                    if let Some(ob) = $ob.get_ptr_mut(&key) {
                        let ptr = unsafe { core::ptr::addr_of_mut!((*ob).last_seen).cast::<u64>() };
                        if lease_phase(unsafe { acquire_lease(ptr) }) == LEASE_RETIRED {
                            return $clean_ob(&key, port, request.now, request.timeout, false);
                        }
                    }
                    return GC_KEEP;
                }
                let retired = lease_with_phase(snapshot, LEASE_RETIRED);
                if unsafe { atomic_cmpxchg_u64(ib_lease_ptr, snapshot, retired) } != snapshot {
                    return GC_RETRY;
                }
            } else if phase != LEASE_RETIRED {
                return GC_RETRY;
            }
            // Adopt already-retired tombstones too. Allocation stays closed
            // through the later GP2, so no deleted key/node can be replaced here.
            let ob_result = $clean_ob(&key, port, request.now, request.timeout, true);
            if ob_result == GC_RETRY {
                return GC_RETRY;
            }
            if $ib.remove(&port).is_ok() {
                $release(port);
                // Only actual inbound/port reclamation invalidates cooldown.
                GC_PORT_REMOVED
            } else {
                GC_RETRY
            }
        }
    };
}

family_collector!(
    collect_v4,
    clean_ob_v4,
    OUTBOUND_BINDINGS_V4,
    INBOUND_BINDINGS_V4,
    RESERVED_V4,
    release_port_v4,
    EndpointKey4,
    |r: &GcRequest| EndpointKey4 {
        ip: u32::from_ne_bytes([r.ip[0], r.ip[1], r.ip[2], r.ip[3]]),
        port: r.port,
        _pad: 0,
    },
    |v: *const flowcone_common::BindingValue4, k: &EndpointKey4| unsafe {
        (*v).ip == k.ip && (*v).port == k.port
    }
);
family_collector!(
    collect_v6,
    clean_ob_v6,
    OUTBOUND_BINDINGS_V6,
    INBOUND_BINDINGS_V6,
    RESERVED_V6,
    release_port_v6,
    EndpointKey6,
    |r: &GcRequest| EndpointKey6 {
        ip: r.ip,
        port: r.port,
        _pad: 0
    },
    |v: *const flowcone_common::BindingValue6, k: &EndpointKey6| unsafe {
        crate::parsing::ipv6_eq(&(*v).ip, &k.ip) && (*v).port == k.port
    }
);

#[inline(always)]
pub fn run(ctx: &SkBuffContext) -> i64 {
    if BINDING_GATE.get(0).copied() != Some(BINDING_GATE_CLOSED) {
        return GC_RETRY as i64;
    }
    let Ok(request) = ctx.load::<GcRequest>(0) else {
        return GC_RETRY as i64;
    };
    match request.family {
        4 => collect_v4(&request) as i64,
        6 => collect_v6(&request) as i64,
        _ => GC_RETRY as i64,
    }
}
