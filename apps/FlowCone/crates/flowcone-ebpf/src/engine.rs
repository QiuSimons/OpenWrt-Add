use aya_ebpf::{
    EbpfContext,
    bindings::{
        BPF_F_CURRENT_NETNS, bpf_sock_tuple, bpf_sock_tuple__bindgen_ty_1,
        bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1, bpf_sock_tuple__bindgen_ty_1__bindgen_ty_2,
    },
    helpers::{
        bpf_csum_diff, bpf_ktime_get_coarse_ns, bpf_loop, bpf_sk_lookup_udp, bpf_sk_release,
    },
    maps::{Array, HashMap, PerCpuArray},
    programs::TcContext,
};
use flowcone_common::{
    ALLOC_RETRY_EPOCH_V4_INDEX, ALLOC_RETRY_EPOCH_V6_INDEX, AllocationBackoff,
    BINDING_FLAG_SHORT_LIVED, BINDING_GATE_OPEN, BindingValue4, BindingValue6, EndpointKey4,
    EndpointKey6, GlobalConfig, LEASE_ACTIVE, LEASE_LONG_LIVED, LEASE_PENDING, LEASE_RETIRED,
    PER_CPU_PORT_CACHE_CAP, SESSION_EVENT_RETIRED, SessionEvent4, SessionEvent6, lease_phase,
    lease_seen, lease_state, lease_with_phase, pack_lease,
};

use crate::parsing::{copy_ipv6, ipv6_eq};
use crate::{
    ALLOC_BACKOFF_V4, ALLOC_BACKOFF_V6, ALLOC_RETRY_EPOCH, BINDING_GATE, BITMAP_EVEN_V4,
    BITMAP_EVEN_V6, BITMAP_ODD_V4, BITMAP_ODD_V6, BPF_F_IPV6, BPF_F_MARK_MANGLED_0,
    BPF_F_PSEUDO_HDR, BPF_NOEXIST, CSUM_FIELD_U16, CSUM_FIELD_U32, GC_FLAGS, INBOUND_BINDINGS_V4,
    INBOUND_BINDINGS_V6, IPV4_CSUM_OFFSET, LOCAL_PORT_CACHE_V4, LOCAL_PORT_CACHE_V6,
    OUTBOUND_BINDINGS_V4, OUTBOUND_BINDINGS_V6, PORT_FLAGS, RESERVED_V4, RESERVED_V6,
    SESSION_EVENTS_V4, SESSION_EVENTS_V6, UDP_CSUM_OFFSET,
};

const EEXIST_ERR: i32 = -17;
const PROBE_SLOTS_PER_PARITY: u32 = 8;
const PORT_SCAN_ABORTED: u64 = 1 << 32;

#[inline(always)]
fn allocation_retry_epoch(family_index: u32) -> u64 {
    ALLOC_RETRY_EPOCH
        .get_ptr(family_index)
        .map(|ptr| unsafe { atomic_load_u64(ptr) })
        .unwrap_or(0)
}

/// Called only for a missing OB, before Pending insertion. Zero/invalidated
/// deadlines avoid an extra clock helper on ordinary successful creation.
#[inline(always)]
fn allocation_is_suppressed(
    backoff_map: &PerCpuArray<AllocationBackoff>,
    family_index: u32,
) -> bool {
    let Some(ptr) = backoff_map.get_ptr_mut(0) else {
        return false;
    };
    let backoff = unsafe { core::ptr::read_volatile(ptr) };
    if backoff.retry_after_ns == 0 {
        return false;
    }
    let epoch = allocation_retry_epoch(family_index);
    if backoff.needs_time(epoch) && backoff.suppresses(epoch, unsafe { bpf_ktime_get_coarse_ns() })
    {
        return true;
    }
    // Expired or invalidated deadlines must not keep adding clock reads.
    unsafe { core::ptr::write_volatile(&mut (*ptr).retry_after_ns, 0) };
    false
}

#[inline(always)]
fn record_allocation_scan_failure(backoff_map: &PerCpuArray<AllocationBackoff>, epoch: u64) {
    if let Some(ptr) = backoff_map.get_ptr_mut(0) {
        let backoff =
            AllocationBackoff::after_full_scan_failure(epoch, unsafe { bpf_ktime_get_coarse_ns() });
        unsafe { core::ptr::write_volatile(ptr, backoff) };
    }
}

#[inline(always)]
pub fn now_sec() -> u32 {
    flowcone_common::monotonic_ns_to_sec(unsafe { bpf_ktime_get_coarse_ns() })
}

#[inline(always)]
pub fn is_short_lived_port(dst_port: u16) -> bool {
    dst_port == 53
}

#[inline(always)]
fn pack_port_meta(port_be: u16, meta: u16) -> u32 {
    let pb = port_be.to_ne_bytes();
    let mb = meta.to_ne_bytes();
    u32::from_ne_bytes([pb[0], pb[1], mb[0], mb[1]])
}

#[inline(always)]
fn unpack_port_meta(word: u32) -> (u16, u16) {
    let b = word.to_ne_bytes();
    (
        u16::from_ne_bytes([b[0], b[1]]),
        u16::from_ne_bytes([b[2], b[3]]),
    )
}

#[inline(always)]
unsafe fn atomic_load_u32(ptr: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(ptr) }
}

/// 32-bit BPF `cmpxchg32_32` (`BPF_ATOMIC | BPF_W | BPF_CMPXCHG`), providing
/// atomic compare-and-swap and full barrier semantics across CPUs.
#[inline(always)]
unsafe fn atomic_cmpxchg_u32(ptr: *mut u32, expected: u32, new_val: u32) -> u32 {
    let mut prev = expected;
    unsafe {
        core::arch::asm!(
            "w0 = cmpxchg32_32({p} + 0, w0, w2)",
            p = in(reg) ptr,
            inout("r0") prev,
            in("r2") new_val,
            options(nostack),
        );
    }
    prev
}

#[inline(always)]
pub(crate) unsafe fn atomic_load_u64(ptr: *const u64) -> u64 {
    // Binding leases and bitmap slots are naturally aligned 64-bit BPF words.
    unsafe { core::ptr::read_volatile(ptr) }
}

/// 64-bit BPF `cmpxchg_64` (`BPF_ATOMIC | BPF_DW | BPF_CMPXCHG`) for
/// ownership transitions, lazy clock refreshes and bitmap claims across CPUs.
#[inline(always)]
pub(crate) unsafe fn atomic_cmpxchg_u64(ptr: *mut u64, expected: u64, new_val: u64) -> u64 {
    let mut prev = expected;
    unsafe {
        core::arch::asm!(
            "r0 = cmpxchg_64({p} + 0, r0, r2)",
            p = in(reg) ptr,
            inout("r0") prev,
            in("r2") new_val,
            options(nostack),
        );
    }
    prev
}

#[inline(always)]
fn host_udp_port_in_use_v4(ctx: &TcContext, wan_ip: &u32, port_be: u16) -> bool {
    let mut tuple = bpf_sock_tuple {
        __bindgen_anon_1: bpf_sock_tuple__bindgen_ty_1 {
            ipv4: bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1 {
                // Synthetic non-zero remote tuple so connected UDP sockets on
                // unconnected listeners won't mis-match; wildcard 0.0.0.0:port
                // and wan_ip:port listeners always match on (daddr, dport).
                saddr: u32::to_be(0x7f00_0001),
                daddr: *wan_ip,
                sport: u16::to_be(1),
                dport: port_be,
            },
        },
    };
    let sk = unsafe {
        bpf_sk_lookup_udp(
            ctx.as_ptr(),
            &mut tuple,
            core::mem::size_of::<bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1>() as u32,
            BPF_F_CURRENT_NETNS as u64,
            0,
        )
    };
    if !sk.is_null() {
        unsafe {
            bpf_sk_release(sk.cast());
        }
        return true;
    }
    false
}

#[inline(always)]
fn host_udp_port_in_use_v6(ctx: &TcContext, wan_ip: &[u8; 16], port_be: u16) -> bool {
    let mut tuple: bpf_sock_tuple = unsafe { core::mem::zeroed() };
    unsafe {
        let ipv6 = &mut tuple.__bindgen_anon_1.ipv6;
        ipv6.saddr = [0, 0, 0, u32::to_be(1)];
        let mut i = 0usize;
        while i < 4 {
            ipv6.daddr[i] = u32::from_ne_bytes([
                wan_ip[i * 4],
                wan_ip[i * 4 + 1],
                wan_ip[i * 4 + 2],
                wan_ip[i * 4 + 3],
            ]);
            i += 1;
        }
        ipv6.sport = u16::to_be(1);
        ipv6.dport = port_be;
    }
    let sk = unsafe {
        bpf_sk_lookup_udp(
            ctx.as_ptr(),
            &mut tuple,
            core::mem::size_of::<bpf_sock_tuple__bindgen_ty_1__bindgen_ty_2>() as u32,
            BPF_F_CURRENT_NETNS as u64,
            0,
        )
    };
    if !sk.is_null() {
        unsafe {
            bpf_sk_release(sk.cast());
        }
        return true;
    }
    false
}

#[inline(always)]
pub fn push_event_v4(key: &EndpointKey4, port: u16, flags: u16) {
    if let Some(mut entry) = SESSION_EVENTS_V4.reserve::<SessionEvent4>(0) {
        let p = entry.as_mut_ptr();
        unsafe {
            (*p).key.ip = key.ip;
            (*p).key.port = key.port;
            (*p).key._pad = 0;
            (*p).port = port;
            (*p).flags = flags;
        }
        entry.submit(0);
    } else {
        let _ = GC_FLAGS.set(0, &1, 0);
    }
}

#[inline(always)]
pub fn push_event_v6(key: &EndpointKey6, port: u16, flags: u16) {
    if let Some(mut entry) = SESSION_EVENTS_V6.reserve::<SessionEvent6>(0) {
        let p = entry.as_mut_ptr();
        unsafe {
            copy_ipv6(&mut (*p).key.ip, &key.ip);
            (*p).key.port = key.port;
            (*p).key._pad = 0;
            (*p).port = port;
            (*p).flags = flags;
        }
        entry.submit(0);
    } else {
        let _ = GC_FLAGS.set(0, &1, 0);
    }
}

#[inline(always)]
fn push_port_exhausted_v4() {
    if let Some(mut entry) = SESSION_EVENTS_V4.reserve::<SessionEvent4>(0) {
        let p = entry.as_mut_ptr();
        unsafe {
            // Non-zero flags sentinel on port=0 prevents LLVM from coalescing
            // writes into memset.
            p.cast::<u64>().write_volatile(0);
            p.cast::<u32>()
                .add(2)
                .write_volatile(u32::from_ne_bytes([0, 0, 0x00, 0x80]));
        }
        entry.submit(0);
    } else {
        let _ = GC_FLAGS.set(0, &1, 0);
    }
}

#[inline(always)]
fn push_port_exhausted_v6() {
    if let Some(mut entry) = SESSION_EVENTS_V6.reserve::<SessionEvent6>(0) {
        let p = entry.as_mut_ptr() as *mut u64;
        unsafe {
            core::ptr::write_volatile(p, 0);
            core::ptr::write_volatile(p.add(1), 0);
            core::ptr::write_volatile(p.add(2), u64::from_ne_bytes([0, 0, 0, 0, 0, 0, 0x00, 0x80]));
        }
        entry.submit(0);
    } else {
        let _ = GC_FLAGS.set(0, &1, 0);
    }
}

#[inline(always)]
pub fn ipv6_addr_diff(old_ip: &[u8; 16], new_ip: &[u8; 16]) -> Option<u32> {
    let mut old_w = [0u32; 4];
    let mut new_w = [0u32; 4];
    let mut i = 0;
    while i < 4 {
        old_w[i] = u32::from_ne_bytes([
            old_ip[i * 4],
            old_ip[i * 4 + 1],
            old_ip[i * 4 + 2],
            old_ip[i * 4 + 3],
        ]);
        new_w[i] = u32::from_ne_bytes([
            new_ip[i * 4],
            new_ip[i * 4 + 1],
            new_ip[i * 4 + 2],
            new_ip[i * 4 + 3],
        ]);
        i += 1;
    }
    let diff = unsafe { bpf_csum_diff(old_w.as_mut_ptr(), 16, new_w.as_mut_ptr(), 16, 0) };
    if diff < 0 { None } else { Some(diff as u32) }
}

/// Fix up the IPv4 header and UDP checksums after an address/port rewrite.
/// Must be the last packet access: the helpers may linearize the skb.
#[inline(always)]
pub fn fixup_csum_v4(
    ctx: &TcContext,
    ip_rel: usize,
    udp_rel: usize,
    old_ip: u32,
    new_ip: u32,
    old_port: u16,
    new_port: u16,
) -> bool {
    let l3_off = ip_rel + IPV4_CSUM_OFFSET;
    if ctx
        .skb
        .l3_csum_replace(l3_off, old_ip as u64, new_ip as u64, CSUM_FIELD_U32)
        .is_err()
    {
        return false;
    }

    let l4_off = udp_rel + UDP_CSUM_OFFSET;
    ctx.skb
        .l4_csum_replace(
            l4_off,
            old_ip as u64,
            new_ip as u64,
            BPF_F_MARK_MANGLED_0 | BPF_F_PSEUDO_HDR | CSUM_FIELD_U32,
        )
        .is_ok()
        && (old_port == new_port
            || ctx
                .skb
                .l4_csum_replace(
                    l4_off,
                    old_port as u64,
                    new_port as u64,
                    BPF_F_MARK_MANGLED_0 | CSUM_FIELD_U16,
                )
                .is_ok())
}

/// Fix up IPv4 header checksum for non-initial fragments.
#[inline(always)]
pub fn fixup_l3_v4(ctx: &TcContext, ip_rel: usize, old_ip: u32, new_ip: u32) -> bool {
    ctx.skb
        .l3_csum_replace(
            ip_rel + IPV4_CSUM_OFFSET,
            old_ip as u64,
            new_ip as u64,
            CSUM_FIELD_U32,
        )
        .is_ok()
}

#[inline(always)]
pub fn fixup_l3_id_v4(ctx: &TcContext, ip_rel: usize, old_id: u16, new_id: u16) -> bool {
    ctx.skb
        .l3_csum_replace(
            ip_rel + IPV4_CSUM_OFFSET,
            old_id as u64,
            new_id as u64,
            CSUM_FIELD_U16,
        )
        .is_ok()
}

/// Fix up IPv6 UDP checksum using `bpf_csum_diff` + `BPF_F_IPV6` so
/// `CHECKSUM_COMPLETE` `skb->csum` is preserved (IPv6 has no L3 header
/// checksum).
#[inline(always)]
pub fn fixup_csum_v6(
    ctx: &TcContext,
    udp_rel: usize,
    old_ip: &[u8; 16],
    new_ip: &[u8; 16],
    old_port: u16,
    new_port: u16,
) -> bool {
    let l4_off = udp_rel + UDP_CSUM_OFFSET;
    let Some(diff) = ipv6_addr_diff(old_ip, new_ip) else {
        return false;
    };

    if ctx
        .skb
        .l4_csum_replace(
            l4_off,
            0,
            diff as u64,
            BPF_F_MARK_MANGLED_0 | BPF_F_PSEUDO_HDR | BPF_F_IPV6,
        )
        .is_err()
    {
        return false;
    }

    old_port == new_port
        || ctx
            .skb
            .l4_csum_replace(
                l4_off,
                old_port as u64,
                new_port as u64,
                BPF_F_MARK_MANGLED_0 | CSUM_FIELD_U16,
            )
            .is_ok()
}

#[inline(always)]
pub fn port_reserved_state(reserved: &Array<u16>, port: u16) -> u16 {
    reserved.get(port as u32).copied().unwrap_or(0)
}

#[inline(always)]
pub fn port_is_reserved(reserved: &Array<u16>, port: u16) -> bool {
    flowcone_common::reserved_state_is_reserved(port_reserved_state(reserved, port))
}

// FETCH atomics provide acquire/release ordering in the BPF JITs (including
// arm64); non-fetch OR/AND are relaxed there. Publication must precede the set,
// and a clear must precede its fresh IB/reserved lookups. Discard the old word.
#[inline(always)]
unsafe fn bitmap_set_ptr(p: *mut u64, mask: u64) {
    unsafe {
        core::arch::asm!(
            "{mask} = atomic_fetch_or((u64 *)({p} + 0), {mask})",
            p = in(reg) p,
            mask = inout(reg) mask => _,
        );
    }
}

#[inline(always)]
pub fn bitmap_set_bit(map: &Array<u64>, slot: u32, mask: u64) {
    if let Some(p) = map.get_ptr_mut(slot) {
        unsafe { bitmap_set_ptr(p, mask) };
    }
}

#[inline(always)]
unsafe fn bitmap_clear_ptr(p: *mut u64, mask: u64) {
    let neg = !mask;
    unsafe {
        core::arch::asm!(
            "{neg} = atomic_fetch_and((u64 *)({p} + 0), {neg})",
            p = in(reg) p,
            neg = inout(reg) neg => _,
        );
    }
}

macro_rules! impl_release_port {
    ($name:ident, $reserved:ident, $inbound:ident, $even:ident, $odd:ident) => {
        #[inline(always)]
        pub fn $name(port: u16) {
            let (is_even, slot, mask) = flowcone_common::port_to_bitmap_coords(port);
            let map = if is_even { &$even } else { &$odd };
            let Some(bitmap) = map.get_ptr_mut(slot) else {
                return;
            };
            unsafe { bitmap_clear_ptr(bitmap, mask) };
            // Deletion does not reserve this key: another generation can already
            // own it. Recheck after clearing, never through the deleted value's
            // pointer. Even a retired value still blocks NOEXIST until removed.
            // Publishers also set after insertion, covering an insertion after
            // this lookup. Short-lived false-free bits are only candidate hints.
            if $inbound.get_ptr(&port).is_some() || port_is_reserved(&$reserved, port) {
                unsafe { bitmap_set_ptr(bitmap, mask) };
            }
        }
    };
}

impl_release_port!(
    release_port_v4,
    RESERVED_V4,
    INBOUND_BINDINGS_V4,
    BITMAP_EVEN_V4,
    BITMAP_ODD_V4
);
impl_release_port!(
    release_port_v6,
    RESERVED_V6,
    INBOUND_BINDINGS_V6,
    BITMAP_EVEN_V6,
    BITMAP_ODD_V6
);

pub(crate) trait BindingOps: Copy {
    type Ip: Copy;
    type Key: Copy;
    fn new(ip: &Self::Ip, port: u16, meta: u16, last_seen: u32) -> Self;
    fn read_ip(val: *const Self) -> Self::Ip;
    fn port_meta_ptr(val: *mut Self) -> *mut u32;
    fn lease_ptr(val: *mut Self) -> *mut u64;
    fn reserved_meta_val(val: *const Self) -> u16;
    fn matches_key(val: *const Self, key: &Self::Key) -> bool;
    fn endpoint_key(val: *const Self) -> Self::Key;
    fn notify_retired(key: &Self::Key, port: u16);
}

impl BindingOps for BindingValue4 {
    type Ip = u32;
    type Key = EndpointKey4;
    #[inline(always)]
    fn new(ip: &u32, port: u16, meta: u16, last_seen: u32) -> Self {
        Self {
            ip: *ip,
            port,
            meta,
            last_seen,
            lease_state: if meta & BINDING_FLAG_SHORT_LIVED == 0 {
                LEASE_LONG_LIVED
            } else {
                0
            },
        }
    }
    #[inline(always)]
    fn read_ip(val: *const Self) -> u32 {
        unsafe { (*val).ip }
    }
    #[inline(always)]
    fn port_meta_ptr(val: *mut Self) -> *mut u32 {
        unsafe { core::ptr::addr_of_mut!((*val).port).cast::<u32>() }
    }
    #[inline(always)]
    fn lease_ptr(val: *mut Self) -> *mut u64 {
        unsafe { core::ptr::addr_of_mut!((*val).last_seen).cast::<u64>() }
    }
    #[inline(always)]
    fn reserved_meta_val(val: *const Self) -> u16 {
        unsafe { (*val).reserved_meta() }
    }
    #[inline(always)]
    fn matches_key(val: *const Self, key: &EndpointKey4) -> bool {
        unsafe { (*val).ip == key.ip && (*val).port == key.port }
    }
    #[inline(always)]
    fn endpoint_key(val: *const Self) -> EndpointKey4 {
        unsafe {
            EndpointKey4 {
                ip: (*val).ip,
                port: (*val).port,
                _pad: 0,
            }
        }
    }
    #[inline(always)]
    fn notify_retired(key: &EndpointKey4, port: u16) {
        push_event_v4(key, port, SESSION_EVENT_RETIRED);
    }
}

impl BindingOps for BindingValue6 {
    type Ip = [u8; 16];
    type Key = EndpointKey6;
    #[inline(always)]
    fn new(ip: &[u8; 16], port: u16, meta: u16, last_seen: u32) -> Self {
        let mut out = core::mem::MaybeUninit::<Self>::uninit();
        let p = out.as_mut_ptr();
        unsafe {
            copy_ipv6(&mut (*p).ip, ip);
            (*p).port = port;
            (*p).meta = meta;
            (*p)._pad = 0;
            (*p).last_seen = last_seen;
            (*p).lease_state = if meta & BINDING_FLAG_SHORT_LIVED == 0 {
                LEASE_LONG_LIVED
            } else {
                0
            };
            out.assume_init()
        }
    }
    #[inline(always)]
    fn read_ip(val: *const Self) -> [u8; 16] {
        let mut out = [0u8; 16];
        copy_ipv6(&mut out, unsafe { &(*val).ip });
        out
    }
    #[inline(always)]
    fn port_meta_ptr(val: *mut Self) -> *mut u32 {
        unsafe { core::ptr::addr_of_mut!((*val).port).cast::<u32>() }
    }
    #[inline(always)]
    fn lease_ptr(val: *mut Self) -> *mut u64 {
        unsafe { core::ptr::addr_of_mut!((*val).last_seen).cast::<u64>() }
    }
    #[inline(always)]
    fn reserved_meta_val(val: *const Self) -> u16 {
        unsafe { (*val).reserved_meta() }
    }
    #[inline(always)]
    fn matches_key(val: *const Self, key: &EndpointKey6) -> bool {
        unsafe { (*val).port == key.port && ipv6_eq(&(*val).ip, &key.ip) }
    }
    #[inline(always)]
    fn endpoint_key(val: *const Self) -> EndpointKey6 {
        let mut key = EndpointKey6 {
            ip: [0; 16],
            port: unsafe { (*val).port },
            _pad: 0,
        };
        copy_ipv6(&mut key.ip, unsafe { &(*val).ip });
        key
    }
    #[inline(always)]
    fn notify_retired(key: &EndpointKey6, port: u16) {
        push_event_v6(key, port, SESSION_EVENT_RETIRED);
    }
}

/// The CAS winner retires the node and schedules directed collection.
/// Only the gated collector unlinks it; GP2 drains old pointers before reuse.
#[inline(always)]
pub(crate) fn claim_retired<V: BindingOps>(val: *mut V, expected: u64) -> bool {
    lease_phase(expected) == LEASE_ACTIVE
        && unsafe {
            atomic_cmpxchg_u64(
                V::lease_ptr(val),
                expected,
                lease_with_phase(expected, LEASE_RETIRED),
            ) == expected
        }
}

#[inline(always)]
pub(crate) fn report_gc_retry() {
    let _ = GC_FLAGS.set(0, &1, 0);
}

/// Refresh only the authoritative IB clock. In steady state this is one lease
/// load and the existing lazy age comparison; CAS is only paid when due.
#[inline(always)]
fn refresh_inbound_lease<V: BindingOps>(
    val: *mut V,
    now: u32,
    timeout: u32,
    promote: bool,
) -> Option<u64> {
    let ptr = V::lease_ptr(val);
    let mut before = unsafe { atomic_load_u64(ptr) };
    let mut attempts = 0;
    loop {
        if lease_phase(before) != LEASE_ACTIVE {
            return None;
        }
        let short = lease_state(before) & LEASE_LONG_LIVED == 0;
        let refresh = flowcone_common::last_seen_refresh_interval_sec(timeout, short);
        let age = now.wrapping_sub(lease_seen(before));
        let due = (age as i32) >= refresh as i32;
        let promote_now = promote && short;
        if !due && !promote_now {
            return Some(before);
        }
        let state = lease_state(before) | if promote { LEASE_LONG_LIVED } else { 0 };
        let next = pack_lease(if due { now } else { lease_seen(before) }, state);
        let previous = unsafe { atomic_cmpxchg_u64(ptr, before, next) };
        if previous == before {
            return Some(next);
        }
        if lease_phase(previous) != LEASE_ACTIVE {
            return None;
        }
        if !promote || lease_state(previous) & LEASE_LONG_LIVED != 0 {
            // Another packet refreshed the same immutable IB node. Adopt its
            // newer clock; never backdate it or revive a collector's RETIRED.
            return Some(previous);
        }
        // Promotion changes the authoritative class in the very same CAS as
        // its clock. A short-class refresh alone cannot satisfy promotion.
        before = previous;
        attempts += 1;
        if attempts >= 4 {
            return None;
        }
    }
}

#[inline(always)]
pub fn refresh_inbound_v4(target: *mut BindingValue4, now: u32, timeout: u32) -> bool {
    refresh_inbound_lease(target, now, timeout, false).is_some()
}

#[inline(always)]
pub fn refresh_inbound_v6(target: *mut BindingValue6, now: u32, timeout: u32) -> bool {
    refresh_inbound_lease(target, now, timeout, false).is_some()
}

/// Retire without unlinking. Only the gated control-plane batch may recycle
/// binding nodes; even NO_PREALLOC hashes can immediately reuse a freed node.
/// False means the bitmap remains occupied until that controlled unlink.
#[inline(always)]
fn retire_inbound<V: BindingOps>(
    _map: &HashMap<u16, V>,
    port: u16,
    val: *mut V,
    lease: u64,
    _bitmaps: (&Array<u64>, &Array<u64>),
) -> bool {
    if claim_retired(val, lease) {
        V::notify_retired(&V::endpoint_key(val), port);
    }
    false
}

/// A failed publisher leaves a targeted port-zero tombstone. It must not free
/// its node while any invocation can still hold a pointer into the map.
#[inline(always)]
fn retire_pending_outbound<V: BindingOps>(
    _map: &HashMap<V::Key, V>,
    key: &V::Key,
    val: *mut V,
    pending: u64,
) {
    if lease_phase(pending) == LEASE_PENDING
        && unsafe {
            atomic_cmpxchg_u64(
                V::lease_ptr(val),
                pending,
                lease_with_phase(pending, LEASE_RETIRED),
            ) == pending
        }
    {
        V::notify_retired(key, 0);
    } else {
        report_gc_retry();
    }
}

macro_rules! impl_pick_bitmap_port {
    ($fn_name:ident, $even_map:ident, $odd_map:ident, $cache:ident) => {
        #[inline(never)]
        fn $fn_name(is_even: bool, start_off: u32, stride: u32, min_max: u32) -> u16 {
            let min = (min_max & 0xffff) as u16;
            let max = (min_max >> 16) as u16;
            let min_slot = (min as u32) / 128;
            let max_slot = (max as u32) / 128;
            let span = max_slot - min_slot + 1;

            let map = if is_even { &$even_map } else { &$odd_map };
            let parity_off = if is_even { 0u32 } else { 1u32 };

            let mut off = start_off;
            let mut hit_slot = 0u32;
            let mut found = false;
            let mut step = 0u32;
            while step < PROBE_SLOTS_PER_PARITY {
                let slot = (min_slot + off) & 0x1ff;
                if let Some(p) = map.get_ptr_mut(slot)
                    && unsafe { core::ptr::read_volatile(p) } != !0u64
                {
                    hit_slot = slot;
                    found = true;
                    break;
                }
                off += stride;
                if off >= span {
                    off -= span;
                }
                step += 1;
            }
            if !found {
                return 0;
            }
            let slot = hit_slot & 0x1ff;
            let Some(p) = map.get_ptr_mut(slot) else {
                return 0;
            };
            let val = unsafe { core::ptr::read_volatile(p) };
            if val == !0u64 {
                return 0;
            }
            let avail = !val;
            let free_bit = avail.trailing_zeros();
            let base_port = (slot * 128 + parity_off) as u16;
            let port = base_port + (free_bit as u16 * 2);
            let range_len = max.saturating_sub(min);
            if port.wrapping_sub(min) <= range_len {
                let mut claim_mask = 1u64 << free_bit;
                let mut sibling_port = 0u16;
                if range_len >= 256 {
                    let rem = avail & !claim_mask;
                    if rem != 0 {
                        let bit2 = rem.trailing_zeros();
                        let cand2 = base_port + (bit2 as u16 * 2);
                        if cand2.wrapping_sub(min) <= range_len {
                            claim_mask |= 1u64 << bit2;
                            sibling_port = cand2;
                        }
                    }
                }
                let prev = unsafe { atomic_cmpxchg_u64(p, val, val | claim_mask) };
                if prev == val {
                    if sibling_port != 0
                        && let Some(cptr) = $cache.get_ptr_mut(0)
                    {
                        unsafe {
                            if (*cptr).min_port != min || (*cptr).max_port != max {
                                (*cptr).count = 0;
                                (*cptr).min_port = min;
                                (*cptr).max_port = max;
                            }
                            let idx = (*cptr).count as usize;
                            if idx < PER_CPU_PORT_CACHE_CAP {
                                (*cptr).ports[idx] = sibling_port;
                                (*cptr).count = (idx + 1) as u16;
                            }
                        }
                    }
                    return port;
                }
                if prev != !0u64 {
                    let fb = (!prev).trailing_zeros();
                    let fallback = base_port + (fb as u16 * 2);
                    if fallback.wrapping_sub(min) <= range_len
                        && unsafe { atomic_cmpxchg_u64(p, prev, prev | (1u64 << fb)) } == prev
                    {
                        return fallback;
                    }
                }
            }
            0
        }
    };
}

impl_pick_bitmap_port!(
    pick_bitmap_port_v4,
    BITMAP_EVEN_V4,
    BITMAP_ODD_V4,
    LOCAL_PORT_CACHE_V4
);
impl_pick_bitmap_port!(
    pick_bitmap_port_v6,
    BITMAP_EVEN_V6,
    BITMAP_ODD_V6,
    LOCAL_PORT_CACHE_V6
);

// Only constructed after the exact/cache/short-probe paths fail. bpf_loop keeps
// the complete search out of both the packet hot path and verifier loop unrolling.
struct PortScan<'a, Ip, Value> {
    ctx: &'a TcContext,
    wan_ip: Ip,
    in_val: &'a Value,
    min: u16,
    max: u16,
    start_slot: u32,
    span: u32,
    stride: u32,
    off: u32,
    want_even: bool,
    allocated: u64,
    free: u64,
    slot: u32,
    even: bool,
}

macro_rules! impl_alloc_port {
    (
        $fn_name:ident,
        $exact_name:ident,
        $claim_name:ident,
        $slow_name:ident,
        $scan_name:ident,
        $bit_name:ident,
        $release_name:ident,
        $val_ty:ty,
        $wan_arg_ty:ty,
        $sk_busy_fn:ident,
        $even_map:ident,
        $odd_map:ident,
        $cache:ident,
        $reserved_map:ident,
        $inbound_map:ident,
        $pick_slot:ident,
        $push_exhausted:ident,
        $backoff_map:ident,
        $epoch_index:expr
    ) => {
        #[inline(never)]
        pub fn $exact_name(
            ctx: &TcContext,
            wan_ip: $wan_arg_ty,
            port: u16,
            min_max: u32,
            in_val: &$val_ty,
        ) -> u32 {
            let min = (min_max & 0xffff) as u16;
            let max = (min_max >> 16) as u16;
            if port < min || port > max {
                return 0;
            }
            let (is_even, slot, mask) = flowcone_common::port_to_bitmap_coords(port);
            let map = if is_even { &$even_map } else { &$odd_map };
            let res_state = port_reserved_state(&$reserved_map, port);
            if flowcone_common::reserved_state_is_reserved(res_state)
                || $sk_busy_fn(ctx, wan_ip, u16::to_be(port))
            {
                bitmap_set_bit(map, slot, mask);
                return 0;
            }
            let mut cand = *in_val;
            cand.set_reserved_epoch(res_state);
            if $inbound_map.insert(&port, &cand, BPF_NOEXIST).is_ok() {
                bitmap_set_bit(map, slot, mask);
                return ((res_state as u32) << 16) | (port as u32);
            }
            0
        }

        #[inline(never)]
        pub fn $claim_name(
            ctx: &TcContext,
            wan_ip: $wan_arg_ty,
            port: u16,
            in_val: &$val_ty,
        ) -> u32 {
            let res_state = port_reserved_state(&$reserved_map, port);
            if flowcone_common::reserved_state_is_reserved(res_state)
                || $sk_busy_fn(ctx, wan_ip, u16::to_be(port))
            {
                return 0;
            }
            let mut cand = *in_val;
            cand.set_reserved_epoch(res_state);
            match $inbound_map.insert(&port, &cand, BPF_NOEXIST) {
                Ok(()) => {
                    // A cache/bitmap preclaim can outlive reconciliation. Publish
                    // the bit after IB insertion, just like the exact/scan paths.
                    let (is_even, slot, mask) = flowcone_common::port_to_bitmap_coords(port);
                    let map = if is_even { &$even_map } else { &$odd_map };
                    bitmap_set_bit(map, slot, mask);
                    ((res_state as u32) << 16) | (port as u32)
                }
                Err(err) => {
                    if err != EEXIST_ERR {
                        $release_name(port);
                    }
                    0
                }
            }
        }

        // The bitmap is a candidate filter; inbound NOEXIST is the ownership
        // operation. A collision must advance to another candidate, not fail
        // the allocation while other ports in this word remain available.
        fn $bit_name(index: u32, raw: *mut core::ffi::c_void) -> i64 {
            // SAFETY: both contexts remain on live stack frames throughout the
            // synchronous bpf_loop helpers; index selects one of the 64 bits.
            let scan = unsafe { &mut *raw.cast::<PortScan<'_, $wan_arg_ty, $val_ty>>() };
            let mask = 1u64 << (index & 63);
            if scan.free & mask == 0 {
                return 0;
            }
            let port = ((scan.slot as u16) << 7)
                + ((index & 63) as u16 * 2)
                + if scan.even { 0 } else { 1 };
            if port < scan.min || port > scan.max {
                return 0;
            }
            let map = if scan.even { &$even_map } else { &$odd_map };
            let res_state = port_reserved_state(&$reserved_map, port);
            if flowcone_common::reserved_state_is_reserved(res_state)
                || $sk_busy_fn(scan.ctx, scan.wan_ip, u16::to_be(port))
            {
                bitmap_set_bit(map, scan.slot, mask);
                return 0;
            }
            let mut cand = *scan.in_val;
            cand.set_reserved_epoch(res_state);
            match $inbound_map.insert(&port, &cand, BPF_NOEXIST) {
                Ok(()) => {
                    bitmap_set_bit(map, scan.slot, mask);
                    scan.allocated = ((res_state as u64) << 16) | (port as u64);
                    1
                }
                // Leave a concurrent owner's bitmap/cache state alone.
                Err(EEXIST_ERR) => 0,
                Err(_) => {
                    scan.allocated = PORT_SCAN_ABORTED;
                    1 // Scanning cannot repair a map/resource error.
                }
            }
        }

        fn $scan_name(index: u32, raw: *mut core::ffi::c_void) -> i64 {
            // Derive the word directly from the callback index: mutable loop
            // cursors cause verifier state growth across callback invocations.
            let scan = unsafe { &mut *raw.cast::<PortScan<'_, $wan_arg_ty, $val_ty>>() };
            let off = (scan.off + (index >> 1) * scan.stride) % scan.span;
            let slot = scan.start_slot + off;
            let even = if index & 1 == 0 {
                scan.want_even
            } else {
                !scan.want_even
            };
            let map = if even { &$even_map } else { &$odd_map };
            let Some(ptr) = map.get_ptr(slot) else {
                scan.allocated = PORT_SCAN_ABORTED;
                return 1;
            };
            let free = !unsafe { core::ptr::read_volatile(ptr) };
            if free == 0 {
                return 0;
            }
            scan.free = free;
            scan.slot = slot;
            scan.even = even;
            // Each word has at most 64 candidates. A helper loop keeps candidate
            // retries bounded without multiplying verifier branch states.
            let visited = unsafe { bpf_loop(64, $bit_name as *mut core::ffi::c_void, raw, 0) };
            // The nested callback mutably borrows the same context. End the
            // outer borrow before the helper and reborrow after it returns.
            let scan = unsafe { &mut *raw.cast::<PortScan<'_, $wan_arg_ty, $val_ty>>() };
            if visited != 64 && scan.allocated == 0 {
                scan.allocated = PORT_SCAN_ABORTED;
            }
            if scan.allocated != 0 { 1 } else { 0 }
        }

        #[inline(always)]
        fn $slow_name(
            ctx: &TcContext,
            wan_ip: $wan_arg_ty,
            min_max: u32,
            seed: u32,
            in_val: &$val_ty,
        ) -> u64 {
            let min = (min_max & 0xffff) as u16;
            let max = (min_max >> 16) as u16;
            let start_slot = (min >> 7) as u32;
            let span = (max >> 7) as u32 - start_slot + 1;
            let mut scan = PortScan {
                ctx,
                wan_ip,
                in_val,
                min,
                max,
                start_slot,
                span,
                stride: flowcone_common::port_probe_stride(span, PROBE_SLOTS_PER_PARITY),
                off: seed >> 1,
                want_even: (seed & 1) == 0,
                allocated: 0,
                free: 0,
                slot: 0,
                even: false,
            };
            // SAFETY: span <= PORT_BITMAP_SLOTS, callback returns only 0/1,
            // and neither callback nor context outlives this synchronous helper.
            let visited = unsafe {
                bpf_loop(
                    span * 2,
                    $scan_name as *mut core::ffi::c_void,
                    (&mut scan as *mut PortScan<'_, $wan_arg_ty, $val_ty>).cast(),
                    0,
                )
            };
            if visited != (span * 2) as i64 && scan.allocated == 0 {
                PORT_SCAN_ABORTED
            } else {
                scan.allocated
            }
        }

        #[inline(never)]
        pub fn $fn_name(
            ctx: &TcContext,
            wan_ip: $wan_arg_ty,
            pref: u16,
            min_max: u32,
            in_val: &$val_ty,
        ) -> u32 {
            let min = (min_max & 0xffff) as u16;
            let max = (min_max >> 16) as u16;
            if min == 0 || min > max {
                return 0;
            }
            let exact = $exact_name(ctx, wan_ip, pref, min_max, in_val);
            if exact != 0 {
                return exact;
            }

            if max.saturating_sub(min) >= 256
                && let Some(cptr) = $cache.get_ptr_mut(0)
            {
                let cached = unsafe {
                    if (*cptr).min_port == min && (*cptr).max_port == max && (*cptr).count > 0 {
                        let next_idx = ((*cptr).count - 1) as usize;
                        (*cptr).count = next_idx as u16;
                        (*cptr).ports[next_idx & (PER_CPU_PORT_CACHE_CAP - 1)]
                    } else {
                        0
                    }
                };
                if cached != 0 {
                    let claimed = $claim_name(ctx, wan_ip, cached, in_val);
                    if claimed != 0 {
                        return claimed;
                    }
                    unsafe {
                        (*cptr).count = 0;
                    }
                }
            }

            let min_slot = (min as u32) / 128;
            let max_slot = (max as u32) / 128;
            let span = max_slot - min_slot + 1;
            let stride = flowcone_common::port_probe_stride(span, PROBE_SLOTS_PER_PARITY);

            let pref_even = (pref & 1) == 0;
            let rnd = unsafe { aya_ebpf::helpers::bpf_get_prandom_u32() };
            let start_off = rnd % span;

            let mut cand_port = $pick_slot(pref_even, start_off, stride, min_max);
            if cand_port == 0 {
                cand_port = $pick_slot(!pref_even, start_off, stride, min_max);
            }

            if cand_port != 0 {
                let claimed = $claim_name(ctx, wan_ip, cand_port, in_val);
                if claimed != 0 {
                    return claimed;
                }
            }

            let seed = (start_off << 1) | ((!pref_even) as u32);
            // Snapshot before scanning: reclamation racing this scan must also
            // invalidate a failure that is only published after reclamation.
            let epoch = allocation_retry_epoch($epoch_index);
            let claimed = $slow_name(ctx, wan_ip, min_max, seed, in_val);
            if claimed != 0 {
                return claimed as u32;
            }
            // Only a complete scan with no port starts a cooldown. Invalid pool
            // bounds, contention before allocation, and scan errors do not.
            record_allocation_scan_failure(&$backoff_map, epoch);

            if let Some(p) = PORT_FLAGS.get_ptr_mut(0) {
                unsafe {
                    if atomic_load_u32(p) == 0 && atomic_cmpxchg_u32(p, 0, 1) == 0 {
                        $push_exhausted();
                    }
                }
            }
            0
        }
    };
}

impl_alloc_port!(
    alloc_port_v4,
    try_alloc_exact_v4,
    claim_picked_port_v4,
    scan_ports_v4,
    scan_port_word_v4,
    scan_port_bit_v4,
    release_port_v4,
    BindingValue4,
    &u32,
    host_udp_port_in_use_v4,
    BITMAP_EVEN_V4,
    BITMAP_ODD_V4,
    LOCAL_PORT_CACHE_V4,
    RESERVED_V4,
    INBOUND_BINDINGS_V4,
    pick_bitmap_port_v4,
    push_port_exhausted_v4,
    ALLOC_BACKOFF_V4,
    ALLOC_RETRY_EPOCH_V4_INDEX
);

impl_alloc_port!(
    alloc_port_v6,
    try_alloc_exact_v6,
    claim_picked_port_v6,
    scan_ports_v6,
    scan_port_word_v6,
    scan_port_bit_v6,
    release_port_v6,
    BindingValue6,
    &[u8; 16],
    host_udp_port_in_use_v6,
    BITMAP_EVEN_V6,
    BITMAP_ODD_V6,
    LOCAL_PORT_CACHE_V6,
    RESERVED_V6,
    INBOUND_BINDINGS_V6,
    pick_bitmap_port_v6,
    push_port_exhausted_v6,
    ALLOC_BACKOFF_V6,
    ALLOC_RETRY_EPOCH_V6_INDEX
);

macro_rules! impl_lookup_inbound {
    ($fn_name:ident, $val_ty:ty, $reserved_map:ident, $inbound_map:ident, $release_fn:ident,
        $even_map:ident, $odd_map:ident) => {
        #[inline(always)]
        pub fn $fn_name(ext_port: u16) -> Option<*mut $val_ty> {
            let target = $inbound_map.get_ptr_mut(&ext_port)?;
            let res_state = port_reserved_state(&$reserved_map, ext_port);
            let meta = unsafe { (*target).reserved_meta() };
            if !flowcone_common::binding_matches_reserved(res_state, meta) {
                let lease = unsafe { atomic_load_u64(<$val_ty as BindingOps>::lease_ptr(target)) };
                if retire_inbound(
                    &$inbound_map,
                    ext_port,
                    target,
                    lease,
                    (&$even_map, &$odd_map),
                ) {
                    $release_fn(ext_port);
                }
                return None;
            }
            Some(target)
        }
    };
}

impl_lookup_inbound!(
    lookup_inbound_v4,
    BindingValue4,
    RESERVED_V4,
    INBOUND_BINDINGS_V4,
    release_port_v4,
    BITMAP_EVEN_V4,
    BITMAP_ODD_V4
);
impl_lookup_inbound!(
    lookup_inbound_v6,
    BindingValue6,
    RESERVED_V6,
    INBOUND_BINDINGS_V6,
    release_port_v6,
    BITMAP_EVEN_V6,
    BITMAP_ODD_V6
);

enum OutboundInspect<V> {
    Missing,
    Busy,
    Valid(u16),
    Stale {
        val: *mut V,
        lease: u64,
        pm1: u32,
        cur_port: u16,
        ip_matches: bool,
        res_state: u16,
    },
}

const OUTBOUND_PREPARED: u32 = 1 << 16;

// A single mutable argument prevents LLVM argument promotion from exceeding
// BPF's five-register ABI. Keep map pointers in their own stack slot, never in
// an enum union shared with a scalar return value.
struct OutboundPreparation<'a, V: BindingOps> {
    cfg: &'a GlobalConfig,
    ep_key: &'a V::Key,
    port_flags: u32,
    now: u32,
    owner: *mut V,
    pending: u64,
}

#[derive(Clone, Copy)]
struct OutboundRefresh {
    now: u32,
    timeout_sec: u32,
    is_short_lived: bool,
}

#[inline(always)]
fn inspect_outbound_binding<V, IpEq>(
    ob_map: &HashMap<V::Key, V>,
    ib_map: &HashMap<u16, V>,
    reserved_map: &Array<u16>,
    ep_key: &V::Key,
    wan_ip: &V::Ip,
    ip_eq: IpEq,
    refresh: OutboundRefresh,
) -> OutboundInspect<V>
where
    V: BindingOps,
    IpEq: FnOnce(&V::Ip, &V::Ip) -> bool,
{
    let Some(val) = ob_map.get_ptr_mut(ep_key) else {
        return OutboundInspect::Missing;
    };
    // Snapshot the phase BEFORE reading port/IP. This node publishes its port
    // once, and any replaced/removed node is permanently Pending/Retired.
    let lease_ptr = V::lease_ptr(val);
    let lease = unsafe { atomic_load_u64(lease_ptr) };
    if lease_phase(lease) != LEASE_ACTIVE {
        return OutboundInspect::Busy;
    }
    let pm_ptr = V::port_meta_ptr(val);
    let pm1 = unsafe { atomic_load_u32(pm_ptr) };
    let (cur_port_be, cur_meta) = unpack_port_meta(pm1);
    if cur_port_be == 0 {
        return OutboundInspect::Busy;
    }
    let cur_ip = V::read_ip(val);
    if unsafe { atomic_load_u32(pm_ptr) } != pm1 {
        return OutboundInspect::Busy;
    }
    let cur_port = u16::from_be(cur_port_be);
    let ip_matches = ip_eq(&cur_ip, wan_ip);
    let res_state = port_reserved_state(reserved_map, cur_port);
    if ip_matches && flowcone_common::binding_matches_reserved(res_state, cur_meta) {
        let refresh_sec = flowcone_common::last_seen_refresh_interval_sec(
            refresh.timeout_sec,
            refresh.is_short_lived && (lease_state(lease) & LEASE_LONG_LIVED) == 0,
        );
        let age = refresh.now.wrapping_sub(lease_seen(lease));
        let promote = !refresh.is_short_lived && (lease_state(lease) & LEASE_LONG_LIVED) == 0;
        if !promote && (age as i32) < refresh_sec as i32 {
            // No second map lookup or RMW on ordinary, non-due game packets.
            return OutboundInspect::Valid(cur_port_be);
        }
        if let Some(in_val) = ib_map.get_ptr_mut(&cur_port) {
            let ib_lease = unsafe { atomic_load_u64(V::lease_ptr(in_val)) };
            let ib_pm_ptr = V::port_meta_ptr(in_val);
            let ib_pm = unsafe { atomic_load_u32(ib_pm_ptr) };
            let (_, ib_meta) = unpack_port_meta(ib_pm);
            if lease_phase(ib_lease) == LEASE_ACTIVE
                && V::matches_key(in_val, ep_key)
                && flowcone_common::binding_matches_reserved(res_state, ib_meta)
            {
                if let Some(canonical) =
                    refresh_inbound_lease(in_val, now_sec(), refresh.timeout_sec, promote)
                {
                    if promote && (ib_meta & BINDING_FLAG_SHORT_LIVED) != 0 {
                        let (ib_port, _) = unpack_port_meta(ib_pm);
                        let _ = unsafe {
                            atomic_cmpxchg_u32(
                                ib_pm_ptr,
                                ib_pm,
                                pack_port_meta(ib_port, ib_meta & !BINDING_FLAG_SHORT_LIVED),
                            )
                        };
                    }
                    // Never invent a newer OB time. IB is the only authority
                    // the collector may retire, including inbound-only games.
                    let next = pack_lease(
                        lease_seen(canonical),
                        lease_state(lease) | (lease_state(canonical) & LEASE_LONG_LIVED),
                    );
                    let previous = unsafe { atomic_cmpxchg_u64(lease_ptr, lease, next) };
                    if previous != lease
                        && (lease_phase(previous) != LEASE_ACTIVE
                            || (unsafe { atomic_load_u32(pm_ptr) }
                                & !pack_port_meta(0, BINDING_FLAG_SHORT_LIVED))
                                != (pm1 & !pack_port_meta(0, BINDING_FLAG_SHORT_LIVED)))
                    {
                        return OutboundInspect::Busy;
                    }
                    if promote {
                        let _ = unsafe {
                            atomic_cmpxchg_u32(
                                pm_ptr,
                                pm1,
                                pack_port_meta(cur_port_be, cur_meta & !BINDING_FLAG_SHORT_LIVED),
                            )
                        };
                    }
                    return OutboundInspect::Valid(cur_port_be);
                }
                if lease_phase(unsafe { atomic_load_u64(V::lease_ptr(in_val)) }) == LEASE_ACTIVE {
                    return OutboundInspect::Busy;
                }
            }
        }
        // A missing/retired/wrong IB is not a valid OB hit. The replacement
        // owner must rebuild; ordinary packets never resurrect an old pointer.
    }
    OutboundInspect::Stale {
        val,
        lease,
        pm1,
        cur_port,
        ip_matches,
        res_state,
    }
}

/// Insert a private OB node before allocating its IB. A Pending loser owns
/// neither node, so it must never clean up another publisher's allocation.
#[inline(always)]
fn insert_pending_outbound<V: BindingOps>(
    map: &HashMap<V::Key, V>,
    key: &V::Key,
    ip: &V::Ip,
    meta: u16,
) -> Option<(*mut V, u64)> {
    let now = now_sec();
    let pending = pack_lease(
        now,
        LEASE_PENDING
            | if meta & BINDING_FLAG_SHORT_LIVED == 0 {
                LEASE_LONG_LIVED
            } else {
                0
            },
    );
    let mut candidate = V::new(ip, 0, meta, now);
    unsafe {
        V::lease_ptr(&mut candidate).write(pending);
    }
    match map.insert(key, &candidate, BPF_NOEXIST) {
        Ok(()) => match map.get_ptr_mut(key) {
            Some(val) => Some((val, pending)),
            None => {
                report_gc_retry();
                None
            }
        },
        Err(EEXIST_ERR) => None,
        Err(_) => {
            report_gc_retry();
            None
        }
    }
}

// A writable result keeps LLVM from promoting IPv6 fields into more than
// five BPF call arguments, while preserving local subprogram verification.
struct MappingRequest<'a, Ip> {
    ctx: &'a TcContext,
    cfg: &'a GlobalConfig,
    src_ip: &'a Ip,
    port_flags: u32,
    now: u32,
    result: u16,
}

macro_rules! impl_get_or_create_mapping {
    (
        $fn_name:ident,
        $cold_name:ident,
        $lookup_name:ident,
        $prepare_name:ident,
        $ip_ty:ty,
        $key_ty:ty,
        $val_ty:ty,
        $ob_map:ident,
        $ib_map:ident,
        $reserved_map:ident,
        $even_map:ident,
        $odd_map:ident,
        $alloc_fn:ident,
        $try_exact_fn:ident,
        $release_fn:ident,
        $push_event:ident,
        $make_key:expr,
        $ip_eq:expr,
        $wan_ip:ident,
        $min_port:expr,
        $max_port:expr,
        $backoff_map:ident,
        $epoch_index:expr
    ) => {
        #[inline(always)]
        pub fn $lookup_name(
            cfg: &GlobalConfig,
            src_ip: $ip_ty,
            src_port: u16,
            now: u32,
            is_short_lived: bool,
        ) -> Option<u16> {
            let ep_key: $key_ty = $make_key(&src_ip, src_port);
            match inspect_outbound_binding(
                &$ob_map,
                &$ib_map,
                &$reserved_map,
                &ep_key,
                &cfg.$wan_ip,
                $ip_eq,
                OutboundRefresh {
                    now,
                    timeout_sec: cfg.timeout_sec,
                    is_short_lived,
                },
            ) {
                OutboundInspect::Valid(port) => Some(port),
                _ => None,
            }
        }

        // Prepare/retire an OB before entering the deeper port allocation chain.
        // Ordinary packet lookup stays inlined; these temporaries are cold only.
        #[inline(never)]
        fn $prepare_name(preparation: &mut OutboundPreparation<'_, $val_ty>) -> u32 {
            let cfg = preparation.cfg;
            let ep_key = preparation.ep_key;
            let now = preparation.now;
            let is_short_lived = (preparation.port_flags >> 16) != 0;
            let flags = if is_short_lived {
                BINDING_FLAG_SHORT_LIVED
            } else {
                0
            };
            let wan_ip = &cfg.$wan_ip;
            let inspect = || {
                inspect_outbound_binding(
                    &$ob_map,
                    &$ib_map,
                    &$reserved_map,
                    ep_key,
                    wan_ip,
                    $ip_eq,
                    OutboundRefresh {
                        now,
                        timeout_sec: cfg.timeout_sec,
                        is_short_lived,
                    },
                )
            };
            let (owner, pending) = match inspect() {
                OutboundInspect::Valid(port) => return port as u32,
                OutboundInspect::Busy => return 0,
                OutboundInspect::Missing => {
                    if allocation_is_suppressed(&$backoff_map, $epoch_index) {
                        return 0;
                    }
                    let Some((val, pending)) =
                        insert_pending_outbound(&$ob_map, ep_key, wan_ip, flags)
                    else {
                        // An established winner can be used; a Pending winner
                        // still exclusively owns publication and we return 0.
                        return match inspect() {
                            OutboundInspect::Valid(port) => port as u32,
                            _ => 0,
                        };
                    };
                    (val, pending)
                }
                OutboundInspect::Stale {
                    val,
                    lease,
                    pm1,
                    cur_port,
                    ip_matches,
                    res_state,
                } => {
                    if !claim_retired(val, lease) {
                        return 0;
                    }
                    let (_, old_meta) = unpack_port_meta(pm1);
                    let cfg_invalid = !ip_matches
                        || !flowcone_common::binding_matches_reserved(res_state, old_meta);
                    if cfg_invalid {
                        if let Some(old_ib) = $ib_map.get_ptr_mut(&cur_port) {
                            let old_lease = unsafe {
                                atomic_load_u64(<$val_ty as BindingOps>::lease_ptr(old_ib))
                            };
                            if <$val_ty as BindingOps>::matches_key(old_ib, ep_key) {
                                retire_inbound(
                                    &$ib_map,
                                    cur_port,
                                    old_ib,
                                    old_lease,
                                    (&$even_map, &$odd_map),
                                );
                            }
                        }
                    }
                    // No replacement is allocated until GC unlinks this node
                    // with admission closed and drains all old readers.
                    <$val_ty as BindingOps>::notify_retired(ep_key, cur_port);
                    return 0;
                }
            };

            preparation.owner = owner;
            preparation.pending = pending;
            OUTBOUND_PREPARED
        }

        #[inline(always)]
        pub fn $fn_name(
            ctx: &TcContext,
            cfg: &GlobalConfig,
            src_ip: &$ip_ty,
            port_flags: u32,
            now: u32,
        ) -> u16 {
            let mut request = MappingRequest {
                ctx,
                cfg,
                src_ip,
                port_flags,
                now,
                result: 0,
            };
            $cold_name(&mut request);
            request.result
        }

        #[inline(never)]
        fn $cold_name(request: &mut MappingRequest<'_, $ip_ty>) {
            request.result = create(
                request.ctx,
                request.cfg,
                request.src_ip,
                request.port_flags,
                request.now,
            );

            #[inline(always)]
            fn create(
                ctx: &TcContext,
                cfg: &GlobalConfig,
                src_ip: &$ip_ty,
                port_flags: u32,
                now: u32,
            ) -> u16 {
                // Only creation/rebuild pays this lookup. The first grace period
                // after closing admission drains every invocation passing here,
                // including its subsequent helpers and tail calls.
                if BINDING_GATE.get(0).copied() != Some(BINDING_GATE_OPEN) {
                    return 0;
                }
                let src_port = (port_flags & 0xffff) as u16;
                let is_short_lived = (port_flags >> 16) != 0;
                let ep_key: $key_ty = $make_key(src_ip, src_port);
                let wan_ip = &cfg.$wan_ip;
                let flags = if is_short_lived {
                    BINDING_FLAG_SHORT_LIVED
                } else {
                    0
                };

                let (owner, pending) = {
                    let mut preparation = OutboundPreparation {
                        cfg,
                        ep_key: &ep_key,
                        port_flags,
                        now,
                        owner: core::ptr::null_mut(),
                        pending: 0,
                    };
                    let prepared = $prepare_name(&mut preparation);
                    if prepared != OUTBOUND_PREPARED {
                        return prepared as u16;
                    }
                    (preparation.owner, preparation.pending)
                };

                let min = ($min_port)(cfg);
                let max = ($max_port)(cfg);
                let min_max = (min as u32) | ((max as u32) << 16);
                // Use fresh coarse time after ownership/cleanup, not the packet's
                // possibly delayed early timestamp. Pending protects half-publish.
                let in_val = <$val_ty as BindingOps>::new(src_ip, src_port, flags, now_sec());
                let allocated = $alloc_fn(ctx, wan_ip, u16::from_be(src_port), min_max, &in_val);
                let port = allocated as u16;
                if port == 0 {
                    retire_pending_outbound(&$ob_map, &ep_key, owner, pending);
                    return 0;
                }
                let Some(in_ptr) = $ib_map.get_ptr_mut(&port) else {
                    report_gc_retry();
                    retire_pending_outbound(&$ob_map, &ep_key, owner, pending);
                    return 0;
                };
                let in_lease =
                    unsafe { atomic_load_u64(<$val_ty as BindingOps>::lease_ptr(in_ptr)) };
                let res_state = port_reserved_state(&$reserved_map, port);
                let identity_matches = <$val_ty as BindingOps>::matches_key(in_ptr, &ep_key);
                let ib_matches = identity_matches
                    && flowcone_common::binding_matches_reserved(
                        res_state,
                        <$val_ty as BindingOps>::reserved_meta_val(in_ptr),
                    );
                let canonical = if ib_matches && lease_phase(in_lease) == LEASE_ACTIVE {
                    refresh_inbound_lease(in_ptr, now_sec(), cfg.timeout_sec, !is_short_lived)
                } else {
                    None
                };
                let Some(canonical) = canonical else {
                    if identity_matches {
                        let rollback =
                            unsafe { atomic_load_u64(<$val_ty as BindingOps>::lease_ptr(in_ptr)) };
                        if retire_inbound(&$ib_map, port, in_ptr, rollback, (&$even_map, &$odd_map))
                        {
                            $release_fn(port);
                        }
                    }
                    retire_pending_outbound(&$ob_map, &ep_key, owner, pending);
                    return 0;
                };
                let port_be = u16::to_be(port);
                let meta =
                    flowcone_common::pack_binding_meta(is_short_lived, (allocated >> 16) as u16);
                let active = pack_lease(
                    lease_seen(canonical),
                    lease_state(canonical) & LEASE_LONG_LIVED,
                );
                let lease_ptr = <$val_ty as BindingOps>::lease_ptr(owner);
                if unsafe { atomic_cmpxchg_u64(lease_ptr, pending, active) } != pending {
                    // No other actor is entitled to mutate Pending. Fail closed if
                    // that contract is violated; never delete another OB owner.
                    report_gc_retry();
                    let rollback =
                        unsafe { atomic_load_u64(<$val_ty as BindingOps>::lease_ptr(in_ptr)) };
                    if retire_inbound(&$ib_map, port, in_ptr, rollback, (&$even_map, &$odd_map)) {
                        $release_fn(port);
                    }
                    return 0;
                }
                let pm_ptr = <$val_ty as BindingOps>::port_meta_ptr(owner);
                let pending_pm = pack_port_meta(0, flags);
                if unsafe { atomic_cmpxchg_u32(pm_ptr, pending_pm, pack_port_meta(port_be, meta)) }
                    != pending_pm
                {
                    report_gc_retry();
                    let rollback =
                        unsafe { atomic_load_u64(<$val_ty as BindingOps>::lease_ptr(in_ptr)) };
                    if retire_inbound(&$ib_map, port, in_ptr, rollback, (&$even_map, &$odd_map)) {
                        $release_fn(port);
                    }
                    if claim_retired(owner, active) {
                        <$val_ty as BindingOps>::notify_retired(&ep_key, port);
                    }
                    return 0;
                }
                $push_event(&ep_key, port, flags);
                port_be
            }
        }
    };
}

impl_get_or_create_mapping!(
    get_or_create_mapping_v4,
    create_mapping_cold_v4,
    lookup_outbound_v4,
    prepare_outbound_cold_v4,
    u32,
    EndpointKey4,
    BindingValue4,
    OUTBOUND_BINDINGS_V4,
    INBOUND_BINDINGS_V4,
    RESERVED_V4,
    BITMAP_EVEN_V4,
    BITMAP_ODD_V4,
    alloc_port_v4,
    try_alloc_exact_v4,
    release_port_v4,
    push_event_v4,
    |ip: &u32, port| EndpointKey4 {
        ip: *ip,
        port,
        _pad: 0
    },
    |a: &u32, b: &u32| *a == *b,
    wan_ip4,
    |cfg: &GlobalConfig| cfg.min_port4,
    |cfg: &GlobalConfig| cfg.max_port4,
    ALLOC_BACKOFF_V4,
    ALLOC_RETRY_EPOCH_V4_INDEX
);

impl_get_or_create_mapping!(
    get_or_create_mapping_v6,
    create_mapping_cold_v6,
    lookup_outbound_v6,
    prepare_outbound_cold_v6,
    [u8; 16],
    EndpointKey6,
    BindingValue6,
    OUTBOUND_BINDINGS_V6,
    INBOUND_BINDINGS_V6,
    RESERVED_V6,
    BITMAP_EVEN_V6,
    BITMAP_ODD_V6,
    alloc_port_v6,
    try_alloc_exact_v6,
    release_port_v6,
    push_event_v6,
    |ip: &[u8; 16], port| {
        let mut k = core::mem::MaybeUninit::<EndpointKey6>::uninit();
        let p = k.as_mut_ptr();
        unsafe {
            copy_ipv6(&mut (*p).ip, ip);
            (*p).port = port;
            core::ptr::write_volatile(&mut (*p)._pad, 0);
            k.assume_init()
        }
    },
    |a: &[u8; 16], b: &[u8; 16]| ipv6_eq(a, b),
    wan_ip6,
    |cfg: &GlobalConfig| cfg.min_port6,
    |cfg: &GlobalConfig| cfg.max_port6,
    ALLOC_BACKOFF_V6,
    ALLOC_RETRY_EPOCH_V6_INDEX
);
