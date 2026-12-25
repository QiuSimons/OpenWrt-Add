use aya_ebpf::{
    EbpfContext,
    bindings::{
        BPF_F_CURRENT_NETNS, bpf_sock_tuple, bpf_sock_tuple__bindgen_ty_1,
        bpf_sock_tuple__bindgen_ty_1__bindgen_ty_1, bpf_sock_tuple__bindgen_ty_1__bindgen_ty_2,
    },
    helpers::{bpf_ktime_get_coarse_ns, bpf_loop, bpf_sk_lookup_udp, bpf_sk_release},
    maps::{Array, PerCpuArray},
    programs::TcContext,
};
use flowcone_common::{
    ALLOC_RETRY_EPOCH_V4_INDEX, ALLOC_RETRY_EPOCH_V6_INDEX, ARENA_ACTIVE, ARENA_FREE,
    ARENA_GENERATION_MAX, ARENA_INITIALIZING, ARENA_RETIRED, AllocationBackoff,
    BINDING_FLAG_SHORT_LIVED, BindingValue4, BindingValue6, EndpointKey4, EndpointKey6,
    GlobalConfig, LEASE_ACTIVE, LEASE_LONG_LIVED, LEASE_PENDING, LEASE_PUBLISH_DONE, LEASE_RETIRED,
    PER_CPU_PORT_CACHE_CAP, PortArena4, PortArena6, SESSION_EVENT_RETIRED, SessionEvent4,
    SessionEvent6, arena_generation, arena_header, arena_phase, arena_reserved, arena_token,
    arena_token_generation, arena_token_index, arena_token_phase, lease_phase, lease_seen,
    lease_state, lease_with_phase, pack_lease,
};

use crate::parsing::{copy_ipv6, ipv6_eq};
use crate::{
    ALLOC_BACKOFF_V4, ALLOC_BACKOFF_V6, ALLOC_RETRY_EPOCH, BITMAP_EVEN_V4, BITMAP_EVEN_V6,
    BITMAP_ODD_V4, BITMAP_ODD_V6, BPF_F_IPV6, BPF_F_MARK_MANGLED_0, BPF_F_PSEUDO_HDR, BPF_NOEXIST,
    CSUM_FIELD_U16, CSUM_FIELD_U32, GC_FLAGS, IPV4_CSUM_OFFSET, LOCAL_PORT_CACHE_V4,
    LOCAL_PORT_CACHE_V6, OUTBOUND_BINDINGS_V4, OUTBOUND_BINDINGS_V6, PORT_ARENA_V4, PORT_ARENA_V6,
    PORT_FLAGS, SESSION_EVENTS_V4, SESSION_EVENTS_V6, UDP_CSUM_OFFSET,
};

const PROBE_SLOTS_PER_PARITY: u32 = 8;
const PORT_SCAN_ABORTED: u64 = 1 << 32;

#[inline(always)]
fn allocation_retry_epoch(family_index: u32) -> u64 {
    ALLOC_RETRY_EPOCH
        .get_ptr(family_index)
        .map(|ptr| unsafe { atomic_load_u64(ptr) })
        .unwrap_or(0)
}

// Check backoff before claiming a slot; zero deadlines need no clock read.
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
    // Clear stale deadlines so later attempts avoid the clock helper.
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
unsafe fn atomic_load_u32(ptr: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(ptr) }
}

// Use the 32-bit BPF CAS encoding for aligned port/meta updates.
#[inline(always)]
pub(crate) unsafe fn atomic_cmpxchg_u32(ptr: *mut u32, expected: u32, new_val: u32) -> u32 {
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
    unsafe { core::ptr::read_volatile(ptr) }
}

// BPF CAS provides the ordering required by slot publication and retirement.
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
                // Use a nonzero peer tuple when checking wildcard and WAN listeners.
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
        report_gc_retry();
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
        report_gc_retry();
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
        report_gc_retry();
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
        report_gc_retry();
    }
}

#[inline(always)]
pub fn ipv6_addr_diff(old_ip: &[u8; 16], new_ip: &[u8; 16]) -> Option<u32> {
    Some(flowcone_common::ipv6_checksum_diff(old_ip, new_ip))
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
    if !fixup_l3_v4(ctx, ip_rel, old_ip, new_ip) {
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
        // CHECKSUM_PARTIAL seeds exclude transport-port changes.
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
    let data = ctx.data();
    let offset = ip_rel + IPV4_CSUM_OFFSET;
    if data + offset + 2 > ctx.data_end() {
        return false;
    }
    // TC direct writes use the verifier-generated writable-skb prologue.
    // The IPv4 header checksum update does not modify skb checksum metadata.
    unsafe {
        let checksum = (data + offset) as *mut u16;
        let updated = flowcone_common::ipv4_header_checksum(
            core::ptr::read_unaligned(checksum),
            old_ip,
            new_ip,
        );
        core::ptr::write_unaligned(checksum, updated);
    }
    true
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

/// Update an IPv6 pseudo-header checksum across old and new kernel helpers.
#[inline(always)]
pub fn replace_ipv6_pseudo_csum(ctx: &TcContext, offset: usize, diff: u32, flags: u64) -> bool {
    let legacy = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(crate::LEGACY_IPV6_CSUM)) };
    if legacy == 0 {
        match ctx.skb.l4_csum_replace(
            offset,
            0,
            diff as u64,
            flags | BPF_F_PSEUDO_HDR | BPF_F_IPV6,
        ) {
            Ok(()) => return true,
            Err(-22) => {}
            Err(_) => return false,
        }
    }
    // Linux 6.12 rejects BPF_F_IPV6 without changing the checksum.
    if ctx
        .skb
        .l4_csum_replace(offset, 0, diff as u64, flags | BPF_F_PSEUDO_HDR)
        .is_err()
    {
        return false;
    }
    // The legacy helper adjusts CHECKSUM_COMPLETE as if this were IPv4.
    unsafe {
        aya_ebpf::helpers::bpf_csum_update(ctx.as_ptr().cast(), diff);
    }
    true
}

/// Preserve CHECKSUM_COMPLETE when updating the IPv6 UDP checksum.
#[inline(always)]
pub fn fixup_csum_v6(
    ctx: &TcContext,
    udp_rel: usize,
    old_ip: &[u8; 16],
    new_ip: &[u8; 16],
    old_port: u16,
    new_port: u16,
) -> bool {
    let diff = flowcone_common::ipv6_checksum_diff(old_ip, new_ip);
    apply_udp6_diff(ctx, udp_rel, diff, old_port, new_port)
}

#[inline(always)]
pub fn apply_udp6_diff(
    ctx: &TcContext,
    udp_rel: usize,
    diff: u32,
    old_port: u16,
    new_port: u16,
) -> bool {
    let l4_off = udp_rel + UDP_CSUM_OFFSET;

    if !replace_ipv6_pseudo_csum(ctx, l4_off, diff, BPF_F_MARK_MANGLED_0) {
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

// FETCH provides ordering on arm64; non-fetch bitmap updates are relaxed.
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

pub(crate) trait BindingOps: Copy {
    type Ip: Copy;
    type Key: Copy;
    fn new(ip: &Self::Ip, port: u16, meta: u16, last_seen: u32) -> Self;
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
            (*p).inbound_csum_diff = 0;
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

#[inline(always)]
pub(crate) fn report_gc_retry() {
    if let Some(ptr) = GC_FLAGS.get_ptr_mut(0) {
        unsafe {
            if core::ptr::read_volatile(ptr) == 0 {
                core::ptr::write_volatile(ptr, 1);
            }
        }
    }
}

// Refresh the canonical lease only when its clock or timeout class changes.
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
        if lease_phase(before) != LEASE_ACTIVE || lease_state(before) & LEASE_PUBLISH_DONE == 0 {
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
        if lease_phase(previous) != LEASE_ACTIVE || lease_state(previous) & LEASE_PUBLISH_DONE == 0
        {
            return None;
        }
        if !promote || lease_state(previous) & LEASE_LONG_LIVED != 0 {
            // Adopt the concurrent refresh without backdating or reviving RETIRED.
            return Some(previous);
        }
        // Retry until promotion and the clock belong to the same lease snapshot.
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

// Acquire ACTIVE publication before reading the immutable slot payload.
#[inline(always)]
pub(crate) unsafe fn acquire_arena_header(header: *mut u64) -> u64 {
    let mode = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(crate::ARENA_READ_MODE)) };
    if mode == flowcone_common::ARENA_READ_STANDARD_ACQUIRE {
        let value;
        unsafe {
            core::arch::asm!(
                "{value} = load_acquire((u64 *)({header} + 0))",
                header = in(reg) header,
                value = lateout(reg) value,
                options(nostack),
            );
        }
        value
    } else if mode == flowcone_common::ARENA_READ_X86_TSO {
        let value;
        // x86-64 orders aligned loads; the asm memory clobber orders payload reads.
        unsafe {
            core::arch::asm!(
                "{value} = *(u64 *)({header} + 0)",
                header = in(reg) header,
                value = lateout(reg) value,
                options(nostack),
            );
        }
        value
    } else {
        unsafe { atomic_cmpxchg_u64(header, 0, 0) }
    }
}

trait PortArenaOps: Copy {
    type Value: BindingOps;
    fn header(ptr: *mut Self) -> *mut u64;
    fn binding(ptr: *mut Self) -> *mut Self::Value;
    fn initialize(
        ptr: *mut Self,
        value: &Self::Value,
        wan: &<Self::Value as BindingOps>::Ip,
        reserved: u16,
    );
    fn set_identity(ptr: *mut Self, identity: u32);
    // The shared fragment epoch does not invalidate the other family's bindings.
    fn config_matches(ptr: *const Self, cfg: &GlobalConfig) -> bool;
}

impl PortArenaOps for PortArena4 {
    type Value = BindingValue4;
    #[inline(always)]
    fn header(ptr: *mut Self) -> *mut u64 {
        unsafe { core::ptr::addr_of_mut!((*ptr).header) }
    }
    #[inline(always)]
    fn binding(ptr: *mut Self) -> *mut BindingValue4 {
        unsafe { core::ptr::addr_of_mut!((*ptr).binding) }
    }
    #[inline(always)]
    fn initialize(ptr: *mut Self, value: &BindingValue4, wan: &u32, reserved: u16) {
        unsafe {
            // Scalar stores keep the nested allocator within the BPF stack limit.
            core::ptr::write_volatile(&mut (*ptr).binding.ip, value.ip);
            core::ptr::write_volatile(&mut (*ptr).binding.port, value.port);
            core::ptr::write_volatile(
                &mut (*ptr).binding.meta,
                flowcone_common::update_binding_epoch(value.meta, reserved),
            );
            core::ptr::write_volatile(&mut (*ptr).binding.last_seen, value.last_seen);
            core::ptr::write_volatile(
                &mut (*ptr).binding.lease_state,
                (value.lease_state & LEASE_LONG_LIVED) | LEASE_PENDING,
            );
            core::ptr::write_volatile(&mut (*ptr).wan_ip, *wan);
            core::ptr::write_volatile(&mut (*ptr).config_identity, 0);
        }
    }
    #[inline(always)]
    fn set_identity(ptr: *mut Self, identity: u32) {
        unsafe {
            (*ptr).config_identity = identity;
        }
    }
    #[inline(always)]
    fn config_matches(ptr: *const Self, cfg: &GlobalConfig) -> bool {
        unsafe { (*ptr).config_identity == cfg.frag_epoch4 && (*ptr).wan_ip == cfg.wan_ip4 }
    }
}

impl PortArenaOps for PortArena6 {
    type Value = BindingValue6;
    #[inline(always)]
    fn header(ptr: *mut Self) -> *mut u64 {
        unsafe { core::ptr::addr_of_mut!((*ptr).header) }
    }
    #[inline(always)]
    fn binding(ptr: *mut Self) -> *mut BindingValue6 {
        unsafe { core::ptr::addr_of_mut!((*ptr).binding) }
    }
    #[inline(always)]
    fn initialize(ptr: *mut Self, value: &BindingValue6, wan: &[u8; 16], reserved: u16) {
        unsafe {
            copy_ipv6(&mut (*ptr).binding.ip, &value.ip);
            core::ptr::write_volatile(&mut (*ptr).binding.port, value.port);
            core::ptr::write_volatile(
                &mut (*ptr).binding.meta,
                flowcone_common::update_binding_epoch(value.meta, reserved),
            );
            core::ptr::write_volatile(&mut (*ptr).binding.last_seen, value.last_seen);
            core::ptr::write_volatile(
                &mut (*ptr).binding.lease_state,
                (value.lease_state & LEASE_LONG_LIVED) | LEASE_PENDING,
            );
            copy_ipv6(&mut (*ptr).wan_ip, wan);
            core::ptr::write_volatile(&mut (*ptr).config_identity, 0);
        }
    }
    #[inline(always)]
    fn set_identity(ptr: *mut Self, identity: u32) {
        unsafe {
            (*ptr).config_identity = identity;
            // Finish both immutable deltas before publishing the lease and index.
            // Simply complementing one delta would conflate the two signed zeros.
            let lan = &(*ptr).binding.ip;
            let wan = &(*ptr).wan_ip;
            (*ptr).binding.inbound_csum_diff = flowcone_common::ipv6_checksum_diff(wan, lan);
            (*ptr).outbound_csum_diff = flowcone_common::ipv6_checksum_diff(lan, wan);
        }
    }
    #[inline(always)]
    fn config_matches(ptr: *const Self, cfg: &GlobalConfig) -> bool {
        unsafe {
            (*ptr).config_identity == cfg.frag_epoch6 && ipv6_eq(&(*ptr).wan_ip, &cfg.wan_ip6)
        }
    }
}

// Only the FREE header CAS grants ownership; bitmap and cache entries are hints.
#[inline(always)]
fn claim_arena_slot<A: PortArenaOps>(
    ptr: *mut A,
    port: u16,
    value: &A::Value,
    wan: &<A::Value as BindingOps>::Ip,
) -> u32 {
    // Socket checks may race with reservation updates; acquire the header again.
    let header_ptr = A::header(ptr);
    let before = unsafe { acquire_arena_header(header_ptr) };
    let reserved = arena_reserved(before);
    if arena_phase(before) != ARENA_FREE
        || flowcone_common::reserved_state_is_reserved(reserved)
        || arena_generation(before) == ARENA_GENERATION_MAX
    {
        return 0;
    }
    let initializing = arena_header(arena_generation(before) + 1, ARENA_INITIALIZING, reserved);
    if unsafe { atomic_cmpxchg_u64(header_ptr, before, initializing) } != before {
        return 0;
    }
    // The initializing owner fills the payload before publishing ACTIVE.
    A::initialize(ptr, value, wan, reserved);
    ((reserved as u32) << 16) | port as u32
}

// HASH nodes may be recycled; validate the candidate against the stable slot.
#[inline(always)]
fn canonical_binding<A: PortArenaOps, const HELP: bool>(
    map: &Array<A>,
    cfg: &GlobalConfig,
    token: u64,
    key: Option<&<A::Value as BindingOps>::Key>,
) -> Option<(*mut A::Value, *const A)> {
    if arena_token_phase(token) != ARENA_ACTIVE || arena_token_generation(token) == 0 {
        return None;
    }
    let port = arena_token_index(token);
    let ptr = map.get_ptr_mut(port as u32)?;
    let hp = A::header(ptr);
    let mut header = unsafe { acquire_arena_header(hp) };
    if HELP
        && arena_phase(header) == ARENA_INITIALIZING
        && arena_generation(header) == arena_token_generation(token)
    {
        // Only a successful NOEXIST insert exposes this unique generation.
        // Acquire the prepared lease before releasing the fully initialized slot.
        let lp = <A::Value as BindingOps>::lease_ptr(A::binding(ptr));
        let ready = unsafe { atomic_cmpxchg_u64(lp, 0, 0) };
        if lease_phase(ready) != LEASE_ACTIVE || lease_state(ready) & LEASE_PUBLISH_DONE == 0 {
            return None;
        }
        header = flowcone_common::commit_indexed_slot(header, |old, new| unsafe {
            atomic_cmpxchg_u64(hp, old, new)
        })?;
    }
    if arena_phase(header) != ARENA_ACTIVE
        || arena_generation(header) != arena_token_generation(token)
    {
        return None;
    }
    let value = A::binding(ptr);
    if let Some(key) = key
        && !<A::Value as BindingOps>::matches_key(value, key)
    {
        return None;
    }
    if !A::config_matches(ptr, cfg)
        || !flowcone_common::binding_matches_reserved(
            arena_reserved(header),
            <A::Value as BindingOps>::reserved_meta_val(value),
        )
    {
        return None;
    }
    // Callers validate and refresh the lease from one snapshot. The acquired
    // header and reader grace period protect the immutable payload until then.
    Some((value, ptr))
}

#[inline(always)]
fn canonical_inbound<A: PortArenaOps>(
    map: &Array<A>,
    cfg: &GlobalConfig,
    port: u16,
) -> Option<*mut A::Value> {
    let ptr = map.get_ptr_mut(port as u32)?;
    let header = unsafe { acquire_arena_header(A::header(ptr)) };
    if arena_phase(header) != ARENA_ACTIVE
        || arena_generation(header) == 0
        || !A::config_matches(ptr, cfg)
    {
        return None;
    }
    let value = A::binding(ptr);
    if !flowcone_common::binding_matches_reserved(
        arena_reserved(header),
        <A::Value as BindingOps>::reserved_meta_val(value),
    ) {
        return None;
    }
    Some(value)
}

#[inline(always)]
pub fn lookup_inbound_v4(cfg: &GlobalConfig, port: u16) -> Option<*mut BindingValue4> {
    canonical_inbound(&PORT_ARENA_V4, cfg, port)
}
#[inline(always)]
pub fn lookup_inbound_v6(cfg: &GlobalConfig, port: u16) -> Option<*mut BindingValue6> {
    canonical_inbound(&PORT_ARENA_V6, cfg, port)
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

// The complete search uses bpf_loop to bound verifier state growth.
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
        $arena_map:ident,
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
            let Some(slot_ptr) = $arena_map.get_ptr_mut(port as u32) else {
                return 0;
            };
            let header = unsafe { acquire_arena_header(PortArenaOps::header(slot_ptr)) };
            if arena_phase(header) != ARENA_FREE || arena_generation(header) == ARENA_GENERATION_MAX
            {
                return 0;
            }
            let res_state = arena_reserved(header);
            if flowcone_common::reserved_state_is_reserved(res_state)
                || $sk_busy_fn(ctx, wan_ip, u16::to_be(port))
            {
                bitmap_set_bit(map, slot, mask);
                return 0;
            }
            let claimed = claim_arena_slot(slot_ptr, port, in_val, wan_ip);
            if claimed != 0 {
                bitmap_set_bit(map, slot, mask);
            }
            claimed
        }

        #[inline(never)]
        pub fn $claim_name(
            ctx: &TcContext,
            wan_ip: $wan_arg_ty,
            port: u16,
            in_val: &$val_ty,
        ) -> u32 {
            let Some(slot_ptr) = $arena_map.get_ptr_mut(port as u32) else {
                return 0;
            };
            let header = unsafe { acquire_arena_header(PortArenaOps::header(slot_ptr)) };
            if arena_phase(header) != ARENA_FREE || arena_generation(header) == ARENA_GENERATION_MAX
            {
                return 0;
            }
            let res_state = arena_reserved(header);
            if flowcone_common::reserved_state_is_reserved(res_state)
                || $sk_busy_fn(ctx, wan_ip, u16::to_be(port))
            {
                return 0;
            }
            let claimed = claim_arena_slot(slot_ptr, port, in_val, wan_ip);
            if claimed != 0 {
                let (is_even, slot, mask) = flowcone_common::port_to_bitmap_coords(port);
                bitmap_set_bit(if is_even { &$even_map } else { &$odd_map }, slot, mask);
            }
            claimed
        }

        // A header collision does not rule out the remaining ports in this word.
        fn $bit_name(_index: u32, raw: *mut core::ffi::c_void) -> i64 {
            // SAFETY: both contexts remain on live stack frames throughout the
            // synchronous bpf_loop helpers.
            let scan = unsafe { &mut *raw.cast::<PortScan<'_, $wan_arg_ty, $val_ty>>() };
            if scan.free == 0 {
                return 1;
            }
            let bit = scan.free.trailing_zeros() & 63;
            let mask = 1u64 << bit;
            scan.free &= !mask;
            let exhausted = i64::from(scan.free == 0);
            let port = ((scan.slot as u16) << 7) + (bit as u16 * 2) + if scan.even { 0 } else { 1 };
            if port < scan.min || port > scan.max {
                return exhausted;
            }
            let map = if scan.even { &$even_map } else { &$odd_map };
            let Some(slot_ptr) = $arena_map.get_ptr_mut(port as u32) else {
                scan.allocated = PORT_SCAN_ABORTED;
                return 1;
            };
            let header = unsafe { acquire_arena_header(PortArenaOps::header(slot_ptr)) };
            if arena_phase(header) != ARENA_FREE || arena_generation(header) == ARENA_GENERATION_MAX
            {
                return exhausted;
            }
            let res_state = arena_reserved(header);
            if flowcone_common::reserved_state_is_reserved(res_state)
                || $sk_busy_fn(scan.ctx, scan.wan_ip, u16::to_be(port))
            {
                bitmap_set_bit(map, scan.slot, mask);
                return exhausted;
            }
            let claimed = claim_arena_slot(slot_ptr, port, scan.in_val, scan.wan_ip);
            if claimed != 0 {
                bitmap_set_bit(map, scan.slot, mask);
                scan.allocated = claimed as u64;
                1
            } else {
                exhausted
            }
        }

        fn $scan_name(index: u32, raw: *mut core::ffi::c_void) -> i64 {
            let scan = unsafe { &mut *raw.cast::<PortScan<'_, $wan_arg_ty, $val_ty>>() };
            let off = if $epoch_index == ALLOC_RETRY_EPOCH_V4_INDEX {
                // Walk adjacent words to avoid division in sparse IPv4 pools.
                // Both offsets are below span, so one subtraction suffices.
                let off = scan.off + index;
                if off >= scan.span {
                    off - scan.span
                } else {
                    off
                }
            } else {
                (scan.off + index * scan.stride) % scan.span
            };
            let slot = scan.start_slot + off;
            // Visit both parities in one callback, preferred parity first.
            let preferred = scan.want_even;
            let visit = |even: bool| {
                let scan = unsafe { &mut *raw.cast::<PortScan<'_, $wan_arg_ty, $val_ty>>() };
                let map = if even { &$even_map } else { &$odd_map };
                let Some(ptr) = map.get_ptr(slot) else {
                    scan.allocated = PORT_SCAN_ABORTED;
                    return true;
                };
                let free = !unsafe { core::ptr::read_volatile(ptr) };
                if free == 0 {
                    return false;
                }
                scan.free = free;
                scan.slot = slot;
                scan.even = even;
                // Isolate candidate retries from the outer scan's verifier states.
                let visited = unsafe { bpf_loop(64, $bit_name as *mut core::ffi::c_void, raw, 0) };
                // The nested callback mutably borrows the same context. End the
                // outer borrow before the helper and reborrow after it returns.
                let scan = unsafe { &mut *raw.cast::<PortScan<'_, $wan_arg_ty, $val_ty>>() };
                if visited < 0 || visited != 64 && scan.free != 0 && scan.allocated == 0 {
                    scan.allocated = PORT_SCAN_ABORTED;
                }
                scan.allocated != 0
            };
            i64::from(visit(preferred) || visit(!preferred))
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
                    span,
                    $scan_name as *mut core::ffi::c_void,
                    (&mut scan as *mut PortScan<'_, $wan_arg_ty, $val_ty>).cast(),
                    0,
                )
            };
            if visited != span as i64 && scan.allocated == 0 {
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
            // Reclamation during the scan must invalidate its eventual backoff.
            let epoch = allocation_retry_epoch($epoch_index);
            let claimed = $slow_name(ctx, wan_ip, min_max, seed, in_val);
            if claimed != 0 {
                return claimed as u32;
            }
            // Only a completed empty scan starts backoff; helper errors do not.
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
    PORT_ARENA_V4,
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
    PORT_ARENA_V6,
    pick_bitmap_port_v6,
    push_port_exhausted_v6,
    ALLOC_BACKOFF_V6,
    ALLOC_RETRY_EPOCH_V6_INDEX
);

// Publish DONE after retiring the slot and its index. Keep rollback temporaries
// out of the allocator call chain to stay within the BPF stack limit.
#[inline(never)]
fn fail_arena_publication<A: PortArenaOps>(slot: *mut A, token: u64, owned_ob: Option<*mut u64>) {
    let binding = A::binding(slot);
    let lease_ptr = <A::Value as BindingOps>::lease_ptr(binding);
    let mut before = unsafe { atomic_load_u64(lease_ptr) };
    let mut retired = false;
    for _ in 0..4 {
        let next = lease_with_phase(before, LEASE_RETIRED) & !((LEASE_PUBLISH_DONE as u64) << 32);
        let observed = unsafe { atomic_cmpxchg_u64(lease_ptr, before, next) };
        if observed == before {
            retired = true;
            break;
        }
        before = observed;
    }
    if !retired {
        report_gc_retry();
        return;
    }
    let header_ptr = A::header(slot);
    let generation = arena_token_generation(token);
    let mut header = unsafe { acquire_arena_header(header_ptr) };
    let mut header_retired = false;
    for _ in 0..4 {
        if arena_generation(header) != generation {
            report_gc_retry();
            return;
        }
        if arena_phase(header) == ARENA_RETIRED {
            header_retired = true;
            break;
        }
        if arena_phase(header) != ARENA_INITIALIZING {
            report_gc_retry();
            return;
        }
        let next = arena_header(generation, ARENA_RETIRED, arena_reserved(header));
        let observed = unsafe { atomic_cmpxchg_u64(header_ptr, header, next) };
        if observed == header {
            header_retired = true;
            break;
        }
        header = observed;
    }
    if !header_retired {
        report_gc_retry();
        return;
    }
    if let Some(ptr) = owned_ob {
        // GC cannot unlink this owned index before DONE or a recovery grace period.
        let tombstone = arena_token(arena_token_index(token), generation, ARENA_RETIRED);
        if unsafe { atomic_cmpxchg_u64(ptr, token, tombstone) } != token {
            report_gc_retry();
        }
    } else {
        // The key names the winner, so recovery must scan for this unindexed slot.
        report_gc_retry();
    }
    let before = unsafe { atomic_load_u64(lease_ptr) };
    let done = before | ((LEASE_PUBLISH_DONE as u64) << 32);
    if unsafe { atomic_cmpxchg_u64(lease_ptr, before, done) } != before {
        report_gc_retry();
    }
    let key = <A::Value as BindingOps>::endpoint_key(binding);
    <A::Value as BindingOps>::notify_retired(&key, arena_token_index(token));
}

// Return through the request to keep IPv6 calls within the BPF argument limit.
struct MappingRequest<'a, Ip> {
    ctx: &'a TcContext,
    cfg: &'a GlobalConfig,
    src_ip: &'a Ip,
    port_flags: u32,
    now: u32,
    result: u16,
}

macro_rules! arena_mapping {
    ($create:ident, $cold:ident, $lookup:ident, $ip:ty, $key:ty, $value:ty,
     $arena_ty:ty, $arena:ident, $ob:ident, $allocate:ident, $push:ident,
     $wan:ident, $min:ident, $max:ident, $backoff:ident, $epoch:expr, $config_epoch:ident, $make_key:expr) => {
        #[inline(always)]
        pub fn $lookup(
            cfg: &GlobalConfig,
            src_ip: $ip,
            src_port: u16,
            now: impl FnOnce() -> u32,
            is_short_lived: bool,
        ) -> Option<(u16, *const $arena_ty)> {
            let key: $key = $make_key(&src_ip, src_port);
            // Do not retain the recyclable HASH value pointer.
            let token = unsafe { atomic_load_u64($ob.get_ptr(&key)?) };
            let (value, slot) = canonical_binding::<_, false>(&$arena, cfg, token, Some(&key))?;
            refresh_inbound_lease(value, now(), cfg.timeout_sec, !is_short_lived)?;
            Some((arena_token_index(token).to_be(), slot))
        }

        #[inline(always)]
        pub fn $create(
            ctx: &TcContext,
            cfg: &GlobalConfig,
            src_ip: &$ip,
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
            $cold(&mut request);
            request.result
        }

        #[inline(never)]
        fn $cold(request: &mut MappingRequest<'_, $ip>) {
            request.result = create(request);
            #[inline(always)]
            fn create(request: &MappingRequest<'_, $ip>) -> u16 {
                let cfg = request.cfg;
                let source_port = request.port_flags as u16;
                let short = request.port_flags >> 16 != 0;
                {
                    // Reuse the key's stack space for the allocation candidate.
                    let key: $key = $make_key(request.src_ip, source_port);
                    if let Some(existing) = $ob.get_ptr(&key) {
                        let token = unsafe { atomic_load_u64(existing) };
                        if let Some((value, _)) =
                            canonical_binding::<_, true>(&$arena, cfg, token, Some(&key))
                            && refresh_inbound_lease(value, request.now, cfg.timeout_sec, !short)
                                .is_some()
                        {
                            return arena_token_index(token).to_be();
                        }
                        // Never mutate a potentially recycled HASH index pointer.
                        $push(&key, arena_token_index(token), SESSION_EVENT_RETIRED);
                        report_gc_retry();
                        return 0;
                    }
                }
                if allocation_is_suppressed(&$backoff, $epoch) {
                    return 0;
                }
                let flags = if short { BINDING_FLAG_SHORT_LIVED } else { 0 };
                let allocated = {
                    let candidate = <$value as BindingOps>::new(
                        request.src_ip,
                        source_port,
                        flags,
                        request.now,
                    );
                    let min_max = cfg.$min as u32 | ((cfg.$max as u32) << 16);
                    $allocate(
                        request.ctx,
                        &cfg.$wan,
                        u16::from_be(source_port),
                        min_max,
                        &candidate,
                    )
                };
                let port = allocated as u16;
                if port == 0 {
                    return 0;
                }
                let Some(slot) = $arena.get_ptr_mut(port as u32) else {
                    report_gc_retry();
                    return 0;
                };
                let header_ptr = <$arena_ty as PortArenaOps>::header(slot);
                let initializing = unsafe { acquire_arena_header(header_ptr) };
                let token = arena_token(port, arena_generation(initializing), ARENA_ACTIVE);
                if arena_phase(initializing) != ARENA_INITIALIZING
                    || arena_reserved(initializing) != (allocated >> 16) as u16
                {
                    fail_arena_publication(slot, token, None);
                    return 0;
                }
                <$arena_ty as PortArenaOps>::set_identity(slot, cfg.$config_epoch);
                let key: $key = $make_key(request.src_ip, source_port);
                let binding = <$arena_ty as PortArenaOps>::binding(slot);
                let lease_ptr = <$value as BindingOps>::lease_ptr(binding);
                let pending = unsafe { atomic_load_u64(lease_ptr) };
                let active = pack_lease(
                    now_sec(),
                    (lease_state(pending) & LEASE_LONG_LIVED) | LEASE_PUBLISH_DONE,
                );
                if lease_phase(pending) != LEASE_PENDING
                    || unsafe { atomic_cmpxchg_u64(lease_ptr, pending, active) } != pending
                {
                    fail_arena_publication(slot, token, None);
                    return 0;
                }
                // The slot remains invisible to ingress until the key has a unique owner.
                if $ob.insert(&key, &token, BPF_NOEXIST).is_err() {
                    fail_arena_publication(slot, token, None);
                    let Some(owner) = $ob.get_ptr(&key) else {
                        return 0;
                    };
                    let winner = unsafe { atomic_load_u64(owner) };
                    let Some((value, _)) =
                        canonical_binding::<_, true>(&$arena, cfg, winner, Some(&key))
                    else {
                        return 0;
                    };
                    return if refresh_inbound_lease(value, now_sec(), cfg.timeout_sec, !short)
                        .is_some()
                    {
                        arena_token_index(winner).to_be()
                    } else {
                        0
                    };
                }
                if flowcone_common::commit_indexed_slot(initializing, |old, new| unsafe {
                    atomic_cmpxchg_u64(header_ptr, old, new)
                })
                .is_none()
                {
                    // A helper may already have committed and GC retired this slot.
                    // Never roll back a generation after making its index visible.
                    report_gc_retry();
                    return 0;
                }
                // ACTIVE is committed; a lost event must not roll back the mapping.
                $push(&key, port, flags);
                port.to_be()
            }
        }
    };
}

arena_mapping!(
    get_or_create_mapping_v4,
    create_mapping_cold_v4,
    lookup_outbound_v4,
    u32,
    EndpointKey4,
    BindingValue4,
    PortArena4,
    PORT_ARENA_V4,
    OUTBOUND_BINDINGS_V4,
    alloc_port_v4,
    push_event_v4,
    wan_ip4,
    min_port4,
    max_port4,
    ALLOC_BACKOFF_V4,
    ALLOC_RETRY_EPOCH_V4_INDEX,
    frag_epoch4,
    |ip: &u32, port| EndpointKey4 {
        ip: *ip,
        port,
        _pad: 0
    }
);
arena_mapping!(
    get_or_create_mapping_v6,
    create_mapping_cold_v6,
    lookup_outbound_v6,
    [u8; 16],
    EndpointKey6,
    BindingValue6,
    PortArena6,
    PORT_ARENA_V6,
    OUTBOUND_BINDINGS_V6,
    alloc_port_v6,
    push_event_v6,
    wan_ip6,
    min_port6,
    max_port6,
    ALLOC_BACKOFF_V6,
    ALLOC_RETRY_EPOCH_V6_INDEX,
    frag_epoch6,
    |ip: &[u8; 16], port| {
        let mut key = EndpointKey6 {
            ip: [0; 16],
            port,
            _pad: 0,
        };
        copy_ipv6(&mut key.ip, ip);
        key
    }
);
