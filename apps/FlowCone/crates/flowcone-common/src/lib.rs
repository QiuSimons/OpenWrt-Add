#![no_std]

mod arena;
mod checksum;
mod gc_batch;
pub use arena::*;
pub use checksum::{ipv4_header_checksum, ipv6_checksum_diff};
pub use gc_batch::*;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EndpointKey4 {
    pub ip: u32,
    pub port: u16,
    pub _pad: u16,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for EndpointKey4 {}

pub const BINDING_FLAG_SHORT_LIVED: u16 = 1;
pub const BINDING_EPOCH_MASK: u16 = !BINDING_FLAG_SHORT_LIVED;
pub const RESERVED_PORT_BIT: u16 = 1;
pub const DEFAULT_SHORT_LIVED_TIMEOUT_SEC: u32 = 5;

pub const PER_CPU_PORT_CACHE_CAP: usize = 4;
pub const ALLOC_RETRY_BACKOFF_NS: u64 = 100_000_000;
pub const ALLOC_RETRY_EPOCH_V4_INDEX: u32 = 0;
pub const ALLOC_RETRY_EPOCH_V6_INDEX: u32 = 1;

/// Per-CPU, per-family cooldown after a complete allocator scan found no port.
/// A changed family epoch invalidates the deadline after pool reclamation.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocationBackoff {
    pub epoch: u64,
    pub retry_after_ns: u64,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for AllocationBackoff {}

impl AllocationBackoff {
    #[inline(always)]
    pub const fn after_full_scan_failure(epoch: u64, now_ns: u64) -> Self {
        Self {
            epoch,
            retry_after_ns: now_ns.saturating_add(ALLOC_RETRY_BACKOFF_NS),
        }
    }

    /// A zero deadline or changed epoch needs no clock read.
    #[inline(always)]
    pub const fn needs_time(&self, epoch: u64) -> bool {
        self.retry_after_ns != 0 && self.epoch == epoch
    }

    #[inline(always)]
    pub const fn suppresses(&self, epoch: u64, now_ns: u64) -> bool {
        self.needs_time(epoch) && now_ns < self.retry_after_ns
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerCpuPortCache {
    pub count: u16,
    pub min_port: u16,
    pub max_port: u16,
    pub _pad: u16,
    pub ports: [u16; PER_CPU_PORT_CACHE_CAP],
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for PerCpuPortCache {}

#[inline(always)]
pub const fn monotonic_ns_to_sec(ns: u64) -> u32 {
    (ns / 1_000_000_000) as u32
}

/// Selects a prime probing stride coprime to `span` (`1..=PORT_BITMAP_SLOTS`)
/// with `stride <= span`, ensuring modulo-free wraparound in eBPF.
#[inline(always)]
pub const fn port_probe_stride(span: u32, _probes_per_parity: u32) -> u32 {
    if span <= 37 {
        1
    } else if !span.is_multiple_of(37) {
        37
    } else {
        29
    }
}

/// Scale timestamp refreshes with the timeout to reduce shared cacheline writes.
#[inline(always)]
pub const fn last_seen_refresh_interval_sec(timeout_sec: u32, is_short_lived: bool) -> u32 {
    if is_short_lived || timeout_sec < 20 {
        1
    } else {
        let step = timeout_sec / 20;
        if step > 5 { 5 } else { step }
    }
}

#[inline(always)]
pub fn reserved_state_is_reserved(state: u16) -> bool {
    (state & RESERVED_PORT_BIT) != 0
}

#[inline(always)]
pub fn reserved_state_next_added(state: u16) -> u16 {
    if (state & RESERVED_PORT_BIT) == 0 {
        state.wrapping_add(1)
    } else {
        state
    }
}

#[inline(always)]
pub fn reserved_state_next_removed(state: u16) -> u16 {
    if (state & RESERVED_PORT_BIT) != 0 {
        state.wrapping_add(1)
    } else {
        state
    }
}

#[inline(always)]
pub fn pack_binding_meta(short_lived: bool, res_state: u16) -> u16 {
    (res_state & BINDING_EPOCH_MASK)
        | if short_lived {
            BINDING_FLAG_SHORT_LIVED
        } else {
            0
        }
}

#[inline(always)]
pub fn update_binding_epoch(meta: u16, res_state: u16) -> u16 {
    (meta & BINDING_FLAG_SHORT_LIVED) | (res_state & BINDING_EPOCH_MASK)
}

#[inline(always)]
pub fn binding_matches_reserved(res_state: u16, meta: u16) -> bool {
    (res_state & RESERVED_PORT_BIT) == 0 && ((res_state ^ meta) & BINDING_EPOCH_MASK) == 0
}

macro_rules! impl_binding_meta {
    ($ty:ty) => {
        impl $ty {
            #[inline(always)]
            pub fn is_short_lived(&self) -> bool {
                self.meta & BINDING_FLAG_SHORT_LIVED != 0
            }

            #[inline(always)]
            pub fn reserved_meta(&self) -> u16 {
                self.meta
            }

            #[inline(always)]
            pub fn set_reserved_epoch(&mut self, res_state: u16) {
                self.meta = update_binding_epoch(self.meta, res_state);
            }

            #[inline(always)]
            pub fn clear_short_lived(&mut self) {
                self.meta &= !BINDING_FLAG_SHORT_LIVED;
            }
        }
    };
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingValue4 {
    pub ip: u32,
    pub port: u16,
    /// Bit 0: `BINDING_FLAG_SHORT_LIVED`; bits 1..=15: reservation epoch.
    pub meta: u16,
    pub last_seen: u32,
    /// Updated atomically with last_seen.
    pub lease_state: u32,
}

impl_binding_meta!(BindingValue4);

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for BindingValue4 {}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EndpointKey6 {
    pub ip: [u8; 16],
    pub port: u16,
    pub _pad: u16,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for EndpointKey6 {}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingValue6 {
    pub ip: [u8; 16],
    pub port: u16,
    /// Bit 0: `BINDING_FLAG_SHORT_LIVED`; bits 1..=15: reservation epoch.
    pub meta: u16,
    /// Unfolded WAN-to-LAN pseudo-header delta, immutable after publication.
    pub inbound_csum_diff: u32,
    pub last_seen: u32,
    pub lease_state: u32,
}

impl_binding_meta!(BindingValue6);

pub const LEASE_PHASE_MASK: u32 = 3;
pub const LEASE_ACTIVE: u32 = 0;
pub const LEASE_PENDING: u32 = 1;
pub const LEASE_RETIRED: u32 = 2;
/// Authoritative timeout class, changed atomically with the clock.
pub const LEASE_LONG_LIVED: u32 = 4;
/// The publisher has finished every payload and index write, including rollback.
pub const LEASE_PUBLISH_DONE: u32 = 8;

/// Pack adjacent timestamp and state fields in their native byte order.
#[inline(always)]
pub const fn pack_lease(last_seen: u32, state: u32) -> u64 {
    let t = last_seen.to_ne_bytes();
    let s = state.to_ne_bytes();
    u64::from_ne_bytes([t[0], t[1], t[2], t[3], s[0], s[1], s[2], s[3]])
}

#[inline(always)]
pub const fn lease_seen(word: u64) -> u32 {
    let b = word.to_ne_bytes();
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

#[inline(always)]
pub const fn lease_state(word: u64) -> u32 {
    let b = word.to_ne_bytes();
    u32::from_ne_bytes([b[4], b[5], b[6], b[7]])
}

#[inline(always)]
pub const fn lease_phase(word: u64) -> u32 {
    lease_state(word) & LEASE_PHASE_MASK
}

#[inline(always)]
pub const fn lease_with_phase(word: u64, phase: u32) -> u64 {
    pack_lease(
        lease_seen(word),
        (lease_state(word) & !LEASE_PHASE_MASK) | phase,
    )
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GcRequest {
    pub ip: [u8; 16],
    /// Internal endpoint port, in network byte order.
    pub port: u16,
    /// Public port, in host byte order.
    pub external_port: u16,
    pub family: u32,
    pub now: u32,
    pub timeout: u32,
    /// Arena index, generation and phase identifying the slot to collect.
    pub token: u64,
    pub operation: u32,
    pub _pad: u32,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for GcRequest {}

pub const GC_OP_RETIRE: u32 = 0;
pub const GC_OP_RELEASE: u32 = 1;
pub const GC_OP_RECOVER: u32 = 2;
pub const GC_FAMILY_FRAG_IN4: u32 = 14;
pub const GC_FAMILY_FRAG_OUT4: u32 = 24;
pub const GC_FAMILY_FRAG_IN6: u32 = 16;
pub const GC_FAMILY_FRAG_OUT6: u32 = 26;

pub const GC_KEEP: u32 = 0;
/// A slot was released without making a public port available.
pub const GC_REMOVED: u32 = 1;
pub const GC_RETRY: u32 = 2;
/// A public port became available; wake the corresponding allocator.
pub const GC_PORT_REMOVED: u32 = 3;
/// Retirement and index removal completed; RELEASE requires a grace period.
pub const GC_RETIRED: u32 = 4;

/// A retirement hint for the supplied endpoint and public port.
pub const SESSION_EVENT_RETIRED: u16 = 0x4000;

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for BindingValue6 {}

/// IPv4 creation or retirement hint. Port zero signals resource pressure.
/// `key.port` is in network byte order; `port` is allocated in host byte order.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEvent4 {
    pub key: EndpointKey4,
    pub port: u16,
    pub flags: u16,
}

impl SessionEvent4 {
    #[inline(always)]
    pub fn is_short_lived(&self) -> bool {
        self.flags & BINDING_FLAG_SHORT_LIVED != 0
    }
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for SessionEvent4 {}

/// IPv6 creation or retirement hint. Port zero signals resource pressure.
/// `key.port` is in network byte order; `port` is allocated in host byte order.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEvent6 {
    pub key: EndpointKey6,
    pub port: u16,
    pub flags: u16,
}

impl SessionEvent6 {
    #[inline(always)]
    pub fn is_short_lived(&self) -> bool {
        self.flags & BINDING_FLAG_SHORT_LIVED != 0
    }
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for SessionEvent6 {}

/// IPv4 fragment cache key.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragKey4 {
    pub src: u32,
    pub dst: u32,
    pub id: u16,
    pub proto: u8,
    pub _pad: u8,
    pub epoch: u32,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragKey4 {}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragValue4 {
    pub ip: u32,
    pub wan_id: u16,
    pub _pad: u16,
    pub last_seen: u32,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragValue4 {}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragKey6 {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub id: u32,
    pub proto: u8,
    pub _pad: [u8; 3],
    pub epoch: u32,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragKey6 {}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragValue6 {
    pub ip: [u8; 16],
    pub wan_id: u32,
    pub last_seen: u32,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for FragValue6 {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GlobalConfig {
    pub wan_ip4: u32,
    pub bypass_mark_mask: u32,
    pub bypass_mark_val: u32,
    pub l2_len: u32, // 0 raw IP, 14 Ethernet (VLAN/PPPoE parsed from the frame)
    pub wan_ip6: [u8; 16],
    pub min_port4: u16,
    pub max_port4: u16,
    pub min_port6: u16,
    pub max_port6: u16,
    pub enabled_v4: u32,
    pub enabled_v6: u32,
    pub flowcone_mark: u32,
    pub frag_epoch4: u32,
    pub frag_epoch6: u32,
    pub timeout_sec: u32,
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for GlobalConfig {}

/// Routable private IPv4 source ranges matching `is_private_ipv4()` (RFC 1918,
/// RFC 6598).
#[cfg(not(target_arch = "bpf"))]
pub const INTERNAL_V4_PREFIXES: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

/// Test RFC 1918 and RFC 6598 source ranges. `raw_ip` is a native-order load
/// of the four wire bytes.
#[inline(always)]
pub fn is_private_ipv4(raw_ip: u32) -> bool {
    is_private_ipv4_octets(raw_ip.to_ne_bytes())
}

#[inline(always)]
pub fn is_private_ipv4_octets(b: [u8; 4]) -> bool {
    (b[0] == 192 && b[1] == 168)
        || b[0] == 10
        || (b[0] == 172 && (16..=31).contains(&b[1]))
        || (b[0] == 100 && (64..=127).contains(&b[1]))
}

/// Test the IPv6 ULA prefix (fc00::/7).
#[inline(always)]
pub fn is_ula_ipv6(addr: &[u8; 16]) -> bool {
    (addr[0] & 0xfe) == 0xfc
}

/// Checks if an IPv6 address is a routable internal unicast source (ULA
/// fc00::/7, or GUA 2000::/3 if enabled).
#[inline(always)]
pub fn is_routable_internal_ipv6(addr: &[u8; 16], allow_all_internal: bool) -> bool {
    if is_ula_ipv6(addr) {
        return true;
    }
    if !allow_all_internal {
        return false;
    }

    (addr[0] & 0xe0) == 0x20
}

pub const MAX_BINDINGS: u32 = 65536;
pub const FRAG_MAP_ENTRIES: u32 = 4096;
pub const FRAG_TIMEOUT_SEC: u32 = 10;
pub const SESSION_EVENT_RINGBUF_BYTES: u32 = 524_288;
pub const PORT_STATE_ENTRIES: u32 = 65536;
pub const PORT_BITMAP_SLOTS: u32 = 512;

#[inline(always)]
pub fn port_to_bitmap_coords(port: u16) -> (bool, u32, u64) {
    let is_even = (port & 1) == 0;
    let idx = (port / 2) as u32;
    let slot = idx / 64;
    let bit = idx % 64;
    (is_even, slot, 1u64 << bit)
}

#[inline(always)]
pub fn bitmap_coords_to_port(is_even: bool, slot: u32, bit: u32) -> u16 {
    ((slot * 64 + bit) * 2 + if is_even { 0 } else { 1 }) as u16
}

/// Default packet mark applied to inbound DNAT-translated packets.
pub const DEFAULT_FLOWCONE_MARK: u32 = 0x00800000;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const IPPROTO_ICMPV6: u8 = 58;

pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86dd;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88a8;
pub const ETH_P_PPPOE: u16 = 0x8864;
pub const PPP_IPV4: u16 = 0x0021;
pub const PPP_IPV6: u16 = 0x0057;

/// RFC 1624 incremental 16-bit one's complement checksum update.
/// In one's complement, 0x0000 is converted to 0xffff (RFC 768 / RFC 1624 §5).
#[inline(always)]
pub fn csum_replace(csum: u16, old: u16, new: u16) -> u16 {
    let mut sum = (!csum as u32) + (!old as u32) + new as u32;
    let mut i = 0;
    while i < 3 {
        sum = (sum & 0xffff) + (sum >> 16);
        i += 1;
    }
    let res = !(sum as u16);
    if res == 0 { 0xffff } else { res }
}

#[inline(always)]
pub fn format_wan_ip_id(counter: u32, cpu: u32) -> u16 {
    (((counter as u16) & 0x03ff) << 6) | ((cpu as u16) & 0x003f)
}

#[inline(always)]
pub fn format_wan_frag_id(counter: u32, cpu: u32) -> u32 {
    ((counter & 0x00ff_ffff) << 8) | (cpu & 0x0000_00ff)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L2Info {
    pub proto: u16,
    /// IP header byte offset relative to packet `data`.
    pub ip_rel: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6L4 {
    /// UDP header byte offset relative to packet `data`.
    Udp(usize),
    Fragment,
    /// ICMPv6 header byte offset relative to packet `data`.
    Icmp6(usize),
    NonUdp,
    Unsupported,
}

/// # Safety
/// `p` must point to a readable `u8` inside the packet or slice bounds.
#[inline(always)]
pub unsafe fn read_u8(p: usize) -> u8 {
    unsafe { *(p as *const u8) }
}

/// # Safety
/// `p..p + 2` must point to readable bytes inside the packet or slice bounds.
#[inline(always)]
pub unsafe fn read_be16(p: usize) -> u16 {
    unsafe { u16::from_be_bytes([read_u8(p), read_u8(p + 1)]) }
}

/// # Safety
/// `p..p + 4` must point to readable bytes inside the packet or slice bounds.
#[inline(always)]
pub unsafe fn read_be32(p: usize) -> u32 {
    unsafe { u32::from_be_bytes([read_u8(p), read_u8(p + 1), read_u8(p + 2), read_u8(p + 3)]) }
}

/// Parse the PPP protocol field (optional 0xff 0x03 address/control, optional
/// one-byte protocol compression). Returns the IP ethertype and header offset
/// relative to `data`.
///
/// # Safety `(data + rel)..data_end` must be valid readable packet memory (with
/// `data + rel <= data_end`).
#[inline(always)]
pub unsafe fn parse_ppp(data: usize, data_end: usize, mut rel: usize) -> Option<L2Info> {
    if data + rel + 2 > data_end {
        return None;
    }
    unsafe {
        if read_u8(data + rel) == 0xff && read_u8(data + rel + 1) == 0x03 {
            rel += 2;
        }
        if data + rel >= data_end {
            return None;
        }
        let b0 = read_u8(data + rel);
        if (b0 & 1) != 0 {
            let proto = match b0 as u16 {
                0x21 => ETH_P_IP,
                0x57 => ETH_P_IPV6,
                _ => return None,
            };
            return Some(L2Info {
                proto,
                ip_rel: rel + 1,
            });
        }
        if data + rel + 2 > data_end {
            return None;
        }
        let raw = read_be16(data + rel);
        let proto = match raw {
            PPP_IPV4 => ETH_P_IP,
            PPP_IPV6 => ETH_P_IPV6,
            _ => return None,
        };
        Some(L2Info {
            proto,
            ip_rel: rel + 2,
        })
    }
}

/// Parse Ethernet, VLAN tags, and PPPoE session, or handle bare IP frames (raw
/// IP, TUN, WireGuard, and PPP interfaces where the kernel already stripped the
/// PPP header). `l2_len` is 0 for bare IP, 14 for Ethernet.
///
/// # Safety `data..data_end` must be valid readable packet memory (with `data
/// <= data_end`).
#[inline(always)]
pub unsafe fn parse_l2(data: usize, data_end: usize, l2_len: u32) -> Option<L2Info> {
    unsafe {
        if l2_len == 14 {
            if data + 14 > data_end {
                return None;
            }
            let mut proto = read_be16(data + 12);
            let mut ip_rel = 14usize;
            let mut tags = 0;
            while (proto == ETH_P_8021Q || proto == ETH_P_8021AD) && tags < 2 {
                if data + ip_rel + 4 > data_end {
                    return None;
                }
                proto = read_be16(data + ip_rel + 2);
                ip_rel += 4;
                tags += 1;
            }
            if proto == ETH_P_PPPOE {
                if data + ip_rel + 6 > data_end {
                    return None;
                }
                return parse_ppp(data, data_end, ip_rel + 6);
            }
            if proto == ETH_P_IP || proto == ETH_P_IPV6 {
                return Some(L2Info { proto, ip_rel });
            }
            return None;
        }

        if data + 2 > data_end {
            return None;
        }
        let ver = read_u8(data) >> 4;
        let proto = match ver {
            4 => ETH_P_IP,
            6 => ETH_P_IPV6,
            _ => return None,
        };
        Some(L2Info { proto, ip_rel: 0 })
    }
}

#[inline(always)]
unsafe fn walk_ipv6_ext(
    data: usize,
    data_end: usize,
    ip_rel: usize,
    mut nh: u8,
) -> Option<(u8, usize, bool)> {
    let mut cur_rel = ip_rel + 40;
    let mut iter = 0;
    unsafe {
        while iter < 4 {
            if nh == IPPROTO_HOPOPTS || nh == IPPROTO_DSTOPTS || nh == IPPROTO_ROUTING {
                let cur_off = data + cur_rel;
                if cur_off + 2 > data_end {
                    return None;
                }
                let next = read_u8(cur_off);
                let ext_len = (read_u8(cur_off + 1) as usize + 1) * 8;
                if cur_off + ext_len > data_end {
                    return None;
                }
                nh = next;
                cur_rel += ext_len;
                iter += 1;
            } else {
                return Some((nh, cur_rel, false));
            }
        }
    }
    Some((nh, cur_rel, true))
}

/// Walk up to 4 Hop-by-Hop / Destination Options / Routing extension headers
/// and locate the upper-layer protocol or Fragment header. Returns byte offsets
/// relative to `data`.
///
/// # Safety
/// `(data + ip_rel + 40)..data_end` must lie within readable packet bounds.
#[inline(always)]
pub unsafe fn locate_ipv6_l4(data: usize, data_end: usize, ip_rel: usize, nh: u8) -> Ipv6L4 {
    let Some((final_nh, cur_rel, hit_limit)) =
        (unsafe { walk_ipv6_ext(data, data_end, ip_rel, nh) })
    else {
        return Ipv6L4::NonUdp;
    };
    match final_nh {
        IPPROTO_UDP => Ipv6L4::Udp(cur_rel),
        IPPROTO_ICMPV6 => Ipv6L4::Icmp6(cur_rel),
        IPPROTO_FRAGMENT => Ipv6L4::Fragment,
        _ if hit_limit => Ipv6L4::Unsupported,
        _ => Ipv6L4::NonUdp,
    }
}

/// Walk Hop-by-Hop / Destination Options / Routing headers to locate `target`,
/// returning its offset relative to `data`.
///
/// # Safety
/// `(data + ip_rel + 40)..data_end` must lie within readable packet bounds.
#[inline(always)]
pub unsafe fn locate_ipv6_nexthdr(
    data: usize,
    data_end: usize,
    ip_rel: usize,
    nh: u8,
    target: u8,
) -> Option<usize> {
    let (final_nh, cur_rel, _) = unsafe { walk_ipv6_ext(data, data_end, ip_rel, nh) }?;
    if final_nh == target {
        Some(cur_rel)
    } else {
        None
    }
}

/// Locate UDP in an ICMPv6 quote, accepting only a first Fragment header.
///
/// # Safety
/// `data..data_end` must be readable packet memory.
#[inline(always)]
pub unsafe fn locate_quoted_ipv6_udp(
    data: usize,
    data_end: usize,
    ip_rel: usize,
    nh: u8,
) -> Option<usize> {
    let (mut next, mut rel, _) = unsafe { walk_ipv6_ext(data, data_end, ip_rel, nh) }?;
    if next == IPPROTO_FRAGMENT {
        if data + rel + 8 > data_end || unsafe { read_be16(data + rel + 2) } & 0xfff8 != 0 {
            return None;
        }
        next = unsafe { read_u8(data + rel) };
        rel += 8;
        for _ in 0..4 {
            if next != IPPROTO_DSTOPTS {
                break;
            }
            if data + rel + 2 > data_end {
                return None;
            }
            let len = (unsafe { read_u8(data + rel + 1) } as usize + 1) * 8;
            if data + rel + len > data_end {
                return None;
            }
            next = unsafe { read_u8(data + rel) };
            rel += len;
        }
    }
    if next == IPPROTO_UDP && data + rel + 8 <= data_end {
        Some(rel)
    } else {
        None
    }
}

/// Walk Hop-by-Hop / Destination Options / Routing headers until the Fragment
/// header, returning its offset relative to `data`.
///
/// # Safety
/// `(data + ip_rel + 40)..data_end` must lie within readable packet bounds.
#[inline(always)]
pub unsafe fn ipv6_fragment_offset(
    data: usize,
    data_end: usize,
    ip_rel: usize,
    nh: u8,
) -> Option<usize> {
    let (final_nh, cur_rel, _) = unsafe { walk_ipv6_ext(data, data_end, ip_rel, nh) }?;
    if final_nh == IPPROTO_FRAGMENT && data + cur_rel + 8 <= data_end {
        Some(cur_rel)
    } else {
        None
    }
}

#[cfg(test)]
mod arena_model_tests;
#[cfg(test)]
mod bitmap_model_tests;
#[cfg(test)]
mod lease_model_tests;
#[cfg(test)]
mod parser_property_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    fn slice_bounds(buf: &[u8]) -> (usize, usize) {
        let start = buf.as_ptr() as usize;
        (start, start + buf.len())
    }

    #[test]
    fn quoted_ipv6_udp_accepts_first_fragments_only() {
        for with_options in [false, true] {
            let udp = if with_options { 56 } else { 48 };
            let mut packet = [0u8; 64];
            packet[40] = if with_options {
                IPPROTO_DSTOPTS
            } else {
                IPPROTO_UDP
            };
            packet[43] = 1;
            if with_options {
                packet[48] = IPPROTO_UDP;
            }
            let (start, end) = slice_bounds(&packet[..udp + 8]);
            assert_eq!(
                unsafe { locate_quoted_ipv6_udp(start, end, 0, IPPROTO_FRAGMENT) },
                Some(udp)
            );
            assert_eq!(
                unsafe { locate_quoted_ipv6_udp(start, end - 1, 0, IPPROTO_FRAGMENT) },
                None
            );
            packet[42] = 0;
            packet[43] = 8;
            let (start, end) = slice_bounds(&packet[..udp + 8]);
            assert_eq!(
                unsafe { locate_quoted_ipv6_udp(start, end, 0, IPPROTO_FRAGMENT) },
                None
            );
        }
    }

    #[test]
    fn test_private_ipv4() {
        let ip_192 = u32::from_ne_bytes([192, 168, 1, 100]);
        assert!(is_private_ipv4(ip_192));
        let ip_10 = u32::from_ne_bytes([10, 1, 2, 3]);
        assert!(is_private_ipv4(ip_10));
        let ip_172 = u32::from_ne_bytes([172, 20, 5, 6]);
        assert!(is_private_ipv4(ip_172));
        let ip_cgnat = u32::from_ne_bytes([100, 64, 1, 2]);
        assert!(is_private_ipv4(ip_cgnat));
        let ip_pub = u32::from_ne_bytes([8, 8, 8, 8]);
        assert!(!is_private_ipv4(ip_pub));

        for octets in [
            [0, 0, 0, 0],
            [127, 0, 0, 1],
            [169, 254, 1, 1],
            [192, 0, 0, 9],
            [192, 0, 2, 1],
            [192, 88, 99, 1],
            [198, 18, 0, 1],
            [198, 19, 255, 254],
            [198, 51, 100, 7],
            [203, 0, 113, 9],
            [224, 0, 0, 1],
            [239, 255, 255, 254],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
        ] {
            assert!(
                !is_private_ipv4(u32::from_ne_bytes(octets)),
                "expected {octets:?} to NOT be treated as internal"
            );
        }

        for octets in [
            [1, 1, 1, 1],
            [8, 8, 4, 4],
            [100, 63, 255, 255],
            [100, 128, 0, 1],
            [169, 253, 255, 255],
            [172, 15, 255, 255],
            [172, 32, 0, 1],
            [192, 1, 0, 1],
            [192, 169, 0, 1],
            [198, 17, 255, 255],
            [198, 20, 0, 1],
            [203, 0, 114, 1],
            [223, 255, 255, 254],
        ] {
            assert!(
                !is_private_ipv4(u32::from_ne_bytes(octets)),
                "expected {octets:?} to stay public"
            );
        }
    }

    #[test]
    fn test_routable_internal_ipv6() {
        let mut ula = [0u8; 16];
        ula[0] = 0xfd;
        ula[15] = 1;
        assert!(is_routable_internal_ipv6(&ula, false));
        assert!(is_routable_internal_ipv6(&ula, true));

        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        ll[15] = 1;
        assert!(!is_routable_internal_ipv6(&ll, false));
        assert!(!is_routable_internal_ipv6(&ll, true));

        let mut mc = [0u8; 16];
        mc[0] = 0xff;
        mc[1] = 0x02;
        mc[15] = 1;
        assert!(!is_routable_internal_ipv6(&mc, false));
        assert!(!is_routable_internal_ipv6(&mc, true));

        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        assert!(!is_routable_internal_ipv6(&loopback, false));
        assert!(!is_routable_internal_ipv6(&loopback, true));

        let mut gua = [0u8; 16];
        gua[0] = 0x24;
        gua[1] = 0x0e;
        gua[15] = 1;
        assert!(!is_routable_internal_ipv6(&gua, false));
        assert!(is_routable_internal_ipv6(&gua, true));

        for (b0, b1, expected_all) in [
            (0x01, 0x00, false),
            (0x1f, 0xff, false),
            (0x20, 0x00, true),
            (0x3f, 0xff, true),
            (0x40, 0x00, false),
        ] {
            let mut pfx = [0u8; 16];
            pfx[0] = b0;
            pfx[1] = b1;
            pfx[15] = 1;
            assert!(!is_routable_internal_ipv6(&pfx, false));
            assert_eq!(is_routable_internal_ipv6(&pfx, true), expected_all);
        }
    }

    #[test]
    fn test_internal_v4_prefixes_match_matcher() {
        for pfx in INTERNAL_V4_PREFIXES {
            let (base, len) = pfx.split_once('/').unwrap();
            let mut octets = [0u8; 4];
            for (i, part) in base.split('.').enumerate() {
                octets[i] = part.parse().unwrap();
            }
            let base_raw = u32::from_ne_bytes(octets);
            let base_be = u32::from_be_bytes(octets);
            let host_bits = 32 - len.parse::<u32>().unwrap();
            let last_be = base_be | ((1u32 << host_bits) - 1);
            let last_raw = u32::from_ne_bytes(last_be.to_be_bytes());
            assert!(
                is_private_ipv4(base_raw),
                "{pfx}: first address not internal"
            );
            assert!(
                is_private_ipv4(last_raw),
                "{pfx}: last address not internal"
            );
        }
    }

    #[test]
    fn allocation_backoff_zero_state_needs_no_clock() {
        let backoff = AllocationBackoff::default();
        for epoch in [0, 1, u64::MAX] {
            assert!(!backoff.needs_time(epoch));
            assert!(!backoff.suppresses(epoch, 0));
        }
    }

    #[test]
    fn allocation_backoff_deadline_and_epoch_invalidation() {
        let failed_at = 5_000_000_000;
        let backoff = AllocationBackoff::after_full_scan_failure(7, failed_at);
        let deadline = failed_at + ALLOC_RETRY_BACKOFF_NS;
        assert!(backoff.needs_time(7));
        for now in [failed_at, deadline - 1] {
            assert!(backoff.suppresses(7, now));
            assert!(!backoff.needs_time(8));
            assert!(!backoff.suppresses(8, now));
        }
        assert!(!backoff.suppresses(7, deadline));
        assert!(!backoff.suppresses(7, deadline + 1));
        // An epoch advanced during a scan also invalidates that scan's failure.
        let failure_after_reclaim = AllocationBackoff::after_full_scan_failure(7, deadline);
        assert!(!failure_after_reclaim.suppresses(8, deadline));
    }

    #[test]
    fn allocation_backoff_retries_are_bounded_without_epoch_progress() {
        for failed_at in [0, 1, 9_999_999_999, u64::MAX - 1, u64::MAX] {
            let backoff = AllocationBackoff::after_full_scan_failure(3, failed_at);
            assert!(backoff.retry_after_ns >= failed_at);
            assert!(backoff.retry_after_ns - failed_at <= ALLOC_RETRY_BACKOFF_NS);
            assert!(!backoff.suppresses(3, backoff.retry_after_ns));
        }

        let mut backoff = AllocationBackoff::after_full_scan_failure(3, 0);
        // A burst of suppressed requests must not slide the retry deadline.
        for now in (0..ALLOC_RETRY_BACKOFF_NS).step_by(1_000_000) {
            assert!(backoff.suppresses(3, now));
        }
        assert!(!backoff.suppresses(3, ALLOC_RETRY_BACKOFF_NS));
        // Only another complete, failed scan starts the next bounded interval.
        backoff = AllocationBackoff::after_full_scan_failure(3, ALLOC_RETRY_BACKOFF_NS);
        assert!(backoff.suppresses(3, 2 * ALLOC_RETRY_BACKOFF_NS - 1));
        assert!(!backoff.suppresses(3, 2 * ALLOC_RETRY_BACKOFF_NS));
    }

    #[test]
    fn allocation_backoff_families_and_cpus_are_isolated() {
        let v4 = ALLOC_RETRY_EPOCH_V4_INDEX as usize;
        let v6 = ALLOC_RETRY_EPOCH_V6_INDEX as usize;
        let mut epochs = [11, 22];
        let mut cpus = [[AllocationBackoff::default(); 2]; 2];
        cpus[0][v4] = AllocationBackoff::after_full_scan_failure(epochs[v4], 100);
        assert!(cpus[0][v4].suppresses(epochs[v4], 101));
        assert!(!cpus[0][v6].suppresses(epochs[v6], 101));
        assert!(!cpus[1][v4].suppresses(epochs[v4], 101));

        cpus[0][v6] = AllocationBackoff::after_full_scan_failure(epochs[v6], 100);
        cpus[1][v4] = AllocationBackoff::after_full_scan_failure(epochs[v4], 100);
        epochs[v4] += 1;
        assert!(!cpus[0][v4].suppresses(epochs[v4], 101));
        assert!(!cpus[1][v4].suppresses(epochs[v4], 101));
        assert!(cpus[0][v6].suppresses(epochs[v6], 101));
    }

    #[test]
    fn test_shared_pod_layouts() {
        use core::mem::offset_of;
        fn assert_pod<T: aya::Pod>() {}
        assert_pod::<AllocationBackoff>();
        assert_eq!(size_of::<AllocationBackoff>(), 16);
        assert_eq!(align_of::<AllocationBackoff>(), 8);
        assert_eq!(offset_of!(AllocationBackoff, epoch), 0);
        assert_eq!(offset_of!(AllocationBackoff, retry_after_ns), 8);
        assert_eq!(size_of::<EndpointKey4>(), 8);
        assert_eq!(align_of::<EndpointKey4>(), 4);
        assert_eq!(size_of::<BindingValue4>(), 16);
        assert_eq!(align_of::<BindingValue4>(), 8);
        assert_eq!(offset_of!(BindingValue4, port), 4);
        assert_eq!(offset_of!(BindingValue4, meta), 6);
        assert_eq!(size_of::<EndpointKey6>(), 20);
        assert_eq!(align_of::<EndpointKey6>(), 2);
        assert_eq!(size_of::<BindingValue6>(), 32);
        assert_eq!(align_of::<BindingValue6>(), 8);
        assert_eq!(offset_of!(BindingValue6, port), 16);
        assert_eq!(offset_of!(BindingValue6, meta), 18);
        assert_eq!(offset_of!(BindingValue6, inbound_csum_diff), 20);
        assert_eq!(size_of::<SessionEvent4>(), 12);
        assert_eq!(size_of::<SessionEvent6>(), 24);
        assert_eq!(size_of::<FragKey4>(), 16);
        assert_eq!(size_of::<FragValue4>(), 12);
        assert_eq!(size_of::<FragKey6>(), 44);
        assert_eq!(size_of::<FragValue6>(), 24);
        assert_eq!(size_of::<GlobalConfig>(), 64);
        assert_eq!(align_of::<GlobalConfig>(), 4);
    }

    #[test]
    fn test_format_wan_ip_id_no_collision() {
        for cpu in 0..64 {
            for counter in 0..2048 {
                let id = format_wan_ip_id(counter, cpu);
                assert_eq!(id & 0x003f, (cpu as u16) & 0x003f);
            }
        }
    }

    #[test]
    fn test_format_wan_frag_id_no_collision() {
        for cpu in 0..256 {
            for counter in [0, 1, 2, 0xff, 0x100, 0x7fff, 0x00ff_ffff, 0x0100_0000] {
                let id = format_wan_frag_id(counter, cpu);
                assert_eq!(id & 0x00ff, cpu & 0x00ff);
            }
        }
    }

    #[test]
    fn test_rfc1624_csum_replace() {
        let original_csum: u16 = 0x55aa;
        assert_eq!(csum_replace(original_csum, 0x1234, 0x1234), original_csum);
        assert_eq!(csum_replace(0xffff, 0x1234, 0x1234), 0xffff);

        let new_csum = csum_replace(original_csum, 0x0000, 0x5678);
        assert_ne!(new_csum, original_csum);
        let restored = csum_replace(new_csum, 0x5678, 0x0000);
        assert_eq!(restored, original_csum);
    }

    #[test]
    fn test_parse_l2_ethernet_pppoe_and_raw_ip() {
        let raw_v4 = [0x45, 0x00, 0x00, 0x28];
        let (s, e) = slice_bounds(&raw_v4);
        let l2_raw4 = unsafe { parse_l2(s, e, 0) }.expect("raw ipv4");
        assert_eq!(l2_raw4.proto, ETH_P_IP);
        assert_eq!(l2_raw4.ip_rel, 0);

        let raw_v6 = [0x60, 0x00, 0x00, 0x00];
        let (s, e) = slice_bounds(&raw_v6);
        let l2_raw6 = unsafe { parse_l2(s, e, 0) }.expect("raw ipv6");
        assert_eq!(l2_raw6.proto, ETH_P_IPV6);
        assert_eq!(l2_raw6.ip_rel, 0);

        let mut eth_v4 = [0u8; 14 + 20];
        eth_v4[12] = 0x08;
        eth_v4[13] = 0x00;
        let (s, e) = slice_bounds(&eth_v4);
        let l2_eth4 = unsafe { parse_l2(s, e, 14) }.expect("eth ipv4");
        assert_eq!(l2_eth4.proto, ETH_P_IP);
        assert_eq!(l2_eth4.ip_rel, 14);

        let mut vlan_v6 = [0u8; 18 + 40];
        vlan_v6[12] = 0x81;
        vlan_v6[13] = 0x00;
        vlan_v6[14] = 0x00;
        vlan_v6[15] = 100;
        vlan_v6[16] = 0x86;
        vlan_v6[17] = 0xdd;
        let (s, e) = slice_bounds(&vlan_v6);
        let l2_vlan = unsafe { parse_l2(s, e, 14) }.expect("vlan ipv6");
        assert_eq!(l2_vlan.proto, ETH_P_IPV6);
        assert_eq!(l2_vlan.ip_rel, 18);

        // Compressed 1-byte PPP protocol inside PPPoE session frame
        let mut pppoe_comp = [0u8; 14 + 6 + 1 + 20];
        pppoe_comp[12] = 0x88;
        pppoe_comp[13] = 0x64;
        pppoe_comp[20] = 0x21;
        let (s, e) = slice_bounds(&pppoe_comp);
        let l2_ppp = unsafe { parse_l2(s, e, 14) }.expect("pppoe compressed ipv4");
        assert_eq!(l2_ppp.proto, ETH_P_IP);
        assert_eq!(l2_ppp.ip_rel, 21);
    }

    #[test]
    fn test_locate_ipv6_l4_and_fragment_after_4_ext_headers() {
        let mut pkt_udp = [0u8; 40 + 8];
        let (s, e) = slice_bounds(&pkt_udp);
        assert_eq!(
            unsafe { locate_ipv6_l4(s, e, 0, IPPROTO_UDP) },
            Ipv6L4::Udp(40)
        );

        pkt_udp[40] = IPPROTO_UDP;
        pkt_udp[41] = 0;
        let (s, e) = slice_bounds(&pkt_udp);
        assert_eq!(
            unsafe { locate_ipv6_l4(s, e, 0, IPPROTO_HOPOPTS) },
            Ipv6L4::Udp(48)
        );
        assert_eq!(
            unsafe { locate_ipv6_l4(s, e, 0, IPPROTO_FRAGMENT) },
            Ipv6L4::Fragment
        );

        // The Fragment header follows the maximum supported extension chain.
        let mut pkt_4ext_frag = [0u8; 40 + 8 * 4 + 8];
        for i in 0..3 {
            pkt_4ext_frag[40 + i * 8] = IPPROTO_DSTOPTS;
        }
        pkt_4ext_frag[40 + 3 * 8] = IPPROTO_FRAGMENT;
        let (s, e) = slice_bounds(&pkt_4ext_frag);
        assert_eq!(
            unsafe { locate_ipv6_l4(s, e, 0, IPPROTO_HOPOPTS) },
            Ipv6L4::Fragment
        );
        assert_eq!(
            unsafe { ipv6_fragment_offset(s, e, 0, IPPROTO_HOPOPTS) },
            Some(40 + 32)
        );
    }

    #[test]
    fn test_locate_ipv6_nexthdr() {
        let mut pkt = [0u8; 40 + 8 + 8 + 8];
        pkt[40] = IPPROTO_ROUTING;
        pkt[41] = 0;
        pkt[48] = IPPROTO_ICMPV6;
        pkt[49] = 0;
        let (s, e) = slice_bounds(&pkt);
        assert_eq!(
            unsafe { locate_ipv6_nexthdr(s, e, 0, IPPROTO_HOPOPTS, IPPROTO_ICMPV6) },
            Some(56)
        );
        assert_eq!(
            unsafe { locate_ipv6_nexthdr(s, e, 0, IPPROTO_HOPOPTS, IPPROTO_UDP) },
            None
        );
    }

    #[test]
    fn test_reserved_epoch_state_machine() {
        let mut s = 0u16;
        assert!(!reserved_state_is_reserved(s));
        s = reserved_state_next_added(s);
        assert_eq!(s, 1);
        assert!(reserved_state_is_reserved(s));
        assert_eq!(reserved_state_next_added(s), 1);

        s = reserved_state_next_removed(s);
        assert_eq!(s, 2);
        assert!(!reserved_state_is_reserved(s));
        assert_eq!(reserved_state_next_removed(s), 2);

        let high = 0xfffeu16;
        let high_res = reserved_state_next_added(high);
        assert_eq!(high_res, 0xffff);
        assert!(reserved_state_is_reserved(high_res));
        let wrapped = reserved_state_next_removed(high_res);
        assert_eq!(wrapped, 0);
        assert!(!reserved_state_is_reserved(wrapped));
    }

    #[test]
    fn lease_layout_and_full_timestamp_range() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<BindingValue4>(), 16);
        assert_eq!(size_of::<BindingValue6>(), 32);
        assert_eq!(align_of::<BindingValue4>(), 8);
        assert_eq!(align_of::<BindingValue6>(), 8);
        assert_eq!(offset_of!(BindingValue4, last_seen) % 8, 0);
        assert_eq!(offset_of!(BindingValue6, last_seen) % 8, 0);
        assert_eq!(
            offset_of!(BindingValue4, lease_state),
            offset_of!(BindingValue4, last_seen) + 4
        );
        assert_eq!(
            offset_of!(BindingValue6, lease_state),
            offset_of!(BindingValue6, last_seen) + 4
        );
        assert_eq!(size_of::<GcRequest>(), 48);
        for timestamp in [0, 1, u32::MAX - 1, u32::MAX] {
            let lease = pack_lease(timestamp, 12 | LEASE_ACTIVE);
            let retired = lease_with_phase(lease, LEASE_RETIRED);
            assert_eq!(lease_seen(retired), timestamp);
            assert_eq!(lease_state(retired), 12 | LEASE_RETIRED);
            assert_eq!(lease_phase(retired), LEASE_RETIRED);
        }
    }

    #[test]
    fn test_binding_meta_epoch_and_short_lived_flag() {
        let mut v4 = BindingValue4 {
            ip: 0x0a000001,
            port: 1234,
            meta: pack_binding_meta(true, 4),
            last_seen: 100,
            lease_state: LEASE_ACTIVE,
        };
        assert!(v4.is_short_lived());
        assert!(binding_matches_reserved(4, v4.reserved_meta()));
        assert!(!binding_matches_reserved(5, v4.reserved_meta()));
        assert!(!binding_matches_reserved(6, v4.reserved_meta()));

        v4.clear_short_lived();
        assert!(!v4.is_short_lived());
        assert!(binding_matches_reserved(4, v4.reserved_meta()));

        v4.set_reserved_epoch(6);
        assert!(!v4.is_short_lived());
        assert!(binding_matches_reserved(6, v4.reserved_meta()));

        let mut v6 = BindingValue6 {
            ip: [0; 16],
            port: 5678,
            meta: pack_binding_meta(true, 10),
            inbound_csum_diff: 0,
            last_seen: 200,
            lease_state: LEASE_ACTIVE,
        };
        assert!(v6.is_short_lived());
        assert!(binding_matches_reserved(10, v6.reserved_meta()));
        assert!(!binding_matches_reserved(12, v6.reserved_meta()));
        v6.clear_short_lived();
        assert!(!v6.is_short_lived());
        assert!(binding_matches_reserved(10, v6.reserved_meta()));
    }

    #[test]
    fn test_bitmap_coords_roundtrip_all_ports() {
        for port in 0..=65535u16 {
            let (is_even, slot, mask) = port_to_bitmap_coords(port);
            assert!(slot < PORT_BITMAP_SLOTS);
            let bit = mask.trailing_zeros();
            assert_eq!(bitmap_coords_to_port(is_even, slot, bit), port);
        }
    }

    #[test]
    fn test_port_probe_stride_and_refresh_helpers() {
        fn gcd(mut a: u32, mut b: u32) -> u32 {
            while b != 0 {
                let r = a % b;
                a = b;
                b = r;
            }
            a
        }
        for span in 1..=PORT_BITMAP_SLOTS {
            let stride = port_probe_stride(span, 8);
            assert!(stride <= span);
            assert_eq!(gcd(stride, span), 1, "span={span}, stride={stride}");
        }
        assert_eq!(monotonic_ns_to_sec(5_999_999_999), 5);
        assert_eq!(last_seen_refresh_interval_sec(120, true), 1);
        assert_eq!(last_seen_refresh_interval_sec(10, false), 1);
        assert_eq!(last_seen_refresh_interval_sec(40, false), 2);
        assert_eq!(last_seen_refresh_interval_sec(120, false), 5);
    }
}
