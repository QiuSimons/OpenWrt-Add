use crate::gc::GcRunner;
use crate::netlink::{AF_INET, AF_INET6, NLM_F_REQUEST};
use crate::quiescence::BpfQuiescence;
use aya::maps::{Array, HashMap, IterableMap, MapData, MapError, RingBuf};
use flowcone_common::{
    BindingValue4, BindingValue6, EndpointKey4, EndpointKey6, FRAG_TIMEOUT_SEC, FragKey4, FragKey6,
    FragValue4, FragValue6, GC_REMOVED, GcRequest, GlobalConfig, LEASE_ACTIVE, LEASE_LONG_LIVED,
    LEASE_PHASE_MASK, MAX_BINDINGS, SESSION_EVENT_RETIRED, SessionEvent4, SessionEvent6,
};
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::mm::{MapFlags, ProtFlags};
use rustix::net::RecvFlags;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};

/// Userspace atomic view of a BPF_F_MMAPABLE array map.
pub struct AtomicBitmap {
    mmap_ptr: *mut AtomicU64,
    len: usize,
    mmap_byte_len: usize,
    _array: Array<MapData, u64>,
}

unsafe impl Send for AtomicBitmap {}
unsafe impl Sync for AtomicBitmap {}

impl AtomicBitmap {
    pub fn new(array: Array<MapData, u64>) -> Result<Self, String> {
        let required = flowcone_common::PORT_BITMAP_SLOTS;
        if array.len() < required {
            return Err(format!(
                "BPF bitmap length {} smaller than required {}",
                array.len(),
                required
            ));
        }
        let len = required as usize;
        let min_bytes = len * std::mem::size_of::<u64>();
        let page_sz = rustix::param::page_size();
        let mmap_byte_len = (min_bytes + page_sz - 1) & !(page_sz - 1);
        let map_data = array.map();
        let map_fd = map_data.fd();
        let mmap_ptr = unsafe {
            rustix::mm::mmap(
                std::ptr::null_mut(),
                mmap_byte_len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                map_fd.as_fd(),
                0,
            )
            .map_err(|e| format!("failed to mmap BPF bitmap: {e:?}"))? as *mut AtomicU64
        };
        Ok(Self {
            mmap_ptr,
            len,
            mmap_byte_len,
            _array: array,
        })
    }

    #[inline(always)]
    pub fn fetch_and(&self, slot: u32, mask: u64, order: Ordering) -> u64 {
        assert!(
            (slot as usize) < self.len,
            "AtomicBitmap: slot {slot} out of bounds"
        );
        unsafe {
            let elem = &*self.mmap_ptr.add(slot as usize);
            elem.fetch_and(mask, order)
        }
    }

    #[inline(always)]
    pub fn fetch_or(&self, slot: u32, mask: u64, order: Ordering) -> u64 {
        assert!(
            (slot as usize) < self.len,
            "AtomicBitmap: slot {slot} out of bounds"
        );
        unsafe {
            let elem = &*self.mmap_ptr.add(slot as usize);
            elem.fetch_or(mask, order)
        }
    }

    #[inline(always)]
    pub fn store(&self, slot: u32, val: u64, order: Ordering) {
        assert!(
            (slot as usize) < self.len,
            "AtomicBitmap: slot {slot} out of bounds"
        );
        unsafe {
            let elem = &*self.mmap_ptr.add(slot as usize);
            elem.store(val, order);
        }
    }

    #[inline(always)]
    pub fn load(&self, slot: u32, order: Ordering) -> u64 {
        assert!(
            (slot as usize) < self.len,
            "AtomicBitmap: slot {slot} out of bounds"
        );
        unsafe {
            let elem = &*self.mmap_ptr.add(slot as usize);
            elem.load(order)
        }
    }
}

impl Drop for AtomicBitmap {
    fn drop(&mut self) {
        unsafe {
            let _ = rustix::mm::munmap(self.mmap_ptr as *mut _, self.mmap_byte_len);
        }
    }
}

type Expiry4 = Reverse<(u32, EndpointKey4, u16)>;
type Expiry6 = Reverse<(u32, EndpointKey6, u16)>;

const GC_QUEUE_DRAIN_MAX: usize = 32768;
const GC_EXPIRY_MAX_PER_TICK: usize = 1024;
const GC_MAX_OPERATIONS_PER_TICK: usize = GC_EXPIRY_MAX_PER_TICK * 2;

const NETLINK_INET_DIAG: u32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_DUMP: u16 = 0x0300;

/// Reusable `NETLINK_INET_DIAG` scanner with per-family fallback to
/// `/proc/net/udp*`.
pub struct LocalUdpScanner {
    sock: Option<OwnedFd>,
    buf: Vec<u8>,
    ports4: Vec<u16>,
    ports6: Vec<u16>,
    seq: u32,
    disabled_v4: bool,
    disabled_v6: bool,
}

impl Default for LocalUdpScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalUdpScanner {
    pub fn new() -> Self {
        Self {
            sock: None,
            buf: vec![0u8; 32768],
            ports4: Vec::new(),
            ports6: Vec::new(),
            seq: 0,
            disabled_v4: false,
            disabled_v6: false,
        }
    }

    fn is_disabled(&self, family: u8) -> bool {
        match family {
            AF_INET => self.disabled_v4,
            AF_INET6 => self.disabled_v6,
            _ => true,
        }
    }

    fn mark_disabled(&mut self, family: u8) {
        match family {
            AF_INET => self.disabled_v4 = true,
            AF_INET6 => self.disabled_v6 = true,
            _ => {}
        }
    }

    fn ensure_socket(&mut self) -> Option<&OwnedFd> {
        if self.sock.is_none() {
            use rustix::io::Errno;
            use rustix::net::{AddressFamily, Protocol, SocketFlags, SocketType, socket_with};
            use std::num::NonZeroU32;
            use std::time::Duration;

            let proto = Protocol::from_raw(NonZeroU32::new(NETLINK_INET_DIAG)?);
            let sock = match socket_with(
                AddressFamily::NETLINK,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                Some(proto),
            ) {
                Ok(s) => s,
                Err(e) => {
                    if matches!(
                        e,
                        Errno::PROTONOSUPPORT | Errno::AFNOSUPPORT | Errno::OPNOTSUPP
                    ) {
                        self.disabled_v4 = true;
                        self.disabled_v6 = true;
                    }
                    return None;
                }
            };

            let _ = rustix::net::sockopt::set_socket_timeout(
                &sock,
                rustix::net::sockopt::Timeout::Recv,
                Some(Duration::from_millis(100)),
            );
            self.sock = Some(sock);
        }
        self.sock.as_ref()
    }

    /// Queries listening and connected UDP ports via `NETLINK_INET_DIAG` into `out`.
    pub fn scan_netlink_udp_ports_into(&mut self, family: u8, out: &mut Vec<u16>) -> bool {
        use rustix::io::Errno;
        use rustix::net::{SendFlags, send};

        out.clear();
        if self.is_disabled(family) {
            return false;
        }
        let seq = self.seq.wrapping_add(1).max(1);
        self.seq = seq;

        let Some(sock) = self.ensure_socket() else {
            return false;
        };

        // 72-byte netlink dump request: 16-byte nlmsghdr + 56-byte
        // inet_diag_req_v2.
        let mut req = [0u8; 72];
        req[0..4].copy_from_slice(&(72u32).to_ne_bytes());
        req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req[8..12].copy_from_slice(&seq.to_ne_bytes());
        req[16] = family;
        req[17] = 17; // IPPROTO_UDP
        req[20..24].copy_from_slice(&((1u32 << 1) | (1u32 << 7)).to_ne_bytes()); // TCP_ESTABLISHED | TCP_CLOSE

        loop {
            match send(sock, &req, SendFlags::empty()) {
                Ok(_) => break,
                Err(Errno::INTR) => continue,
                Err(_) => {
                    self.sock = None;
                    return false;
                }
            }
        }

        loop {
            let Some(sock) = self.sock.as_ref() else {
                return false;
            };
            let result = crate::netlink::recv_netlink_msg(sock, &mut self.buf, RecvFlags::empty())
                .and_then(|n| {
                    crate::netlink::parse_dump_datagram(&self.buf[..n], seq, |kind, payload| {
                        if kind == SOCK_DIAG_BY_FAMILY {
                            if payload.len() < 72 || payload[0] != family {
                                return Err(Errno::INVAL);
                            }
                            if payload[1] == 1 || payload[1] == 7 {
                                let sport = u16::from_be_bytes([payload[4], payload[5]]);
                                if sport != 0 {
                                    out.push(sport);
                                }
                            }
                        }
                        Ok(())
                    })
                });
            match result {
                Ok(true) => return true,
                Ok(false) => continue,
                Err(err) => {
                    // Retire failed dump sockets: unread frames must not leak
                    // into a later scan. The caller already retries via procfs.
                    self.sock = None;
                    out.clear();
                    if matches!(
                        err,
                        Errno::OPNOTSUPP
                            | Errno::NOENT
                            | Errno::AFNOSUPPORT
                            | Errno::PROTONOSUPPORT
                    ) {
                        self.mark_disabled(family);
                    }
                    return false;
                }
            }
        }
    }

    #[cfg(test)]
    pub fn scan_netlink_udp_ports(&mut self, family: u8) -> Option<Vec<u16>> {
        let mut ports = Vec::new();
        self.scan_netlink_udp_ports_into(family, &mut ports)
            .then_some(ports)
    }

    /// Parses local UDP service ports from `NETLINK_INET_DIAG` with procfs
    /// fallback into `out`.
    pub fn scan_local_udp_ports_into(
        &mut self,
        family: u8,
        procfs_path: &str,
        out: &mut Vec<u16>,
    ) -> bool {
        if self.scan_netlink_udp_ports_into(family, out) {
            out.sort_unstable();
            out.dedup();
            return true;
        }
        let Ok(text) = std::fs::read_to_string(procfs_path) else {
            return false;
        };
        parse_proc_udp_ports_into(&text, out);
        out.sort_unstable();
        out.dedup();
        true
    }
}

/// Extracts local UDP ports in listening (07) and connected (01) states from
/// procfs.
fn parse_proc_udp_ports_into(text: &str, out: &mut Vec<u16>) {
    out.clear();
    for line in text.lines().skip(1) {
        let mut it = line.split_whitespace();
        let _sl = it.next();
        let Some(local) = it.next() else { continue };
        let Some(_remote) = it.next() else { continue };
        let Some(state) = it.next() else { continue };
        if state != "01" && state != "07" {
            continue;
        }
        let Some((_, port_hex)) = local.rsplit_once(':') else {
            continue;
        };
        if let Ok(port) = u16::from_str_radix(port_hex, 16)
            && port != 0
        {
            out.push(port);
        }
    }
}

#[cfg(test)]
fn parse_proc_udp_ports(text: &str) -> Vec<u16> {
    let mut out = Vec::new();
    parse_proc_udp_ports_into(text, &mut out);
    out
}

/// Added and removed ports between two sorted, deduplicated lists.
fn reserved_delta(previous: &[u16], current: &[u16]) -> (Vec<u16>, Vec<u16>) {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut i = 0;
    let mut j = 0;
    while i < previous.len() && j < current.len() {
        match previous[i].cmp(&current[j]) {
            std::cmp::Ordering::Less => {
                removed.push(previous[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                added.push(current[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    if i < previous.len() {
        removed.extend_from_slice(&previous[i..]);
    }
    if j < current.len() {
        added.extend_from_slice(&current[j..]);
    }
    (added, removed)
}

enum FamilyBitmap {
    Active(AtomicBitmap),
    /// Keeps disabled-family BPF map FDs alive while eBPF programs load and
    /// execute.
    Disabled {
        _array: Array<MapData, u64>,
    },
}

impl FamilyBitmap {
    fn new(array: Array<MapData, u64>, enabled: bool) -> Result<Self, String> {
        if enabled {
            AtomicBitmap::new(array).map(Self::Active)
        } else {
            Ok(Self::Disabled { _array: array })
        }
    }

    fn as_mut(&mut self) -> Option<&mut AtomicBitmap> {
        match self {
            Self::Active(bitmap) => Some(bitmap),
            Self::Disabled { .. } => None,
        }
    }
}

pub struct SessionManager {
    config_map: Array<MapData, GlobalConfig>,
    active_map: Array<MapData, u32>,
    quiescence: BpfQuiescence,
    gc: GcRunner,
    config_needs_grace: bool,
    published_config: GlobalConfig,
    ob_map4: HashMap<MapData, EndpointKey4, BindingValue4>,
    ib_map4: HashMap<MapData, u16, BindingValue4>,
    ob_map6: HashMap<MapData, EndpointKey6, BindingValue6>,
    ib_map6: HashMap<MapData, u16, BindingValue6>,
    frag_in4: HashMap<MapData, FragKey4, FragValue4>,
    frag_out4: HashMap<MapData, FragKey4, FragValue4>,
    frag_in6: HashMap<MapData, FragKey6, FragValue6>,
    frag_out6: HashMap<MapData, FragKey6, FragValue6>,
    events4: RingBuf<MapData>,
    events6: RingBuf<MapData>,
    gc_flags: Array<MapData, u32>,
    reserved4: Array<MapData, u16>,
    reserved6: Array<MapData, u16>,
    bitmap_even4: FamilyBitmap,
    bitmap_odd4: FamilyBitmap,
    bitmap_even6: FamilyBitmap,
    bitmap_odd6: FamilyBitmap,
    port_flags: Array<MapData, u32>,
    pool_enable_v4: bool,
    pool_enable_v6: bool,
    min_port: u16,
    max_port: u16,
    // Expiry scheduler min-heaps, grown lazily on active sessions.
    heap4: BinaryHeap<Expiry4>,
    heap6: BinaryHeap<Expiry6>,
    expired_v4: Vec<(EndpointKey4, u16)>,
    expired_v6: Vec<(EndpointKey6, u16)>,
    fragment_candidates: Vec<FragmentCandidate>,
    fragment_batch_len: usize,
    fragment_recovery_pending: bool,
    gc_reclaimed: u8,
    reserved4_ports: Vec<u16>,
    reserved6_ports: Vec<u16>,
    lost_notifications: bool,
}

fn clear_map<K: aya::Pod, V: aya::Pod>(map: &mut HashMap<MapData, K, V>) -> bool {
    let Ok(keys) = map.keys().collect::<Result<Vec<K>, _>>() else {
        return false;
    };
    keys.into_iter().all(|key| map.remove(&key).is_ok())
}

trait ConeBinding: aya::Pod + Copy {
    type Key: aya::Pod + Copy + PartialEq + Ord;
    fn port_be(&self) -> u16;
    fn last_seen(&self) -> u32;
    fn make_key(&self) -> Self::Key;
    fn matches_key(&self, key: &Self::Key) -> bool;
    fn lease_state(&self) -> u32;
    fn phase(&self) -> u32 {
        self.lease_state() & LEASE_PHASE_MASK
    }
    fn gc_request(key: &Self::Key, external_port: u16, now: u32, timeout: u32) -> GcRequest;
}

impl ConeBinding for BindingValue4 {
    type Key = EndpointKey4;
    #[inline(always)]
    fn port_be(&self) -> u16 {
        self.port
    }
    #[inline(always)]
    fn last_seen(&self) -> u32 {
        self.last_seen
    }
    #[inline(always)]
    fn make_key(&self) -> EndpointKey4 {
        EndpointKey4 {
            ip: self.ip,
            port: self.port,
            _pad: 0,
        }
    }

    fn matches_key(&self, key: &EndpointKey4) -> bool {
        self.ip == key.ip && self.port == key.port
    }

    fn lease_state(&self) -> u32 {
        self.lease_state
    }

    fn gc_request(key: &Self::Key, external_port: u16, now: u32, timeout: u32) -> GcRequest {
        let mut ip = [0u8; 16];
        ip[..4].copy_from_slice(&key.ip.to_ne_bytes());
        GcRequest {
            ip,
            port: key.port,
            external_port,
            family: 4,
            now,
            timeout,
        }
    }
}

impl ConeBinding for BindingValue6 {
    type Key = EndpointKey6;
    #[inline(always)]
    fn port_be(&self) -> u16 {
        self.port
    }
    #[inline(always)]
    fn last_seen(&self) -> u32 {
        self.last_seen
    }
    #[inline(always)]
    fn make_key(&self) -> EndpointKey6 {
        EndpointKey6 {
            ip: self.ip,
            port: self.port,
            _pad: 0,
        }
    }

    fn matches_key(&self, key: &EndpointKey6) -> bool {
        self.ip == key.ip && self.port == key.port
    }

    fn lease_state(&self) -> u32 {
        self.lease_state
    }

    fn gc_request(key: &Self::Key, external_port: u16, now: u32, timeout: u32) -> GcRequest {
        let ip = key.ip;
        GcRequest {
            ip,
            port: key.port,
            external_port,
            family: 6,
            now,
            timeout,
        }
    }
}

/// IB and OB classification is published atomically with the lease clock.
/// The separate metadata field is not an authority for a lifetime decision.
#[inline(always)]
fn item_timeout_for<V: ConeBinding>(val: &V, timeout: u32) -> u32 {
    if val.lease_state() & LEASE_LONG_LIVED != 0 {
        timeout
    } else {
        flowcone_common::DEFAULT_SHORT_LIVED_TIMEOUT_SEC
    }
}

/// Fresh userspace hints only. The BPF collector makes the owning decision.
fn candidate_deadline<V: ConeBinding>(
    ob_map: &HashMap<MapData, V::Key, V>,
    ib_map: &HashMap<MapData, u16, V>,
    key: &V::Key,
    port: u16,
    now: u32,
    timeout: u32,
) -> Option<u32> {
    let mut deadline = None;
    match ob_map.get(key, 0) {
        Ok(ob) => {
            if u16::from_be(ob.port_be()) == port {
                if port == 0 || ob.phase() != LEASE_ACTIVE {
                    return Some(now.saturating_sub(1));
                }
                deadline = Some(
                    ob.last_seen()
                        .saturating_add(item_timeout_for(&ob, timeout)),
                );
            }
        }
        Err(MapError::KeyNotFound) => {}
        Err(_) => return Some(now),
    }
    if port == 0 {
        return deadline;
    }
    match ib_map.get(&port, 0) {
        Ok(ib) if ib.matches_key(key) => {
            if ib.phase() != LEASE_ACTIVE {
                return Some(now.saturating_sub(1));
            }
            let inbound = ib
                .last_seen()
                .saturating_add(item_timeout_for(&ib, timeout));
            deadline = Some(deadline.map_or(inbound, |outbound| outbound.max(inbound)));
        }
        Ok(_) | Err(MapError::KeyNotFound) => {}
        Err(_) => return Some(now),
    }
    deadline
}

/// Read-only preparation. Refreshed or vanished hints never close admission.
fn select_expired<K: Copy + Ord>(
    heap: &mut BinaryHeap<Reverse<(u32, K, u16)>>,
    lost: &mut bool,
    selected: &mut Vec<(K, u16)>,
    now: u32,
    budget: usize,
    mut deadline_for: impl FnMut(&K, u16) -> Option<u32>,
) {
    selected.clear();
    for _ in 0..GC_EXPIRY_MAX_PER_TICK {
        if selected.len() >= budget {
            break;
        }
        let Some(Reverse((deadline, key, port))) = heap.peek().copied() else {
            break;
        };
        if deadline >= now {
            break;
        }
        heap.pop();
        match deadline_for(&key, port) {
            Some(deadline) if deadline >= now => schedule_family(heap, lost, deadline, key, port),
            Some(_) => selected.push((key, port)),
            None => {} // Neither key belongs to this candidate any more.
        }
    }
    selected.sort_unstable();
    selected.dedup();
}

fn collect_selected<V: ConeBinding>(
    gc: &GcRunner,
    selected: &[(V::Key, u16)],
    now: u32,
    timeout: u32,
) -> usize {
    selected
        .iter()
        .filter(|&&(key, port)| {
            // Only BPF may claim a lease and decide whether to unlink it.
            matches!(
                gc.run(&V::gc_request(&key, port, now, timeout)),
                Ok(GC_REMOVED)
            )
        })
        .count()
}

fn reschedule_selected<V: ConeBinding>(
    ob_map: &HashMap<MapData, V::Key, V>,
    ib_map: &HashMap<MapData, u16, V>,
    heap: &mut BinaryHeap<Reverse<(u32, V::Key, u16)>>,
    lost: &mut bool,
    selected: &mut Vec<(V::Key, u16)>,
    now: u32,
    timeout: u32,
) {
    // Run only after GP2 and reopening. Partial cleanup may leave a live IB.
    for (key, port) in selected.drain(..) {
        if let Some(deadline) = candidate_deadline(ob_map, ib_map, &key, port, now, timeout) {
            schedule_family(heap, lost, deadline.max(now), key, port);
        }
    }
}

#[derive(Clone, Copy)]
enum FragmentCandidate {
    In4(FragKey4),
    Out4(FragKey4),
    In6(FragKey6),
    Out6(FragKey6),
}

trait FragmentValue: aya::Pod {
    fn last_seen(&self) -> u32;
}

impl FragmentValue for FragValue4 {
    fn last_seen(&self) -> u32 {
        self.last_seen
    }
}

impl FragmentValue for FragValue6 {
    fn last_seen(&self) -> u32 {
        self.last_seen
    }
}

fn gc_batch_budget(fragment_candidates: usize) -> (usize, usize) {
    let fragments = fragment_candidates.min(GC_EXPIRY_MAX_PER_TICK);
    (fragments, (GC_MAX_OPERATIONS_PER_TICK - fragments) / 2)
}

fn fragment_expired(now: u32, last_seen: u32) -> bool {
    now.saturating_sub(last_seen) > FRAG_TIMEOUT_SEC
}

fn scan_expired_fragments<K: aya::Pod, V: FragmentValue>(
    map: &HashMap<MapData, K, V>,
    now: u32,
    candidates: &mut Vec<FragmentCandidate>,
    wrap: fn(K) -> FragmentCandidate,
) -> bool {
    let mut complete = true;
    for entry in map.iter() {
        match entry {
            Ok((key, value)) if fragment_expired(now, value.last_seen()) => {
                candidates.push(wrap(key))
            }
            Ok(_) => {}
            Err(_) => complete = false,
        }
    }
    complete
}

fn collect_fragment<K: aya::Pod, V: FragmentValue>(
    map: &mut HashMap<MapData, K, V>,
    key: &K,
    now: u32,
) -> Result<(), MapError> {
    match map.get(key, 0) {
        Ok(value) if fragment_expired(now, value.last_seen()) => match map.remove(key) {
            Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
            Err(e) => Err(e),
        },
        Ok(_) | Err(MapError::KeyNotFound) => Ok(()),
        Err(e) => Err(e),
    }
}

pub struct SessionMaps {
    pub config_map: Array<MapData, GlobalConfig>,
    pub active_map: Array<MapData, u32>,
    pub ob_map4: HashMap<MapData, EndpointKey4, BindingValue4>,
    pub ib_map4: HashMap<MapData, u16, BindingValue4>,
    pub ob_map6: HashMap<MapData, EndpointKey6, BindingValue6>,
    pub ib_map6: HashMap<MapData, u16, BindingValue6>,
    pub frag_in4: HashMap<MapData, FragKey4, FragValue4>,
    pub frag_out4: HashMap<MapData, FragKey4, FragValue4>,
    pub frag_in6: HashMap<MapData, FragKey6, FragValue6>,
    pub frag_out6: HashMap<MapData, FragKey6, FragValue6>,
    pub events4: RingBuf<MapData>,
    pub events6: RingBuf<MapData>,
    pub gc_flags: Array<MapData, u32>,
    pub reserved4: Array<MapData, u16>,
    pub reserved6: Array<MapData, u16>,
    pub bitmap_even4: Array<MapData, u64>,
    pub bitmap_odd4: Array<MapData, u64>,
    pub bitmap_even6: Array<MapData, u64>,
    pub bitmap_odd6: Array<MapData, u64>,
    pub port_flags: Array<MapData, u32>,
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ExpiryStep {
    Keep { deadline: u32 },
    Drop,
}

#[cfg_attr(not(test), allow(dead_code))]
#[inline]
fn expiry_step(now: u32, timeout: u32, seen: Option<u32>) -> ExpiryStep {
    match seen {
        Some(last) if now.saturating_sub(last) <= timeout => ExpiryStep::Keep {
            deadline: last.saturating_add(timeout),
        },
        _ => ExpiryStep::Drop,
    }
}

struct FamilyPortPool<'a> {
    min_port: u16,
    max_port: u16,
    bitmap_even: &'a mut AtomicBitmap,
    bitmap_odd: &'a mut AtomicBitmap,
    reserved_ports: &'a [u16],
}

fn schedule_family<K: Ord>(
    heap: &mut BinaryHeap<Reverse<(u32, K, u16)>>,
    lost: &mut bool,
    deadline: u32,
    key: K,
    port: u16,
) {
    if heap.len() < (MAX_BINDINGS as usize) * 2 {
        heap.push(Reverse((deadline, key, port)));
    } else {
        *lost = true;
    }
}

impl SessionManager {
    pub fn new(
        maps: SessionMaps,
        enable_v4: bool,
        enable_v6: bool,
        quiescence: BpfQuiescence,
        gc: GcRunner,
    ) -> Result<Self, String> {
        let SessionMaps {
            config_map,
            active_map,
            ob_map4,
            ib_map4,
            ob_map6,
            ib_map6,
            frag_in4,
            frag_out4,
            frag_in6,
            frag_out6,
            events4,
            events6,
            gc_flags,
            reserved4,
            reserved6,
            bitmap_even4,
            bitmap_odd4,
            bitmap_even6,
            bitmap_odd6,
            port_flags,
        } = maps;
        let active = active_map
            .get(&0, 0)
            .map_err(|e| format!("read active config: {e}"))?
            & 1;
        let published_config = config_map
            .get(&active, 0)
            .map_err(|e| format!("read config: {e}"))?;
        Ok(Self {
            config_map,
            active_map,
            quiescence,
            gc,
            config_needs_grace: true,
            published_config,
            ob_map4,
            ib_map4,
            ob_map6,
            ib_map6,
            frag_in4,
            frag_out4,
            frag_in6,
            frag_out6,
            events4,
            events6,
            gc_flags,
            reserved4,
            reserved6,
            bitmap_even4: FamilyBitmap::new(bitmap_even4, enable_v4)?,
            bitmap_odd4: FamilyBitmap::new(bitmap_odd4, enable_v4)?,
            bitmap_even6: FamilyBitmap::new(bitmap_even6, enable_v6)?,
            bitmap_odd6: FamilyBitmap::new(bitmap_odd6, enable_v6)?,
            port_flags,
            pool_enable_v4: enable_v4,
            pool_enable_v6: enable_v6,
            min_port: 0,
            max_port: 0,
            heap4: BinaryHeap::new(),
            heap6: BinaryHeap::new(),
            expired_v4: Vec::new(),
            expired_v6: Vec::new(),
            fragment_candidates: Vec::new(),
            fragment_batch_len: 0,
            fragment_recovery_pending: false,
            gc_reclaimed: 0,
            reserved4_ports: Vec::new(),
            reserved6_ports: Vec::new(),
            lost_notifications: false,
        })
    }

    fn wake_allocator(&mut self, family: u32) {
        if let Err(e) = self.gc.advance_allocator_epoch(family) {
            eprintln!("flowcone: allocator wakeup delayed until cooldown expires: {e}");
        }
    }

    pub fn configure_port_pool(&mut self, min_port: u16, max_port: u16) {
        if min_port == 0 || min_port > max_port {
            return;
        }
        if self.min_port != min_port || self.max_port != max_port {
            self.min_port = min_port;
            self.max_port = max_port;
            self.wake_allocator(0);
            self.wake_allocator(1);
        }
    }

    fn pool_ready(&self) -> bool {
        self.min_port != 0 && self.min_port <= self.max_port
    }

    fn sync_family_reserved<V: aya::Pod>(
        reserved_ports: &mut Vec<u16>,
        current: &[u16],
        reserved_map: &mut Array<MapData, u16>,
        ib_map: &mut HashMap<MapData, u16, V>,
        pool: &mut FamilyPortPool<'_>,
    ) -> bool {
        let (added, removed) = reserved_delta(reserved_ports, current);
        if added.is_empty() && removed.is_empty() {
            return false;
        }
        let mut released = false;
        for port in &added {
            let idx = *port as u32;
            let cur_state = reserved_map.get(&idx, 0).unwrap_or(0);
            let next_state = flowcone_common::reserved_state_next_added(cur_state);
            let _ = reserved_map.set(idx, &next_state, 0);
            let (is_even, slot, mask) = flowcone_common::port_to_bitmap_coords(*port);
            let map = if is_even {
                &mut *pool.bitmap_even
            } else {
                &mut *pool.bitmap_odd
            };
            map.fetch_or(slot, mask, Ordering::SeqCst);
            // The epoch invalidates an existing IB immediately. Its owner or
            // the BPF collector retires it; userspace must not delete by key.
        }
        for port in &removed {
            let idx = *port as u32;
            let cur_state = reserved_map.get(&idx, 0).unwrap_or(0);
            let next_state = flowcone_common::reserved_state_next_removed(cur_state);
            let unreserved = reserved_map.set(idx, &next_state, 0).is_ok();
            let freed = Self::release_family_port(*port, ib_map, pool);
            released |= unreserved && freed;
        }
        *reserved_ports = current.to_vec();
        released
    }

    /// Applies updated local listening UDP ports to reserved maps.
    pub fn apply_reserved_ports(&mut self, ports4: Option<&[u16]>, ports6: Option<&[u16]>) {
        let mut freed4 = false;
        let mut freed6 = false;
        if self.pool_enable_v4
            && let Some(ports) = ports4
            && let (Some(even), Some(odd)) = (self.bitmap_even4.as_mut(), self.bitmap_odd4.as_mut())
        {
            let mut pool = FamilyPortPool {
                min_port: self.min_port,
                max_port: self.max_port,
                bitmap_even: even,
                bitmap_odd: odd,
                reserved_ports: ports,
            };
            freed4 = Self::sync_family_reserved(
                &mut self.reserved4_ports,
                ports,
                &mut self.reserved4,
                &mut self.ib_map4,
                &mut pool,
            );
        }
        if self.pool_enable_v6
            && let Some(ports) = ports6
            && let (Some(even), Some(odd)) = (self.bitmap_even6.as_mut(), self.bitmap_odd6.as_mut())
        {
            let mut pool = FamilyPortPool {
                min_port: self.min_port,
                max_port: self.max_port,
                bitmap_even: even,
                bitmap_odd: odd,
                reserved_ports: ports,
            };
            freed6 = Self::sync_family_reserved(
                &mut self.reserved6_ports,
                ports,
                &mut self.reserved6,
                &mut self.ib_map6,
                &mut pool,
            );
        }
        if self.pool_enable_v4 && freed4 {
            self.wake_allocator(0);
        }
        if self.pool_enable_v6 && freed6 {
            self.wake_allocator(1);
        }
    }

    /// Synchronizes reserved local UDP service ports using a reusable scanner.
    pub fn reserve_local_ports(&mut self, scanner: &mut LocalUdpScanner) {
        let mut ports4 = std::mem::take(&mut scanner.ports4);
        let mut ports6 = std::mem::take(&mut scanner.ports6);
        let has_p4 = self.pool_enable_v4
            && scanner.scan_local_udp_ports_into(AF_INET, "/proc/net/udp", &mut ports4);
        let has_p6 = self.pool_enable_v6
            && scanner.scan_local_udp_ports_into(AF_INET6, "/proc/net/udp6", &mut ports6);
        self.apply_reserved_ports(
            has_p4.then_some(ports4.as_slice()),
            has_p6.then_some(ports6.as_slice()),
        );
        scanner.ports4 = ports4;
        scanner.ports6 = ports6;
    }

    fn init_family_pool(pool: &mut FamilyPortPool<'_>) {
        let mut even_slots = [!0u64; flowcone_common::PORT_BITMAP_SLOTS as usize];
        let mut odd_slots = [!0u64; flowcone_common::PORT_BITMAP_SLOTS as usize];

        let mut p = pool.min_port;
        while p <= pool.max_port {
            if pool.reserved_ports.binary_search(&p).is_err() {
                let (is_even, slot, mask) = flowcone_common::port_to_bitmap_coords(p);
                if is_even {
                    even_slots[slot as usize] &= !mask;
                } else {
                    odd_slots[slot as usize] &= !mask;
                }
            }
            if p == pool.max_port {
                break;
            }
            p += 1;
        }

        for (slot, &val) in even_slots.iter().enumerate() {
            pool.bitmap_even.store(slot as u32, val, Ordering::Relaxed);
        }
        for (slot, &val) in odd_slots.iter().enumerate() {
            pool.bitmap_odd.store(slot as u32, val, Ordering::Relaxed);
        }
    }

    pub fn init_port_pool(&mut self, enable_v4: bool, enable_v6: bool) {
        self.pool_enable_v4 = enable_v4;
        self.pool_enable_v6 = enable_v6;
        if !self.pool_ready() {
            return;
        }
        if enable_v4 {
            self.init_family4_pool();
            self.wake_allocator(0);
        }
        if enable_v6 {
            self.init_family6_pool();
            self.wake_allocator(1);
        }
    }

    pub fn init_family4_pool(&mut self) {
        if !self.pool_enable_v4 || !self.pool_ready() {
            return;
        }
        if let (Some(even), Some(odd)) = (self.bitmap_even4.as_mut(), self.bitmap_odd4.as_mut()) {
            let mut pool = FamilyPortPool {
                min_port: self.min_port,
                max_port: self.max_port,
                bitmap_even: even,
                bitmap_odd: odd,
                reserved_ports: &self.reserved4_ports,
            };
            Self::init_family_pool(&mut pool);
        }
    }

    pub fn init_family6_pool(&mut self) {
        if !self.pool_enable_v6 || !self.pool_ready() {
            return;
        }
        if let (Some(even), Some(odd)) = (self.bitmap_even6.as_mut(), self.bitmap_odd6.as_mut()) {
            let mut pool = FamilyPortPool {
                min_port: self.min_port,
                max_port: self.max_port,
                bitmap_even: even,
                bitmap_odd: odd,
                reserved_ports: &self.reserved6_ports,
            };
            Self::init_family_pool(&mut pool);
        }
    }

    fn release_family_port<V: aya::Pod>(
        port: u16,
        ib_map: &HashMap<MapData, u16, V>,
        pool: &mut FamilyPortPool<'_>,
    ) -> bool {
        if port < pool.min_port || port > pool.max_port {
            return false;
        }
        let (is_even, slot, mask) = flowcone_common::port_to_bitmap_coords(port);
        let map = if is_even {
            &mut *pool.bitmap_even
        } else {
            &mut *pool.bitmap_odd
        };
        if pool.reserved_ports.binary_search(&port).is_ok() {
            map.fetch_or(slot, mask, Ordering::SeqCst);
            return false;
        }
        let previous = map.fetch_and(slot, !mask, Ordering::SeqCst);
        // A successful delete does not own the key after it returns. Repair a
        // new generation's bit using a fresh lookup; retired IB also occupies
        // the key until physical deletion. Unknown lookup errors are occupied.
        if !matches!(ib_map.get(&port, 0), Err(MapError::KeyNotFound)) {
            map.fetch_or(slot, mask, Ordering::SeqCst);
            return false;
        }
        previous & mask != 0
    }

    fn reconcile_family_ports<V: ConeBinding>(
        ib_map: &HashMap<MapData, u16, V>,
        pool: &mut FamilyPortPool<'_>,
    ) -> bool {
        let mut released = false;
        let mut active_ports = HashSet::new();
        for key in ib_map.keys().flatten() {
            if key >= pool.min_port && key <= pool.max_port {
                active_ports.insert(key);
                let (is_even, slot, mask) = flowcone_common::port_to_bitmap_coords(key);
                let map = if is_even {
                    &mut *pool.bitmap_even
                } else {
                    &mut *pool.bitmap_odd
                };
                map.fetch_or(slot, mask, Ordering::SeqCst);
            }
        }

        for port in pool.reserved_ports {
            let (is_even, slot, mask) = flowcone_common::port_to_bitmap_coords(*port);
            let map = if is_even {
                &mut *pool.bitmap_even
            } else {
                &mut *pool.bitmap_odd
            };
            map.fetch_or(slot, mask, Ordering::SeqCst);
        }

        for parity in [true, false] {
            let map = if parity {
                &mut *pool.bitmap_even
            } else {
                &mut *pool.bitmap_odd
            };
            for slot in 0..flowcone_common::PORT_BITMAP_SLOTS {
                let cur = map.load(slot, Ordering::Relaxed);
                if cur == 0 {
                    continue;
                }
                let mut orphan_mask = 0u64;
                for bit in 0..64 {
                    let mask = 1u64 << bit;
                    if (cur & mask) != 0 {
                        let port = flowcone_common::bitmap_coords_to_port(parity, slot, bit);
                        if port >= pool.min_port
                            && port <= pool.max_port
                            && pool.reserved_ports.binary_search(&port).is_err()
                            && !active_ports.contains(&port)
                            && matches!(ib_map.get(&port, 0), Err(MapError::KeyNotFound))
                        {
                            orphan_mask |= mask;
                        }
                    }
                }
                if orphan_mask != 0 {
                    // Clear first, then repair current owners. A final lookup
                    // before the clear would still race with insertion. Every
                    // successful IB insertion also sets its bit afterwards.
                    let previous = map.fetch_and(slot, !orphan_mask, Ordering::SeqCst);
                    let mut occupied_mask = 0u64;
                    for bit in 0..64 {
                        let mask = 1u64 << bit;
                        if (orphan_mask & mask) != 0 {
                            let port = flowcone_common::bitmap_coords_to_port(parity, slot, bit);
                            if !matches!(ib_map.get(&port, 0), Err(MapError::KeyNotFound)) {
                                occupied_mask |= mask;
                            }
                        }
                    }
                    if occupied_mask != 0 {
                        map.fetch_or(slot, occupied_mask, Ordering::SeqCst);
                    }
                    released |= previous & orphan_mask & !occupied_mask != 0;
                }
            }
        }
        released
    }

    fn rebuild_family4(&mut self) {
        if !self.pool_enable_v4 || !self.pool_ready() {
            return;
        }
        if let (Some(even), Some(odd)) = (self.bitmap_even4.as_mut(), self.bitmap_odd4.as_mut()) {
            let mut pool = FamilyPortPool {
                min_port: self.min_port,
                max_port: self.max_port,
                bitmap_even: even,
                bitmap_odd: odd,
                reserved_ports: &self.reserved4_ports,
            };
            if Self::reconcile_family_ports(&self.ib_map4, &mut pool) {
                self.wake_allocator(0);
            }
        }
    }

    fn rebuild_family6(&mut self) {
        if !self.pool_enable_v6 || !self.pool_ready() {
            return;
        }
        if let (Some(even), Some(odd)) = (self.bitmap_even6.as_mut(), self.bitmap_odd6.as_mut()) {
            let mut pool = FamilyPortPool {
                min_port: self.min_port,
                max_port: self.max_port,
                bitmap_even: even,
                bitmap_odd: odd,
                reserved_ports: &self.reserved6_ports,
            };
            if Self::reconcile_family_ports(&self.ib_map6, &mut pool) {
                self.wake_allocator(1);
            }
        }
    }

    fn reconcile_port_bitmaps(&mut self) {
        if !self.gc.is_closed() && self.port_flags.get(&0, 0).unwrap_or(0) != 0 {
            let _ = self.port_flags.set(0, &0, 0);
            if self.pool_enable_v4 {
                self.rebuild_family4();
            }
            if self.pool_enable_v6 {
                self.rebuild_family6();
            }
        }
    }

    fn wait_for_config_readers(&mut self) -> bool {
        if !self.config_needs_grace {
            return true;
        }
        if let Err(e) = self.quiescence.wait() {
            eprintln!("flowcone: could not wait for data-plane readers: {e}");
            return false;
        }
        self.config_needs_grace = false;
        true
    }

    /// Publish a whole configuration, keeping the previous slot immutable until
    /// every non-sleepable BPF execution that could reference it has exited.
    pub fn set_config(&mut self, cfg: GlobalConfig) -> bool {
        if !self.wait_for_config_readers() {
            return false;
        }
        let Ok(active) = self.active_map.get(&0, 0) else {
            return false;
        };
        let next = 1 - (active & 1);
        if self.config_map.set(next, &cfg, 0).is_err() {
            return false;
        }
        std::sync::atomic::fence(Ordering::Release);
        if self.active_map.set(0, &next, 0).is_err() {
            return false;
        }
        let previous = self.published_config;
        self.published_config = cfg;
        self.config_needs_grace = true;
        if cfg.enabled_v4 != 0
            && (previous.enabled_v4 == 0
                || previous.min_port4 != cfg.min_port4
                || previous.max_port4 != cfg.max_port4
                || previous.wan_ip4 != cfg.wan_ip4)
        {
            self.wake_allocator(0);
        }
        if cfg.enabled_v6 != 0
            && (previous.enabled_v6 == 0
                || previous.min_port6 != cfg.min_port6
                || previous.max_port6 != cfg.max_port6
                || previous.wan_ip6 != cfg.wan_ip6)
        {
            self.wake_allocator(1);
        }
        true
    }

    /// Stop writers of the affected families and drain their old executions
    /// before deleting mappings, discarding events, or resetting pool bits.
    /// A failed wait or clear leaves those families disabled for a later retry.
    pub fn apply_config(
        &mut self,
        cfg: GlobalConfig,
        flush_v4: bool,
        flush_v6: bool,
        clear_frag: bool,
    ) -> bool {
        if flush_v4 || flush_v6 {
            let mut disabled = self.published_config;
            if flush_v4 {
                disabled.enabled_v4 = 0;
            }
            if flush_v6 {
                disabled.enabled_v6 = 0;
            }
            if !self.set_config(disabled) || !self.wait_for_config_readers() {
                return false;
            }
            if (flush_v4 && !self.clear_v4_mappings(clear_frag))
                || (flush_v6 && !self.clear_v6_mappings(clear_frag))
            {
                return false;
            }
        }
        self.set_config(cfg)
    }

    fn clear_v4_mappings(&mut self, clear_frag: bool) -> bool {
        if !clear_map(&mut self.ob_map4) || !clear_map(&mut self.ib_map4) {
            return false;
        }
        if clear_frag && (!clear_map(&mut self.frag_in4) || !clear_map(&mut self.frag_out4)) {
            return false;
        }
        self.heap4.clear();
        while self.events4.next().is_some() {}
        self.init_family4_pool();
        self.wake_allocator(0);
        true
    }

    fn clear_v6_mappings(&mut self, clear_frag: bool) -> bool {
        if !clear_map(&mut self.ob_map6) || !clear_map(&mut self.ib_map6) {
            return false;
        }
        if clear_frag && (!clear_map(&mut self.frag_in6) || !clear_map(&mut self.frag_out6)) {
            return false;
        }
        self.heap6.clear();
        while self.events6.next().is_some() {}
        self.init_family6_pool();
        self.wake_allocator(1);
        true
    }

    pub fn event_fds(&self) -> (BorrowedFd<'_>, BorrowedFd<'_>) {
        (self.events4.as_fd(), self.events6.as_fd())
    }

    pub fn drain_events(&mut self, now: u32, timeout: u32) -> usize {
        let mut drained = 0;
        let mut need_rebuild = false;
        if self.pool_enable_v4 {
            while drained < GC_QUEUE_DRAIN_MAX {
                let ev = if let Some(item) = self.events4.next() {
                    if item.len() >= std::mem::size_of::<SessionEvent4>() {
                        Some(unsafe {
                            std::ptr::read_unaligned(item.as_ptr() as *const SessionEvent4)
                        })
                    } else {
                        None
                    }
                } else {
                    break;
                };
                if let Some(ev) = ev {
                    drained += 1;
                    if ev.flags & SESSION_EVENT_RETIRED != 0 {
                        schedule_family(
                            &mut self.heap4,
                            &mut self.lost_notifications,
                            now.saturating_sub(1),
                            ev.key,
                            ev.port,
                        );
                    } else if ev.port != 0 {
                        let ev_timeout = if ev.is_short_lived() {
                            flowcone_common::DEFAULT_SHORT_LIVED_TIMEOUT_SEC
                        } else {
                            timeout
                        };
                        schedule_family(
                            &mut self.heap4,
                            &mut self.lost_notifications,
                            now.saturating_add(ev_timeout),
                            ev.key,
                            ev.port,
                        );
                    } else {
                        need_rebuild = true;
                    }
                }
            }
        } else {
            for _ in 0..GC_QUEUE_DRAIN_MAX {
                if self.events4.next().is_none() {
                    break;
                }
                drained += 1;
            }
        }
        if self.pool_enable_v6 {
            let limit = drained + GC_QUEUE_DRAIN_MAX;
            while drained < limit {
                let ev = if let Some(item) = self.events6.next() {
                    if item.len() >= std::mem::size_of::<SessionEvent6>() {
                        Some(unsafe {
                            std::ptr::read_unaligned(item.as_ptr() as *const SessionEvent6)
                        })
                    } else {
                        None
                    }
                } else {
                    break;
                };
                if let Some(ev) = ev {
                    drained += 1;
                    if ev.flags & SESSION_EVENT_RETIRED != 0 {
                        schedule_family(
                            &mut self.heap6,
                            &mut self.lost_notifications,
                            now.saturating_sub(1),
                            ev.key,
                            ev.port,
                        );
                    } else if ev.port != 0 {
                        let ev_timeout = if ev.is_short_lived() {
                            flowcone_common::DEFAULT_SHORT_LIVED_TIMEOUT_SEC
                        } else {
                            timeout
                        };
                        schedule_family(
                            &mut self.heap6,
                            &mut self.lost_notifications,
                            now.saturating_add(ev_timeout),
                            ev.key,
                            ev.port,
                        );
                    } else {
                        need_rebuild = true;
                    }
                }
            }
        } else {
            for _ in 0..GC_QUEUE_DRAIN_MAX {
                if self.events6.next().is_none() {
                    break;
                }
                drained += 1;
            }
        }
        // Fragment pressure also uses the shared sentinel when that IP family
        // is disabled. Observe GC_FLAGS on the event path so fragment-only
        // traffic wakes ordinary GC scheduling rather than its idle interval.
        if drained != 0 && self.gc_flags.get(&0, 0).unwrap_or(1) != 0 {
            self.lost_notifications = true;
        }
        if need_rebuild {
            self.reconcile_port_bitmaps();
        }
        drained
    }

    fn rebuild_heap_family<V: ConeBinding>(
        heap: &mut BinaryHeap<Reverse<(u32, V::Key, u16)>>,
        ob_map: &HashMap<MapData, V::Key, V>,
        ib_map: &HashMap<MapData, u16, V>,
        lost: &mut bool,
        timeout: u32,
    ) {
        let mut vec = std::mem::take(heap).into_vec();
        vec.clear();
        for entry in ob_map.iter() {
            let Ok((key, val)) = entry else {
                *lost = true;
                continue;
            };
            let port = u16::from_be(val.port_be());
            let mut deadline = if port == 0 || val.phase() != LEASE_ACTIVE {
                0
            } else {
                val.last_seen()
                    .saturating_add(item_timeout_for(&val, timeout))
            };
            if deadline != 0 {
                match ib_map.get(&port, 0) {
                    Ok(iv) if iv.matches_key(&key) => {
                        deadline = if iv.phase() != LEASE_ACTIVE {
                            0
                        } else {
                            deadline.max(
                                iv.last_seen()
                                    .saturating_add(item_timeout_for(&iv, timeout)),
                            )
                        };
                    }
                    Ok(_) | Err(MapError::KeyNotFound) => {}
                    Err(_) => *lost = true,
                }
            }
            vec.push(Reverse((deadline, key, port)));
        }
        // Recovery must retain orphan candidates too: KEEP/RETRY does not grant
        // permission to forget a live IB simply because its OB is absent. This
        // pass only runs after notification loss, not on ordinary GC ticks.
        for entry in ib_map.iter() {
            let Ok((port, val)) = entry else {
                *lost = true;
                continue;
            };
            let key = val.make_key();
            match ob_map.get(&key, 0) {
                Ok(ob) if u16::from_be(ob.port_be()) == port => continue,
                Ok(_) | Err(MapError::KeyNotFound) => {}
                Err(_) => *lost = true,
            }
            let deadline = if val.phase() != LEASE_ACTIVE {
                0
            } else {
                val.last_seen()
                    .saturating_add(item_timeout_for(&val, timeout))
            };
            vec.push(Reverse((deadline, key, port)));
        }
        *heap = BinaryHeap::from(vec);
    }

    fn rebuild_heaps(&mut self, timeout: u32) {
        if self.pool_enable_v4 {
            Self::rebuild_heap_family(
                &mut self.heap4,
                &self.ob_map4,
                &self.ib_map4,
                &mut self.lost_notifications,
                timeout,
            );
        } else {
            self.heap4.clear();
        }
        if self.pool_enable_v6 {
            Self::rebuild_heap_family(
                &mut self.heap6,
                &self.ob_map6,
                &self.ib_map6,
                &mut self.lost_notifications,
                timeout,
            );
        } else {
            self.heap6.clear();
        }
    }

    fn prepare_gc(&mut self, now: u32, timeout: u32) {
        // A sticky CLOSED retry must finish its retained batch before any scan
        // or bitmap mutation. No pre-GP1 packet may overlap bitmap recovery.
        if self.gc.is_closed()
            || !self.expired_v4.is_empty()
            || !self.expired_v6.is_empty()
            || self.fragment_batch_len != 0
        {
            return;
        }
        self.drain_events(now, timeout);
        let flag = self.gc_flags.get(&0, 0).unwrap_or(1);
        if flag != 0 || self.lost_notifications {
            self.lost_notifications = self.gc_flags.set(0, &0, 0).is_err();
            self.fragment_recovery_pending = true;
            self.rebuild_heaps(timeout);
            self.drain_events(now, timeout);
            if self.pool_enable_v4 {
                self.rebuild_family4();
            }
            if self.pool_enable_v6 {
                self.rebuild_family6();
            }
        }
        if self.fragment_recovery_pending && self.fragment_candidates.is_empty() {
            let mut complete = scan_expired_fragments(
                &self.frag_in4,
                now,
                &mut self.fragment_candidates,
                FragmentCandidate::In4,
            );
            complete &= scan_expired_fragments(
                &self.frag_out4,
                now,
                &mut self.fragment_candidates,
                FragmentCandidate::Out4,
            );
            complete &= scan_expired_fragments(
                &self.frag_in6,
                now,
                &mut self.fragment_candidates,
                FragmentCandidate::In6,
            );
            complete &= scan_expired_fragments(
                &self.frag_out6,
                now,
                &mut self.fragment_candidates,
                FragmentCandidate::Out6,
            );
            self.fragment_recovery_pending = !complete;
        }
        let (fragments, budget) = gc_batch_budget(self.fragment_candidates.len());
        self.fragment_batch_len = fragments;
        if self.pool_enable_v4 {
            select_expired(
                &mut self.heap4,
                &mut self.lost_notifications,
                &mut self.expired_v4,
                now,
                budget,
                |key, port| {
                    candidate_deadline(&self.ob_map4, &self.ib_map4, key, port, now, timeout)
                },
            );
        }
        if self.pool_enable_v6 {
            select_expired(
                &mut self.heap6,
                &mut self.lost_notifications,
                &mut self.expired_v6,
                now,
                budget,
                |key, port| {
                    candidate_deadline(&self.ob_map6, &self.ib_map6, key, port, now, timeout)
                },
            );
        }
    }

    fn gc_backlog(&self, now: u32) -> bool {
        self.gc.is_closed()
            || self.lost_notifications
            || self.fragment_recovery_pending
            || !self.fragment_candidates.is_empty()
            || self.heap4.peek().is_some_and(|Reverse((d, ..))| *d < now)
            || self.heap6.peek().is_some_and(|Reverse((d, ..))| *d < now)
    }

    pub fn gc_tick(&mut self, now: u32, timeout: u32) -> (usize, usize, bool) {
        // The caller samples CLOCK_MONOTONIC_COARSE before GP1, matching BPF.
        self.prepare_gc(now, timeout);
        if self.expired_v4.is_empty()
            && self.expired_v6.is_empty()
            && self.fragment_batch_len == 0
            && !self.gc.is_closed()
        {
            self.reconcile_port_bitmaps();
            return (0, 0, self.gc_backlog(now));
        }
        if let Err(e) = self.gc.close_gate() {
            eprintln!("flowcone: binding collection postponed: {e}");
            return (0, 0, true);
        }
        if let Err(e) = self.quiescence.wait() {
            eprintln!("flowcone: binding admission still quarantined: {e}");
            return (0, 0, true);
        }
        // No traversal, heap rebuilding, or freshness hint lookups in this
        // window. The final BPF collector remains the binding authority.
        let swept4 = collect_selected::<BindingValue4>(&self.gc, &self.expired_v4, now, timeout);
        let swept6 = collect_selected::<BindingValue6>(&self.gc, &self.expired_v6, now, timeout);
        self.gc_reclaimed |= self.gc.take_reclaimed_families();
        let start = self.fragment_candidates.len() - self.fragment_batch_len;
        for candidate in &self.fragment_candidates[start..] {
            // GP1 drained first-fragment writers and every tail that sampled
            // time before 'now'. Later valid tails publish timestamps >= now,
            // so an entry still expired at this cutoff cannot be revived.
            let result = match candidate {
                FragmentCandidate::In4(key) => collect_fragment(&mut self.frag_in4, key, now),
                FragmentCandidate::Out4(key) => collect_fragment(&mut self.frag_out4, key, now),
                FragmentCandidate::In6(key) => collect_fragment(&mut self.frag_in6, key, now),
                FragmentCandidate::Out6(key) => collect_fragment(&mut self.frag_out6, key, now),
            };
            if let Err(e) = result {
                self.gc.fail_batch();
                eprintln!("flowcone: fragment collection remains quarantined: {e}");
            }
        }
        // Retain the entire bounded batch across *any* failure. A retry needs
        // no scan and cannot lose partially reclaimed bindings or fragments.
        if let Err(e) = self.quiescence.wait() {
            eprintln!("flowcone: binding collection still quarantined: {e}");
            return (swept4, swept6, true);
        }
        if !self.gc.batch_failed() {
            for family in 0..2 {
                if self.gc_reclaimed & (1 << family) != 0 {
                    if let Err(e) = self.gc.advance_allocator_epoch(family) {
                        self.gc.fail_batch();
                        eprintln!("flowcone: allocator wakeup postponed: {e}");
                        break;
                    }
                    self.gc_reclaimed &= !(1 << family);
                }
            }
        }
        if !self.gc.batch_failed()
            && let Err(e) = self.gc.open_gate()
        {
            eprintln!("flowcone: binding admission remains closed: {e}");
        }
        if !self.gc.is_closed() {
            self.fragment_candidates.truncate(start);
            self.fragment_batch_len = 0;
            reschedule_selected(
                &self.ob_map4,
                &self.ib_map4,
                &mut self.heap4,
                &mut self.lost_notifications,
                &mut self.expired_v4,
                now,
                timeout,
            );
            reschedule_selected(
                &self.ob_map6,
                &self.ib_map6,
                &mut self.heap6,
                &mut self.lost_notifications,
                &mut self.expired_v6,
                now,
                timeout,
            );
            self.reconcile_port_bitmaps();
        }
        (swept4, swept6, self.gc_backlog(now))
    }

    pub fn is_idle(&self) -> bool {
        self.heap4.is_empty()
            && self.heap6.is_empty()
            && !self.gc.is_closed()
            && self.fragment_candidates.is_empty()
            && !self.fragment_recovery_pending
            && !self.lost_notifications
    }

    pub fn disable_fail_open(&mut self) {
        let empty_cfg = GlobalConfig {
            wan_ip4: 0,
            bypass_mark_mask: 0,
            bypass_mark_val: 0,
            l2_len: 0,
            wan_ip6: [0u8; 16],
            min_port4: 0,
            max_port4: 0,
            min_port6: 0,
            max_port6: 0,
            enabled_v4: 0,
            enabled_v6: 0,
            flowcone_mark: 0,
            frag_epoch: 0,
            timeout_sec: 0,
        };
        let _ = self.set_config(empty_cfg);
    }
}

#[cfg(test)]
mod gc_preparation_tests {
    use super::*;

    #[test]
    fn refreshed_or_vanished_hints_do_not_select_a_gated_batch() {
        let mut heap = BinaryHeap::from(vec![Reverse((1, 1u32, 11)), Reverse((1, 2, 12))]);
        let mut selected = Vec::new();
        let mut lost = false;
        select_expired(&mut heap, &mut lost, &mut selected, 10, 1024, |key, _| {
            if *key == 1 { Some(20) } else { None }
        });
        assert!(
            selected.is_empty(),
            "no close/GP1 work for refreshed or vanished hints"
        );
        assert_eq!(heap.into_sorted_vec(), vec![Reverse((20, 1, 11))]);
        assert!(!lost);
    }

    #[test]
    fn duplicate_expired_hints_share_one_collector_operation() {
        let mut heap = BinaryHeap::from(vec![
            Reverse((1, 1u32, 11)),
            Reverse((2, 1, 11)),
            Reverse((2, 2, 12)),
            Reverse((10, 3, 13)),
        ]);
        let mut selected = Vec::new();
        select_expired(&mut heap, &mut false, &mut selected, 10, 1024, |_, _| {
            Some(1)
        });
        assert_eq!(selected, vec![(1, 11), (2, 12)]);
        assert_eq!(heap.peek(), Some(&Reverse((10, 3, 13))));
    }

    #[test]
    fn recovery_and_fragment_backlogs_drain_with_normal_operation_budget() {
        let mut heap4 = (0..4096).map(|key| Reverse((1, key, 11))).collect();
        let mut heap6 = (0..4096).map(|key| Reverse((1, key, 12))).collect();
        let mut fragments = 4096;
        let mut total = 0;
        loop {
            let (batch, budget) = gc_batch_budget(fragments);
            let (mut selected4, mut selected6) = (Vec::new(), Vec::new());
            select_expired(
                &mut heap4,
                &mut false,
                &mut selected4,
                10,
                budget,
                |_, _| Some(1),
            );
            select_expired(
                &mut heap6,
                &mut false,
                &mut selected6,
                10,
                budget,
                |_, _| Some(1),
            );
            let operations = selected4.len() + selected6.len() + batch;
            if operations == 0 {
                break;
            }
            assert!(operations <= GC_MAX_OPERATIONS_PER_TICK);
            assert!(batch <= GC_EXPIRY_MAX_PER_TICK);
            fragments -= batch;
            total += operations;
        }
        assert_eq!(total, 4096 * 3);
        assert!(heap4.is_empty() && heap6.is_empty());
        assert_eq!(fragments, 0);
    }

    #[test]
    fn fragment_cutoff_preserves_boundary_and_pre_gp1_refreshes() {
        let cutoff = 100;
        assert!(fragment_expired(cutoff, 89));
        assert!(!fragment_expired(cutoff, 90));
        assert!(!fragment_expired(cutoff, 100));
        assert!(!fragment_expired(cutoff, 101));
        // Re-reading after GP1 must preserve an intervening valid refresh.
        assert!(!fragment_expired(cutoff, 99));
        // Once old samplers are drained, later tails cannot revive an entry
        // expired at this cutoff, regardless of how long the batch takes.
        for tail_now in cutoff..=200 {
            assert!(fragment_expired(tail_now, 89));
        }
    }
}

#[cfg(test)]
mod bitmap_protocol_tests {
    // This explores the protocol's ordering contract rather than mocking map
    // methods: NOEXIST owns a key; deletion requires the retiring generation;
    // bitmap preclaims/cache reservations alone never own a key. Map lookups
    // and atomics are linearizable steps here; kernel validation is separate.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Preclaim,
        Insert(u8),
        Publish,
        Delete(u8),
        Clear,
        Lookup,
        Repair,
        Reserve,
        Set,
    }

    #[derive(Clone, Copy)]
    struct State {
        owner: Option<u8>,
        reserved: bool,
        bit: bool,
        inserted: [bool; 3],
        observed: [bool; 3],
    }

    fn explore(threads: &[&[Step]], state: State) -> (usize, usize) {
        fn walk(threads: &[&[Step]], positions: &mut [usize; 3], state: State) -> (usize, usize) {
            let mut result = (0, 0);
            for (thread, steps) in threads.iter().enumerate() {
                let Some(step) = steps.get(positions[thread]) else {
                    continue;
                };
                let mut next = state;
                match *step {
                    Step::Preclaim | Step::Set => next.bit = true,
                    Step::Insert(owner) => {
                        next.inserted[thread] = next.owner.is_none();
                        if next.inserted[thread] {
                            next.owner = Some(owner);
                        }
                    }
                    Step::Publish => next.bit |= next.inserted[thread],
                    Step::Delete(owner) => {
                        if next.owner == Some(owner) {
                            next.owner = None;
                        }
                    }
                    Step::Clear => next.bit = false,
                    Step::Lookup => next.observed[thread] = next.owner.is_some() || next.reserved,
                    Step::Repair => next.bit |= next.observed[thread],
                    Step::Reserve => next.reserved = true,
                }
                positions[thread] += 1;
                let branch = walk(threads, positions, next);
                positions[thread] -= 1;
                result.0 += branch.0;
                result.1 += branch.1;
            }
            if result.0 == 0 {
                (
                    1,
                    usize::from((state.owner.is_some() || state.reserved) && !state.bit),
                )
            } else {
                result
            }
        }
        walk(threads, &mut [0; 3], state)
    }

    fn initial(owner: Option<u8>, bit: bool) -> State {
        State {
            owner,
            bit,
            reserved: false,
            inserted: [false; 3],
            observed: [false; 3],
        }
    }

    #[test]
    fn bitmap_publication_and_repair_cover_reuse_cache_and_reservation() {
        use Step::*;
        let publish = [Preclaim, Insert(1), Publish];
        let reclaim = [Delete(0), Clear, Lookup, Repair];
        let reconcile = [Clear, Lookup, Repair];
        let reserve = [Reserve, Set];
        for state in [
            initial(None, false),
            initial(None, true),
            initial(Some(0), true),
        ] {
            for threads in [
                [&publish[..], &reclaim[..], &reconcile[..]],
                [&publish[..], &reclaim[..], &reserve[..]],
            ] {
                let (schedules, bad) = explore(&threads, state);
                assert!(schedules > 100);
                assert_eq!(bad, 0, "live key/reservation left false-free");
            }
        }
        // No assertion forbids false occupancy: a delayed publication/repair or
        // a cache reservation can conservatively keep a bit set after deletion.
    }

    #[test]
    fn bitmap_model_rejects_preclear_checks_and_preclaim_only_publication() {
        use Step::*;
        let exact = [Insert(1), Publish];
        let old_reconcile = [Lookup, Clear, Repair];
        assert!(explore(&[&exact, &old_reconcile], initial(None, true)).1 > 0);
        let cached_without_publication = [Preclaim, Insert(1)];
        let repair = [Clear, Lookup, Repair];
        assert!(explore(&[&cached_without_publication, &repair], initial(None, true)).1 > 0);
    }
}

#[cfg(test)]
mod port_parser_tests {
    use super::{ExpiryStep, LocalUdpScanner, expiry_step, parse_proc_udp_ports, reserved_delta};

    #[test]
    fn test_reserved_delta_tracks_started_and_stopped_services() {
        let previous = [53, 5353, 51820];
        let current = [53, 51820, 60000];
        let (added, removed) = reserved_delta(&previous, &current);
        assert_eq!(added, vec![60000]);
        assert_eq!(removed, vec![5353]);
    }

    #[test]
    fn test_expiry_step_treats_zero_as_a_valid_timestamp() {
        let cases = [
            (10, 120, Some(0), ExpiryStep::Keep { deadline: 120 }),
            (0, 120, Some(0), ExpiryStep::Keep { deadline: 120 }),
            (130, 120, Some(0), ExpiryStep::Drop),
            (200, 120, Some(100), ExpiryStep::Keep { deadline: 220 }),
            (230, 120, Some(100), ExpiryStep::Drop),
            (10, 120, None, ExpiryStep::Drop),
        ];
        for (now, timeout, seen, want) in cases {
            assert_eq!(expiry_step(now, timeout, seen), want);
        }
    }

    #[test]
    fn test_parses_listening_and_connected() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n 0: 00000000:1450 00000000:0000 07 00000000:00000000 00:00000000 00000000  0 0 1 1\n 1: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000  0 0 1 1\n 2: 0100007F:C000 0100007F:0035 01 00000000:00000000 00:00000000 00000000  0 0 1 1\n";
        let ports = parse_proc_udp_ports(text);
        assert!(ports.contains(&0x1450));
        assert!(ports.contains(&0x35));
        assert!(ports.contains(&0xC000));
    }

    #[test]
    fn test_scan_local_udp_ports_procfs_fallback() {
        let temp_dir = std::env::temp_dir();
        let temp_file = temp_dir.join("test_proc_net_udp");
        let content = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n 0: 00000000:1450 00000000:0000 07 00000000:00000000 00:00000000 00000000  0 0 1 1\n";
        let _ = std::fs::write(&temp_file, content);
        let text = std::fs::read_to_string(&temp_file).unwrap();
        let ports = parse_proc_udp_ports(&text);
        assert_eq!(ports, vec![0x1450]);
        let _ = std::fs::remove_file(&temp_file);
    }

    #[test]
    fn test_scan_netlink_udp_ports_live() {
        use std::net::UdpSocket;
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind test socket");
        let port = socket.local_addr().expect("local addr").port();

        let connected_socket = UdpSocket::bind("127.0.0.1:0").expect("bind connected socket");
        connected_socket
            .connect("127.0.0.1:53")
            .expect("connect socket");
        let conn_port = connected_socket.local_addr().expect("local addr").port();

        let mut scanner = LocalUdpScanner::new();
        if let Some(ports) = scanner.scan_netlink_udp_ports(2) {
            assert!(
                ports.contains(&port),
                "netlink should contain bound port {port}, got {ports:?}"
            );
            assert!(
                ports.contains(&conn_port),
                "netlink should contain connected port {conn_port}, got {ports:?}"
            );
        }
    }
}
