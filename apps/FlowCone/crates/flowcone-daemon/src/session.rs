use crate::gc::GcRunner;
use crate::netlink::{AF_INET, AF_INET6, NLM_F_REQUEST};
use crate::quiescence::BpfQuiescence;
use aya::maps::{Array, HashMap, IterableMap, MapData, RingBuf};
use flowcone_common::{
    EndpointKey4, EndpointKey6, FRAG_TIMEOUT_SEC, FragKey4, FragKey6, GC_REMOVED, GcRequest,
    GlobalConfig, LEASE_ACTIVE, LEASE_LONG_LIVED, LEASE_PHASE_MASK, MAX_BINDINGS,
    SESSION_EVENT_RETIRED, SessionEvent4, SessionEvent6,
};
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::mm::{MapFlags, ProtFlags};
use rustix::net::RecvFlags;
use std::collections::{BinaryHeap, HashMap as IdentityMap};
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
    pub fn load(&self, slot: u32, order: Ordering) -> u64 {
        assert!((slot as usize) < self.len);
        unsafe { (&*self.mmap_ptr.add(slot as usize)).load(order) }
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
}

impl Drop for AtomicBitmap {
    fn drop(&mut self) {
        unsafe {
            let _ = rustix::mm::munmap(self.mmap_ptr as *mut _, self.mmap_byte_len);
        }
    }
}

// Heap order depends only on time; endpoint identity is validated after pop.
#[derive(Clone, Copy, Debug)]
struct Expiry<K> {
    deadline: u32,
    key: K,
    port: u16,
}
impl<K> PartialEq for Expiry<K> {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline
    }
}
impl<K> Eq for Expiry<K> {}
impl<K> Ord for Expiry<K> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other.deadline.cmp(&self.deadline)
    }
}
impl<K> PartialOrd for Expiry<K> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
type Expiry4 = Expiry<EndpointKey4>;
type Expiry6 = Expiry<EndpointKey6>;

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
                    // Discard unread replies before the next scan.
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

    /// Collect local UDP ports via INET_DIAG, falling back to procfs.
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
    /// Retain map FDs for program relocation and execution.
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

#[path = "arena.rs"]
mod arena;
use arena::ArenaArray;
use flowcone_common::{
    ARENA_ACTIVE, ARENA_FREE, ARENA_INITIALIZING, ARENA_RETIRED, DEFAULT_SHORT_LIVED_TIMEOUT_SEC,
    FragArena4, FragArena6, GC_FAMILY_FRAG_IN4, GC_FAMILY_FRAG_IN6, GC_FAMILY_FRAG_OUT4,
    GC_FAMILY_FRAG_OUT6, GC_OP_RECOVER, GC_OP_RELEASE, GC_OP_RETIRE, GC_RETIRED,
    LEASE_PUBLISH_DONE, PortArena4, PortArena6, arena_generation, arena_phase, arena_reserved,
    arena_token,
};
use std::collections::VecDeque;

type FragmentIndices = (
    HashMap<MapData, FragKey4, u64>,
    HashMap<MapData, FragKey4, u64>,
    HashMap<MapData, FragKey6, u64>,
    HashMap<MapData, FragKey6, u64>,
);

#[derive(Default)]
struct GcWorkQueue {
    stage_a: VecDeque<GcRequest>,
    quarantine: Vec<GcRequest>,
    ready: VecDeque<GcRequest>,
    // Identity includes token phase to preserve recovery request selection.
    pending: IdentityMap<(u32, u64), usize>,
}

impl GcWorkQueue {
    fn enqueue(&mut self, request: GcRequest) {
        if let std::collections::hash_map::Entry::Vacant(entry) =
            self.pending.entry((request.family, request.token))
        {
            entry.insert(1);
            self.stage_a.push_back(request);
        }
    }

    // Failed configuration flushes may revisit a slot before GC drains it.
    // Only inspect the destination queue on a collision in this failure path.
    // The same token can require a different operation or grace period.
    fn retain<'a>(
        pending: &mut IdentityMap<(u32, u64), usize>,
        request: &GcRequest,
        mut stage: impl Iterator<Item = &'a GcRequest>,
    ) -> bool {
        let key = (request.family, request.token);
        let count = pending.entry(key).or_default();
        if *count != 0
            && stage.any(|r| (r.family, r.token) == key && r.operation == request.operation)
        {
            return false;
        }
        *count += 1;
        true
    }

    fn complete(&mut self, request: &GcRequest) {
        let identity = (request.family, request.token);
        if let Some(count) = self.pending.get_mut(&identity) {
            *count -= 1;
            if *count == 0 {
                self.pending.remove(&identity);
            }
        }
    }

    fn retain_stage_a(&mut self, request: GcRequest) {
        if Self::retain(&mut self.pending, &request, self.stage_a.iter()) {
            self.stage_a.push_back(request);
        }
    }

    fn retain_quarantine(&mut self, requests: &mut Vec<GcRequest>) {
        for request in requests.drain(..) {
            if Self::retain(&mut self.pending, &request, self.quarantine.iter()) {
                self.quarantine.push(request);
            }
        }
    }

    fn retain_ready(&mut self, requests: impl IntoIterator<Item = GcRequest>) {
        for request in requests {
            if Self::retain(&mut self.pending, &request, self.ready.iter()) {
                self.ready.push_back(request);
            }
        }
    }
}

#[cfg(test)]
mod gc_work_tests {
    use super::*;

    fn request(index: u16, generation: u64, phase: u64) -> GcRequest {
        GcRequest {
            family: 4,
            token: arena_token(index, generation, phase),
            operation: GC_OP_RETIRE,
            ..Default::default()
        }
    }

    fn assert_index(work: &GcWorkQueue) {
        let mut identities = IdentityMap::new();
        for request in work
            .stage_a
            .iter()
            .chain(work.quarantine.iter())
            .chain(work.ready.iter())
        {
            *identities
                .entry((request.family, request.token))
                .or_insert(0) += 1;
        }
        assert_eq!(identities, work.pending);
    }

    #[test]
    fn pending_work_survives_stage_transitions_and_partial_failure() {
        let mut work = GcWorkQueue::default();
        let retired = request(1000, 1, ARENA_ACTIVE);
        let retry = request(1001, 1, ARENA_ACTIVE);
        let kept = request(1002, 1, ARENA_ACTIVE);
        for r in [retired, retry, kept, retired] {
            work.enqueue(r);
        }
        let mut batch: Vec<_> = work.stage_a.drain(..).collect();
        // A failed transport returns the unchanged batch to the queue.
        work.stage_a.extend(batch.drain(..));
        work.enqueue(retired);
        assert_index(&work);
        assert_eq!(work.stage_a.len(), 3);
        let batch: Vec<_> = work.stage_a.drain(..).collect();
        work.quarantine.push(batch[0]);
        work.stage_a.push_back(batch[1]);
        work.complete(&batch[2]);
        work.enqueue(retired);
        assert_index(&work);
        // A failed grace period leaves quarantine and its identity intact.
        assert_eq!(work.quarantine.len(), 1);
        work.ready.extend(work.quarantine.drain(..));
        let release = work.ready.pop_front().unwrap();
        work.ready.push_back(release);
        work.enqueue(release);
        assert_index(&work);
        let release = work.ready.pop_front().unwrap();
        work.complete(&release);
        work.enqueue(release);
        work.enqueue(kept);
        assert_index(&work);
        assert_eq!(work.stage_a.len(), 3);
    }

    #[test]
    fn exact_tokens_preserve_recovery_selection_and_successors() {
        let mut work = GcWorkQueue::default();
        let first = request(1000, 1, ARENA_INITIALIZING);
        let mut recovery = first;
        recovery.operation = GC_OP_RECOVER;
        work.enqueue(recovery);
        work.enqueue(first);
        work.enqueue(request(1000, 1, ARENA_RETIRED));
        work.enqueue(request(1000, 2, ARENA_ACTIVE));
        let mut other_family = first;
        other_family.family = 6;
        work.enqueue(other_family);
        assert_index(&work);
        assert_eq!(work.stage_a.len(), 4);
        assert_eq!(work.stage_a.front().unwrap().operation, GC_OP_RECOVER);
    }

    #[test]
    fn repeated_flush_failures_retain_only_distinct_work() {
        let mut work = GcWorkQueue::default();
        let retire = request(1000, 1, ARENA_ACTIVE);
        let mut release = request(1002, 1, ARENA_RETIRED);
        release.operation = GC_OP_RELEASE;
        for now in 1..=128 {
            work.retain_stage_a(GcRequest { now, ..retire });
            let mut waiting = vec![request(1001, 1, ARENA_RETIRED)];
            work.retain_quarantine(&mut waiting);
            assert!(waiting.is_empty());
            work.retain_ready([release]);
        }
        assert_index(&work);
        assert_eq!(
            (work.stage_a.len(), work.quarantine.len(), work.ready.len()),
            (1, 1, 1)
        );
        // The same index in another family or generation is independent.
        work.retain_stage_a(GcRequest {
            family: 6,
            ..retire
        });
        work.retain_stage_a(request(1000, 2, ARENA_ACTIVE));
        assert_eq!(work.stage_a.len(), 3);
        assert_index(&work);
    }

    #[test]
    fn configuration_failures_preserve_distinct_operations_for_one_token() {
        let mut work = GcWorkQueue::default();
        let queued = request(1000, 1, ARENA_ACTIVE);
        let retiring = request(1001, 1, ARENA_ACTIVE);
        let releasing = request(1002, 1, ARENA_ACTIVE);
        work.enqueue(queued);
        let mut recovery = queued;
        recovery.operation = GC_OP_RECOVER;
        work.retain_stage_a(recovery);
        let mut pending = vec![queued, retiring];
        work.retain_quarantine(&mut pending);
        assert!(pending.is_empty());
        work.retain_ready([queued, retiring, releasing]);
        assert_index(&work);
        assert_eq!(
            (work.stage_a.len(), work.quarantine.len(), work.ready.len()),
            (2, 2, 3)
        );
        assert_eq!(work.stage_a[1].operation, GC_OP_RECOVER);
        assert!(work.stage_a.iter().any(|r| r.operation == GC_OP_RECOVER));
        let release = work.ready.pop_front().unwrap();
        work.complete(&release);
        work.enqueue(queued);
        assert_eq!(work.stage_a.len(), 2);
        assert_index(&work);
        while let Some(r) = work.ready.pop_front() {
            work.complete(&r);
        }
        work.enqueue(request(1002, 2, ARENA_ACTIVE));
        assert_index(&work);
        assert!(
            !work
                .pending
                .contains_key(&(releasing.family, releasing.token))
        );
        assert!(work.pending.contains_key(&(queued.family, queued.token)));
    }

    #[test]
    #[ignore = "control-plane enqueue cost comparison"]
    fn gc_enqueue_cost_benchmark() {
        use std::{hint::black_box, time::Instant};
        for (count, duplicates) in [(64, 0), (64, 64), (1024, 0), (1024, 1024)] {
            let requests: Vec<_> = (0..count)
                .map(|index| request(index, 1, ARENA_ACTIVE))
                .collect();
            let mut indexed = Vec::new();
            let mut linear = Vec::new();
            for round in 0..32 {
                for index in if round % 2 == 0 {
                    [false, true]
                } else {
                    [true, false]
                } {
                    let start = Instant::now();
                    if index {
                        let mut work = GcWorkQueue::default();
                        for r in requests
                            .iter()
                            .chain(requests.iter().rev().take(duplicates))
                        {
                            work.enqueue(black_box(*r));
                        }
                        black_box(work);
                        indexed.push(start.elapsed().as_nanos());
                    } else {
                        let mut work: VecDeque<GcRequest> = VecDeque::new();
                        for r in requests
                            .iter()
                            .chain(requests.iter().rev().take(duplicates))
                        {
                            let r = black_box(*r);
                            if !work
                                .iter()
                                .any(|q| q.family == r.family && q.token == r.token)
                            {
                                work.push_back(r);
                            }
                        }
                        black_box(work);
                        linear.push(start.elapsed().as_nanos());
                    }
                }
            }
            indexed.sort_unstable();
            linear.sort_unstable();
            eprintln!(
                "GC_DEDUP_BENCH unique={count} duplicate={duplicates} linear_ns={} indexed_ns={}",
                linear[16], indexed[16]
            );
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ApplyStatus {
    Complete,
    Yielded,
    Failed,
}

pub struct SessionManager {
    config_map: Array<MapData, GlobalConfig>,
    active_map: Array<MapData, u32>,
    quiescence: BpfQuiescence,
    gc: GcRunner,
    config_needs_grace: bool,
    published_config: GlobalConfig,
    _ob_map4: HashMap<MapData, EndpointKey4, u64>,
    _ob_map6: HashMap<MapData, EndpointKey6, u64>,
    port_arena4: ArenaArray<PortArena4>,
    port_arena6: ArenaArray<PortArena6>,
    frag_arena_in4: ArenaArray<FragArena4>,
    frag_arena_out4: ArenaArray<FragArena4>,
    frag_arena_in6: ArenaArray<FragArena6>,
    frag_arena_out6: ArenaArray<FragArena6>,
    _frag_indices: FragmentIndices,
    _frag_bitmaps: [Array<MapData, u64>; 4],
    events4: RingBuf<MapData>,
    events6: RingBuf<MapData>,
    gc_flags: Array<MapData, u32>,
    bitmap_even4: FamilyBitmap,
    bitmap_odd4: FamilyBitmap,
    bitmap_even6: FamilyBitmap,
    bitmap_odd6: FamilyBitmap,
    port_flags: Array<MapData, u32>,
    pool_enable_v4: bool,
    pool_enable_v6: bool,
    min_port: u16,
    max_port: u16,
    heap4: BinaryHeap<Expiry4>,
    heap6: BinaryHeap<Expiry6>,
    gc_work: GcWorkQueue,
    batch_requests: Vec<GcRequest>,
    selected_requests: Vec<GcRequest>,
    recovery_cursor: Option<usize>,
    fragment_expiry: Option<u32>,
    flush_cursors: [u32; 6],
    lost_notifications: bool,
    reserved4_ports: Vec<u16>,
    reserved6_ports: Vec<u16>,
}

pub struct SessionMaps {
    pub config_map: Array<MapData, GlobalConfig>,
    pub active_map: Array<MapData, u32>,
    pub ob_map4: HashMap<MapData, EndpointKey4, u64>,
    pub ob_map6: HashMap<MapData, EndpointKey6, u64>,
    pub port_arena4: Array<MapData, PortArena4>,
    pub port_arena6: Array<MapData, PortArena6>,
    pub frag_in4: HashMap<MapData, FragKey4, u64>,
    pub frag_out4: HashMap<MapData, FragKey4, u64>,
    pub frag_in6: HashMap<MapData, FragKey6, u64>,
    pub frag_out6: HashMap<MapData, FragKey6, u64>,
    pub frag_arena_in4: Array<MapData, FragArena4>,
    pub frag_arena_out4: Array<MapData, FragArena4>,
    pub frag_arena_in6: Array<MapData, FragArena6>,
    pub frag_arena_out6: Array<MapData, FragArena6>,
    pub frag_bitmap_in4: Array<MapData, u64>,
    pub frag_bitmap_out4: Array<MapData, u64>,
    pub frag_bitmap_in6: Array<MapData, u64>,
    pub frag_bitmap_out6: Array<MapData, u64>,
    pub events4: RingBuf<MapData>,
    pub events6: RingBuf<MapData>,
    pub gc_flags: Array<MapData, u32>,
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
fn expiry_step(now: u32, timeout: u32, seen: Option<u32>) -> ExpiryStep {
    match seen {
        Some(last) if now.saturating_sub(last) <= timeout => ExpiryStep::Keep {
            deadline: last.saturating_add(timeout),
        },
        _ => ExpiryStep::Drop,
    }
}
fn schedule_family<K>(
    heap: &mut BinaryHeap<Expiry<K>>,
    lost: &mut bool,
    deadline: u32,
    key: K,
    port: u16,
) {
    if heap.len() < (MAX_BINDINGS as usize) * 2 {
        heap.push(Expiry {
            deadline,
            key,
            port,
        });
    } else {
        *lost = true;
    }
}
fn select_expired<K: Copy>(
    heap: &mut BinaryHeap<Expiry<K>>,
    lost: &mut bool,
    selected: &mut Vec<GcRequest>,
    now: u32,
    budget: usize,
    mut deadline_for: impl FnMut(&K, u16) -> Option<(GcRequest, u32)>,
) {
    selected.clear();
    for _ in 0..GC_EXPIRY_MAX_PER_TICK {
        if selected.len() >= budget {
            break;
        }
        let Some(Expiry {
            deadline,
            key,
            port,
        }) = heap.peek().copied()
        else {
            break;
        };
        if deadline >= now {
            break;
        }
        heap.pop();
        match deadline_for(&key, port) {
            Some((_, d)) if d >= now => schedule_family(heap, lost, d, key, port),
            Some((request, _)) => selected.push(request),
            None => {}
        }
    }
    selected.sort_unstable_by_key(|request| (request.family, request.token));
    selected.dedup_by_key(|request| (request.family, request.token));
}
#[cfg(test)]
fn gc_batch_budget(fragment_candidates: usize) -> (usize, usize) {
    let fragments = fragment_candidates.min(GC_EXPIRY_MAX_PER_TICK);
    (fragments, (GC_MAX_OPERATIONS_PER_TICK - fragments) / 2)
}
#[cfg(test)]
fn fragment_expired(now: u32, last_seen: u32) -> bool {
    now.saturating_sub(last_seen) > FRAG_TIMEOUT_SEC
}
fn request(
    family: u32,
    index: u16,
    header: u64,
    state: u32,
    endpoint: ([u8; 16], u16),
    now: u32,
    timeout: u32,
) -> GcRequest {
    let (ip, port) = endpoint;
    GcRequest {
        family,
        external_port: index,
        token: arena_token(index, arena_generation(header), arena_phase(header)),
        ip,
        port,
        now,
        timeout,
        operation: if arena_phase(header) == ARENA_INITIALIZING
            || (arena_phase(header) == ARENA_RETIRED && state & LEASE_PUBLISH_DONE == 0)
        {
            GC_OP_RECOVER
        } else {
            GC_OP_RETIRE
        },
        _pad: 0,
    }
}
fn deadline(header: u64, seen: u32, state: u32, timeout: u32, now: u32) -> Option<u32> {
    match arena_phase(header) {
        ARENA_FREE => None,
        ARENA_ACTIVE => Some(seen.saturating_add(if state & LEASE_LONG_LIVED != 0 {
            timeout
        } else {
            flowcone_common::DEFAULT_SHORT_LIVED_TIMEOUT_SEC
        })),
        _ => Some(now.saturating_sub(1)),
    }
}

impl SessionManager {
    pub fn new(
        m: SessionMaps,
        enable_v4: bool,
        enable_v6: bool,
        quiescence: BpfQuiescence,
        gc: GcRunner,
    ) -> Result<Self, String> {
        let active = m
            .active_map
            .get(&0, 0)
            .map_err(|e| format!("read config index: {e}"))?
            & 1;
        let cfg = m
            .config_map
            .get(&active, 0)
            .map_err(|e| format!("read config: {e}"))?;
        Ok(Self {
            config_map: m.config_map,
            active_map: m.active_map,
            quiescence,
            gc,
            config_needs_grace: true,
            published_config: cfg,
            _ob_map4: m.ob_map4,
            _ob_map6: m.ob_map6,
            port_arena4: ArenaArray::new(m.port_arena4)?,
            port_arena6: ArenaArray::new(m.port_arena6)?,
            frag_arena_in4: ArenaArray::new(m.frag_arena_in4)?,
            frag_arena_out4: ArenaArray::new(m.frag_arena_out4)?,
            frag_arena_in6: ArenaArray::new(m.frag_arena_in6)?,
            frag_arena_out6: ArenaArray::new(m.frag_arena_out6)?,
            _frag_indices: (m.frag_in4, m.frag_out4, m.frag_in6, m.frag_out6),
            _frag_bitmaps: [
                m.frag_bitmap_in4,
                m.frag_bitmap_out4,
                m.frag_bitmap_in6,
                m.frag_bitmap_out6,
            ],
            events4: m.events4,
            events6: m.events6,
            gc_flags: m.gc_flags,
            bitmap_even4: FamilyBitmap::new(m.bitmap_even4, enable_v4)?,
            bitmap_odd4: FamilyBitmap::new(m.bitmap_odd4, enable_v4)?,
            bitmap_even6: FamilyBitmap::new(m.bitmap_even6, enable_v6)?,
            bitmap_odd6: FamilyBitmap::new(m.bitmap_odd6, enable_v6)?,
            port_flags: m.port_flags,
            pool_enable_v4: enable_v4,
            pool_enable_v6: enable_v6,
            min_port: 0,
            max_port: 0,
            heap4: BinaryHeap::new(),
            heap6: BinaryHeap::new(),
            gc_work: GcWorkQueue::default(),
            batch_requests: Vec::new(),
            selected_requests: Vec::new(),
            recovery_cursor: None,
            fragment_expiry: None,
            flush_cursors: [0; 6],
            lost_notifications: false,
            reserved4_ports: Vec::new(),
            reserved6_ports: Vec::new(),
        })
    }
    fn wake_allocator(&mut self, family: u32) {
        if let Err(e) = self.gc.advance_allocator_epoch(family) {
            eprintln!("flowcone: allocator wakeup: {e}");
        }
    }
    pub fn configure_port_pool(&mut self, min: u16, max: u16) {
        if min != 0 && min <= max && (self.min_port != min || self.max_port != max) {
            self.min_port = min;
            self.max_port = max;
            self.wake_allocator(0);
            self.wake_allocator(1);
        }
    }
    fn occupied<T: aya::Pod>(arena: &ArenaArray<T>, port: u16) -> bool {
        let i = u32::from(port);
        if i >= arena.len() {
            return true;
        }
        let h = arena.load_header(i);
        arena_phase(h) != ARENA_FREE
            || flowcone_common::reserved_state_is_reserved(arena_reserved(h))
    }
    fn repair_port<T: aya::Pod>(
        arena: &ArenaArray<T>,
        port: u16,
        even: &mut AtomicBitmap,
        odd: &mut AtomicBitmap,
    ) -> bool {
        let (parity, slot, mask) = flowcone_common::port_to_bitmap_coords(port);
        let map = if parity { even } else { odd };
        if Self::occupied(arena, port) {
            if map.load(slot, Ordering::SeqCst) & mask == 0 {
                map.fetch_or(slot, mask, Ordering::SeqCst);
            }
            return false;
        }
        if map.load(slot, Ordering::SeqCst) & mask == 0 {
            return false;
        }
        let previous = map.fetch_and(slot, !mask, Ordering::SeqCst);
        if Self::occupied(arena, port) {
            map.fetch_or(slot, mask, Ordering::SeqCst);
            false
        } else {
            previous & mask != 0
        }
    }
    fn reconcile<T: aya::Pod>(
        arena: &ArenaArray<T>,
        even: &mut AtomicBitmap,
        odd: &mut AtomicBitmap,
        min: u16,
        max: u16,
    ) -> bool {
        let mut freed = false;
        if min == 0 || min > max {
            return false;
        }
        for port in min..=max {
            freed |= Self::repair_port(arena, port, even, odd);
        }
        freed
    }
    pub fn init_port_pool(&mut self, v4: bool, v6: bool) {
        self.pool_enable_v4 = v4;
        self.pool_enable_v6 = v6;
        if v4 {
            self.init_family4_pool();
        }
        if v6 {
            self.init_family6_pool();
        }
    }
    fn reservations<T: aya::Pod>(
        arena: &ArenaArray<T>,
        previous: &mut Vec<u16>,
        current: &[u16],
        even: &mut AtomicBitmap,
        odd: &mut AtomicBitmap,
        min: u16,
        max: u16,
    ) -> bool {
        if previous == current {
            return false;
        }
        let (added, removed) = reserved_delta(previous, current);
        let mut freed = false;
        for port in added {
            if u32::from(port) >= arena.len() {
                continue;
            }
            let cur = arena_reserved(arena.load_header(u32::from(port)));
            arena.update_reserved(
                u32::from(port),
                flowcone_common::reserved_state_next_added(cur),
            );
            Self::repair_port(arena, port, even, odd);
        }
        for port in removed {
            if u32::from(port) >= arena.len() {
                continue;
            }
            let cur = arena_reserved(arena.load_header(u32::from(port)));
            if arena.update_reserved(
                u32::from(port),
                flowcone_common::reserved_state_next_removed(cur),
            ) && port >= min
                && port <= max
            {
                freed |= Self::repair_port(arena, port, even, odd);
            }
        }
        previous.clear();
        previous.extend_from_slice(current);
        freed
    }
    pub fn apply_reserved_ports(&mut self, p4: Option<&[u16]>, p6: Option<&[u16]>) {
        if let (Some(ports), Some(even), Some(odd)) =
            (p4, self.bitmap_even4.as_mut(), self.bitmap_odd4.as_mut())
            && Self::reservations(
                &self.port_arena4,
                &mut self.reserved4_ports,
                ports,
                even,
                odd,
                self.min_port,
                self.max_port,
            )
        {
            self.wake_allocator(0);
        }
        if let (Some(ports), Some(even), Some(odd)) =
            (p6, self.bitmap_even6.as_mut(), self.bitmap_odd6.as_mut())
            && Self::reservations(
                &self.port_arena6,
                &mut self.reserved6_ports,
                ports,
                even,
                odd,
                self.min_port,
                self.max_port,
            )
        {
            self.wake_allocator(1);
        }
    }
    pub fn reserve_local_ports(
        &mut self,
        scanner: &mut LocalUdpScanner,
        active4: bool,
        active6: bool,
    ) {
        let mut p4 = std::mem::take(&mut scanner.ports4);
        let mut p6 = std::mem::take(&mut scanner.ports6);
        let has4 = active4
            && self.pool_enable_v4
            && scanner.scan_local_udp_ports_into(AF_INET, "/proc/net/udp", &mut p4);
        let has6 = active6
            && self.pool_enable_v6
            && scanner.scan_local_udp_ports_into(AF_INET6, "/proc/net/udp6", &mut p6);
        self.apply_reserved_ports(has4.then_some(p4.as_slice()), has6.then_some(p6.as_slice()));
        scanner.ports4 = p4;
        scanner.ports6 = p6;
    }
    pub fn init_family4_pool(&mut self) {
        if !self.pool_enable_v4 || self.min_port == 0 {
            return;
        }
        if let (Some(e), Some(o)) = (self.bitmap_even4.as_mut(), self.bitmap_odd4.as_mut()) {
            for i in 0..flowcone_common::PORT_BITMAP_SLOTS {
                e.store(i, !0, Ordering::SeqCst);
                o.store(i, !0, Ordering::SeqCst);
            }
            Self::reconcile(&self.port_arena4, e, o, self.min_port, self.max_port);
        }
    }
    fn rebuild_family4(&mut self) {
        if !self.pool_enable_v4 {
            return;
        }
        if let (Some(e), Some(o)) = (self.bitmap_even4.as_mut(), self.bitmap_odd4.as_mut())
            && Self::reconcile(&self.port_arena4, e, o, self.min_port, self.max_port)
        {
            self.wake_allocator(0);
        }
    }
    pub fn init_family6_pool(&mut self) {
        if !self.pool_enable_v6 || self.min_port == 0 {
            return;
        }
        if let (Some(e), Some(o)) = (self.bitmap_even6.as_mut(), self.bitmap_odd6.as_mut()) {
            for i in 0..flowcone_common::PORT_BITMAP_SLOTS {
                e.store(i, !0, Ordering::SeqCst);
                o.store(i, !0, Ordering::SeqCst);
            }
            Self::reconcile(&self.port_arena6, e, o, self.min_port, self.max_port);
        }
    }
    fn rebuild_family6(&mut self) {
        if !self.pool_enable_v6 {
            return;
        }
        if let (Some(e), Some(o)) = (self.bitmap_even6.as_mut(), self.bitmap_odd6.as_mut())
            && Self::reconcile(&self.port_arena6, e, o, self.min_port, self.max_port)
        {
            self.wake_allocator(1);
        }
    }
    fn reconcile_port_bitmaps(&mut self) {
        if self.port_flags.get(&0, 0).unwrap_or(0) != 0 {
            let _ = self.port_flags.set(0, &0, 0);
            self.rebuild_family4();
            self.rebuild_family6();
        }
    }
    #[cfg(test)]
    pub(crate) fn reconcile_for_test(&mut self) {
        self.rebuild_family4();
        self.rebuild_family6();
    }
    fn snapshot(
        &mut self,
        family: u32,
        index: u32,
        now: u32,
        timeout: u32,
    ) -> Option<(GcRequest, u32)> {
        match self.read_snapshot(family, index, now, timeout) {
            Ok(value) => value.map(|(r, d, _)| (r, d)),
            Err(_) => {
                self.lost_notifications = true;
                None
            }
        }
    }
    fn read_snapshot(
        &self,
        family: u32,
        index: u32,
        now: u32,
        timeout: u32,
    ) -> Result<Option<(GcRequest, u32, u32)>, aya::maps::MapError> {
        let (header, seen, state, ip, port) = match family {
            4 => {
                let a = self.port_arena4.get(index)?;
                let mut ip = [0; 16];
                ip[..4].copy_from_slice(&a.binding.ip.to_ne_bytes());
                (
                    a.header,
                    a.binding.last_seen,
                    a.binding.lease_state,
                    ip,
                    a.binding.port,
                )
            }
            6 => {
                let a = self.port_arena6.get(index)?;
                (
                    a.header,
                    a.binding.last_seen,
                    a.binding.lease_state,
                    a.binding.ip,
                    a.binding.port,
                )
            }
            14 | 24 => {
                let a = if family == 14 {
                    self.frag_arena_in4.get(index)
                } else {
                    self.frag_arena_out4.get(index)
                }?;
                (a.header, a.lease as u32, (a.lease >> 32) as u32, [0; 16], 0)
            }
            16 | 26 => {
                let a = if family == 16 {
                    self.frag_arena_in6.get(index)
                } else {
                    self.frag_arena_out6.get(index)
                }?;
                (a.header, a.lease as u32, (a.lease >> 32) as u32, [0; 16], 0)
            }
            _ => return Ok(None),
        };
        if arena_generation(header) == 0 || arena_phase(header) == ARENA_FREE {
            return Ok(None);
        }
        let d = if arena_phase(header) != ARENA_ACTIVE || state & LEASE_PHASE_MASK != LEASE_ACTIVE {
            now.saturating_sub(1)
        } else if family > 6 {
            seen.saturating_add(FRAG_TIMEOUT_SEC)
        } else {
            match deadline(header, seen, state, timeout, now) {
                Some(d) => d,
                None => return Ok(None),
            }
        };
        Ok(Some((
            request(
                family,
                index as u16,
                header,
                state,
                (ip, port),
                now,
                timeout,
            ),
            d,
            seen,
        )))
    }
    fn enqueue(&mut self, r: GcRequest) {
        self.gc_work.enqueue(r);
    }
    fn scan_recovery(&mut self, now: u32, timeout: u32) {
        let Some(mut cursor) = self.recovery_cursor else {
            return;
        };
        let families = [
            (4, self.port_arena4.len()),
            (6, self.port_arena6.len()),
            (14, self.frag_arena_in4.len()),
            (24, self.frag_arena_out4.len()),
            (16, self.frag_arena_in6.len()),
            (26, self.frag_arena_out6.len()),
        ];
        let total: usize = families.iter().map(|(_, n)| *n as usize).sum();
        for _ in 0..GC_MAX_OPERATIONS_PER_TICK {
            if cursor >= total || self.gc_work.stage_a.len() >= GC_EXPIRY_MAX_PER_TICK {
                break;
            }
            let mut local = cursor;
            let mut which = None;
            for &(family, len) in &families {
                if local < len as usize {
                    which = Some((family, local as u32));
                    break;
                }
                local -= len as usize;
            }
            cursor += 1;
            if let Some((family, index)) = which
                && !self.slot_is_free(family, index)
                && let Some((r, d)) = self.snapshot(family, index, now, timeout)
            {
                if d < now {
                    self.enqueue(r);
                } else if family > 6 {
                    // A pressure scan must revisit live fragments at expiry,
                    // rather than requiring the next packet to trigger GC.
                    self.fragment_expiry = Some(self.fragment_expiry.map_or(d, |old| old.min(d)));
                } else if family == 4 {
                    let key = EndpointKey4 {
                        ip: u32::from_ne_bytes(r.ip[..4].try_into().unwrap()),
                        port: r.port,
                        _pad: 0,
                    };
                    schedule_family(
                        &mut self.heap4,
                        &mut self.lost_notifications,
                        d,
                        key,
                        index as u16,
                    );
                } else if family == 6 {
                    let key = EndpointKey6 {
                        ip: r.ip,
                        port: r.port,
                        _pad: 0,
                    };
                    schedule_family(
                        &mut self.heap6,
                        &mut self.lost_notifications,
                        d,
                        key,
                        index as u16,
                    );
                }
            }
        }
        self.recovery_cursor = (cursor < total).then_some(cursor);
    }
    #[cfg(test)]
    pub(crate) fn recovery_scan_for_test(
        &mut self,
        now: u32,
        timeout: u32,
    ) -> (usize, Option<u32>) {
        self.recovery_cursor = Some(0);
        self.fragment_expiry = None;
        self.gc_work = GcWorkQueue::default();
        let mut selected = 0;
        while self.recovery_cursor.is_some() {
            self.scan_recovery(now, timeout);
            selected += self.gc_work.stage_a.len();
            self.gc_work = GcWorkQueue::default();
        }
        (selected, self.fragment_expiry)
    }
    pub fn event_fds(&self) -> (BorrowedFd<'_>, BorrowedFd<'_>) {
        (self.events4.as_fd(), self.events6.as_fd())
    }
    pub fn drain_events(&mut self, now: u32, timeout: u32) -> usize {
        let mut drained = 0;
        for _ in 0..GC_QUEUE_DRAIN_MAX {
            let Some(item) = self.events4.next() else {
                break;
            };
            drained += 1;
            if item.len() < std::mem::size_of::<SessionEvent4>() {
                self.lost_notifications = true;
                continue;
            }
            let ev = unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<SessionEvent4>()) };
            if !self.pool_enable_v4 {
                continue;
            }
            if ev.port == 0 {
                self.lost_notifications = true;
                continue;
            }
            let d = if ev.flags & SESSION_EVENT_RETIRED != 0 {
                now.saturating_sub(1)
            } else {
                now.saturating_add(if ev.is_short_lived() {
                    flowcone_common::DEFAULT_SHORT_LIVED_TIMEOUT_SEC
                } else {
                    timeout
                })
            };
            schedule_family(
                &mut self.heap4,
                &mut self.lost_notifications,
                d,
                ev.key,
                ev.port,
            );
        }
        for _ in 0..GC_QUEUE_DRAIN_MAX {
            let Some(item) = self.events6.next() else {
                break;
            };
            drained += 1;
            if item.len() < std::mem::size_of::<SessionEvent6>() {
                self.lost_notifications = true;
                continue;
            }
            let ev = unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<SessionEvent6>()) };
            if !self.pool_enable_v6 {
                continue;
            }
            if ev.port == 0 {
                self.lost_notifications = true;
                continue;
            }
            let d = if ev.flags & SESSION_EVENT_RETIRED != 0 {
                now.saturating_sub(1)
            } else {
                now.saturating_add(if ev.is_short_lived() {
                    flowcone_common::DEFAULT_SHORT_LIVED_TIMEOUT_SEC
                } else {
                    timeout
                })
            };
            schedule_family(
                &mut self.heap6,
                &mut self.lost_notifications,
                d,
                ev.key,
                ev.port,
            );
        }
        if drained != 0 && self.gc_flags.get(&0, 0).unwrap_or(1) != 0 {
            self.lost_notifications = true;
        }
        drained
    }
    fn prepare_gc(&mut self, now: u32, timeout: u32) {
        if self.recovery_cursor.is_none()
            && (self.gc_flags.get(&0, 0).unwrap_or(1) != 0
                || self.lost_notifications
                || self.fragment_expiry.is_some_and(|d| d < now))
        {
            self.recovery_cursor = Some(0);
            self.fragment_expiry = None;
            self.lost_notifications = false;
            let _ = self.gc_flags.set(0, &0, 0);
        }
        self.scan_recovery(now, timeout);
        if !self.heap4.peek().is_some_and(|e| e.deadline < now)
            && !self.heap6.peek().is_some_and(|e| e.deadline < now)
        {
            return;
        }
        let budget = (GC_EXPIRY_MAX_PER_TICK - self.gc_work.stage_a.len()) / 2;
        let mut selected = std::mem::take(&mut self.selected_requests);
        let mut heap = std::mem::take(&mut self.heap4);
        let mut lost = std::mem::take(&mut self.lost_notifications);
        select_expired(
            &mut heap,
            &mut lost,
            &mut selected,
            now,
            budget,
            |key, port| {
                let (r, d) = self.snapshot(4, u32::from(port), now, timeout)?;
                let matches = r.ip[..4] == key.ip.to_ne_bytes() && r.port == key.port;
                matches.then_some((r, d))
            },
        );
        self.heap4 = heap;
        self.lost_notifications |= lost;
        for request in selected.drain(..) {
            self.enqueue(request);
        }
        let budget = GC_EXPIRY_MAX_PER_TICK - self.gc_work.stage_a.len();
        let mut heap = std::mem::take(&mut self.heap6);
        let mut lost = std::mem::take(&mut self.lost_notifications);
        select_expired(
            &mut heap,
            &mut lost,
            &mut selected,
            now,
            budget,
            |key, port| {
                let (r, d) = self.snapshot(6, u32::from(port), now, timeout)?;
                let matches = r.ip == key.ip && r.port == key.port;
                matches.then_some((r, d))
            },
        );
        self.heap6 = heap;
        self.lost_notifications |= lost;
        for request in selected.drain(..) {
            self.enqueue(request);
        }
        self.selected_requests = selected;
    }
    fn reschedule_hint(&mut self, request: &GcRequest, now: u32, timeout: u32) {
        let Some((fresh, deadline)) = self.snapshot(
            request.family,
            u32::from(request.external_port),
            now,
            timeout,
        ) else {
            return;
        };
        if request.family == 4 {
            let key = EndpointKey4 {
                ip: u32::from_ne_bytes(fresh.ip[..4].try_into().unwrap()),
                port: fresh.port,
                _pad: 0,
            };
            schedule_family(
                &mut self.heap4,
                &mut self.lost_notifications,
                deadline.max(now),
                key,
                fresh.external_port,
            );
        } else if request.family == 6 {
            let key = EndpointKey6 {
                ip: fresh.ip,
                port: fresh.port,
                _pad: 0,
            };
            schedule_family(
                &mut self.heap6,
                &mut self.lost_notifications,
                deadline.max(now),
                key,
                fresh.external_port,
            );
        } else if request.family > 6 {
            self.fragment_expiry = Some(
                self.fragment_expiry
                    .map_or(deadline, |old| old.min(deadline)),
            );
        }
    }

    fn release_ready(&mut self, ops: &mut usize, swept: &mut [usize; 2]) {
        let count = self
            .gc_work
            .ready
            .len()
            .min(GC_MAX_OPERATIONS_PER_TICK - *ops);
        for offset in (0..count).step_by(flowcone_common::GC_BATCH_CAPACITY) {
            let len = (count - offset).min(flowcone_common::GC_BATCH_CAPACITY);
            let mut requests = std::mem::take(&mut self.batch_requests);
            requests.extend(self.gc_work.ready.drain(..len).map(|mut request| {
                request.operation = GC_OP_RELEASE;
                request
            }));
            *ops += len;
            let Ok(results) = self.gc.run_batch(&requests) else {
                self.gc_work.ready.extend(requests.drain(..));
                self.batch_requests = requests;
                continue;
            };
            let result_count = requests.len();
            for (request, result) in requests
                .drain(..)
                .zip(results.iter().take(result_count).copied())
            {
                match result {
                    GC_REMOVED => {
                        self.gc_work.complete(&request);
                        if request.family == 4 {
                            swept[0] += 1;
                        } else if request.family == 6 {
                            swept[1] += 1;
                        }
                    }
                    flowcone_common::GC_KEEP => self.gc_work.complete(&request),
                    _ => self.gc_work.ready.push_back(request),
                }
            }
            self.batch_requests = requests;
        }
        let freed = self.gc.take_reclaimed_families();
        for family in 0..2 {
            if freed & (1 << family) != 0 {
                self.wake_allocator(family);
            }
        }
    }
    fn drain_quarantine(&mut self, ops: &mut usize, swept: &mut [usize; 2]) -> bool {
        if !self.gc_work.quarantine.is_empty() {
            if let Err(e) = self.quiescence.wait() {
                eprintln!("flowcone: arena release postponed: {e}");
                return false;
            }
            self.gc_work.ready.extend(self.gc_work.quarantine.drain(..));
        }
        self.release_ready(ops, swept);
        true
    }
    fn gc_backlog(&self, now: u32) -> bool {
        !self.gc_work.stage_a.is_empty()
            || !self.gc_work.quarantine.is_empty()
            || !self.gc_work.ready.is_empty()
            || self.recovery_cursor.is_some()
            || self.lost_notifications
            || self.heap4.peek().is_some_and(|e| e.deadline < now)
            || self.heap6.peek().is_some_and(|e| e.deadline < now)
    }
    pub fn gc_tick(&mut self, now: u32, timeout: u32) -> (usize, usize, bool) {
        self.drain_events(now, timeout);
        let mut ops = 0;
        let mut swept = [0; 2];
        self.gc.begin_batch();
        if !self.drain_quarantine(&mut ops, &mut swept) {
            return (swept[0], swept[1], true);
        }
        if self.gc_work.ready.is_empty() && self.gc_work.stage_a.is_empty() {
            self.prepare_gc(now, timeout);
        }
        if self
            .gc_work
            .stage_a
            .iter()
            .any(|r| r.operation == GC_OP_RECOVER)
            && let Err(e) = self.quiescence.wait()
        {
            eprintln!("flowcone: arena publisher recovery postponed: {e}");
            return (swept[0], swept[1], true);
        }
        let count = self
            .gc_work
            .stage_a
            .len()
            .min((GC_MAX_OPERATIONS_PER_TICK - ops) / 2)
            .min(GC_EXPIRY_MAX_PER_TICK);
        for offset in (0..count).step_by(flowcone_common::GC_BATCH_CAPACITY) {
            let len = (count - offset).min(flowcone_common::GC_BATCH_CAPACITY);
            let mut requests = std::mem::take(&mut self.batch_requests);
            requests.extend(self.gc_work.stage_a.drain(..len).map(|mut request| {
                request.now = now;
                request
            }));
            ops += len;
            let Ok(results) = self.gc.run_batch(&requests) else {
                self.gc_work.stage_a.extend(requests.drain(..));
                self.batch_requests = requests;
                continue;
            };
            let result_count = requests.len();
            for (request, result) in requests
                .drain(..)
                .zip(results.iter().take(result_count).copied())
            {
                match result {
                    GC_RETIRED => self.gc_work.quarantine.push(request),
                    flowcone_common::GC_KEEP => {
                        // A refresh after heap selection must retain its new deadline.
                        self.reschedule_hint(&request, now, timeout);
                        self.gc_work.complete(&request);
                        if request.operation == GC_OP_RECOVER {
                            self.lost_notifications = true;
                        }
                    }
                    _ => self.gc_work.stage_a.push_back(request),
                }
            }
            self.batch_requests = requests;
        }
        self.drain_quarantine(&mut ops, &mut swept);
        self.reconcile_port_bitmaps();
        (swept[0], swept[1], self.gc_backlog(now))
    }
    // A missed ring notification must still be discovered at the maintenance deadline.
    pub fn next_expiry_delay(&self, now: u32) -> Option<std::time::Duration> {
        [
            self.heap4.peek().map(|e| e.deadline),
            self.heap6.peek().map(|e| e.deadline),
            self.fragment_expiry,
        ]
        .into_iter()
        .flatten()
        .min()
        .map(|d| std::time::Duration::from_secs(u64::from(d.saturating_sub(now)) + 1))
    }
    pub fn is_idle(&self) -> bool {
        self.heap4.is_empty()
            && self.heap6.is_empty()
            && self.gc_work.stage_a.is_empty()
            && self.gc_work.quarantine.is_empty()
            && self.gc_work.ready.is_empty()
            && self.recovery_cursor.is_none()
            && self.fragment_expiry.is_none()
            && !self.lost_notifications
    }
    fn wait_for_config_readers(&mut self) -> bool {
        if !self.config_needs_grace {
            return true;
        }
        if let Err(e) = self.quiescence.wait() {
            eprintln!("flowcone: config grace failed: {e}");
            return false;
        }
        self.config_needs_grace = false;
        true
    }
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
    pub fn apply_config(
        &mut self,
        cfg: GlobalConfig,
        flush_v4: bool,
        flush_v6: bool,
        clear_frag4: bool,
        clear_frag6: bool,
    ) -> ApplyStatus {
        if flush_v4 || flush_v6 {
            let mut disabled = self.published_config;
            if flush_v4 {
                disabled.enabled_v4 = 0;
            }
            if flush_v6 {
                disabled.enabled_v6 = 0;
            }
            if ((disabled.enabled_v4 != self.published_config.enabled_v4
                || disabled.enabled_v6 != self.published_config.enabled_v6)
                && !self.set_config(disabled))
                || !self.wait_for_config_readers()
            {
                return ApplyStatus::Failed;
            }
            let families = [
                (4, flush_v4),
                (6, flush_v6),
                (GC_FAMILY_FRAG_IN4, flush_v4 && clear_frag4),
                (GC_FAMILY_FRAG_OUT4, flush_v4 && clear_frag4),
                (GC_FAMILY_FRAG_IN6, flush_v6 && clear_frag6),
                (GC_FAMILY_FRAG_OUT6, flush_v6 && clear_frag6),
            ];
            for (cursor, (family, needed)) in families.into_iter().enumerate() {
                if needed {
                    let status = self.flush_family(family, cursor);
                    if status != ApplyStatus::Complete {
                        return status;
                    }
                }
            }
            if flush_v4 {
                self.heap4.clear();
                while self.events4.next().is_some() {}
                self.init_family4_pool();
            }
            if flush_v6 {
                self.heap6.clear();
                while self.events6.next().is_some() {}
                self.init_family6_pool();
            }
        }
        if !self.set_config(cfg) {
            return ApplyStatus::Failed;
        }
        self.flush_cursors = [0; 6];
        ApplyStatus::Complete
    }
    fn slot_is_free(&self, family: u32, index: u32) -> bool {
        let header = match family {
            4 => self.port_arena4.load_header(index),
            6 => self.port_arena6.load_header(index),
            14 => self.frag_arena_in4.load_header(index),
            24 => self.frag_arena_out4.load_header(index),
            16 => self.frag_arena_in6.load_header(index),
            26 => self.frag_arena_out6.load_header(index),
            _ => return false,
        };
        arena_phase(header) == ARENA_FREE
    }
    fn family_len(&self, family: u32) -> u32 {
        match family {
            4 => self.port_arena4.len(),
            6 => self.port_arena6.len(),
            14 => self.frag_arena_in4.len(),
            24 => self.frag_arena_out4.len(),
            16 => self.frag_arena_in6.len(),
            26 => self.frag_arena_out6.len(),
            _ => 0,
        }
    }

    fn flush_family(&mut self, family: u32, cursor: usize) -> ApplyStatus {
        let mut requests = std::mem::take(&mut self.batch_requests);
        let mut pending = std::mem::take(&mut self.selected_requests);
        let status = self.flush_slice(family, cursor, &mut requests, &mut pending);
        debug_assert!(requests.is_empty() && pending.is_empty());
        self.batch_requests = requests;
        self.selected_requests = pending;
        status
    }

    fn flush_slice(
        &mut self,
        family: u32,
        cursor: usize,
        requests: &mut Vec<GcRequest>,
        pending: &mut Vec<GcRequest>,
    ) -> ApplyStatus {
        let start = std::time::Instant::now();
        let now = rustix::time::clock_gettime(rustix::time::ClockId::MonotonicCoarse).tv_sec as u32;
        let timeout = self.published_config.timeout_sec;
        let mut index = self.flush_cursors[cursor];
        let end = self.family_len(family);
        while index < end {
            if index.is_multiple_of(32) && start.elapsed() >= std::time::Duration::from_millis(10) {
                break;
            }
            let slot = index;
            index += 1;
            if self.slot_is_free(family, slot) {
                continue;
            }
            let (mut request, _, seen) = match self.read_snapshot(family, slot, now, timeout) {
                Ok(Some(entry)) => entry,
                Ok(None) => continue,
                Err(e) => {
                    for request in requests.drain(..) {
                        self.gc_work.retain_stage_a(request);
                    }
                    self.gc_work.retain_quarantine(pending);
                    eprintln!("flowcone: flush family {family} slot {slot}: {e}");
                    return ApplyStatus::Failed;
                }
            };
            request.now = seen.wrapping_add(
                timeout
                    .max(FRAG_TIMEOUT_SEC)
                    .max(DEFAULT_SHORT_LIVED_TIMEOUT_SEC)
                    + 1,
            );
            requests.push(request);
            if requests.len() == flowcone_common::GC_BATCH_CAPACITY
                && !self.flush_retire(requests, pending)
            {
                return ApplyStatus::Failed;
            }
            if pending.len() >= GC_EXPIRY_MAX_PER_TICK && !self.flush_release(pending) {
                return ApplyStatus::Failed;
            }
        }
        // A yielded slice must finish both phases before advancing its cursor.
        if !self.flush_retire(requests, pending) || !self.flush_release(pending) {
            return ApplyStatus::Failed;
        }
        self.flush_cursors[cursor] = index;
        if index == end {
            ApplyStatus::Complete
        } else {
            ApplyStatus::Yielded
        }
    }

    fn flush_retire(
        &mut self,
        requests: &mut Vec<GcRequest>,
        pending: &mut Vec<GcRequest>,
    ) -> bool {
        if requests.is_empty() {
            return true;
        }
        let results = match self.gc.run_batch(requests) {
            Ok(results) => results,
            Err(_) => {
                for request in requests.drain(..) {
                    self.gc_work.retain_stage_a(request);
                }
                self.gc_work.retain_quarantine(pending);
                return false;
            }
        };
        let count = requests.len();
        let mut complete = true;
        for (request, result) in requests.drain(..).zip(results.iter().take(count).copied()) {
            match result {
                flowcone_common::GC_RETIRED => pending.push(request),
                flowcone_common::GC_KEEP => {}
                _ => {
                    self.gc_work.retain_stage_a(request);
                    complete = false;
                }
            }
        }
        if !complete {
            self.gc_work.retain_quarantine(pending);
        }
        complete
    }
    fn flush_release(&mut self, pending: &mut Vec<GcRequest>) -> bool {
        if pending.is_empty() {
            return true;
        }
        if self.quiescence.wait().is_err() {
            self.gc_work.retain_quarantine(pending);
            return false;
        }
        for request in pending.iter_mut() {
            request.operation = flowcone_common::GC_OP_RELEASE;
        }
        while !pending.is_empty() {
            let count = pending.len().min(flowcone_common::GC_BATCH_CAPACITY);
            let start = pending.len() - count;
            let results = match self.gc.run_batch(&pending[start..]) {
                Ok(results) => results,
                Err(_) => {
                    self.gc_work.retain_ready(pending.drain(..));
                    return false;
                }
            };
            let mut complete = true;
            for (request, result) in pending
                .drain(start..)
                .zip(results.iter().take(count).copied())
            {
                if result != GC_REMOVED && result != flowcone_common::GC_KEEP {
                    self.gc_work.retain_ready(std::iter::once(request));
                    complete = false;
                }
            }
            if !complete {
                self.gc_work.retain_ready(pending.drain(..));
                return false;
            }
        }
        true
    }
    pub fn disable_fail_open(&mut self) {
        let mut cfg = self.published_config;
        cfg.enabled_v4 = 0;
        cfg.enabled_v6 = 0;
        let _ = self.set_config(cfg);
    }
}

#[cfg(test)]
mod gc_preparation_tests {
    use super::*;

    fn expiry(deadline: u32, key: u32, port: u16) -> Expiry<u32> {
        Expiry {
            deadline,
            key,
            port,
        }
    }

    fn hint(key: u32, port: u16, deadline: u32) -> (GcRequest, u32) {
        (
            GcRequest {
                family: 4,
                token: flowcone_common::arena_token(port, u64::from(key), ARENA_ACTIVE),
                ..Default::default()
            },
            deadline,
        )
    }

    // Isolate scheduling, selection and batch deduplication from map syscalls and grace periods.
    #[test]
    #[ignore = "release-mode expiry queue microbenchmark"]
    fn expiry_queue_cost_benchmark() {
        use std::hint::black_box;
        use std::time::Instant;

        fn measure<K: Copy + Ord>(family: u32, key: impl Fn(u16) -> K) {
            for size in [1024u16, 32768] {
                for mode in ["burst", "mixed", "spread"] {
                    let mut heap = BinaryHeap::with_capacity(size.into());
                    let mut selected = Vec::with_capacity(GC_EXPIRY_MAX_PER_TICK);
                    let mut lost = false;
                    for sample in 0..16 {
                        let start = Instant::now();
                        for port in 1..=size {
                            let d = match mode {
                                "burst" => 1,
                                "mixed" => 1 + u32::from(port % 8),
                                _ => u32::from(port.wrapping_mul(40503)),
                            };
                            schedule_family(&mut heap, &mut lost, d, key(port), port);
                        }
                        let push = start.elapsed();
                        let start = Instant::now();
                        let mut retired = 0;
                        for _ in 0..usize::from(size).div_ceil(GC_EXPIRY_MAX_PER_TICK) {
                            select_expired(
                                &mut heap,
                                &mut lost,
                                &mut selected,
                                65536,
                                GC_EXPIRY_MAX_PER_TICK,
                                |key, port| {
                                    black_box(key);
                                    if mode == "mixed" && port % 4 == 0 {
                                        return None;
                                    }
                                    let d = if mode == "mixed" && port % 4 == 1 {
                                        65540
                                    } else {
                                        1
                                    };
                                    Some((
                                        GcRequest {
                                            family,
                                            token: arena_token(port, 1, ARENA_ACTIVE),
                                            ..Default::default()
                                        },
                                        d,
                                    ))
                                },
                            );
                            retired += black_box(&selected).len();
                        }
                        let pop = start.elapsed();
                        assert!(!lost);
                        let n = usize::from(size);
                        assert_eq!(retired, if mode == "mixed" { n / 2 } else { n });
                        assert_eq!(heap.len(), if mode == "mixed" { n / 4 } else { 0 });
                        heap.clear();
                        println!(
                            "EXPIRY {family} {size} {mode} {sample} {} {}",
                            push.as_nanos(),
                            pop.as_nanos()
                        );
                    }
                }
            }
        }
        measure(4, |port| EndpointKey4 {
            ip: u32::from(port).wrapping_mul(2654435761),
            port,
            _pad: 0,
        });
        measure(6, |port| EndpointKey6 {
            ip: u128::from(port).wrapping_mul(2654435761).to_be_bytes(),
            port,
            _pad: 0,
        });
    }

    #[test]
    fn refreshed_or_vanished_hints_do_not_select_a_gated_batch() {
        let mut heap = BinaryHeap::from(vec![expiry(1, 1u32, 11), expiry(1, 2, 12)]);
        let mut selected = Vec::new();
        let mut lost = false;
        select_expired(&mut heap, &mut lost, &mut selected, 10, 1024, |key, _| {
            if *key == 1 {
                Some(hint(*key, 11, 20))
            } else {
                None
            }
        });
        assert!(
            selected.is_empty(),
            "no close/GP1 work for refreshed or vanished hints"
        );
        assert_eq!(heap.len(), 1);
        assert_eq!(
            heap.pop().map(|e| (e.deadline, e.key, e.port)),
            Some((20, 1, 11))
        );
        assert!(!lost);
    }

    #[test]
    fn recycled_endpoint_hints_do_not_collect_the_new_mapping() {
        let mut heap = BinaryHeap::from(vec![
            expiry(1, 1u32, 11),
            expiry(1, 2, 11),
            expiry(10, 3, 13),
        ]);
        let mut selected = Vec::new();
        let mut lost = false;
        let select_current = |key: &u32, port| {
            if port == 11 && *key != 2 {
                return None;
            }
            Some(hint(*key, port, if port == 11 { 1 } else { 10 }))
        };

        select_expired(&mut heap, &mut lost, &mut selected, 10, 1, select_current);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].token, hint(2, 11, 1).0.token);

        select_expired(&mut heap, &mut lost, &mut selected, 10, 1, select_current);
        assert!(
            selected.is_empty(),
            "the stale key for a reused port is ignored"
        );
        assert_eq!(heap.peek().map(|e| e.deadline), Some(10));
        assert!(!lost);
    }

    #[test]
    fn duplicate_expired_hints_share_one_collector_operation() {
        let mut heap = BinaryHeap::from(vec![
            expiry(1, 1u32, 11),
            expiry(2, 1, 11),
            expiry(2, 2, 12),
            expiry(10, 3, 13),
        ]);
        let mut selected = Vec::new();
        select_expired(
            &mut heap,
            &mut false,
            &mut selected,
            10,
            1024,
            |key, port| Some(hint(*key, port, 1)),
        );
        assert_eq!(
            selected.iter().map(|r| r.token).collect::<Vec<_>>(),
            vec![hint(1, 11, 1).0.token, hint(2, 12, 1).0.token]
        );
        assert_eq!(
            heap.peek().map(|e| (e.deadline, e.key, e.port)),
            Some((10, 3, 13))
        );
    }

    #[test]
    fn recovery_and_fragment_backlogs_drain_with_normal_operation_budget() {
        let mut heap4 = (0..4096).map(|key| expiry(1, key, 11)).collect();
        let mut heap6 = (0..4096).map(|key| expiry(1, key, 12)).collect();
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
                |key, port| Some(hint(*key, port, 1)),
            );
            select_expired(
                &mut heap6,
                &mut false,
                &mut selected6,
                10,
                budget,
                |key, port| Some(hint(*key, port, 1)),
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
    fn fragment_cutoff_preserves_boundary_and_concurrent_refreshes() {
        let cutoff = 100;
        assert!(fragment_expired(cutoff, 89));
        assert!(!fragment_expired(cutoff, 90));
        assert!(!fragment_expired(cutoff, 100));
        assert!(!fragment_expired(cutoff, 101));
        // A refreshed timestamp must no longer be selected for expiry.
        assert!(!fragment_expired(cutoff, 99));
        // An unchanged timestamp remains expired at every later cutoff.
        for tail_now in cutoff..=200 {
            assert!(fragment_expired(tail_now, 89));
        }
    }
}

#[cfg(test)]
mod bitmap_protocol_tests {
    // Historical HASH ownership model: lookups and bitmap RMWs are separate
    // atomic steps, and only the retiring generation may delete an entry.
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

    #[test]
    #[ignore = "requires an isolated netns with loopback up"]
    fn udp_scanner_cost_benchmark() {
        use std::net::UdpSocket;
        use std::time::Instant;
        for family in [2, 10] {
            for count in [0, 64, 1024, 4096] {
                let sockets: Vec<_> = (0..count)
                    .map(|_| {
                        UdpSocket::bind(if family == 2 {
                            "127.0.0.1:0"
                        } else {
                            "[::1]:0"
                        })
                        .unwrap()
                    })
                    .collect();
                let mut expected: Vec<_> = sockets
                    .iter()
                    .map(|s| s.local_addr().unwrap().port())
                    .collect();
                expected.sort_unstable();
                let path = if family == 2 {
                    "/proc/net/udp"
                } else {
                    "/proc/net/udp6"
                };
                for fallback in [false, true] {
                    let mut scanner = LocalUdpScanner::new();
                    scanner.disabled_v4 = fallback;
                    scanner.disabled_v6 = fallback;
                    let mut out = Vec::new();
                    let mut samples = Vec::new();
                    for _ in 0..17 {
                        let start = Instant::now();
                        assert!(scanner.scan_local_udp_ports_into(family, path, &mut out));
                        samples.push(start.elapsed().as_nanos());
                        assert_eq!(out, expected);
                    }
                    samples.remove(0);
                    samples.sort_unstable();
                    eprintln!(
                        "UDP_SCAN family={family} sockets={count} fallback={fallback} median_ns={} p90_ns={}",
                        samples[8], samples[14]
                    );
                }
                drop(sockets);
                let mut out = Vec::new();
                assert!(LocalUdpScanner::new().scan_local_udp_ports_into(family, path, &mut out));
                assert!(
                    out.is_empty(),
                    "closed sockets must leave the reservation scan"
                );
            }
        }
    }
}
