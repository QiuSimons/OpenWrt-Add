//! Real-kernel game-UDP regressions for the embedded TC programs and collector.
//! Packet clocks come from the kernel. Only pre-packet map snapshots and GC
//! candidate times are synthetic, so expiry boundaries need no sleeps.

use super::DataPlane;
use aya::maps::{Array, HashMap, Map, MapData, MapError, PerCpuArray, PerCpuValues};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};
use aya::{Ebpf, Pod};
use flowcone_common::{
    ALLOC_RETRY_BACKOFF_NS, ALLOC_RETRY_EPOCH_V4_INDEX, ALLOC_RETRY_EPOCH_V6_INDEX,
    AllocationBackoff, BINDING_FLAG_SHORT_LIVED, BindingValue4, BindingValue6, EndpointKey4,
    EndpointKey6, FRAG_MAP_ENTRIES, FragKey4, FragKey6, FragValue4, FragValue6, GC_KEEP,
    GC_REMOVED, GC_RETRY, GcRequest, GlobalConfig, LEASE_ACTIVE, LEASE_LONG_LIVED, LEASE_PENDING,
    LEASE_PHASE_MASK, LEASE_RETIRED, last_seen_refresh_interval_sec, port_to_bitmap_coords,
};
use std::os::fd::AsFd;

const INTERNAL_PORT: u16 = 45_001;
const PUBLIC_PORT: u16 = 45_000;
const GAME_PORT: u16 = 27_015;
const TIMEOUT: u32 = 60;

#[derive(Clone, Copy, Debug)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn number(self) -> u32 {
        match self {
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }

    fn internal_ip(self) -> [u8; 16] {
        match self {
            Self::V4 => [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            Self::V6 => "fd00:1::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
        }
    }

    fn public_ip(self) -> [u8; 16] {
        match self {
            Self::V4 => [203, 0, 113, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            Self::V6 => "2001:db8::100"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        }
    }

    fn remote_ip(self) -> [u8; 16] {
        match self {
            Self::V4 => [198, 51, 100, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            Self::V6 => "2001:db8:2::7"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        }
    }

    fn key4(self) -> EndpointKey4 {
        EndpointKey4 {
            ip: u32::from_ne_bytes(self.internal_ip()[..4].try_into().unwrap()),
            port: INTERNAL_PORT.to_be(),
            _pad: 0,
        }
    }

    fn key6(self) -> EndpointKey6 {
        EndpointKey6 {
            ip: self.internal_ip(),
            port: INTERNAL_PORT.to_be(),
            _pad: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    port: u16,
    meta: u16,
    seen: u32,
    state: u32,
}

macro_rules! binding_view {
    ($ty:ty) => {
        impl From<$ty> for Binding {
            fn from(value: $ty) -> Self {
                Self {
                    port: value.port,
                    meta: value.meta,
                    seen: value.last_seen,
                    state: value.lease_state,
                }
            }
        }
    };
}
binding_view!(BindingValue4);
binding_view!(BindingValue6);

fn get<K: Pod, V: Pod>(bpf: &Ebpf, name: &str, key: &K) -> Option<V> {
    match HashMap::<_, K, V>::try_from(bpf.map(name).expect("binding map"))
        .unwrap()
        .get(key, 0)
    {
        Ok(value) => Some(value),
        Err(MapError::KeyNotFound) => None,
        Err(error) => panic!("read {name}: {error}"),
    }
}

fn insert<K: Pod, V: Pod>(bpf: &mut Ebpf, name: &str, key: K, value: V) {
    HashMap::<_, K, V>::try_from(bpf.map_mut(name).expect("binding map"))
        .unwrap()
        .insert(&key, &value, 0)
        .unwrap();
}

struct GameGc {
    plane: DataPlane,
    collector: crate::gc::GcRunner,
    allocator_epoch: Array<MapData, u64>,
    quiescence: crate::quiescence::BpfQuiescence,
    family: Family,
}

impl GameGc {
    fn new(family: Family) -> Self {
        let mut bpf = crate::load_ebpf_object(None, true, true, aya::VerifierLogLevel::DEBUG)
            .expect("load real embedded BPF with the current lease ABI");
        // GcRunner owns this map; retain a test handle before it takes ownership.
        let Map::Array(epoch_data) = bpf.map("ALLOC_RETRY_EPOCH").unwrap() else {
            panic!("allocator retry epoch must be an Array");
        };
        let epoch_fd = epoch_data.fd().as_fd().try_clone_to_owned().unwrap();
        let allocator_epoch =
            Array::try_from(Map::Array(MapData::from_fd(epoch_fd).unwrap())).unwrap();
        let collector = crate::gc::GcRunner::new(&mut bpf).expect("load flowcone_gc");
        let mut plane =
            DataPlane::load(bpf, "lo").expect("load real TC dispatchers and tail calls");
        let public4 = Family::V4.public_ip();
        let config = GlobalConfig {
            wan_ip4: u32::from_ne_bytes(public4[..4].try_into().unwrap()),
            wan_ip6: Family::V6.public_ip(),
            l2_len: 14,
            min_port4: PUBLIC_PORT,
            max_port4: PUBLIC_PORT,
            min_port6: PUBLIC_PORT,
            max_port6: PUBLIC_PORT,
            enabled_v4: 1,
            enabled_v6: 1,
            timeout_sec: TIMEOUT,
            ..Default::default()
        };
        let mut map =
            Array::<_, GlobalConfig>::try_from(plane.bpf_mut().map_mut("CONFIG").unwrap()).unwrap();
        map.set(0, &config, 0).unwrap();
        map.set(1, &config, 0).unwrap();
        Self {
            plane,
            collector,
            allocator_epoch,
            quiescence: crate::quiescence::BpfQuiescence::new().expect("create GC grace period"),
            family,
        }
    }

    fn map_name(&self, inbound: bool) -> String {
        format!(
            "{}_BINDINGS_V{}",
            if inbound { "INBOUND" } else { "OUTBOUND" },
            self.family.number()
        )
    }

    fn binding(&self, inbound: bool) -> Option<Binding> {
        let name = self.map_name(inbound);
        let bpf = &self.plane.bpf;
        match (self.family, inbound) {
            (Family::V4, true) => get::<_, BindingValue4>(bpf, &name, &PUBLIC_PORT).map(Into::into),
            (Family::V4, false) => {
                get::<_, BindingValue4>(bpf, &name, &self.family.key4()).map(Into::into)
            }
            (Family::V6, true) => get::<_, BindingValue6>(bpf, &name, &PUBLIC_PORT).map(Into::into),
            (Family::V6, false) => {
                get::<_, BindingValue6>(bpf, &name, &self.family.key6()).map(Into::into)
            }
        }
    }

    fn set_binding(&mut self, inbound: bool, next: Binding) {
        let name = self.map_name(inbound);
        let bpf = self.plane.bpf_mut();
        macro_rules! set {
            ($ty:ty, $key:expr) => {{
                let key = $key;
                let mut value = get::<_, $ty>(bpf, &name, &key).expect("existing test binding");
                value.port = next.port;
                value.meta = next.meta;
                value.last_seen = next.seen;
                value.lease_state = next.state;
                insert(bpf, &name, key, value);
            }};
        }
        match (self.family, inbound) {
            (Family::V4, true) => set!(BindingValue4, PUBLIC_PORT),
            (Family::V4, false) => set!(BindingValue4, self.family.key4()),
            (Family::V6, true) => set!(BindingValue6, PUBLIC_PORT),
            (Family::V6, false) => set!(BindingValue6, self.family.key6()),
        }
    }

    fn age(&mut self, inbound: bool, seen: u32) {
        let mut value = self.binding(inbound).expect("live binding to age");
        value.seen = seen;
        self.set_binding(inbound, value);
    }

    fn collect(&mut self, now: u32) -> u32 {
        self.collector
            .close_gate()
            .expect("stop binding allocation");
        self.quiescence.wait().expect("drain admitted allocators");
        let result = self.collect_raw(now);
        self.quiescence.wait().expect("drain unlinked-node readers");
        self.collector
            .open_gate()
            .expect("resume binding allocation");
        result
    }

    fn collect_raw(&self, now: u32) -> u32 {
        self.collect_port_raw(now, PUBLIC_PORT)
    }

    fn collect_port_raw(&self, now: u32, external_port: u16) -> u32 {
        self.collector
            .run(&GcRequest {
                ip: self.family.internal_ip(),
                port: INTERNAL_PORT.to_be(),
                external_port,
                family: self.family.number(),
                now,
                timeout: TIMEOUT,
            })
            .expect("execute real kernel collector")
    }

    fn occupied(&self) -> bool {
        let (even, slot, mask) = port_to_bitmap_coords(PUBLIC_PORT);
        let name = format!(
            "BITMAP_{}_V{}",
            if even { "EVEN" } else { "ODD" },
            self.family.number()
        );
        let map = Array::<_, u64>::try_from(self.plane.bpf.map(&name).unwrap()).unwrap();
        map.get(&slot, 0).unwrap() & mask != 0
    }

    fn packet_input(&self, inbound: bool, remote_port: u16) -> Vec<u8> {
        let family = self.family;
        let (source, destination, source_port, destination_port) = if inbound {
            (
                family.remote_ip(),
                family.public_ip(),
                remote_port,
                PUBLIC_PORT,
            )
        } else {
            (
                family.internal_ip(),
                family.remote_ip(),
                INTERNAL_PORT,
                remote_port,
            )
        };
        udp_packet(family, source, destination, source_port, destination_port)
    }

    fn run_packet(&self, inbound: bool, remote_port: u16) -> (i32, Vec<u8>) {
        self.run_input(inbound, &self.packet_input(inbound, remote_port))
    }

    fn run_input(&self, inbound: bool, input: &[u8]) -> (i32, Vec<u8>) {
        let name = if inbound {
            "flowcone_tcx_ingress_a"
        } else {
            "flowcone_tcx_egress_a"
        };
        let program: &SchedClassifier = self.plane.bpf.program(name).unwrap().try_into().unwrap();
        let mut output = vec![0u8; input.len() + 64];
        let result = program
            .test_run(TestRunOptions {
                data_in: Some(input),
                data_out: Some(&mut output),
                ..Default::default()
            })
            .expect("execute real TC packet path");
        output.truncate(result.data_size_out as usize);
        (result.return_value as i32, output)
    }

    fn packet(&self, inbound: bool, remote_port: u16) {
        let family = self.family;
        let (result, output) = self.run_packet(inbound, remote_port);
        assert_eq!(result, -1, "{family:?} TC packet must pass");
        let (address, udp) = match family {
            Family::V4 => (if inbound { 30..34 } else { 26..30 }, 34),
            Family::V6 => (if inbound { 38..54 } else { 22..38 }, 54),
        };
        let expected_ip = if inbound {
            family.internal_ip()
        } else {
            family.public_ip()
        };
        assert_eq!(
            &output[address.clone()],
            &expected_ip[..address.len()],
            "{family:?} translated address"
        );
        let port = if inbound { udp + 2 } else { udp };
        let expected_port = if inbound { INTERNAL_PORT } else { PUBLIC_PORT };
        assert_eq!(
            &output[port..port + 2],
            &expected_port.to_be_bytes(),
            "{family:?} stable NAT port"
        );
        assert!(
            self.occupied(),
            "{family:?} active IB must own a bitmap bit"
        );
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|word| u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]) as u32)
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    match !(sum as u16) {
        0 => u16::MAX,
        value => value,
    }
}

fn udp_packet(
    family: Family,
    source: [u8; 16],
    destination: [u8; 16],
    source_port: u16,
    destination_port: u16,
) -> Vec<u8> {
    let mut udp = vec![0x5a; 32];
    udp[..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&32u16.to_be_bytes());
    udp[6..8].fill(0);
    let mut pseudo = Vec::new();
    match family {
        Family::V4 => {
            pseudo.extend_from_slice(&source[..4]);
            pseudo.extend_from_slice(&destination[..4]);
            pseudo.extend_from_slice(&[0, 17, 0, 32]);
        }
        Family::V6 => {
            pseudo.extend_from_slice(&source);
            pseudo.extend_from_slice(&destination);
            pseudo.extend_from_slice(&[0, 0, 0, 32, 0, 0, 0, 17]);
        }
    }
    pseudo.extend_from_slice(&udp);
    udp[6..8].copy_from_slice(&checksum(&pseudo).to_be_bytes());
    let mut packet = vec![0; 14];
    match family {
        Family::V4 => {
            packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            let mut header = [0u8; 20];
            header[0] = 0x45;
            header[2..4].copy_from_slice(&52u16.to_be_bytes());
            header[8] = 64;
            header[9] = 17;
            header[12..16].copy_from_slice(&source[..4]);
            header[16..20].copy_from_slice(&destination[..4]);
            let sum = checksum(&header);
            header[10..12].copy_from_slice(&sum.to_be_bytes());
            packet.extend_from_slice(&header);
        }
        Family::V6 => {
            packet[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
            packet.extend_from_slice(&[0x60, 0, 0, 0, 0, 32, 17, 64]);
            packet.extend_from_slice(&source);
            packet.extend_from_slice(&destination);
        }
    }
    packet.extend_from_slice(&udp);
    packet
}

// Split the existing checksummed datagram into two valid 16-byte fragments.
// UDP length/checksum still describe the complete datagram, as on the wire.
fn udp_fragment(family: Family, packet: &[u8], id: u32, tail: bool) -> Vec<u8> {
    let udp = match family {
        Family::V4 => 34,
        Family::V6 => 54,
    };
    let payload = if tail {
        &packet[udp + 16..]
    } else {
        &packet[udp..udp + 16]
    };
    let mut fragment = packet[..udp].to_vec();
    match family {
        Family::V4 => {
            fragment[16..18].copy_from_slice(&36u16.to_be_bytes());
            fragment[18..20].copy_from_slice(&(id as u16).to_be_bytes());
            fragment[20..22].copy_from_slice(&(if tail { 2u16 } else { 0x2000 }).to_be_bytes());
            fragment[24..26].fill(0);
            let sum = checksum(&fragment[14..34]);
            fragment[24..26].copy_from_slice(&sum.to_be_bytes());
        }
        Family::V6 => {
            fragment[18..20].copy_from_slice(&24u16.to_be_bytes());
            fragment[20] = 44;
            fragment.extend_from_slice(&[17, 0]);
            fragment.extend_from_slice(&(if tail { 16u16 } else { 1 }).to_be_bytes());
            fragment.extend_from_slice(&id.to_be_bytes());
        }
    }
    fragment.extend_from_slice(payload);
    fragment
}

fn fragment_id(family: Family, packet: &[u8]) -> u32 {
    match family {
        Family::V4 => u32::from(u16::from_be_bytes(packet[18..20].try_into().unwrap())),
        Family::V6 => u32::from_be_bytes(packet[58..62].try_into().unwrap()),
    }
}

// Exercise the real allocation gate, including the ordinary fast path while
// allocation is closed. An open gate must never permit physical node deletion.
fn allocation_gate_and_live_packets(test: &mut GameGc) {
    test.collector.close_gate().unwrap();
    test.quiescence.wait().unwrap();
    let family = test.family;
    let (result, _) = test.run_packet(false, GAME_PORT);
    assert_eq!(result, 2, "new mapping must retry while closed");
    assert_eq!(test.binding(false), None);
    assert_eq!(test.binding(true), None);
    assert!(!test.occupied());
    test.quiescence.wait().unwrap();
    test.collector.open_gate().unwrap();
    test.packet(false, GAME_PORT);

    let old = crate::get_monotonic_coarse_sec().wrapping_sub(TIMEOUT + 1);
    test.age(false, old);
    test.age(true, old);
    let before = (test.binding(false), test.binding(true));
    assert_eq!(test.collect_raw(old.wrapping_add(TIMEOUT + 1)), GC_RETRY);
    assert_eq!((test.binding(false), test.binding(true)), before);
    assert!(
        test.occupied(),
        "open-gate collection cannot release ownership"
    );

    test.collector.close_gate().unwrap();
    test.quiescence.wait().unwrap();
    test.packet(true, GAME_PORT);
    test.packet(false, GAME_PORT);
    assert_ne!(test.binding(true).unwrap().seen, old);
    test.quiescence.wait().unwrap();
    test.collector.open_gate().unwrap();
    eprintln!("PASS {family:?}: allocation gate preserves established bidirectional traffic");
}

fn lazy_refresh_and_old_candidates(test: &mut GameGc) {
    test.packet(false, GAME_PORT);
    let old = crate::get_monotonic_coarse_sec().wrapping_sub(TIMEOUT + 10);
    test.age(false, old);
    test.age(true, old);
    test.packet(false, GAME_PORT);
    let outbound = test.binding(false).unwrap();
    let inbound = test.binding(true).unwrap();
    assert_ne!(outbound.seen, old, "outbound lazy clock must advance");
    assert_eq!(
        outbound.seen, inbound.seen,
        "outbound must synchronize canonical IB first"
    );
    assert_eq!(
        inbound.state & (LEASE_PHASE_MASK | LEASE_LONG_LIVED),
        LEASE_LONG_LIVED
    );
    test.age(false, old);
    assert_eq!(
        test.collect(inbound.seen),
        GC_KEEP,
        "old OB candidate must not retire a fresh IB"
    );
    assert_eq!(test.binding(false).unwrap().seen, old);
    test.age(true, old);
    test.packet(true, GAME_PORT);
    let refreshed = test.binding(true).unwrap();
    assert_ne!(refreshed.seen, old, "inbound lazy clock must advance");
    assert_eq!(
        test.binding(false).unwrap().seen,
        old,
        "receive-only traffic leaves OB old"
    );
    assert_eq!(test.collect(refreshed.seen), GC_KEEP);
    assert_eq!(test.binding(true).unwrap(), refreshed);
    eprintln!(
        "PASS {:?}: TC lazy clocks and stale GC candidates",
        test.family
    );
}

fn inbound_only_past_original_deadline(test: &mut GameGc) {
    // Model a long-running receive-only game: OB has passed its original
    // deadline, whereas successive inbound packets keep its canonical IB alive.
    let old = crate::get_monotonic_coarse_sec().wrapping_sub(2 * TIMEOUT + 10);
    test.age(false, old);
    for _ in 0..8 {
        let due = crate::get_monotonic_coarse_sec()
            .wrapping_sub(last_seen_refresh_interval_sec(TIMEOUT, false) + 1);
        test.age(true, due);
        test.packet(true, GAME_PORT);
        let inbound = test.binding(true).unwrap();
        assert_ne!(inbound.seen, due);
        let candidate_now = inbound.seen.wrapping_add(TIMEOUT - 1);
        assert!(candidate_now.wrapping_sub(old) > TIMEOUT);
        assert_eq!(
            test.collect(candidate_now),
            GC_KEEP,
            "receive-only game must survive old OB expiry"
        );
        assert_eq!(test.binding(false).unwrap().seen, old);
        assert_eq!(test.binding(false).unwrap().port, PUBLIC_PORT.to_be());
        assert_eq!(test.binding(true).unwrap(), inbound);
    }
    test.packet(false, GAME_PORT);
    assert_eq!(test.binding(false).unwrap().port, PUBLIC_PORT.to_be());
    eprintln!(
        "PASS {:?}: inbound-only game keeps its public port past the old deadline",
        test.family
    );
}

fn expired_cleanup_and_reuse(test: &mut GameGc) {
    for _ in 0..8 {
        let now = crate::get_monotonic_coarse_sec();
        let old = now.wrapping_sub(TIMEOUT + 1);
        test.age(false, old);
        test.age(true, old);
        assert_eq!(
            test.collect(old.wrapping_add(TIMEOUT)),
            GC_KEEP,
            "exact expiry boundary stays alive"
        );
        assert_eq!(test.collect(now), GC_REMOVED);
        assert_eq!(
            test.binding(false),
            None,
            "collector must unlink OB before port reuse"
        );
        assert_eq!(test.binding(true), None, "collector must unlink expired IB");
        assert!(!test.occupied(), "quiescent release must clear the bitmap");
        test.packet(false, GAME_PORT);
        assert_eq!(test.binding(false).unwrap().port, PUBLIC_PORT.to_be());
        test.packet(true, GAME_PORT);
    }
    eprintln!(
        "PASS {:?}: actual expiry, bitmap release and eight same-port reuses",
        test.family
    );
}

fn drained_partial_publications_are_collected(test: &mut GameGc) {
    let epoch_index = match test.family {
        Family::V4 => ALLOC_RETRY_EPOCH_V4_INDEX,
        Family::V6 => ALLOC_RETRY_EPOCH_V6_INDEX,
    };
    let released_family = 1u8 << epoch_index;
    test.collector.take_reclaimed_families(); // Discard earlier scenarios' releases.
    for (phase, port) in [
        (LEASE_PENDING, PUBLIC_PORT.to_be()),
        (LEASE_PENDING, 0),
        (LEASE_ACTIVE, 0),
        (LEASE_RETIRED, 0),
    ] {
        let now = crate::get_monotonic_coarse_sec();
        let old = now.wrapping_sub(TIMEOUT + 1);
        test.age(true, old);
        let inbound = test.binding(true).unwrap();
        let mut pending = test.binding(false).unwrap();
        pending.state = (pending.state & !LEASE_PHASE_MASK) | phase;
        pending.port = port;
        pending.seen = old;
        test.set_binding(false, pending);
        let external_port = if port == 0 { 0 } else { PUBLIC_PORT };
        let epoch_before = test.allocator_epoch.get(&epoch_index, 0).unwrap();
        assert_eq!(test.collect_port_raw(now, external_port), GC_RETRY);
        assert_eq!(test.binding(false), Some(pending));
        assert_eq!(test.binding(true), Some(inbound));
        assert!(test.occupied());

        test.collector.close_gate().unwrap();
        test.quiescence.wait().unwrap();
        // No creator remains after GP1, so a half-published OB is now an orphan.
        assert_eq!(test.collect_port_raw(now, external_port), GC_REMOVED);
        assert_eq!(test.binding(false), None);
        if port == 0 {
            assert_eq!(
                test.binding(true),
                Some(inbound),
                "port-zero request cannot unlink IB"
            );
            assert!(test.occupied());
            assert_eq!(
                test.collector.take_reclaimed_families(),
                0,
                "OB-only deletion must not invalidate allocator backoff"
            );
            assert_eq!(
                test.allocator_epoch.get(&epoch_index, 0).unwrap(),
                epoch_before
            );
            assert_eq!(test.collect_raw(now), GC_REMOVED);
        }
        assert_eq!(test.binding(true), None);
        assert!(!test.occupied());
        assert_eq!(
            test.collector.take_reclaimed_families(),
            released_family,
            "only deleting the IB owner reports actual family capacity release"
        );
        assert_eq!(
            test.collector.take_reclaimed_families(),
            0,
            "release bits drain once"
        );
        test.quiescence.wait().unwrap();
        test.collector.open_gate().unwrap();
        test.packet(false, GAME_PORT);
    }
    eprintln!(
        "PASS {:?}: drained Pending/zero-port tombstones are reclaimed",
        test.family
    );
}

fn promotion_without_clock_change_blocks_short_expiry(test: &mut GameGc) {
    // Retire the previous long-lived mapping and create a real DNS-class one.
    let now = crate::get_monotonic_coarse_sec();
    let old = now.wrapping_sub(TIMEOUT + 1);
    test.age(false, old);
    test.age(true, old);
    assert_eq!(test.collect(now), GC_REMOVED);
    test.packet(false, 53);
    assert_eq!(test.binding(true).unwrap().state & LEASE_LONG_LIVED, 0);
    assert_eq!(test.binding(false).unwrap().state & LEASE_LONG_LIVED, 0);

    // A slightly future snapshot makes the timestamp unchanged deterministically,
    // even if test scheduling straddles a coarse-clock second. This isolates the
    // same-second promotion race: only the class bit can invalidate short expiry.
    let stamp = crate::get_monotonic_coarse_sec().wrapping_add(30);
    test.age(false, stamp);
    test.age(true, stamp);
    test.packet(false, GAME_PORT);
    for inbound in [false, true] {
        let mut value = test.binding(inbound).unwrap();
        assert_eq!(
            value.seen, stamp,
            "promotion must work without a clock change"
        );
        assert_eq!(value.state & LEASE_PHASE_MASK, LEASE_ACTIVE);
        assert_ne!(value.state & LEASE_LONG_LIVED, 0);
        // Model a delayed best-effort pm32 flag clear. GC must trust the class
        // atomically paired with the timestamp, even while metadata says short.
        value.meta |= BINDING_FLAG_SHORT_LIVED;
        test.set_binding(inbound, value);
    }
    let before = (test.binding(false), test.binding(true));
    assert_eq!(
        test.collect(stamp.wrapping_add(6)),
        GC_KEEP,
        "same-second promotion must defeat a 5s short-expiry candidate"
    );
    assert_eq!((test.binding(false), test.binding(true)), before);
    test.packet(true, GAME_PORT);
    eprintln!(
        "PASS {:?}: unchanged-clock short-to-long promotion is authoritative",
        test.family
    );
}

fn retired_nodes_wait_for_controlled_unlink(test: &mut GameGc) {
    let reserved_name = format!("RESERVED_V{}", test.family.number());
    // A changed reservation epoch invalidates the old binding without blocking
    // this public port forever. This exercises a packet-side retirement.
    {
        let mut reserved =
            Array::<_, u16>::try_from(test.plane.bpf.map_mut(&reserved_name).unwrap()).unwrap();
        reserved.set(u32::from(PUBLIC_PORT), &2, 0).unwrap();
    }
    let (action, output) = test.run_packet(true, GAME_PORT);
    assert_eq!(action, -1);
    let address = match test.family {
        Family::V4 => 30..34,
        Family::V6 => 38..54,
    };
    assert_eq!(
        &output[address.clone()],
        &test.family.public_ip()[..address.len()]
    );
    let retired = test
        .binding(true)
        .expect("packet retirement must retain the node");
    assert_eq!(retired.state & LEASE_PHASE_MASK, LEASE_RETIRED);
    assert!(
        test.occupied(),
        "retired node must retain its port until controlled unlink"
    );
    {
        let mut reserved =
            Array::<_, u16>::try_from(test.plane.bpf.map_mut(&reserved_name).unwrap()).unwrap();
        reserved.set(u32::from(PUBLIC_PORT), &0, 0).unwrap();
    }
    let now = crate::get_monotonic_coarse_sec();
    assert_eq!(test.collect_raw(now), GC_RETRY);
    assert_eq!(test.binding(true), Some(retired));
    assert_eq!(test.collect(now), GC_REMOVED);
    assert_eq!(test.binding(true), None);
    assert_eq!(test.binding(false), None);
    assert!(!test.occupied());
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    eprintln!(
        "PASS {:?}: packet-side retirement waits for controlled unlink and reuse",
        test.family
    );
}

fn fragment_cache_publication_and_pressure(test: &mut GameGc) {
    const ID: u32 = 0x1234;
    const { assert!(ID > FRAG_MAP_ENTRIES) };
    let family = test.family;
    let input = test.packet_input(false, GAME_PORT);
    let first = udp_fragment(family, &input, ID, false);
    let tail = udp_fragment(family, &input, ID, true);
    let unseen = udp_fragment(family, &input, ID + 1, false);
    let ingress = udp_fragment(family, &test.packet_input(true, GAME_PORT), ID, false);
    let map_name = format!("FRAG_OUT_V{}", family.number());
    let ingress_name = format!("FRAG_IN_V{}", family.number());
    let old = crate::get_monotonic_coarse_sec()
        .checked_sub(11)
        .expect("kernel uptime must exceed the 10-second fragment TTL");
    let pressure_flags = |test: &GameGc| {
        ["GC_FLAGS", "PORT_FLAGS"].map(|name| {
            Array::<_, u32>::try_from(test.plane.bpf.map(name).unwrap())
                .unwrap()
                .get(&0, 0)
                .unwrap()
        })
    };

    macro_rules! exercise {
        ($key:expr, $value:ty, $public_ip:expr, $bad_ip:expr, $key_id:expr) => {{
            let key = $key;
            let mut unseen_key = key;
            unseen_key.id = ($key_id)(ID + 1);
            let mut ingress_key = key;
            ingress_key.src = key.dst;
            ingress_key.dst = $public_ip;
            let (action, output) = test.run_input(false, &first);
            assert_eq!(action, -1, "{family:?}: first fragment must translate");
            let published = get::<_, $value>(&test.plane.bpf, &map_name, &key).unwrap();
            assert_eq!(published.ip, $public_ip);
            assert_eq!(fragment_id(family, &output), u32::from(published.wan_id));

            let mut expired = published;
            expired.last_seen = old;
            insert(&mut test.plane.bpf, &map_name, key, expired);
            assert_eq!(test.run_input(false, &tail).0, 2, "expired tail must drop");
            assert_eq!(
                get::<_, $value>(&test.plane.bpf, &map_name, &key),
                Some(expired),
                "{family:?}: expired tail must retain the exact cache node"
            );
            let (action, output) = test.run_input(false, &first);
            assert_eq!(action, -1);
            let refreshed = get::<_, $value>(&test.plane.bpf, &map_name, &key).unwrap();
            assert_eq!(refreshed.ip, published.ip);
            assert_eq!(
                refreshed.wan_id, published.wan_id,
                "duplicate first must reuse ID"
            );
            assert_ne!(
                refreshed.last_seen, old,
                "OPEN duplicate must refresh in place"
            );
            assert_eq!(fragment_id(family, &output), u32::from(published.wan_id));
            let (action, output) = test.run_input(false, &tail);
            assert_eq!(action, -1);
            assert_eq!(fragment_id(family, &output), u32::from(published.wan_id));
            let address = match family {
                Family::V4 => 26..30,
                Family::V6 => 22..38,
            };
            assert_eq!(
                &output[address.clone()],
                &family.public_ip()[..address.len()]
            );

            // A key reused for a different target cannot overwrite IP, ID or time.
            // Only an expired conflict should request controlled reclamation.
            for stale in [false, true] {
                let mut conflict = refreshed;
                conflict.ip = $bad_ip;
                conflict.last_seen = if stale {
                    old
                } else {
                    crate::get_monotonic_coarse_sec().wrapping_add(30)
                };
                insert(&mut test.plane.bpf, &map_name, key, conflict);
                for name in ["GC_FLAGS", "PORT_FLAGS"] {
                    Array::<_, u32>::try_from(test.plane.bpf.map_mut(name).unwrap())
                        .unwrap()
                        .set(0, &0, 0)
                        .unwrap();
                }
                assert_eq!(test.run_input(false, &first).0, 2);
                assert_eq!(
                    get::<_, $value>(&test.plane.bpf, &map_name, &key),
                    Some(conflict)
                );
                assert_eq!(pressure_flags(test), [u32::from(stale); 2]);
            }

            insert(&mut test.plane.bpf, &map_name, key, expired);
            test.collector.close_gate().unwrap();
            test.quiescence.wait().unwrap();
            assert_eq!(
                test.run_input(false, &first).0,
                2,
                "CLOSED prevents refresh"
            );
            assert_eq!(
                get::<_, $value>(&test.plane.bpf, &map_name, &key),
                Some(expired)
            );
            assert_eq!(
                test.run_input(false, &unseen).0,
                2,
                "CLOSED prevents publication"
            );
            assert_eq!(
                get::<_, $value>(&test.plane.bpf, &map_name, &unseen_key),
                None
            );
            assert_eq!(
                test.run_input(true, &ingress).0,
                2,
                "CLOSED prevents ingress publication"
            );
            assert_eq!(
                get::<_, $value>(&test.plane.bpf, &ingress_name, &ingress_key),
                None
            );
            test.packet(false, GAME_PORT);
            test.packet(true, GAME_PORT);
            test.quiescence.wait().unwrap();
            test.collector.open_gate().unwrap();

            // Fill a HASH exactly to capacity. A new first fragment must fail
            // without letting kernel LRU reclaim an unrelated active cache node.
            assert_eq!(test.run_input(false, &first).0, -1);
            let active = get::<_, $value>(&test.plane.bpf, &map_name, &key).unwrap();
            for id in 0..FRAG_MAP_ENTRIES - 1 {
                let mut filler = key;
                filler.id = ($key_id)(id);
                insert(&mut test.plane.bpf, &map_name, filler, active);
            }
            assert_eq!(
                test.run_input(false, &unseen).0,
                2,
                "full HASH cannot evict to publish"
            );
            assert_eq!(
                get::<_, $value>(&test.plane.bpf, &map_name, &unseen_key),
                None
            );
            assert_eq!(
                get::<_, $value>(&test.plane.bpf, &map_name, &key),
                Some(active)
            );
            assert_eq!(
                test.run_input(false, &first).0,
                -1,
                "full HASH still refreshes an existing key"
            );
            let (action, output) = test.run_input(false, &tail);
            assert_eq!(action, -1, "pressure must preserve the active train");
            assert_eq!(fragment_id(family, &output), u32::from(active.wan_id));
        }};
    }
    match family {
        Family::V4 => exercise!(
            FragKey4 {
                src: family.key4().ip,
                dst: u32::from_ne_bytes(family.remote_ip()[..4].try_into().unwrap()),
                id: (ID as u16).to_be(),
                proto: 17,
                _pad: 0,
                epoch: 0,
            },
            FragValue4,
            u32::from_ne_bytes(family.public_ip()[..4].try_into().unwrap()),
            0,
            |id: u32| (id as u16).to_be()
        ),
        Family::V6 => exercise!(
            FragKey6 {
                src: family.internal_ip(),
                dst: family.remote_ip(),
                id: ID,
                proto: 17,
                _pad: [0; 3],
                epoch: 0,
            },
            FragValue6,
            family.public_ip(),
            [0; 16],
            |id: u32| id
        ),
    }
    eprintln!("PASS {family:?}: immutable fragment cache, expiry, gate and HASH pressure");
}

fn allocation_backoff_preserves_hits(test: &mut GameGc) {
    let family = test.family;
    let epoch_index = match family {
        Family::V4 => ALLOC_RETRY_EPOCH_V4_INDEX,
        Family::V6 => ALLOC_RETRY_EPOCH_V6_INDEX,
    };
    let epoch = test.allocator_epoch.get(&epoch_index, 0).unwrap();
    let map_name = format!("ALLOC_BACKOFF_V{}", family.number());
    let set_backoff = |test: &mut GameGc, value| {
        let mut backoff = PerCpuArray::<_, AllocationBackoff>::try_from(
            test.plane.bpf.map_mut(&map_name).unwrap(),
        )
        .unwrap();
        let cpus = backoff.get(&0, 0).unwrap().len();
        backoff
            .set(0, PerCpuValues::try_from(vec![value; cpus]).unwrap(), 0)
            .unwrap();
    };
    let input = udp_packet(
        family,
        family.internal_ip(),
        family.remote_ip(),
        INTERNAL_PORT + 1,
        GAME_PORT,
    );
    let created = |test: &GameGc| -> Option<Binding> {
        let name = test.map_name(false);
        match family {
            Family::V4 => {
                let mut key = family.key4();
                key.port = (INTERNAL_PORT + 1).to_be();
                get::<_, BindingValue4>(&test.plane.bpf, &name, &key).map(Into::into)
            }
            Family::V6 => {
                let mut key = family.key6();
                key.port = (INTERNAL_PORT + 1).to_be();
                get::<_, BindingValue6>(&test.plane.bpf, &name, &key).map(Into::into)
            }
        }
    };

    // A genuinely exhausted one-port pool must clean up Pending and record
    // the 100ms deadline, rather than merely returning a drop from the gate.
    set_backoff(test, AllocationBackoff::default());
    assert!(test.occupied());
    assert_eq!(created(test), None);
    let established = (test.binding(false), test.binding(true));
    let now_ns = || {
        let ts = rustix::time::clock_gettime(rustix::time::ClockId::MonotonicCoarse);
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    };
    let before = now_ns();
    let action = test.run_input(false, &input).0;
    let after = now_ns();
    assert_eq!(action, 2, "full pool must reject cold creation");
    let failed = created(test).expect("failed allocation retains a controlled-unlink tombstone");
    assert_eq!(failed.port, 0);
    assert_eq!(
        failed.state & LEASE_PHASE_MASK,
        LEASE_RETIRED,
        "failed full scan must retire its Pending OB"
    );
    assert_eq!((test.binding(false), test.binding(true)), established);
    assert!(
        test.occupied(),
        "failed allocation cannot release the live owner"
    );
    let states =
        PerCpuArray::<_, AllocationBackoff>::try_from(test.plane.bpf.map(&map_name).unwrap())
            .unwrap()
            .get(&0, 0)
            .unwrap();
    let recorded: Vec<_> = states
        .iter()
        .filter(|state| state.retry_after_ns != 0)
        .collect();
    assert!(
        !recorded.is_empty(),
        "a failed full scan must record a per-CPU deadline"
    );
    for state in recorded {
        assert_eq!(state.epoch, epoch);
        assert!(
            (before + ALLOC_RETRY_BACKOFF_NS..=after + ALLOC_RETRY_BACKOFF_NS)
                .contains(&state.retry_after_ns),
            "the real scan failure must record the configured 100ms retry interval"
        );
    }

    // Reclaim only the failed endpoint through the normal two-GP protocol.
    // Its outbound-only tombstone must not claim that any public port was freed.
    test.collector.take_reclaimed_families();
    test.collector.close_gate().unwrap();
    test.quiescence.wait().unwrap();
    assert_eq!(
        test.collector
            .run(&GcRequest {
                ip: family.internal_ip(),
                port: (INTERNAL_PORT + 1).to_be(),
                external_port: 0,
                family: family.number(),
                now: crate::get_monotonic_coarse_sec(),
                timeout: TIMEOUT,
            })
            .unwrap(),
        GC_REMOVED
    );
    test.quiescence.wait().unwrap();
    test.collector.open_gate().unwrap();
    assert_eq!(created(test), None);
    assert_eq!(test.collector.take_reclaimed_families(), 0);
    assert_eq!(test.allocator_epoch.get(&epoch_index, 0).unwrap(), epoch);

    // Keep the established mapping and expose one genuinely free public port.
    {
        let mut config =
            Array::<_, GlobalConfig>::try_from(test.plane.bpf.map_mut("CONFIG").unwrap()).unwrap();
        for index in [0, 1] {
            let mut value = config.get(&index, 0).unwrap();
            match family {
                Family::V4 => value.max_port4 = PUBLIC_PORT + 1,
                Family::V6 => value.max_port6 = PUBLIC_PORT + 1,
            }
            config.set(index, &value, 0).unwrap();
        }
    }
    let deadline = AllocationBackoff {
        epoch,
        retry_after_ns: u64::MAX,
    };
    set_backoff(test, deadline);
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    assert_eq!(
        test.run_input(false, &input).0,
        2,
        "active deadline suppresses cold creation"
    );
    assert_eq!(created(test), None);
    assert!(
        PerCpuArray::<_, AllocationBackoff>::try_from(test.plane.bpf.map(&map_name).unwrap())
            .unwrap()
            .get(&0, 0)
            .unwrap()
            .iter()
            .all(|value| *value == deadline)
    );
    {
        let other = epoch_index ^ 1;
        let previous = test.allocator_epoch.get(&other, 0).unwrap();
        test.allocator_epoch
            .set(other, &previous.wrapping_add(1), 0)
            .unwrap();
    }
    assert_eq!(
        test.run_input(false, &input).0,
        2,
        "other-family epoch cannot lift backoff"
    );
    assert_eq!(created(test), None);
    test.allocator_epoch
        .set(epoch_index, &epoch.wrapping_add(1), 0)
        .unwrap();
    let (action, output) = test.run_input(false, &input);
    assert_eq!(action, -1, "same-family epoch must resume cold allocation");
    assert_eq!(created(test).unwrap().port, (PUBLIC_PORT + 1).to_be());
    let (address, udp) = match family {
        Family::V4 => (26..30, 34),
        Family::V6 => (22..38, 54),
    };
    assert_eq!(
        &output[address.clone()],
        &family.public_ip()[..address.len()]
    );
    assert_eq!(&output[udp..udp + 2], &(PUBLIC_PORT + 1).to_be_bytes());
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    eprintln!(
        "PASS {family:?}: real full-pool backoff, established hits and family epoch recovery"
    );
}

#[test]
#[ignore = "requires root, disposable network namespace and rebuilt embedded BPF"]
fn embedded_bpf_game_udp_gc_regressions() {
    // No interface is attached and no packet leaves BPF_PROG_TEST_RUN. A network
    // namespace also isolates the allocator local-UDP-socket exclusion checks.
    for family in [Family::V4, Family::V6] {
        let mut test = GameGc::new(family);
        allocation_gate_and_live_packets(&mut test);
        lazy_refresh_and_old_candidates(&mut test);
        inbound_only_past_original_deadline(&mut test);
        expired_cleanup_and_reuse(&mut test);
        drained_partial_publications_are_collected(&mut test);
        promotion_without_clock_change_blocks_short_expiry(&mut test);
        retired_nodes_wait_for_controlled_unlink(&mut test);
        fragment_cache_publication_and_pressure(&mut test);
        allocation_backoff_preserves_hits(&mut test);
    }
}
