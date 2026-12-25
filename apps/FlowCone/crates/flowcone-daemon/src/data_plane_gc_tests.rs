//! Kernel regressions for arena publication and delayed reuse.
//! Synthetic cases use TEST_RUN; jumbo cases use an isolated veth pair.
//! Whole-slot fixture writes run between invocations; identity replacement drains readers.

use super::DataPlane;
use aya::maps::{Array, HashMap, Map, MapData, MapError, PerCpuArray, PerCpuValues};
use aya::programs::{SchedClassifier, TestRun, TestRunOptions};
use aya::{Ebpf, Pod};
use flowcone_common::{
    ALLOC_RETRY_BACKOFF_NS, ALLOC_RETRY_EPOCH_V4_INDEX, ALLOC_RETRY_EPOCH_V6_INDEX, ARENA_ACTIVE,
    ARENA_FREE, ARENA_INITIALIZING, ARENA_RETIRED, AllocationBackoff, BINDING_FLAG_SHORT_LIVED,
    EndpointKey4, EndpointKey6, FRAG_MAP_ENTRIES, FragArena4, FragArena6, FragKey4, FragKey6,
    GC_BATCH_CAPACITY, GC_FAMILY_FRAG_OUT4, GC_FAMILY_FRAG_OUT6, GC_KEEP, GC_OP_BATCH,
    GC_OP_RECOVER, GC_OP_RELEASE, GC_OP_RETIRE, GC_REMOVED, GC_RETIRED, GC_RETRY, GcBatchPage,
    GcRequest, GlobalConfig, LEASE_ACTIVE, LEASE_LONG_LIVED, LEASE_PENDING, LEASE_PHASE_MASK,
    LEASE_PUBLISH_DONE, LEASE_RETIRED, PortArena4, PortArena6, arena_generation, arena_header,
    arena_phase, arena_reserved, arena_token, arena_token_generation, arena_token_index,
    arena_token_with_phase, last_seen_refresh_interval_sec, lease_seen, pack_lease,
    port_to_bitmap_coords,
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
    fn key4(self, port: u16) -> EndpointKey4 {
        EndpointKey4 {
            ip: u32::from_ne_bytes(self.internal_ip()[..4].try_into().unwrap()),
            port: port.to_be(),
            _pad: 0,
        }
    }
    fn key6(self, port: u16) -> EndpointKey6 {
        EndpointKey6 {
            ip: self.internal_ip(),
            port: port.to_be(),
            _pad: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    header: u64,
    port: u16,
    meta: u16,
    seen: u32,
    state: u32,
}
fn get<K: Pod, V: Pod>(bpf: &Ebpf, name: &str, key: &K) -> Option<V> {
    match HashMap::<_, K, V>::try_from(bpf.map(name).unwrap())
        .unwrap()
        .get(key, 0)
    {
        Ok(v) => Some(v),
        Err(MapError::KeyNotFound) => None,
        Err(e) => panic!("read {name}: {e}"),
    }
}
fn insert<K: Pod, V: Pod>(bpf: &mut Ebpf, name: &str, key: K, value: V) {
    HashMap::<_, K, V>::try_from(bpf.map_mut(name).unwrap())
        .unwrap()
        .insert(&key, &value, 0)
        .unwrap();
}
fn array_get<V: Pod>(bpf: &Ebpf, name: &str, index: u32) -> V {
    Array::<_, V>::try_from(bpf.map(name).unwrap())
        .unwrap()
        .get(&index, 0)
        .unwrap()
}
fn array_set<V: Pod>(bpf: &mut Ebpf, name: &str, index: u32, value: V) {
    // No attached program or concurrent TEST_RUN accesses this fixture.
    Array::<_, V>::try_from(bpf.map_mut(name).unwrap())
        .unwrap()
        .set(index, &value, 0)
        .unwrap();
}
struct GameGc {
    plane: DataPlane,
    collector: crate::gc::GcRunner,
    allocator_epoch: Array<MapData, u64>,
    batch_page: Array<MapData, GcBatchPage>,
    quiescence: crate::quiescence::BpfQuiescence,
    family: Family,
}
impl GameGc {
    fn new(family: Family) -> Self {
        Self::new_with_read_mode(family, crate::selected_arena_read_mode())
    }
    fn new_with_read_mode(family: Family, mode: u32) -> Self {
        let plane = crate::load_data_plane_with_read_mode("lo", mode, |mode| {
            Ok(crate::load_ebpf_object_with_read_mode(
                None,
                true,
                true,
                aya::VerifierLogLevel::STATS,
                mode,
                u16::MAX,
            )?)
        })
        .expect("load embedded arena BPF and validated TC programs");
        Self::from_plane(family, plane)
    }

    fn from_plane(family: Family, mut plane: DataPlane) -> Self {
        let Map::Array(data) = plane.bpf.map("ALLOC_RETRY_EPOCH").unwrap() else {
            panic!("epoch Array")
        };
        let fd = data.fd().as_fd().try_clone_to_owned().unwrap();
        let allocator_epoch = Array::try_from(Map::Array(MapData::from_fd(fd).unwrap())).unwrap();
        let Map::Array(batch) = plane.bpf.map("GC_BATCH").unwrap() else {
            panic!("collector batch Array")
        };
        let fd = batch.fd().as_fd().try_clone_to_owned().unwrap();
        let batch_page = Array::try_from(Map::Array(MapData::from_fd(fd).unwrap())).unwrap();
        let collector = crate::gc::GcRunner::new(&mut plane.bpf).expect("load arena collector");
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
        for index in [0, 1] {
            array_set(&mut plane.bpf, "CONFIG", index, config);
        }
        Self {
            plane,
            collector,
            allocator_epoch,
            batch_page,
            quiescence: crate::quiescence::BpfQuiescence::new().unwrap(),
            family,
        }
    }
    fn ob_name(&self) -> String {
        format!("OUTBOUND_BINDINGS_V{}", self.family.number())
    }
    fn arena_name(&self) -> String {
        format!("PORT_ARENA_V{}", self.family.number())
    }
    fn token(&self, internal: u16) -> Option<u64> {
        let name = self.ob_name();
        match self.family {
            Family::V4 => get(&self.plane.bpf, &name, &self.family.key4(internal)),
            Family::V6 => get(&self.plane.bpf, &name, &self.family.key6(internal)),
        }
    }
    fn put_token(&mut self, internal: u16, token: u64) {
        let name = self.ob_name();
        match self.family {
            Family::V4 => insert(
                &mut self.plane.bpf,
                &name,
                self.family.key4(internal),
                token,
            ),
            Family::V6 => insert(
                &mut self.plane.bpf,
                &name,
                self.family.key6(internal),
                token,
            ),
        }
    }
    fn remove_token_fixture(&mut self, internal: u16) {
        self.quiescence.wait().unwrap();
        let name = self.ob_name();
        match self.family {
            Family::V4 => {
                HashMap::<_, EndpointKey4, u64>::try_from(self.plane.bpf.map_mut(&name).unwrap())
                    .unwrap()
                    .remove(&self.family.key4(internal))
                    .unwrap()
            }
            Family::V6 => {
                HashMap::<_, EndpointKey6, u64>::try_from(self.plane.bpf.map_mut(&name).unwrap())
                    .unwrap()
                    .remove(&self.family.key6(internal))
                    .unwrap()
            }
        }
    }
    fn snapshot(&self, port: u16) -> Binding {
        let name = self.arena_name();
        match self.family {
            Family::V4 => {
                let s: PortArena4 = array_get(&self.plane.bpf, &name, u32::from(port));
                Binding {
                    header: s.header,
                    port: s.binding.port,
                    meta: s.binding.meta,
                    seen: s.binding.last_seen,
                    state: s.binding.lease_state,
                }
            }
            Family::V6 => {
                let s: PortArena6 = array_get(&self.plane.bpf, &name, u32::from(port));
                Binding {
                    header: s.header,
                    port: s.binding.port,
                    meta: s.binding.meta,
                    seen: s.binding.last_seen,
                    state: s.binding.lease_state,
                }
            }
        }
    }
    fn set_snapshot(&mut self, port: u16, b: Binding) {
        let name = self.arena_name();
        macro_rules! set {
            ($ty:ty) => {{
                let mut s: $ty = array_get(&self.plane.bpf, &name, u32::from(port));
                s.header = b.header;
                s.binding.port = b.port;
                s.binding.meta = b.meta;
                s.binding.last_seen = b.seen;
                s.binding.lease_state = b.state;
                array_set(&mut self.plane.bpf, &name, u32::from(port), s);
            }};
        }
        match self.family {
            Family::V4 => set!(PortArena4),
            Family::V6 => set!(PortArena6),
        }
    }
    fn age(&mut self, port: u16, seen: u32) {
        let mut b = self.snapshot(port);
        b.seen = seen;
        self.set_snapshot(port, b);
    }
    fn config_range(&mut self, max: u16) {
        for index in [0, 1] {
            let mut c: GlobalConfig = array_get(&self.plane.bpf, "CONFIG", index);
            match self.family {
                Family::V4 => c.max_port4 = max,
                Family::V6 => c.max_port6 = max,
            };
            array_set(&mut self.plane.bpf, "CONFIG", index, c);
        }
        // A pool change invalidates this family's exhaustion backoff.
        let index = match self.family {
            Family::V4 => ALLOC_RETRY_EPOCH_V4_INDEX,
            Family::V6 => ALLOC_RETRY_EPOCH_V6_INDEX,
        };
        let epoch = self.allocator_epoch.get(&index, 0).unwrap();
        self.allocator_epoch
            .set(index, &epoch.wrapping_add(1), 0)
            .unwrap();
    }
    fn request(&self, port: u16, token: u64, operation: u32, now: u32) -> GcRequest {
        GcRequest {
            ip: self.family.internal_ip(),
            port: self.snapshot(port).port,
            external_port: port,
            family: self.family.number(),
            now,
            timeout: TIMEOUT,
            token,
            operation,
            _pad: 0,
        }
    }
    fn run_request(&self, request: &GcRequest) -> u32 {
        self.collector.run(request).expect("execute real collector")
    }
    fn retire(&self, port: u16, now: u32) -> (u32, GcRequest) {
        let b = self.snapshot(port);
        let token = arena_token(port, arena_generation(b.header), ARENA_ACTIVE);
        let request = self.request(port, token, GC_OP_RETIRE, now);
        (self.run_request(&request), request)
    }
    fn release(&self, mut request: GcRequest) -> u32 {
        request.operation = GC_OP_RELEASE;
        request.token = arena_token_with_phase(request.token, ARENA_RETIRED);
        self.run_request(&request)
    }
    fn collect(&mut self, port: u16, now: u32) -> u32 {
        let (result, request) = self.retire(port, now);
        if result != GC_RETIRED {
            return result;
        }
        assert!(
            self.occupied(port),
            "retirement cannot release capacity before GP"
        );
        self.quiescence
            .wait()
            .expect("drain retired incarnation readers");
        self.release(request)
    }
    fn occupied(&self, port: u16) -> bool {
        let (even, slot, mask) = port_to_bitmap_coords(port);
        let name = format!(
            "BITMAP_{}_V{}",
            if even { "EVEN" } else { "ODD" },
            self.family.number()
        );
        array_get::<u64>(&self.plane.bpf, &name, slot) & mask != 0
    }
    fn packet_input(&self, inbound: bool, remote: u16) -> Vec<u8> {
        if inbound {
            udp_packet(
                self.family,
                self.family.remote_ip(),
                self.family.public_ip(),
                remote,
                PUBLIC_PORT,
            )
        } else {
            udp_packet(
                self.family,
                self.family.internal_ip(),
                self.family.remote_ip(),
                INTERNAL_PORT,
                remote,
            )
        }
    }
    fn run_input(&self, inbound: bool, input: &[u8]) -> (i32, Vec<u8>) {
        let name = if inbound {
            "flowcone_tcx_ingress_a"
        } else {
            "flowcone_tcx_egress_a"
        };
        let program: &SchedClassifier = self.plane.bpf.program(name).unwrap().try_into().unwrap();
        let mut output = vec![0; input.len() + 64];
        let result = program
            .test_run(TestRunOptions {
                data_in: Some(input),
                data_out: Some(&mut output),
                ..Default::default()
            })
            .expect("execute TC packet path");
        output.truncate(result.data_size_out as usize);
        (result.return_value as i32, output)
    }
    fn packet(&self, inbound: bool, remote: u16) {
        let input = self.packet_input(inbound, remote);
        self.packet_endpoint(inbound, &input, INTERNAL_PORT, PUBLIC_PORT);
    }
    fn packet_endpoint(&self, inbound: bool, input: &[u8], internal: u16, public: u16) {
        let (action, out) = self.run_input(inbound, input);
        assert_eq!(action, -1, "{:?} TC packet must pass", self.family);
        let (address, udp) = match self.family {
            Family::V4 => (if inbound { 30..34 } else { 26..30 }, 34),
            Family::V6 => (if inbound { 38..54 } else { 22..38 }, 54),
        };
        let ip = if inbound {
            self.family.internal_ip()
        } else {
            self.family.public_ip()
        };
        assert_eq!(&out[address.clone()], &ip[..address.len()]);
        let offset = if inbound { udp + 2 } else { udp };
        let port = if inbound { internal } else { public };
        assert_eq!(&out[offset..offset + 2], &port.to_be_bytes());
        assert!(self.occupied(public));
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

fn icmp_error_packet(
    family: Family,
    source: [u8; 16],
    destination: [u8; 16],
    quoted_udp: &[u8],
) -> Vec<u8> {
    let mut message = vec![0u8; 8];
    match family {
        Family::V4 => {
            message[0] = 3;
            message[1] = 3;
        }
        Family::V6 => {
            message[0] = 1;
            message[1] = 4;
        }
    }
    message.extend_from_slice(&quoted_udp[14..]);
    let mut pseudo = Vec::new();
    if let Family::V6 = family {
        pseudo.extend_from_slice(&source);
        pseudo.extend_from_slice(&destination);
        pseudo.extend_from_slice(&(message.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
    }
    pseudo.extend_from_slice(&message);
    message[2..4].copy_from_slice(&checksum(&pseudo).to_be_bytes());
    let mut packet = vec![0u8; 14];
    match family {
        Family::V4 => {
            packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            let mut header = [0u8; 20];
            header[0] = 0x45;
            header[2..4].copy_from_slice(&((20 + message.len()) as u16).to_be_bytes());
            header[8] = 64;
            header[9] = 1;
            header[12..16].copy_from_slice(&source[..4]);
            header[16..20].copy_from_slice(&destination[..4]);
            let sum = checksum(&header);
            header[10..12].copy_from_slice(&sum.to_be_bytes());
            packet.extend_from_slice(&header);
        }
        Family::V6 => {
            packet[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
            packet.extend_from_slice(&[0x60, 0, 0, 0]);
            packet.extend_from_slice(&(message.len() as u16).to_be_bytes());
            packet.extend_from_slice(&[58, 64]);
            packet.extend_from_slice(&source);
            packet.extend_from_slice(&destination);
        }
    }
    packet.extend_from_slice(&message);
    packet
}

fn icmp_quote_translation(test: &GameGc) {
    let family = test.family;
    for (incoming, quote_kind) in [true, false]
        .into_iter()
        .flat_map(|incoming| (0..3).map(move |kind| (incoming, kind)))
    {
        let (outer_source, outer_destination, quoted) = if incoming {
            (
                family.remote_ip(),
                family.public_ip(),
                udp_packet(
                    family,
                    family.public_ip(),
                    family.remote_ip(),
                    PUBLIC_PORT,
                    GAME_PORT,
                ),
            )
        } else {
            (
                family.internal_ip(),
                family.remote_ip(),
                udp_packet(
                    family,
                    family.remote_ip(),
                    family.internal_ip(),
                    GAME_PORT,
                    INTERNAL_PORT,
                ),
            )
        };
        let header_len = match family {
            Family::V4 => 20,
            Family::V6 => 40,
        };
        let original_udp = quoted[14 + header_len..].to_vec();
        let mut quoted = if quote_kind == 0 {
            quoted
        } else {
            udp_fragment(family, &quoted, 0x7654, quote_kind == 2)
        };
        let extra = if quote_kind != 0 && matches!(family, Family::V6) {
            8
        } else {
            0
        };
        if quote_kind == 1 {
            quoted.truncate(14 + header_len + extra + 8);
        }
        let packet = icmp_error_packet(family, outer_source, outer_destination, &quoted);
        let (action, output) = test.run_input(incoming, &packet);
        assert_eq!(action, -1);
        if quote_kind == 2 {
            assert_eq!(
                output, packet,
                "non-first fragment quotes must not be translated"
            );
            continue;
        }
        let (header_len, source_offset, destination_offset) = match family {
            Family::V4 => (20, 12, 16),
            Family::V6 => (40, 8, 24),
        };
        let width = match family {
            Family::V4 => 4,
            Family::V6 => 16,
        };
        let quote = 14 + header_len + 8;
        let translated_ip = if incoming {
            family.internal_ip()
        } else {
            family.public_ip()
        };
        let changed_ip = if incoming {
            destination_offset
        } else {
            source_offset
        };
        assert_eq!(
            &output[14 + changed_ip..14 + changed_ip + width],
            &translated_ip[..width],
            "outer ICMP address"
        );
        let quoted_ip = if incoming {
            source_offset
        } else {
            destination_offset
        };
        assert_eq!(
            &output[quote + quoted_ip..quote + quoted_ip + width],
            &translated_ip[..width],
            "quoted UDP IP address"
        );
        let port_offset = quote + header_len + extra + if incoming { 0 } else { 2 };
        let translated_port = if incoming { INTERNAL_PORT } else { PUBLIC_PORT };
        assert_eq!(
            &output[port_offset..port_offset + 2],
            &translated_port.to_be_bytes(),
            "quoted UDP endpoint port"
        );
        let mut outer_pseudo = Vec::new();
        if let Family::V6 = family {
            outer_pseudo.extend_from_slice(&output[22..54]);
            outer_pseudo.extend_from_slice(&((output.len() - 54) as u32).to_be_bytes());
            outer_pseudo.extend_from_slice(&[0, 0, 0, 58]);
        } else {
            assert_eq!(checksum(&output[14..34]), u16::MAX, "outer IPv4 checksum");
            assert_eq!(
                checksum(&output[quote..quote + 20]),
                u16::MAX,
                "quoted IPv4 checksum"
            );
        }
        outer_pseudo.extend_from_slice(&output[14 + header_len..]);
        assert_eq!(
            checksum(&outer_pseudo),
            u16::MAX,
            "translated ICMP checksum"
        );
        let mut udp_pseudo = Vec::new();
        udp_pseudo.extend_from_slice(&output[quote + source_offset..quote + source_offset + width]);
        udp_pseudo.extend_from_slice(
            &output[quote + destination_offset..quote + destination_offset + width],
        );
        match family {
            Family::V4 => udp_pseudo.extend_from_slice(&[0, 17, 0, 32]),
            Family::V6 => udp_pseudo.extend_from_slice(&[0, 0, 0, 32, 0, 0, 0, 17]),
        }
        udp_pseudo.extend_from_slice(&output[quote + header_len + extra..]);
        if quote_kind == 1 {
            udp_pseudo.extend_from_slice(&original_udp[8..]);
        }
        assert_eq!(
            checksum(&udp_pseudo),
            u16::MAX,
            "translated quoted UDP checksum"
        );
    }
    eprintln!("PASS {family:?}: inbound/outbound ICMP quoted UDP arena lookup and checksums");
}

fn canonical_refresh_and_candidates(test: &mut GameGc) {
    test.packet(false, GAME_PORT);
    // Pause the publisher after NOEXIST exposes the prepared generation. No
    // other program runs while this private TEST_RUN fixture is being seeded.
    let winner = test.token(INTERNAL_PORT).unwrap();
    let mut prepared = test.snapshot(PUBLIC_PORT);
    let committed = prepared.header;
    prepared.header = flowcone_common::arena_header_with_phase(committed, ARENA_INITIALIZING);
    test.set_snapshot(PUBLIC_PORT, prepared);
    test.packet(false, GAME_PORT);
    assert_eq!(test.snapshot(PUBLIC_PORT).header, committed);
    assert_eq!(test.token(INTERNAL_PORT), Some(winner));
    test.packet(true, GAME_PORT);
    // The other family may change WAN without invalidating this binding.
    let configs: [GlobalConfig; 2] =
        [0, 1].map(|index| array_get(&test.plane.bpf, "CONFIG", index));
    let token = test.token(INTERNAL_PORT);
    let generation = arena_generation(test.snapshot(PUBLIC_PORT).header);
    for (index, original) in configs.iter().enumerate() {
        let mut changed = *original;
        match test.family {
            Family::V4 => changed.frag_epoch6 = changed.frag_epoch6.wrapping_add(1),
            Family::V6 => changed.frag_epoch4 = changed.frag_epoch4.wrapping_add(1),
        }
        array_set(&mut test.plane.bpf, "CONFIG", index as u32, changed);
    }
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    assert_eq!(
        test.token(INTERNAL_PORT),
        token,
        "unrelated epoch must not replace this family binding"
    );
    assert_eq!(
        arena_generation(test.snapshot(PUBLIC_PORT).header),
        generation
    );
    // A recycled WAN address with a newer identity must reject the old mapping.
    for (index, original) in configs.iter().enumerate() {
        let mut changed = *original;
        match test.family {
            Family::V4 => changed.frag_epoch4 = changed.frag_epoch4.wrapping_add(1),
            Family::V6 => changed.frag_epoch6 = changed.frag_epoch6.wrapping_add(1),
        }
        array_set(&mut test.plane.bpf, "CONFIG", index as u32, changed);
    }
    let input = test.packet_input(true, GAME_PORT);
    let (action, output) = test.run_input(true, &input);
    assert_eq!(action, -1);
    assert_eq!(output, input, "old identity must not translate a packet");
    // Restore the epoch expected by fragment fixtures after all invocations return.
    for (index, original) in configs.into_iter().enumerate() {
        array_set(&mut test.plane.bpf, "CONFIG", index as u32, original);
    }
    let old = crate::get_monotonic_coarse_sec().wrapping_sub(TIMEOUT + 10);
    test.age(PUBLIC_PORT, old);
    test.packet(false, GAME_PORT);
    let fresh = test.snapshot(PUBLIC_PORT);
    assert_ne!(fresh.seen, old);
    assert_eq!(fresh.state & LEASE_PHASE_MASK, LEASE_ACTIVE);
    assert_ne!(fresh.state & LEASE_LONG_LIVED, 0);
    assert_eq!(test.collect(PUBLIC_PORT, fresh.seen), GC_KEEP);
    assert_eq!(test.snapshot(PUBLIC_PORT), fresh);
    for _ in 0..8 {
        let due = crate::get_monotonic_coarse_sec()
            .wrapping_sub(last_seen_refresh_interval_sec(TIMEOUT, false) + 1);
        test.age(PUBLIC_PORT, due);
        test.packet(true, GAME_PORT);
        let b = test.snapshot(PUBLIC_PORT);
        assert_ne!(b.seen, due);
        assert_eq!(
            test.collect(PUBLIC_PORT, b.seen.wrapping_add(TIMEOUT - 1)),
            GC_KEEP,
            "inbound-only game retains its port"
        );
    }
    test.packet(false, GAME_PORT);
    eprintln!(
        "PASS {:?}: one canonical clock, lazy refresh and inbound-only game",
        test.family
    );
}

fn expiry_reuse_and_stale_release(test: &mut GameGc) {
    for _ in 0..8 {
        let now = crate::get_monotonic_coarse_sec();
        let old = now.wrapping_sub(TIMEOUT + 1);
        test.age(PUBLIC_PORT, old);
        assert_eq!(
            test.collect(PUBLIC_PORT, old.wrapping_add(TIMEOUT)),
            GC_KEEP,
            "exact expiry boundary stays alive"
        );
        let (result, request) = test.retire(PUBLIC_PORT, now);
        assert_eq!(result, GC_RETIRED);
        assert_eq!(
            arena_phase(test.snapshot(PUBLIC_PORT).header),
            ARENA_RETIRED
        );
        assert!(test.occupied(PUBLIC_PORT));
        assert_eq!(test.token(INTERNAL_PORT), None);
        test.quiescence.wait().unwrap();
        assert_eq!(test.release(request), GC_REMOVED);
        assert!(!test.occupied(PUBLIC_PORT));
        assert_eq!(arena_phase(test.snapshot(PUBLIC_PORT).header), ARENA_FREE);
        if matches!(test.family, Family::V6) {
            // Same endpoint and WAN each cycle: poison the free slot so a missed
            // initialization cannot inherit correct deltas from the previous owner.
            let name = test.arena_name();
            let index = u32::from(PUBLIC_PORT);
            let mut slot: PortArena6 = array_get(&test.plane.bpf, &name, index);
            slot.binding.inbound_csum_diff = 0xdead_beef;
            slot.outbound_csum_diff = 0xfeed_face;
            array_set(&mut test.plane.bpf, &name, index, slot);
        }
        test.packet(false, GAME_PORT);
        test.packet(true, GAME_PORT);
        if matches!(test.family, Family::V6) {
            let slot: PortArena6 =
                array_get(&test.plane.bpf, &test.arena_name(), u32::from(PUBLIC_PORT));
            let lan = test.family.internal_ip();
            let wan = test.family.public_ip();
            assert_eq!(
                slot.binding.inbound_csum_diff,
                flowcone_common::ipv6_checksum_diff(&wan, &lan)
            );
            assert_eq!(
                slot.outbound_csum_diff,
                flowcone_common::ipv6_checksum_diff(&lan, &wan)
            );
        }
        let current = test.snapshot(PUBLIC_PORT);
        assert!(arena_generation(current.header) > arena_token_generation(request.token));
        assert_eq!(
            test.release(request),
            GC_KEEP,
            "old stage B must not release a reused slot"
        );
        assert_eq!(test.snapshot(PUBLIC_PORT), current);
        assert!(test.occupied(PUBLIC_PORT));
        let mut stale = request;
        stale.operation = GC_OP_RETIRE;
        assert_eq!(
            test.run_request(&stale),
            GC_KEEP,
            "old stage A must not unlink a newer token"
        );
        assert!(test.token(INTERNAL_PORT).is_some());
    }
    // RETIRED alone cannot distinguish a delayed release from a new generation.
    let now = crate::get_monotonic_coarse_sec();
    test.age(PUBLIC_PORT, now.wrapping_sub(TIMEOUT + 1));
    let (_, old) = test.retire(PUBLIC_PORT, now);
    test.quiescence.wait().unwrap();
    assert_eq!(test.release(old), GC_REMOVED);
    test.packet(false, GAME_PORT);
    test.age(PUBLIC_PORT, now.wrapping_sub(TIMEOUT + 1));
    let (result, new) = test.retire(PUBLIC_PORT, now);
    assert_eq!(result, GC_RETIRED);
    let before = test.snapshot(PUBLIC_PORT);
    assert_eq!(test.release(old), GC_KEEP);
    assert_eq!(test.snapshot(PUBLIC_PORT), before);
    assert!(test.occupied(PUBLIC_PORT));
    test.quiescence.wait().unwrap();
    assert_eq!(test.release(new), GC_REMOVED);
    test.packet(false, GAME_PORT);
    eprintln!(
        "PASS {:?}: expiry, delayed capacity release and exact-generation stale batches",
        test.family
    );
}

fn publication_recovery(test: &mut GameGc) {
    let epoch = match test.family {
        Family::V4 => ALLOC_RETRY_EPOCH_V4_INDEX,
        Family::V6 => ALLOC_RETRY_EPOCH_V6_INDEX,
    };
    for phase in [ARENA_INITIALIZING, ARENA_RETIRED] {
        test.collector.take_reclaimed_families();
        test.quiescence.wait().unwrap(); // Drain readers before replacing fixture identity.
        let mut b = test.snapshot(PUBLIC_PORT);
        let generation = arena_generation(b.header);
        b.header = arena_header(generation, phase, arena_reserved(b.header));
        b.state = if phase == ARENA_INITIALIZING {
            LEASE_PENDING
        } else {
            LEASE_RETIRED
        };
        b.seen = crate::get_monotonic_coarse_sec().wrapping_sub(TIMEOUT + 1);
        test.set_snapshot(PUBLIC_PORT, b);
        let token = arena_token(
            PUBLIC_PORT,
            generation,
            if phase == ARENA_RETIRED {
                ARENA_RETIRED
            } else {
                ARENA_ACTIVE
            },
        );
        test.put_token(INTERNAL_PORT, token);
        let snapshot = test.request(
            PUBLIC_PORT,
            token,
            GC_OP_RETIRE,
            crate::get_monotonic_coarse_sec(),
        );
        assert_eq!(
            test.run_request(&snapshot),
            GC_KEEP,
            "ordinary GC cannot take over unfinished publication"
        );
        assert_eq!(test.snapshot(PUBLIC_PORT), b);
        assert!(test.occupied(PUBLIC_PORT));
        let epoch_before = test.allocator_epoch.get(&epoch, 0).unwrap();
        // Recovery drains the snapshotted publisher; release needs a later GP.
        test.quiescence.wait().unwrap();
        let mut recover = snapshot;
        recover.operation = GC_OP_RECOVER;
        assert_eq!(test.run_request(&recover), GC_RETIRED);
        assert!(test.occupied(PUBLIC_PORT));
        assert_eq!(test.collector.take_reclaimed_families(), 0);
        assert_eq!(test.allocator_epoch.get(&epoch, 0).unwrap(), epoch_before);
        test.quiescence.wait().unwrap();
        assert_eq!(test.release(recover), GC_REMOVED);
        assert_eq!(test.collector.take_reclaimed_families(), 1u8 << epoch);
        assert_eq!(test.collector.take_reclaimed_families(), 0);
        test.packet(false, GAME_PORT);
    }
    eprintln!(
        "PASS {:?}: unfinished publishers require recovery GP and post-retire GP",
        test.family
    );
}

fn promotion_without_clock_change(test: &mut GameGc) {
    let now = crate::get_monotonic_coarse_sec();
    test.age(PUBLIC_PORT, now.wrapping_sub(TIMEOUT + 1));
    assert_eq!(test.collect(PUBLIC_PORT, now), GC_REMOVED);
    test.packet(false, 53);
    assert_eq!(test.snapshot(PUBLIC_PORT).state & LEASE_LONG_LIVED, 0);
    let stamp = crate::get_monotonic_coarse_sec().wrapping_add(30);
    test.age(PUBLIC_PORT, stamp);
    test.packet(false, GAME_PORT);
    let mut b = test.snapshot(PUBLIC_PORT);
    assert_eq!(b.seen, stamp);
    assert_ne!(b.state & LEASE_LONG_LIVED, 0);
    assert_eq!(b.state & LEASE_PHASE_MASK, LEASE_ACTIVE);
    b.meta |= BINDING_FLAG_SHORT_LIVED;
    test.set_snapshot(PUBLIC_PORT, b);
    assert_eq!(
        test.collect(PUBLIC_PORT, stamp.wrapping_add(6)),
        GC_KEEP,
        "canonical class wins over delayed short metadata"
    );
    assert_eq!(test.snapshot(PUBLIC_PORT), b);
    test.packet(true, GAME_PORT);
    eprintln!(
        "PASS {:?}: unchanged-clock promotion defeats stale short timeout",
        test.family
    );
}

fn wrong_endpoint_candidate_is_not_authority(test: &mut GameGc) {
    let token = test.token(INTERNAL_PORT).unwrap();
    let before = test.snapshot(PUBLIC_PORT);
    // Simulate a candidate read from a HASH node reused by another endpoint.
    test.put_token(INTERNAL_PORT + 10, token);
    let input = udp_packet(
        test.family,
        test.family.internal_ip(),
        test.family.remote_ip(),
        INTERNAL_PORT + 10,
        GAME_PORT,
    );
    let (action, _) = test.run_input(false, &input);
    assert_eq!(
        action, 2,
        "wrong-endpoint candidate cannot borrow another mapping"
    );
    assert_eq!(test.snapshot(PUBLIC_PORT), before);
    assert_eq!(test.token(INTERNAL_PORT), Some(token));
    test.remove_token_fixture(INTERNAL_PORT + 10);
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    eprintln!(
        "PASS {:?}: recycled HASH candidate cannot translate another endpoint",
        test.family
    );
}

fn admission_continues_during_gc(test: &mut GameGc) {
    test.config_range(PUBLIC_PORT + 2);
    let now = crate::get_monotonic_coarse_sec();
    test.age(PUBLIC_PORT, now.wrapping_sub(TIMEOUT + 1));
    let (result, retired) = test.retire(PUBLIC_PORT, now);
    assert_eq!(result, GC_RETIRED);
    assert!(test.occupied(PUBLIC_PORT));
    // New and established mappings must remain usable before the retiring slot
    // completes its grace period.
    for offset in [1u16, 2] {
        let internal = INTERNAL_PORT + offset;
        let input = udp_packet(
            test.family,
            test.family.internal_ip(),
            test.family.remote_ip(),
            internal,
            GAME_PORT,
        );
        let (action, out) = test.run_input(false, &input);
        assert_eq!(action, -1, "GC waiting for grace must not close admission");
        let token = test.token(internal).unwrap();
        let public = arena_token_index(token);
        assert_ne!(public, PUBLIC_PORT);
        let udp = match test.family {
            Family::V4 => 34,
            Family::V6 => 54,
        };
        assert_eq!(&out[udp..udp + 2], &public.to_be_bytes());
        test.packet_endpoint(false, &input, internal, public);
        let inbound = udp_packet(
            test.family,
            test.family.remote_ip(),
            test.family.public_ip(),
            GAME_PORT,
            public,
        );
        test.packet_endpoint(true, &inbound, internal, public);
    }
    test.quiescence.wait().unwrap();
    assert_eq!(test.release(retired), GC_REMOVED);
    for internal in [INTERNAL_PORT + 1, INTERNAL_PORT + 2] {
        let port = arena_token_index(test.token(internal).unwrap());
        test.age(port, now.wrapping_sub(TIMEOUT + 1));
        assert_eq!(test.collect(port, now), GC_REMOVED);
    }
    test.config_range(PUBLIC_PORT);
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    eprintln!(
        "PASS {:?}: new and established mappings continue between GC retirement and release",
        test.family
    );
}

fn reservation_epoch_retirement(test: &mut GameGc) {
    let mut b = test.snapshot(PUBLIC_PORT);
    b.header = arena_header(arena_generation(b.header), ARENA_ACTIVE, 2);
    test.set_snapshot(PUBLIC_PORT, b);
    let input = test.packet_input(true, GAME_PORT);
    let (action, out) = test.run_input(true, &input);
    assert_eq!(action, -1);
    let address = match test.family {
        Family::V4 => 30..34,
        Family::V6 => 38..54,
    };
    assert_eq!(
        &out[address.clone()],
        &test.family.public_ip()[..address.len()],
        "invalid reservation must not DNAT"
    );
    assert!(test.occupied(PUBLIC_PORT));
    assert_eq!(
        test.collect(PUBLIC_PORT, crate::get_monotonic_coarse_sec()),
        GC_REMOVED
    );
    let mut free = test.snapshot(PUBLIC_PORT);
    assert_eq!(arena_phase(free.header), ARENA_FREE);
    free.header = arena_header(arena_generation(free.header), ARENA_FREE, 0);
    test.set_snapshot(PUBLIC_PORT, free);
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    eprintln!(
        "PASS {:?}: reservation epoch invalidates without premature port reuse",
        test.family
    );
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
        let mut map = PerCpuArray::<_, AllocationBackoff>::try_from(
            test.plane.bpf.map_mut(&map_name).unwrap(),
        )
        .unwrap();
        let cpus = map.get(&0, 0).unwrap().len();
        map.set(0, PerCpuValues::try_from(vec![value; cpus]).unwrap(), 0)
            .unwrap();
    };
    let input = udp_packet(
        family,
        family.internal_ip(),
        family.remote_ip(),
        INTERNAL_PORT + 1,
        GAME_PORT,
    );
    set_backoff(test, AllocationBackoff::default());
    assert!(test.occupied(PUBLIC_PORT));
    assert_eq!(test.token(INTERNAL_PORT + 1), None);
    let established = test.snapshot(PUBLIC_PORT);
    let now_ns = || {
        let ts = rustix::time::clock_gettime(rustix::time::ClockId::MonotonicCoarse);
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    };
    let before = now_ns();
    let action = test.run_input(false, &input).0;
    let after = now_ns();
    assert_eq!(action, 2, "exhausted one-port pool rejects creation");
    assert_eq!(
        test.token(INTERNAL_PORT + 1),
        None,
        "slot must be owned before an OB candidate is published"
    );
    assert_eq!(test.snapshot(PUBLIC_PORT), established);
    assert!(test.occupied(PUBLIC_PORT));
    let states =
        PerCpuArray::<_, AllocationBackoff>::try_from(test.plane.bpf.map(&map_name).unwrap())
            .unwrap()
            .get(&0, 0)
            .unwrap();
    let recorded: Vec<_> = states.iter().filter(|s| s.retry_after_ns != 0).collect();
    assert!(!recorded.is_empty());
    for state in recorded {
        assert_eq!(state.epoch, epoch);
        assert!(
            (before + ALLOC_RETRY_BACKOFF_NS..=after + ALLOC_RETRY_BACKOFF_NS)
                .contains(&state.retry_after_ns)
        );
    }
    test.config_range(PUBLIC_PORT + 1);
    let epoch = test.allocator_epoch.get(&epoch_index, 0).unwrap();
    let deadline = AllocationBackoff {
        epoch,
        retry_after_ns: u64::MAX,
    };
    set_backoff(test, deadline);
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    assert_eq!(test.run_input(false, &input).0, 2);
    assert_eq!(test.token(INTERNAL_PORT + 1), None);
    assert!(
        PerCpuArray::<_, AllocationBackoff>::try_from(test.plane.bpf.map(&map_name).unwrap())
            .unwrap()
            .get(&0, 0)
            .unwrap()
            .iter()
            .all(|s| *s == deadline)
    );
    let other = epoch_index ^ 1;
    let old = test.allocator_epoch.get(&other, 0).unwrap();
    test.allocator_epoch
        .set(other, &old.wrapping_add(1), 0)
        .unwrap();
    assert_eq!(
        test.run_input(false, &input).0,
        2,
        "other-family release cannot lift cooldown"
    );
    test.allocator_epoch
        .set(epoch_index, &epoch.wrapping_add(1), 0)
        .unwrap();
    test.packet_endpoint(false, &input, INTERNAL_PORT + 1, PUBLIC_PORT + 1);
    assert_eq!(
        arena_token_index(test.token(INTERNAL_PORT + 1).unwrap()),
        PUBLIC_PORT + 1
    );
    test.packet(false, GAME_PORT);
    test.packet(true, GAME_PORT);
    let now = crate::get_monotonic_coarse_sec();
    test.age(PUBLIC_PORT + 1, now.wrapping_sub(TIMEOUT + 1));
    assert_eq!(test.collect(PUBLIC_PORT + 1, now), GC_REMOVED);
    test.config_range(PUBLIC_PORT);
    eprintln!(
        "PASS {family:?}: actual full-pool backoff, established hits and family epoch recovery"
    );
}

#[test]
#[ignore = "requires BPF_PROG_TEST_RUN in a disposable network namespace"]
fn first_fragment_allocates_mapping() {
    for family in [Family::V4, Family::V6] {
        let test = GameGc::new(family);
        assert!(test.token(INTERNAL_PORT).is_none());
        let input = test.packet_input(false, GAME_PORT);
        // Compute the checksum over the complete translated datagram before
        // splitting it. Only the generated WAN identification is variable.
        let expected = udp_packet(
            family,
            family.public_ip(),
            family.remote_ip(),
            PUBLIC_PORT,
            GAME_PORT,
        );
        let (action, first) = test.run_input(false, &udp_fragment(family, &input, 0x1234, false));
        assert_eq!(action, -1, "{family:?} first fragment");
        let id = fragment_id(family, &first);
        assert_eq!(first, udp_fragment(family, &expected, id, false));
        let token = test.token(INTERNAL_PORT).expect("mapping published");
        assert_eq!(arena_token_index(token), PUBLIC_PORT);
        let (action, tail) = test.run_input(false, &udp_fragment(family, &input, 0x1234, true));
        assert_eq!(action, -1, "{family:?} continuation");
        assert_eq!(tail, udp_fragment(family, &expected, id, true));
        test.packet(true, GAME_PORT + 1);
        assert_eq!(test.token(INTERNAL_PORT), Some(token));
    }
}

fn fragment_cache_publication_and_pressure(test: &mut GameGc) {
    const ID: u32 = 0x1234;
    const { assert!(ID > FRAG_MAP_ENTRIES) };
    let family = test.family;
    let input = test.packet_input(false, GAME_PORT);
    let first = udp_fragment(family, &input, ID, false);
    let tail = udp_fragment(family, &input, ID, true);
    let unseen = udp_fragment(family, &input, ID + 1, false);
    let extra = udp_fragment(family, &input, ID + 2, false);
    let ingress = udp_fragment(family, &test.packet_input(true, GAME_PORT), ID, false);
    let ingress_tail = udp_fragment(family, &test.packet_input(true, GAME_PORT), ID, true);
    let map_name = format!("FRAG_OUT_V{}", family.number());
    let arena_name = format!("FRAG_ARENA_OUT_V{}", family.number());
    let ingress_name = format!("FRAG_IN_V{}", family.number());
    let ingress_arena = format!("FRAG_ARENA_IN_V{}", family.number());
    let bitmap_name = format!("FRAG_BITMAP_OUT_V{}", family.number());
    let old = crate::get_monotonic_coarse_sec()
        .checked_sub(11)
        .expect("kernel uptime exceeds fragment TTL");
    let pressure = |test: &GameGc| array_get::<u32>(&test.plane.bpf, "GC_FLAGS", 0);
    macro_rules! exercise {
        ($key:expr,$arena:ty,$public:expr,$bad:expr,$id:expr,$gc_family:expr) => {{
            let key = $key;
            let mut unseen_key = key;
            unseen_key.id = ($id)(ID + 1);
            let mut extra_key = key;
            extra_key.id = ($id)(ID + 2);
            let mut ingress_key = key;
            ingress_key.src = key.dst;
            ingress_key.dst = $public;
            let (action, out) = test.run_input(false, &first);
            assert_eq!(action, -1);
            let token: u64 = get(&test.plane.bpf, &map_name, &key).unwrap();
            let index = u32::from(arena_token_index(token));
            let published: $arena = array_get(&test.plane.bpf, &arena_name, index);
            assert_eq!(published.key, key);
            assert_eq!(published.value.ip, $public);
            assert_eq!(fragment_id(family, &out), u32::from(published.value.wan_id));
            assert_eq!(test.run_input(true, &ingress).0, -1);
            let configs: [GlobalConfig; 2] =
                [0, 1].map(|i| array_get(&test.plane.bpf, "CONFIG", i));
            for (i, c) in configs.iter().enumerate() {
                let mut changed = *c;
                match family {
                    Family::V4 => changed.frag_epoch6 = changed.frag_epoch6.wrapping_add(1),
                    Family::V6 => changed.frag_epoch4 = changed.frag_epoch4.wrapping_add(1),
                }
                array_set(&mut test.plane.bpf, "CONFIG", i as u32, changed);
            }
            assert_eq!(
                test.run_input(false, &tail).0,
                -1,
                "other-family WAN change preserves outbound tail"
            );
            let (action, incoming) = test.run_input(true, &ingress_tail);
            assert_eq!(action, -1);
            let destination = match family {
                Family::V4 => 30..34,
                Family::V6 => 38..54,
            };
            assert_eq!(
                &incoming[destination.clone()],
                &family.internal_ip()[..destination.len()],
                "other-family WAN change preserves inbound tail"
            );
            for (i, c) in configs.into_iter().enumerate() {
                array_set(&mut test.plane.bpf, "CONFIG", i as u32, c);
            }
            // A future timestamp models a delayed packet without a clock-boundary race.
            let ahead = crate::get_monotonic_coarse_sec().wrapping_add(30);
            let mut future = published;
            future.lease = pack_lease(ahead, LEASE_ACTIVE | LEASE_PUBLISH_DONE);
            array_set(&mut test.plane.bpf, &arena_name, index, future);
            assert_eq!(
                test.run_input(false, &first).0,
                -1,
                "delayed first may use a newer canonical clock"
            );
            assert_eq!(
                lease_seen(array_get::<$arena>(&test.plane.bpf, &arena_name, index).lease),
                ahead,
                "first cannot backdate canonical clock"
            );
            assert_eq!(
                test.run_input(false, &tail).0,
                -1,
                "negative signed age is not expired"
            );
            assert_eq!(
                lease_seen(array_get::<$arena>(&test.plane.bpf, &arena_name, index).lease),
                ahead,
                "tail cannot backdate canonical clock"
            );
            let mut expired = published;
            expired.lease = pack_lease(old, LEASE_ACTIVE | LEASE_PUBLISH_DONE);
            array_set(&mut test.plane.bpf, &arena_name, index, expired);
            assert_eq!(
                test.run_input(false, &tail).0,
                2,
                "expired tails cannot revive a cache slot"
            );
            assert_eq!(
                array_get::<$arena>(&test.plane.bpf, &arena_name, index),
                expired
            );
            let (action, out) = test.run_input(false, &first);
            assert_eq!(action, -1);
            let refreshed: $arena = array_get(&test.plane.bpf, &arena_name, index);
            assert_ne!(lease_seen(refreshed.lease), old);
            assert_eq!(refreshed.value.wan_id, published.value.wan_id);
            assert_eq!(fragment_id(family, &out), u32::from(published.value.wan_id));
            let (action, out) = test.run_input(false, &tail);
            assert_eq!(action, -1);
            assert_eq!(fragment_id(family, &out), u32::from(published.value.wan_id));
            for stale in [false, true] {
                test.quiescence.wait().unwrap(); // Drain readers before replacing fixture identity.
                let mut conflict = refreshed;
                conflict.value.ip = $bad;
                conflict.lease = pack_lease(
                    if stale {
                        old
                    } else {
                        crate::get_monotonic_coarse_sec().wrapping_add(30)
                    },
                    LEASE_ACTIVE | LEASE_PUBLISH_DONE,
                );
                array_set(&mut test.plane.bpf, &arena_name, index, conflict);
                array_set(&mut test.plane.bpf, "GC_FLAGS", 0, 0u32);
                assert_eq!(test.run_input(false, &first).0, 2);
                assert_eq!(
                    array_get::<$arena>(&test.plane.bpf, &arena_name, index),
                    conflict
                );
                assert_eq!(
                    pressure(test) != 0,
                    stale,
                    "only expired conflict requests recovery"
                );
            }
            test.quiescence.wait().unwrap();
            array_set(&mut test.plane.bpf, &arena_name, index, expired);
            let request = GcRequest {
                ip: [0; 16],
                port: 0,
                external_port: arena_token_index(token),
                family: $gc_family,
                now: crate::get_monotonic_coarse_sec(),
                timeout: 10,
                token,
                operation: GC_OP_RETIRE,
                _pad: 0,
            };
            assert_eq!(test.run_request(&request), GC_RETIRED);
            assert_eq!(
                arena_phase(array_get::<$arena>(&test.plane.bpf, &arena_name, index).header),
                ARENA_RETIRED
            );
            assert_eq!(get::<_, u64>(&test.plane.bpf, &map_name, &key), None);
            assert_eq!(
                test.run_input(false, &unseen).0,
                -1,
                "other fragment key publishes before old slot GP"
            );
            let other_token: u64 = get(&test.plane.bpf, &map_name, &unseen_key).unwrap();
            assert_ne!(
                arena_token_index(other_token),
                arena_token_index(token),
                "retired slot cannot be reused before GP"
            );
            assert_eq!(
                test.run_input(true, &ingress).0,
                -1,
                "ingress first publication stays open during GC"
            );
            let incoming: u64 = get(&test.plane.bpf, &ingress_name, &ingress_key).unwrap();
            let incoming_slot: $arena = array_get(
                &test.plane.bpf,
                &ingress_arena,
                u32::from(arena_token_index(incoming)),
            );
            assert_eq!(incoming_slot.key, ingress_key);
            test.packet(false, GAME_PORT);
            test.packet(true, GAME_PORT);
            test.quiescence.wait().unwrap();
            assert_eq!(test.release(request), GC_REMOVED);
            assert_eq!(test.release(request), GC_KEEP);
            assert_eq!(test.run_input(false, &first).0, -1);
            let active_token: u64 = get(&test.plane.bpf, &map_name, &key).unwrap();
            let active_index = u32::from(arena_token_index(active_token));
            let active: $arena = array_get(&test.plane.bpf, &arena_name, active_index);
            // Fill the remaining slots and indices after draining readers.
            test.quiescence.wait().unwrap();
            for slot in 0..FRAG_MAP_ENTRIES {
                let previous: $arena = array_get(&test.plane.bpf, &arena_name, slot);
                if arena_phase(previous.header) != ARENA_FREE {
                    continue;
                }
                let mut filler = active;
                filler.key.id = ($id)(slot);
                let generation = arena_generation(previous.header) + 1;
                filler.header = arena_header(generation, ARENA_ACTIVE, 0);
                filler.lease = pack_lease(
                    crate::get_monotonic_coarse_sec(),
                    LEASE_ACTIVE | LEASE_PUBLISH_DONE,
                );
                array_set(&mut test.plane.bpf, &arena_name, slot, filler);
                insert(
                    &mut test.plane.bpf,
                    &map_name,
                    filler.key,
                    arena_token(slot as u16, generation, ARENA_ACTIVE),
                );
            }
            for slot in 0..FRAG_MAP_ENTRIES / 64 {
                array_set(&mut test.plane.bpf, &bitmap_name, slot, u64::MAX);
            }
            assert_eq!(
                test.run_input(false, &extra).0,
                2,
                "full fragment pool cannot evict an active slot"
            );
            assert_eq!(get::<_, u64>(&test.plane.bpf, &map_name, &extra_key), None);
            assert_eq!(
                get::<_, u64>(&test.plane.bpf, &map_name, &key),
                Some(active_token)
            );
            assert_eq!(
                test.run_input(false, &first).0,
                -1,
                "full pool must still refresh existing key"
            );
            let (action, out) = test.run_input(false, &tail);
            assert_eq!(action, -1);
            assert_eq!(fragment_id(family, &out), u32::from(active.value.wan_id));
        }};
    }
    match family {
        Family::V4 => exercise!(
            FragKey4 {
                src: family.key4(INTERNAL_PORT).ip,
                dst: u32::from_ne_bytes(family.remote_ip()[..4].try_into().unwrap()),
                id: (ID as u16).to_be(),
                proto: 17,
                _pad: 0,
                epoch: 0
            },
            FragArena4,
            u32::from_ne_bytes(family.public_ip()[..4].try_into().unwrap()),
            0,
            |id: u32| (id as u16).to_be(),
            GC_FAMILY_FRAG_OUT4
        ),
        Family::V6 => exercise!(
            FragKey6 {
                src: family.internal_ip(),
                dst: family.remote_ip(),
                id: ID,
                proto: 17,
                _pad: [0; 3],
                epoch: 0
            },
            FragArena6,
            family.public_ip(),
            [0; 16],
            |id: u32| id,
            GC_FAMILY_FRAG_OUT6
        ),
    }
    eprintln!("PASS {family:?}: fragment identity, strict TTL, open admission and arena capacity");
}

#[test]
#[ignore = "requires isolated jumbo veth pair and FLOWCONE_TEST_JUMBO_TX/RX"]
fn long_ipv6_extension_offsets() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    const AF_PACKET: usize = 17;
    const SOCK_RAW: usize = 3;
    const SOCK_NONBLOCK: usize = 0x800;
    const SOCK_CLOEXEC: usize = 0x80000;
    const ETH_P_ALL: u16 = 3;
    fn packet_socket(iface: &str) -> OwnedFd {
        let index = crate::netlink::get_ifindex(iface).unwrap();
        // SAFETY: socket takes scalar arguments and returns a new owned descriptor.
        let fd = unsafe {
            syscalls::syscall3(
                syscalls::Sysno::socket,
                AF_PACKET,
                SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                ETH_P_ALL.to_be() as usize,
            )
        }
        .unwrap();
        // SAFETY: the successful socket call returned this unowned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let mut address = [0u8; 20];
        address[..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
        address[2..4].copy_from_slice(&ETH_P_ALL.to_be_bytes());
        address[4..8].copy_from_slice(&index.to_ne_bytes());
        // SAFETY: the initialized sockaddr_ll buffer remains valid through bind.
        unsafe {
            syscalls::syscall3(
                syscalls::Sysno::bind,
                fd.as_raw_fd() as usize,
                address.as_ptr() as usize,
                address.len(),
            )
        }
        .unwrap();
        fd
    }
    fn mac(iface: &str) -> Vec<u8> {
        std::fs::read_to_string(format!("/sys/class/net/{iface}/address"))
            .unwrap()
            .trim()
            .split(':')
            .map(|byte| u8::from_str_radix(byte, 16).unwrap())
            .collect()
    }
    fn extend(packet: &[u8]) -> Vec<u8> {
        let mut result = packet[..54].to_vec();
        let next = result[20];
        result[20] = 0;
        let length = u16::from_be_bytes(result[18..20].try_into().unwrap()) + 4096;
        result[18..20].copy_from_slice(&length.to_be_bytes());
        let mut headers = [0u8; 4096];
        headers[0] = 43;
        headers[1] = 255;
        for index in 0..8 {
            headers[2 + index * 255] = 0x1e;
            headers[3 + index * 255] = 253;
        }
        headers[2042] = 1;
        headers[2043] = 4;
        headers[2048] = next;
        headers[2049] = 255;
        headers[2050] = 253; // Unknown Routing Type with Segments Left zero.
        result.extend_from_slice(&headers);
        result.extend_from_slice(&packet[54..]);
        result
    }
    fn udp_checksum(packet: &[u8], udp: &[u8]) {
        let mut pseudo = packet[22..54].to_vec();
        pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(udp);
        assert_eq!(checksum(&pseudo), u16::MAX);
    }
    let tx_name = std::env::var("FLOWCONE_TEST_JUMBO_TX").unwrap();
    let rx_name = std::env::var("FLOWCONE_TEST_JUMBO_RX").unwrap();
    let tx = packet_socket(&tx_name);
    let rx = packet_socket(&rx_name);
    let tx_mac = mac(&tx_name);
    let rx_mac = mac(&rx_name);
    let mut test = GameGc::new(Family::V6);
    test.plane.iface = tx_name;
    test.plane.attach(false, false).unwrap();
    let send = |inbound: bool, input: &[u8]| {
        let mut packet = input.to_vec();
        let (source, destination, socket) = if inbound {
            (&rx_mac, &tx_mac, &rx)
        } else {
            (&tx_mac, &rx_mac, &tx)
        };
        packet[..6].copy_from_slice(destination);
        packet[6..12].copy_from_slice(source);
        assert_eq!(
            rustix::net::send(socket, &packet, rustix::net::SendFlags::empty()).unwrap(),
            packet.len()
        );
    };
    let run = |input: &[u8]| {
        send(false, input);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let mut output = vec![0u8; 9000];
            match rustix::net::recv(&rx, &mut output, rustix::net::RecvFlags::empty()) {
                Ok((length, _)) => {
                    output.truncate(length);
                    if output.len() == input.len()
                        && output.get(12..14) == Some(&[0x86, 0xdd])
                        && output.get(38..54) == input.get(38..54)
                    {
                        return (-1, output);
                    }
                }
                Err(rustix::io::Errno::AGAIN) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "jumbo packet not delivered"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(error) => panic!("receive jumbo packet: {error}"),
            }
        }
    };
    let warm_input = udp_packet(
        Family::V6,
        Family::V6.internal_ip(),
        Family::V6.remote_ip(),
        INTERNAL_PORT + 9,
        GAME_PORT,
    );
    let (_, warm_output) = run(&warm_input);
    assert_eq!(
        &warm_output[22..38],
        &Family::V6.public_ip(),
        "short raw packet exercises the TC egress hook"
    );
    assert_eq!(
        test.collect(
            PUBLIC_PORT,
            crate::get_monotonic_coarse_sec().wrapping_add(TIMEOUT + 1)
        ),
        GC_REMOVED
    );
    let input = test.packet_input(false, GAME_PORT);
    let cold = extend(&input);
    let (action, output) = run(&cold);
    assert_eq!(action, -1);
    assert_eq!(&output[22..38], &Family::V6.public_ip());
    assert_eq!(&output[4150..4152], &PUBLIC_PORT.to_be_bytes());
    assert_eq!(&output[54..4150], &cold[54..4150]);
    udp_checksum(&output, &output[4150..]);
    let first = extend(&udp_fragment(Family::V6, &input, 0x12345678, false));
    let tail = extend(&udp_fragment(Family::V6, &input, 0x12345678, true));
    let (action, first_out) = run(&first);
    assert_eq!(action, -1);
    let (action, tail_out) = run(&tail);
    assert_eq!(action, -1);
    assert_eq!(&first_out[22..38], &Family::V6.public_ip());
    assert_eq!(&tail_out[22..38], &Family::V6.public_ip());
    assert_eq!(&first_out[4154..4158], &tail_out[4154..4158]);
    assert_eq!(&first_out[4158..4160], &PUBLIC_PORT.to_be_bytes());
    let mut udp = first_out[4158..].to_vec();
    udp.extend_from_slice(&tail_out[4158..]);
    udp_checksum(&first_out, &udp);
    let receiver = std::net::UdpSocket::bind((
        std::net::Ipv6Addr::from(Family::V6.internal_ip()),
        INTERNAL_PORT,
    ))
    .unwrap();
    receiver
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let incoming = test.packet_input(true, GAME_PORT);
    for is_tail in [false, true] {
        send(
            true,
            &extend(&udp_fragment(Family::V6, &incoming, 0x23456789, is_tail)),
        );
    }
    let mut payload = [0u8; 64];
    let received = receiver.recv(&mut payload).unwrap();
    assert_eq!(
        &payload[..received],
        &incoming[62..],
        "DNAT fragments reassemble and reach the internal UDP socket"
    );
    test.plane.detach();
    eprintln!(
        "PASS V6: extension offsets above 4095 survive cold allocation and both fragment directions"
    );
}

fn checksum_translation_edges(test: &GameGc) {
    for inbound in [false, true] {
        let original = test.packet_input(inbound, GAME_PORT);
        let udp = if matches!(test.family, Family::V4) {
            34
        } else {
            54
        };
        if matches!(test.family, Family::V4) {
            let mut zero = original.clone();
            zero[udp + 6..udp + 8].fill(0);
            let (action, output) = test.run_input(inbound, &zero);
            assert_eq!(action, -1);
            assert_eq!(&output[udp + 6..udp + 8], &[0, 0]);
            assert_eq!(checksum(&output[14..34]), u16::MAX);
        }
        let mut input = original.clone();
        let mut translated = original;
        let (address, port, ip) = match test.family {
            Family::V4 => (
                if inbound { 30..34 } else { 26..30 },
                if inbound { 36 } else { 34 },
                if inbound {
                    test.family.internal_ip()
                } else {
                    test.family.public_ip()
                },
            ),
            Family::V6 => (
                if inbound { 38..54 } else { 22..38 },
                if inbound { 56 } else { 54 },
                if inbound {
                    test.family.internal_ip()
                } else {
                    test.family.public_ip()
                },
            ),
        };
        translated[address.clone()].copy_from_slice(&ip[..address.len()]);
        translated[port..port + 2]
            .copy_from_slice(&if inbound { INTERNAL_PORT } else { PUBLIC_PORT }.to_be_bytes());
        translated[udp + 6..udp + 8].fill(0);
        let pseudo = |packet: &[u8]| {
            let mut bytes = if udp == 34 {
                packet[26..34].to_vec()
            } else {
                packet[22..54].to_vec()
            };
            if udp == 34 {
                bytes.extend_from_slice(&[0, 17, 0, 32]);
            } else {
                bytes.extend_from_slice(&[0, 0, 0, 32, 0, 0, 0, 17]);
            }
            bytes.extend_from_slice(&packet[udp..]);
            bytes
        };
        let word = (0..=u16::MAX)
            .find(|word| {
                translated[udp + 8..udp + 10].copy_from_slice(&word.to_be_bytes());
                checksum(&pseudo(&translated)) == u16::MAX
            })
            .unwrap();
        input[udp + 8..udp + 10].copy_from_slice(&word.to_be_bytes());
        input[udp + 6..udp + 8].fill(0);
        let before = checksum(&pseudo(&input));
        input[udp + 6..udp + 8].copy_from_slice(&before.to_be_bytes());
        let (action, output) = test.run_input(inbound, &input);
        assert_eq!(action, -1);
        assert_eq!(
            &output[udp + 6..udp + 8],
            &u16::MAX.to_be_bytes(),
            "computed UDP zero must be mangled"
        );
        assert_eq!(checksum(&pseudo(&output)), u16::MAX);
    }
}

#[test]
#[ignore = "requires isolated checksum veth pair and FLOWCONE_TEST_CSUM_TX/RX"]
fn udp_socket_checksum_roundtrip() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;
    fn bind_device(socket: &UdpSocket, device: &str) {
        const SOL_SOCKET: usize = 1;
        const SO_BINDTODEVICE: usize = 25;
        let name = std::ffi::CString::new(device).unwrap();
        // SAFETY: the socket and terminated device name remain valid through setsockopt.
        unsafe {
            syscalls::syscall5(
                syscalls::Sysno::setsockopt,
                socket.as_raw_fd() as usize,
                SOL_SOCKET,
                SO_BINDTODEVICE,
                name.as_ptr() as usize,
                name.as_bytes_with_nul().len(),
            )
        }
        .unwrap();
    }
    let tx = std::env::var("FLOWCONE_TEST_CSUM_TX").unwrap();
    let rx = std::env::var("FLOWCONE_TEST_CSUM_RX").unwrap();
    for family in [Family::V4, Family::V6] {
        let address = |ip: [u8; 16], port| {
            SocketAddr::new(
                match family {
                    Family::V4 => IpAddr::V4(Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])),
                    Family::V6 => IpAddr::V6(Ipv6Addr::from(ip)),
                },
                port,
            )
        };
        let mut test = GameGc::new(family);
        test.plane.iface = tx.clone();
        test.plane.attach(false, false).unwrap();
        let server = UdpSocket::bind(address(family.remote_ip(), GAME_PORT)).unwrap();
        let client = UdpSocket::bind(address(family.internal_ip(), INTERNAL_PORT)).unwrap();
        bind_device(&server, &rx);
        bind_device(&client, &tx);
        for socket in [&server, &client] {
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
        }
        let payload = b"flowcone checksum socket roundtrip";
        client
            .send_to(payload, address(family.remote_ip(), GAME_PORT))
            .unwrap();
        let mut received = [0; 128];
        let (length, source) = server.recv_from(&mut received).unwrap();
        assert_eq!(source, address(family.public_ip(), PUBLIC_PORT));
        assert_eq!(&received[..length], payload);
        server.send_to(&received[..length], source).unwrap();
        let (length, source) = client.recv_from(&mut received).unwrap();
        assert_eq!(source, address(family.remote_ip(), GAME_PORT));
        assert_eq!(&received[..length], payload);
        eprintln!(
            "PASS {family:?}: device-bound UDP sockets receive translated checksums in both directions"
        );
    }
}

#[test]
#[ignore = "requires root and disposable netns"]
fn encapsulation_and_packet_bounds() {
    for family in [Family::V4, Family::V6] {
        let mut test = GameGc::new(family);
        test.packet(false, GAME_PORT);
        for inbound in [false, true] {
            for index in [0, 1] {
                let mut cfg: GlobalConfig = array_get(&test.plane.bpf, "CONFIG", index);
                cfg.l2_len = 14;
                array_set(&mut test.plane.bpf, "CONFIG", index, cfg);
            }
            let packet = test.packet_input(inbound, GAME_PORT);
            let (_, expected) = test.run_input(inbound, &packet);
            let proto = &packet[12..14];
            for kind in ["ethernet", "vlan", "qinq", "pppoe", "raw"] {
                let mut frame = packet[..12].to_vec();
                let raw = kind == "raw";
                match kind {
                    "ethernet" => frame.extend_from_slice(proto),
                    "vlan" => {
                        frame.extend_from_slice(&[0x81, 0, 0, 7]);
                        frame.extend_from_slice(proto);
                    }
                    "qinq" => {
                        frame.extend_from_slice(&[0x88, 0xa8, 0, 9, 0x81, 0, 0, 7]);
                        frame.extend_from_slice(proto);
                    }
                    "pppoe" => {
                        frame.extend_from_slice(&[0x88, 0x64, 0x11, 0, 0, 1]);
                        frame.extend_from_slice(&((packet.len() - 12) as u16).to_be_bytes());
                        frame.extend_from_slice(if family.number() == 4 {
                            &[0, 0x21]
                        } else {
                            &[0, 0x57]
                        });
                    }
                    "raw" => frame.clear(),
                    _ => unreachable!(),
                }
                let ip = frame.len();
                frame.extend_from_slice(&packet[14..]);
                for index in [0, 1] {
                    let mut cfg: GlobalConfig = array_get(&test.plane.bpf, "CONFIG", index);
                    cfg.l2_len = if raw { 0 } else { 14 };
                    array_set(&mut test.plane.bpf, "CONFIG", index, cfg);
                }
                let (action, output) = test.run_input(inbound, &frame);
                assert_eq!(action, -1, "{family:?} {kind}");
                assert_eq!(&output[..ip], &frame[..ip]);
                assert_eq!(
                    &output[ip..],
                    &expected[14..],
                    "{family:?} {kind} translation"
                );
                // TEST_RUN validates the synthetic skb before invoking BPF;
                // short IP inputs may be rejected by the kernel itself.
                let name = if inbound {
                    "flowcone_tcx_ingress_a"
                } else {
                    "flowcone_tcx_egress_a"
                };
                let program: &SchedClassifier =
                    test.plane.bpf.program(name).unwrap().try_into().unwrap();
                let mut rejected = 0;
                let mut checked = 0;
                for length in 14..frame.len() {
                    let truncated = &frame[..length];
                    let mut output = vec![0; length + 64];
                    let result = match program.test_run(TestRunOptions {
                        data_in: Some(truncated),
                        data_out: Some(&mut output),
                        ..Default::default()
                    }) {
                        Ok(result) => result,
                        Err(aya::programs::ProgramError::SyscallError(error))
                            if error.io_error.raw_os_error() == Some(22) =>
                        {
                            rejected += 1;
                            continue;
                        }
                        Err(error) => panic!("{family:?} {kind} length={length}: {error}"),
                    };
                    output.truncate(result.data_size_out as usize);
                    // NAT requires complete IP/UDP headers, but leaves payload
                    // validity to the stack. A short payload must not affect
                    // the header rewrite or cause a read beyond packet bounds.
                    let required = ip + if family.number() == 4 { 28 } else { 48 };
                    let mut wanted = truncated.to_vec();
                    if length >= required {
                        wanted[ip..].copy_from_slice(&expected[14..14 + length - ip]);
                    }
                    assert_eq!(output, wanted, "{family:?} {kind} truncated at {length}");
                    checked += 1;
                }
                eprintln!(
                    "BOUNDS family={family:?} kind={kind} inbound={inbound} checked={checked} kernel_rejected={rejected}"
                );
            }
        }
    }
}

#[test]
#[ignore = "requires root and a disposable network namespace"]
fn ipv6_checksum_cache_tracks_address_and_slot_generation() {
    let mut test = GameGc::new(Family::V6);
    let mut generation = 0;
    let mut last_deltas = None;
    for suffix in 2..=5 {
        let mut lan = Family::V6.internal_ip();
        lan[15] = suffix;
        let mut wan = Family::V6.public_ip();
        // Changing both suffixes by the same amount would keep the delta constant.
        wan[15] = 3 * suffix + 16;
        for index in [0, 1] {
            let mut cfg: GlobalConfig = array_get(&test.plane.bpf, "CONFIG", index);
            cfg.wan_ip6 = wan;
            cfg.frag_epoch6 += 1;
            array_set(&mut test.plane.bpf, "CONFIG", index, cfg);
        }
        let request = udp_packet(
            Family::V6,
            lan,
            Family::V6.remote_ip(),
            INTERNAL_PORT,
            GAME_PORT,
        );
        let expected = udp_packet(
            Family::V6,
            wan,
            Family::V6.remote_ip(),
            PUBLIC_PORT,
            GAME_PORT,
        );
        for _ in 0..2 {
            let (action, translated) = test.run_input(false, &request);
            assert_eq!(action, -1);
            // Independent whole-packet construction includes UDP checksum.
            assert_eq!(translated, expected);
        }
        let inbound = udp_packet(
            Family::V6,
            Family::V6.remote_ip(),
            wan,
            GAME_PORT,
            PUBLIC_PORT,
        );
        let expected = udp_packet(
            Family::V6,
            Family::V6.remote_ip(),
            lan,
            GAME_PORT,
            INTERNAL_PORT,
        );
        let (action, translated) = test.run_input(true, &inbound);
        assert_eq!(action, -1);
        assert_eq!(translated, expected);
        let slot: PortArena6 =
            array_get(&test.plane.bpf, &test.arena_name(), u32::from(PUBLIC_PORT));
        assert!(arena_generation(slot.header) > generation);
        generation = arena_generation(slot.header);
        let deltas = (slot.binding.inbound_csum_diff, slot.outbound_csum_diff);
        assert_ne!(last_deltas, Some(deltas));
        last_deltas = Some(deltas);
        assert_eq!(
            slot.binding.inbound_csum_diff,
            flowcone_common::ipv6_checksum_diff(&wan, &lan)
        );
        assert_eq!(
            slot.outbound_csum_diff,
            flowcone_common::ipv6_checksum_diff(&lan, &wan)
        );
        let now = crate::get_monotonic_coarse_sec();
        test.age(PUBLIC_PORT, now.wrapping_sub(TIMEOUT + 1));
        assert_eq!(test.collect(PUBLIC_PORT, now), GC_REMOVED);
        // Neither direction may inherit these values on the next incarnation.
        let mut slot: PortArena6 =
            array_get(&test.plane.bpf, &test.arena_name(), u32::from(PUBLIC_PORT));
        slot.binding.inbound_csum_diff = 0xdead_beef;
        slot.outbound_csum_diff = 0xfeed_face;
        let arena = test.arena_name();
        array_set(&mut test.plane.bpf, &arena, u32::from(PUBLIC_PORT), slot);
    }
}

#[test]
#[ignore = "requires root and a disposable network namespace"]
fn preserved_ports_remain_endpoint_independent() {
    for family in [Family::V4, Family::V6] {
        let mut test = GameGc::new(family);
        test.config_range(INTERNAL_PORT);
        let outbound = test.packet_input(false, GAME_PORT);
        let (action, translated) = test.run_input(false, &outbound);
        assert_eq!(action, -1);
        let udp = if matches!(family, Family::V4) { 34 } else { 54 };
        assert_eq!(&translated[udp..udp + 2], &INTERNAL_PORT.to_be_bytes());
        match family {
            Family::V4 => {
                let owned: PortArena4 = array_get(
                    &test.plane.bpf,
                    &test.arena_name(),
                    u32::from(INTERNAL_PORT),
                );
                assert_eq!(u16::from_be(owned.binding.port), INTERNAL_PORT);
            }
            Family::V6 => {
                let owned: PortArena6 = array_get(
                    &test.plane.bpf,
                    &test.arena_name(),
                    u32::from(INTERNAL_PORT),
                );
                assert_eq!(u16::from_be(owned.binding.port), INTERNAL_PORT);
            }
        }
        // Repeated packets retain the same mapping for this endpoint.
        let (_, again) = test.run_input(false, &outbound);
        assert_eq!(&again[udp..udp + 2], &INTERNAL_PORT.to_be_bytes());
        // Another endpoint using this source port must receive its own mapping.
        let mut other_ip = family.internal_ip();
        if matches!(family, Family::V4) {
            other_ip[3] = 3;
        } else {
            other_ip[15] = 3;
        }
        let alternate = udp_packet(
            family,
            other_ip,
            family.remote_ip(),
            INTERNAL_PORT,
            GAME_PORT,
        );
        let (action, second) = test.run_input(false, &alternate);
        assert_eq!(action, -1);
        let second_port = u16::from_be_bytes(second[udp..udp + 2].try_into().unwrap());
        assert_ne!(second_port, INTERNAL_PORT);
        let inbound = udp_packet(
            family,
            family.remote_ip(),
            family.public_ip(),
            GAME_PORT,
            second_port,
        );
        let (action, restored) = test.run_input(true, &inbound);
        assert_eq!(action, -1);
        let (address, port_offset) = if matches!(family, Family::V4) {
            (30..34, udp + 2)
        } else {
            (38..54, udp + 2)
        };
        assert_eq!(
            &restored[address],
            &other_ip[..if matches!(family, Family::V4) { 4 } else { 16 }]
        );
        assert_eq!(
            &restored[port_offset..port_offset + 2],
            &INTERNAL_PORT.to_be_bytes()
        );
        eprintln!(
            "PASS {:?}: preserved port remains stable and colliding endpoint maps independently",
            family
        );
    }
}

#[test]
#[ignore = "requires root, disposable network namespace and rebuilt embedded BPF"]
fn embedded_bpf_game_udp_gc_regressions() {
    for family in [Family::V4, Family::V6] {
        let mut test = GameGc::new(family);
        canonical_refresh_and_candidates(&mut test);
        checksum_translation_edges(&test);
        icmp_quote_translation(&test);
        expiry_reuse_and_stale_release(&mut test);
        publication_recovery(&mut test);
        promotion_without_clock_change(&mut test);
        wrong_endpoint_candidate_is_not_authority(&mut test);
        admission_continues_during_gc(&mut test);
        reservation_epoch_retirement(&mut test);
        allocation_backoff_preserves_hits(&mut test);
        fragment_cache_publication_and_pressure(&mut test);
    }
}

// No program runs while these fixtures are written. Callers drain readers before
// replacing a slot identity; bitmap bits remain only allocation hints.
fn seed_collector_slot(
    test: &mut GameGc,
    public: u16,
    internal: u16,
    generation: u64,
    seen: u32,
    phase: u64,
) -> GcRequest {
    let name = test.arena_name();
    let header = arena_header(generation, phase, 0);
    let token = arena_token(public, generation, ARENA_ACTIVE);
    macro_rules! seed {
        ($ty:ty) => {{
            let mut slot: $ty = array_get(&test.plane.bpf, &name, u32::from(PUBLIC_PORT));
            slot.header = header;
            slot.binding.port = internal.to_be();
            slot.binding.meta = 0;
            slot.binding.last_seen = seen;
            slot.binding.lease_state = if phase == ARENA_INITIALIZING {
                LEASE_PENDING | LEASE_LONG_LIVED
            } else {
                LEASE_ACTIVE | LEASE_LONG_LIVED | LEASE_PUBLISH_DONE
            };
            array_set(&mut test.plane.bpf, &name, u32::from(public), slot);
        }};
    }
    match test.family {
        Family::V4 => seed!(PortArena4),
        Family::V6 => seed!(PortArena6),
    }
    test.put_token(internal, token);
    let (even, word, mask) = port_to_bitmap_coords(public);
    let bitmap = format!(
        "BITMAP_{}_V{}",
        if even { "EVEN" } else { "ODD" },
        test.family.number()
    );
    let value = array_get::<u64>(&test.plane.bpf, &bitmap, word) | mask;
    array_set(&mut test.plane.bpf, &bitmap, word, value);
    test.request(public, token, GC_OP_RETIRE, seen)
}

#[test]
#[ignore = "requires root, disposable netns and rebuilt embedded BPF"]
fn embedded_bpf_gc_batch_regressions() {
    for family in [Family::V4, Family::V6] {
        let mut test = GameGc::new(family);
        test.packet(false, GAME_PORT);
        test.config_range(PUBLIC_PORT + 8);
        test.quiescence.wait().unwrap();
        let now = crate::get_monotonic_coarse_sec();
        let old = now.wrapping_sub(TIMEOUT + 1);
        let mut expired =
            seed_collector_slot(&mut test, PUBLIC_PORT, INTERNAL_PORT, 1, old, ARENA_ACTIVE);
        expired.now = now;
        let fresh = seed_collector_slot(
            &mut test,
            PUBLIC_PORT + 1,
            INTERNAL_PORT + 1,
            1,
            now,
            ARENA_ACTIVE,
        );
        let initializing = seed_collector_slot(
            &mut test,
            PUBLIC_PORT + 2,
            INTERNAL_PORT + 2,
            1,
            old,
            ARENA_INITIALIZING,
        );
        let mut expired_last = seed_collector_slot(
            &mut test,
            PUBLIC_PORT + 3,
            INTERNAL_PORT + 3,
            1,
            old,
            ARENA_ACTIVE,
        );
        expired_last.now = now;
        let mut wrong_generation = fresh;
        wrong_generation.token = arena_token(PUBLIC_PORT + 1, 2, ARENA_ACTIVE);
        let mut unsupported = fresh;
        unsupported.family = u32::MAX;
        assert!(test.collector.run_batch(&[]).is_err());
        assert!(
            test.collector
                .run_batch(&vec![fresh; GC_BATCH_CAPACITY + 1])
                .is_err()
        );

        let mut requests = vec![fresh; GC_BATCH_CAPACITY];
        requests[0] = expired;
        requests[1] = unsupported;
        requests[2] = wrong_generation;
        requests[3] = initializing;
        requests[GC_BATCH_CAPACITY - 1] = expired_last;
        let results = test.collector.run_batch(&requests).unwrap();
        let mut expected = vec![GC_KEEP; GC_BATCH_CAPACITY];
        expected[0] = GC_RETIRED;
        expected[1] = GC_RETRY;
        expected[GC_BATCH_CAPACITY - 1] = GC_RETIRED;
        assert_eq!(
            &results[..requests.len()],
            expected,
            "one RETRY cannot stop later batch items"
        );
        assert!(test.occupied(PUBLIC_PORT));
        assert!(test.occupied(PUBLIC_PORT + 3));
        assert_eq!(
            arena_phase(test.snapshot(PUBLIC_PORT + 2).header),
            ARENA_INITIALIZING
        );
        let surviving = udp_packet(
            family,
            family.internal_ip(),
            family.remote_ip(),
            INTERNAL_PORT + 1,
            GAME_PORT,
        );
        test.packet_endpoint(false, &surviving, INTERNAL_PORT + 1, PUBLIC_PORT + 1);
        let new_internal = INTERNAL_PORT + 5;
        let new_input = udp_packet(
            family,
            family.internal_ip(),
            family.remote_ip(),
            new_internal,
            GAME_PORT,
        );
        let (action, _) = test.run_input(false, &new_input);
        assert_eq!(
            action, -1,
            "new mapping remains available before retirement GP"
        );
        let new_public = arena_token_index(test.token(new_internal).unwrap());
        assert_ne!(new_public, PUBLIC_PORT);
        assert_ne!(new_public, PUBLIC_PORT + 3);

        test.quiescence.wait().unwrap();
        let releases: Vec<_> = [expired, expired_last]
            .into_iter()
            .map(|mut request| {
                request.operation = GC_OP_RELEASE;
                request.token = arena_token_with_phase(request.token, ARENA_RETIRED);
                request
            })
            .collect();
        test.collector.take_reclaimed_families();
        assert_eq!(
            &test.collector.run_batch(&releases).unwrap()[..releases.len()],
            [GC_REMOVED, GC_REMOVED]
        );
        assert_eq!(
            test.collector.take_reclaimed_families(),
            1 << (family.number() == 6) as u8
        );
        assert!(!test.occupied(PUBLIC_PORT));
        assert!(!test.occupied(PUBLIC_PORT + 3));
        test.packet_endpoint(false, &surviving, INTERNAL_PORT + 1, PUBLIC_PORT + 1);
        test.packet_endpoint(false, &new_input, new_internal, new_public);

        let mut next =
            seed_collector_slot(&mut test, PUBLIC_PORT, INTERNAL_PORT, 2, old, ARENA_ACTIVE);
        next.now = now;
        assert_eq!(
            &test.collector.run_batch(&[next]).unwrap()[..1],
            [GC_RETIRED]
        );
        let retired_new = test.snapshot(PUBLIC_PORT);
        assert_eq!(
            &test.collector.run_batch(&releases).unwrap()[..releases.len()],
            [GC_KEEP, GC_KEEP]
        );
        assert_eq!(test.snapshot(PUBLIC_PORT), retired_new);
        assert!(
            test.occupied(PUBLIC_PORT),
            "old release cannot free the retired successor"
        );
        test.quiescence.wait().unwrap();
        next.operation = GC_OP_RELEASE;
        assert_eq!(
            &test.collector.run_batch(&[next]).unwrap()[..1],
            [GC_REMOVED]
        );

        let marker = GcRequest {
            family: 0,
            operation: GC_OP_BATCH,
            ..Default::default()
        };
        for count in [0, GC_BATCH_CAPACITY as u32 + 1] {
            let page = GcBatchPage {
                count,
                ..Default::default()
            };
            test.batch_page.set(0, &page, 0).unwrap();
            assert_eq!(test.run_request(&marker), GC_RETRY);
            let page = test.batch_page.get(&0, 0).unwrap();
            assert!(page.results.iter().all(|&status| status == GC_RETRY));
        }
        eprintln!(
            "PASS {family:?}: mixed batch progress, exact-generation release and batch boundaries"
        );
    }
}

fn allocator_range(test: &mut GameGc, min: u16, max: u16) {
    for index in [0, 1] {
        let mut config: GlobalConfig = array_get(&test.plane.bpf, "CONFIG", index);
        match test.family {
            Family::V4 => {
                config.min_port4 = min;
                config.max_port4 = max;
            }
            Family::V6 => {
                config.min_port6 = min;
                config.max_port6 = max;
            }
        }
        array_set(&mut test.plane.bpf, "CONFIG", index, config);
    }
    let family = if test.family.number() == 4 {
        ALLOC_RETRY_EPOCH_V4_INDEX
    } else {
        ALLOC_RETRY_EPOCH_V6_INDEX
    };
    let epoch = test.allocator_epoch.get(&family, 0).unwrap();
    test.allocator_epoch
        .set(family, &epoch.wrapping_add(1), 0)
        .unwrap();
}

fn allocator_bit(test: &mut GameGc, port: u16, occupied: bool) {
    let (even, word, mask) = port_to_bitmap_coords(port);
    let name = format!(
        "BITMAP_{}_V{}",
        if even { "EVEN" } else { "ODD" },
        test.family.number()
    );
    let previous: u64 = array_get(&test.plane.bpf, &name, word);
    array_set(
        &mut test.plane.bpf,
        &name,
        word,
        if occupied {
            previous | mask
        } else {
            previous & !mask
        },
    );
}

fn allocator_free_fixture(test: &mut GameGc, port: u16) {
    let mut slot = test.snapshot(port);
    slot.header = arena_header(arena_generation(slot.header), ARENA_FREE, 0);
    test.set_snapshot(port, slot);
    allocator_bit(test, port, false);
}

#[test]
#[ignore = "requires root, disposable netns and rebuilt embedded BPF"]
fn near_full_allocator_regressions() {
    for family in [Family::V4, Family::V6] {
        for partial in [false, true] {
            let mut test = GameGc::new(family);
            test.packet(false, GAME_PORT);
            let now = crate::get_monotonic_coarse_sec();
            for offset in 0..512u16 {
                let internal = if offset == 0 {
                    INTERNAL_PORT
                } else {
                    46_000 + offset
                };
                seed_collector_slot(
                    &mut test,
                    PUBLIC_PORT + offset,
                    internal,
                    1,
                    now,
                    ARENA_ACTIVE,
                );
            }
            let min = PUBLIC_PORT + u16::from(partial);
            let max = PUBLIC_PORT + 511 - u16::from(partial);
            allocator_range(&mut test, min, max);
            test.quiescence.wait().unwrap();
            let free = max;
            test.remove_token_fixture(46_000 + (free - PUBLIC_PORT));
            allocator_free_fixture(&mut test, free);
            if partial {
                allocator_free_fixture(&mut test, PUBLIC_PORT);
                allocator_free_fixture(&mut test, PUBLIC_PORT + 511);
            }
            // False-zero hints cannot grant ownership of occupied candidates.
            allocator_bit(&mut test, INTERNAL_PORT + 1, false);
            allocator_bit(&mut test, INTERNAL_PORT + 3, false);
            let owners: Vec<_> = (min..=max).map(|p| (p, test.snapshot(p))).collect();
            let input = udp_packet(
                family,
                family.internal_ip(),
                family.remote_ip(),
                INTERNAL_PORT + 1,
                GAME_PORT,
            );
            test.packet_endpoint(false, &input, INTERNAL_PORT + 1, free);
            assert_eq!(
                arena_token_index(test.token(INTERNAL_PORT + 1).unwrap()),
                free
            );
            for (port, owner) in owners {
                if port != free {
                    assert_eq!(test.snapshot(port), owner, "occupied slot {port} changed");
                }
            }
            let input = udp_packet(
                family,
                family.internal_ip(),
                family.remote_ip(),
                INTERNAL_PORT + 2,
                GAME_PORT,
            );
            assert_eq!(
                test.run_input(false, &input).0,
                2,
                "full range rejects creation"
            );
            assert_eq!(test.token(INTERNAL_PORT + 2), None);
            let name = format!("ALLOC_BACKOFF_V{}", family.number());
            let states =
                PerCpuArray::<_, AllocationBackoff>::try_from(test.plane.bpf.map(&name).unwrap())
                    .unwrap()
                    .get(&0, 0)
                    .unwrap();
            assert!(
                states.iter().any(|s| s.retry_after_ns != 0),
                "completed empty scan must record backoff"
            );
            if !partial {
                test.packet(false, GAME_PORT);
                test.packet(true, GAME_PORT);
            }
            let established = udp_packet(
                family,
                family.internal_ip(),
                family.remote_ip(),
                INTERNAL_PORT + 1,
                GAME_PORT,
            );
            test.packet_endpoint(false, &established, INTERNAL_PORT + 1, free);
            assert!(free >= min && free <= max);
            eprintln!(
                "PASS {family:?}: near-full allocation, false hints, partial={partial}, free_port={free}"
            );
        }
    }
}

#[test]
#[ignore = "requires root and disposable netns"]
fn concurrent_allocator_stress() {
    use std::{sync::Barrier, time::Instant};
    for family in [Family::V4, Family::V6] {
        for workers in [2usize, 8] {
            let mut test = GameGc::new(family);
            test.packet(false, GAME_PORT);
            allocator_range(&mut test, 45000, 45127);
            for port in 45001..=45127 {
                allocator_free_fixture(&mut test, port);
            }
            for round in 0..16u16 {
                let program: &SchedClassifier = test
                    .plane
                    .bpf
                    .program("flowcone_tcx_egress_a")
                    .unwrap()
                    .try_into()
                    .unwrap();
                let handles: Vec<_> = (0..workers)
                    .map(|_| {
                        SchedClassifier::from_program_info(
                            program.info().unwrap(),
                            "concurrent_alloc".into(),
                        )
                        .unwrap()
                    })
                    .collect();
                let barrier = Barrier::new(workers);
                let start = Instant::now();
                let results = std::thread::scope(|scope| {
                    let jobs: Vec<_> = handles
                        .into_iter()
                        .enumerate()
                        .map(|(worker, program)| {
                            let barrier = &barrier;
                            scope.spawn(move || {
                                let source = 20000 + round * 8 + worker as u16;
                                let input = udp_packet(
                                    family,
                                    family.internal_ip(),
                                    family.remote_ip(),
                                    source,
                                    GAME_PORT,
                                );
                                let mut output = vec![0; input.len() + 64];
                                barrier.wait();
                                let result = program
                                    .test_run(TestRunOptions {
                                        data_in: Some(&input),
                                        data_out: Some(&mut output),
                                        ..Default::default()
                                    })
                                    .unwrap();
                                assert_eq!(result.return_value as i32, -1);
                                let offset = if family.number() == 4 { 34 } else { 54 };
                                (
                                    source,
                                    u16::from_be_bytes(
                                        output[offset..offset + 2].try_into().unwrap(),
                                    ),
                                    result.duration.as_nanos(),
                                )
                            })
                        })
                        .collect();
                    jobs.into_iter()
                        .map(|j| j.join().unwrap())
                        .collect::<Vec<_>>()
                });
                let mut ports = std::collections::BTreeSet::new();
                for &(source, port, _) in &results {
                    assert!((45001..=45127).contains(&port));
                    assert!(ports.insert(port), "duplicate concurrent port");
                    assert_eq!(arena_token_index(test.token(source).unwrap()), port);
                    assert_eq!(test.snapshot(port).port, source.to_be());
                }
                eprintln!(
                    "CONCURRENT_ALLOC family={} workers={workers} round={round} successes={} wall_ns={} kernel_sum_ns={}",
                    family.number(),
                    results.len(),
                    start.elapsed().as_nanos(),
                    results.iter().map(|r| r.2).sum::<u128>()
                );
                for (_, port, _) in results {
                    let now = crate::get_monotonic_coarse_sec();
                    test.age(port, now.wrapping_sub(TIMEOUT + 1));
                    assert_eq!(test.collect(port, now), GC_REMOVED);
                }
                allocator_range(&mut test, 45000, 45127);
            }
        }
    }
}

#[test]
#[ignore = "requires root, disposable netns and FLOWCONE_ALLOC_BENCH_BPF"]
fn allocation_kernel_cost_benchmark() {
    let path = std::env::var("FLOWCONE_ALLOC_BENCH_BPF").expect("set allocator benchmark ELF");
    let bytes = std::fs::read(&path).unwrap();
    let sample_count = std::env::var("FLOWCONE_ALLOC_BENCH_SAMPLES")
        .map(|value| value.parse::<u16>().expect("positive sample count"))
        .unwrap_or(32);
    assert!((8..=1024).contains(&sample_count));
    let free_count = std::env::var("FLOWCONE_ALLOC_BENCH_FREE_PORTS")
        .map(|value| value.parse::<u32>().expect("free port count"))
        .unwrap_or(1);
    assert!((1..=64512).contains(&free_count));
    let batch = std::env::var("FLOWCONE_ALLOC_BENCH_BATCH").as_deref() == Ok("1");
    assert!(!batch || u32::from(sample_count) <= free_count);
    for family in [Family::V4, Family::V6] {
        let mode = crate::selected_arena_read_mode();
        let plane = crate::load_data_plane_with_read_mode("lo", mode, |mode| {
            Ok(aya::EbpfLoader::new()
                .override_global("ARENA_READ_MODE", &mode, true)
                .override_global(
                    "LEGACY_IPV6_CSUM",
                    &u32::from(crate::kernel_probe::legacy_ipv6_csum()),
                    false,
                )
                .verifier_log_level(aya::VerifierLogLevel::STATS)
                .load(&bytes)?)
        })
        .unwrap();
        let mut test = GameGc::from_plane(family, plane);
        test.packet(false, GAME_PORT);
        allocator_range(&mut test, 1024, u16::MAX);
        let template = test.snapshot(PUBLIC_PORT);
        // No attached program accesses the canonical fixtures during setup.
        test.quiescence.wait().unwrap();
        for port in 1024..=u16::MAX {
            test.set_snapshot(port, template);
        }
        for parity in ["EVEN", "ODD"] {
            let name = format!("BITMAP_{parity}_V{}", family.number());
            for word in 0..512 {
                array_set(&mut test.plane.bpf, &name, word, u64::MAX);
            }
        }
        let free: u16 = 65_533;
        for index in 0..free_count {
            let port = if free_count == 1 {
                free
            } else {
                (1024 + index * 64512 / free_count) as u16
            };
            allocator_free_fixture(&mut test, port);
        }
        let program: &SchedClassifier = test
            .plane
            .bpf
            .program("flowcone_tcx_egress_a")
            .unwrap()
            .try_into()
            .unwrap();
        let info = program.info().unwrap();
        let program = SchedClassifier::from_program_info(info, "allocator_cost".into()).unwrap();
        let mut samples = Vec::new();
        let mut allocated_ports = Vec::new();
        for sample in 0..sample_count {
            // Keep expanded samples disjoint from the warmup mapping (45001).
            let internal = 20_000 + sample;
            let input = udp_packet(
                family,
                family.internal_ip(),
                family.remote_ip(),
                internal,
                GAME_PORT,
            );
            let mut output = vec![0; input.len() + 64];
            let result = program
                .test_run(TestRunOptions {
                    data_in: Some(&input),
                    data_out: Some(&mut output),
                    repeat: 1,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(result.return_value as i32, -1);
            let udp = if family.number() == 4 { 34 } else { 54 };
            let allocated = u16::from_be_bytes(output[udp..udp + 2].try_into().unwrap());
            assert!(allocated >= 1024);
            assert_eq!(arena_token_index(test.token(internal).unwrap()), allocated);
            if free_count == 1 {
                assert_eq!(allocated, free);
            }
            samples.push(result.duration.as_nanos());
            if batch {
                assert!(
                    !allocated_ports.contains(&allocated),
                    "duplicate allocation"
                );
                allocated_ports.push(allocated);
            } else {
                let now = crate::get_monotonic_coarse_sec();
                test.age(allocated, now.wrapping_sub(TIMEOUT + 1));
                assert_eq!(test.collect(allocated, now), GC_REMOVED);
            }
        }
        samples.sort_unstable();
        eprintln!(
            "ALLOC_BENCH elf={path} family={} mode={} free_ports={free_count} batch={batch} n={} median_ns={} p90_ns={}",
            family.number(),
            crate::arena_read_mode_name(test.plane.arena_read_mode()),
            samples.len(),
            samples[samples.len() / 2],
            samples[samples.len() * 9 / 10]
        );
    }
}

#[test]
#[ignore = "requires root, disposable netns and rebuilt embedded BPF"]
fn gc_batch_control_cost_benchmark() {
    use std::time::Instant;
    for family in [Family::V4, Family::V6] {
        let mut test = GameGc::new(family);
        test.packet(false, GAME_PORT);
        test.config_range(PUBLIC_PORT + GC_BATCH_CAPACITY as u16 - 1);
        test.remove_token_fixture(INTERNAL_PORT);
        let now = crate::get_monotonic_coarse_sec();
        let requests: Vec<_> = (0..GC_BATCH_CAPACITY)
            .map(|index| {
                seed_collector_slot(
                    &mut test,
                    PUBLIC_PORT + index as u16,
                    46_000 + index as u16,
                    1,
                    now,
                    ARENA_ACTIVE,
                )
            })
            .collect();
        for count in [2, 4, 8, GC_BATCH_CAPACITY] {
            let requests = &requests[..count];
            let mut single = Vec::with_capacity(32);
            let mut batch = Vec::with_capacity(32);
            for iteration in 0..32 {
                for batched in [iteration % 2 != 0, iteration % 2 == 0] {
                    let start = Instant::now();
                    let results = if batched {
                        test.collector.run_batch(requests).unwrap()[..requests.len()].to_vec()
                    } else {
                        requests
                            .iter()
                            .map(|request| test.collector.run(request).unwrap())
                            .collect::<Vec<_>>()
                    };
                    let elapsed = start.elapsed().as_nanos();
                    assert_eq!(results.len(), requests.len());
                    assert!(results.iter().all(|&status| status == GC_KEEP));
                    if batched {
                        batch.push(elapsed);
                    } else {
                        single.push(elapsed);
                    }
                }
            }
            single.sort_unstable();
            batch.sort_unstable();
            eprintln!(
                "GC_BENCH family={} count={count} groups=32 single_group_ns={} batch_group_ns={} single_per_record_ns={} batch_per_record_ns={}",
                family.number(),
                single[16],
                batch[16],
                single[16] / count as u128,
                batch[16] / count as u128
            );
        }
    }
}

#[test]
#[ignore = "requires root, disposable netns and rebuilt embedded BPF"]
fn gc_lifecycle_cost_benchmark() {
    use std::time::Instant;
    for family in [Family::V4, Family::V6] {
        let mut test = GameGc::new(family);
        test.packet(false, GAME_PORT);
        test.config_range(PUBLIC_PORT + GC_BATCH_CAPACITY as u16 - 1);
        test.remove_token_fixture(INTERNAL_PORT);
        test.quiescence.wait().unwrap();
        for count in [1, GC_BATCH_CAPACITY] {
            let mut samples = Vec::new();
            for generation in 2..10 {
                let now = crate::get_monotonic_coarse_sec();
                let mut requests: Vec<_> = (0..count)
                    .map(|index| {
                        let mut r = seed_collector_slot(
                            &mut test,
                            PUBLIC_PORT + index as u16,
                            46_000 + index as u16,
                            generation,
                            now.wrapping_sub(TIMEOUT + 1),
                            ARENA_ACTIVE,
                        );
                        r.now = now;
                        r
                    })
                    .collect();
                let start = Instant::now();
                let retired = test.collector.run_batch(&requests).unwrap();
                let retire_ns = start.elapsed().as_nanos();
                assert!(retired[..count].iter().all(|&r| r == GC_RETIRED));
                for r in &mut requests {
                    r.operation = GC_OP_RELEASE;
                    r.token = arena_token_with_phase(r.token, ARENA_RETIRED);
                }
                let start = Instant::now();
                test.quiescence.wait().unwrap();
                let grace_ns = start.elapsed().as_nanos();
                let start = Instant::now();
                let released = test.collector.run_batch(&requests).unwrap();
                let release_ns = start.elapsed().as_nanos();
                assert!(released[..count].iter().all(|&r| r == GC_REMOVED));
                for r in &requests {
                    assert!(!test.occupied(r.external_port));
                    assert!(test.token(u16::from_be(r.port)).is_none());
                }
                samples.push((
                    retire_ns + grace_ns + release_ns,
                    retire_ns,
                    grace_ns,
                    release_ns,
                ));
            }
            samples.sort_unstable();
            let (total, retire, grace, release) = samples[samples.len() / 2];
            eprintln!(
                "GC_LIFECYCLE_BENCH family={} count={count} n={} total_ns={total} retire_ns={retire} grace_ns={grace} release_ns={release} per_reclaimed_ns={}",
                family.number(),
                samples.len(),
                total / count as u128
            );
        }
    }
}

/// Compare loaded code, not ELF/BTF size. Never attach the programs.
#[test]
#[ignore = "requires BPF permissions in a disposable network namespace"]
fn packet_jit_cost_benchmark() {
    let path =
        std::env::var("FLOWCONE_JIT_BPF").expect("set FLOWCONE_JIT_BPF to a trusted benchmark ELF");
    let bytes = std::fs::read(&path).unwrap();
    let mode = crate::selected_arena_read_mode();
    let legacy = u32::from(crate::kernel_probe::legacy_ipv6_csum());
    let mut bpf = aya::EbpfLoader::new()
        .override_global("ARENA_READ_MODE", &mode, true)
        .override_global("LEGACY_IPV6_CSUM", &legacy, false)
        .load(&bytes)
        .unwrap();
    for name in [
        "flowcone_tcx_ingress_a",
        "flowcone_tcx_egress_a",
        "flowcone_ingress_v6",
        "flowcone_egress_v6",
        "flowcone_egress_alloc_v6",
    ] {
        let program: &mut SchedClassifier = bpf.program_mut(name).unwrap().try_into().unwrap();
        program.load().unwrap();
        let info = program.info().unwrap();
        eprintln!(
            "JIT elf={path} arena={} requested_legacy={legacy} program={name} translated={} jitted={}",
            crate::arena_read_mode_name(mode),
            info.size_translated().unwrap(),
            info.size_jitted()
        );
    }
}

#[test]
#[ignore = "requires root, disposable netns and FLOWCONE_BENCH_BPF ELF path"]
fn packet_kernel_cost_benchmark() {
    let path = std::env::var("FLOWCONE_BENCH_BPF")
        .expect("set FLOWCONE_BENCH_BPF to the baseline or new ELF");
    let bytes = std::fs::read(&path).expect("read explicit benchmark ELF");
    let mut object = aya_obj::Object::parse(&bytes).expect("parse benchmark ELF");
    let has_standard_acquire = object.functions.values().any(|function| {
        function.instructions.iter().any(|instruction| {
            instruction.code
                == (aya_obj::generated::BPF_STX
                    | aya_obj::generated::BPF_ATOMIC
                    | aya_obj::generated::BPF_DW) as u8
                && instruction.imm == aya_obj::generated::BPF_LOAD_ACQ as i32
        })
    });
    let cas = flowcone_common::ARENA_READ_CAS.to_ne_bytes();
    let has_read_mode = object
        .patch_map_data(std::collections::HashMap::from([(
            "ARENA_READ_MODE",
            (cas.as_slice(), true),
        )]))
        .is_ok();
    let mode = match std::env::var("FLOWCONE_BENCH_ARENA_READ_MODE").as_deref() {
        Ok("cas") => flowcone_common::ARENA_READ_CAS,
        Ok("x86-tso") => flowcone_common::ARENA_READ_X86_TSO,
        Ok("standard") => flowcone_common::ARENA_READ_STANDARD_ACQUIRE,
        Ok("auto") | Err(_) => crate::selected_arena_read_mode(),
        Ok(other) => panic!("unknown benchmark arena read mode: {other}"),
    };
    let mode = if !has_read_mode {
        flowcone_common::ARENA_READ_CAS
    } else if mode == flowcone_common::ARENA_READ_STANDARD_ACQUIRE && !has_standard_acquire {
        if crate::kernel_supports_arena_tso() {
            flowcone_common::ARENA_READ_X86_TSO
        } else {
            flowcone_common::ARENA_READ_CAS
        }
    } else {
        mode
    };
    let port_change = std::env::var("FLOWCONE_BENCH_PORT_CHANGE").as_deref() == Ok("1");
    let threads = std::env::var("FLOWCONE_BENCH_THREADS")
        .map(|value| {
            value
                .parse::<usize>()
                .expect("FLOWCONE_BENCH_THREADS must be a positive integer")
        })
        .unwrap_or(1);
    assert!(
        (1..=64).contains(&threads),
        "benchmark thread count must be in 1..=64"
    );
    for family in [Family::V4, Family::V6] {
        // Load either mapping ABI through the same benchmark harness.
        let mut plane = crate::load_data_plane_with_read_mode("lo", mode, |mode| {
            Ok(aya::EbpfLoader::new()
                .override_global("ARENA_READ_MODE", &mode, false)
                .override_global(
                    "LEGACY_IPV6_CSUM",
                    &u32::from(crate::kernel_probe::legacy_ipv6_csum()),
                    false,
                )
                .verifier_log_level(aya::VerifierLogLevel::DEBUG)
                .load(&bytes)?)
        })
        .expect("load benchmark TC programs");
        let read_mode = crate::arena_read_mode_name(plane.arena_read_mode());
        let ip4 = Family::V4.public_ip();
        let config = GlobalConfig {
            wan_ip4: u32::from_ne_bytes(ip4[..4].try_into().unwrap()),
            wan_ip6: Family::V6.public_ip(),
            l2_len: 14,
            min_port4: if port_change { PUBLIC_PORT } else { 1024 },
            max_port4: if port_change { PUBLIC_PORT } else { 65535 },
            min_port6: if port_change { PUBLIC_PORT } else { 1024 },
            max_port6: if port_change { PUBLIC_PORT } else { 65535 },
            enabled_v4: 1,
            enabled_v6: 1,
            timeout_sec: TIMEOUT,
            ..Default::default()
        };
        let legacy = Array::<_, [u8; 60]>::try_from(plane.bpf.map("CONFIG").unwrap()).is_ok();
        for index in [0, 1] {
            if legacy {
                let mut value = [0u8; 60];
                value[..4].copy_from_slice(&config.wan_ip4.to_ne_bytes());
                value[12..16].copy_from_slice(&config.l2_len.to_ne_bytes());
                value[16..32].copy_from_slice(&config.wan_ip6);
                for (offset, port) in [
                    (32, config.min_port4),
                    (34, config.max_port4),
                    (36, config.min_port6),
                    (38, config.max_port6),
                ] {
                    value[offset..offset + 2].copy_from_slice(&port.to_ne_bytes());
                }
                value[40..44].copy_from_slice(&config.enabled_v4.to_ne_bytes());
                value[44..48].copy_from_slice(&config.enabled_v6.to_ne_bytes());
                value[56..60].copy_from_slice(&config.timeout_sec.to_ne_bytes());
                array_set(&mut plane.bpf, "CONFIG", index, value);
            } else {
                array_set(&mut plane.bpf, "CONFIG", index, config);
            }
        }
        let source_port = 12_345;
        let outbound = udp_packet(
            family,
            family.internal_ip(),
            family.remote_ip(),
            source_port,
            GAME_PORT,
        );
        let run = |inbound: bool, input: &[u8]| {
            let name = if inbound {
                "flowcone_tcx_ingress_a"
            } else {
                "flowcone_tcx_egress_a"
            };
            let program: &SchedClassifier = plane.bpf.program(name).unwrap().try_into().unwrap();
            let mut output = vec![0u8; input.len() + 64];
            let result = program
                .test_run(TestRunOptions {
                    data_in: Some(input),
                    data_out: Some(&mut output),
                    repeat: 1,
                    ..Default::default()
                })
                .expect("run benchmark fresh packet");
            output.truncate(result.data_size_out as usize);
            assert_eq!(
                result.return_value as i32, -1,
                "benchmark must execute translating path"
            );
            (result.duration, output)
        };
        let (_, warm) = run(false, &outbound);
        let udp = match family {
            Family::V4 => 34,
            Family::V6 => 54,
        };
        let public_port = u16::from_be_bytes(warm[udp..udp + 2].try_into().unwrap());
        assert!(public_port >= 1024);
        let inbound = udp_packet(
            family,
            family.remote_ip(),
            family.public_ip(),
            GAME_PORT,
            public_port,
        );
        for (incoming, packet) in [(false, &outbound), (true, &inbound)] {
            // Reusing a translated packet would measure the bypass path.
            for _ in 0..32 {
                run(incoming, packet);
            }
            let name = if incoming {
                "flowcone_tcx_ingress_a"
            } else {
                "flowcone_tcx_egress_a"
            };
            let program: &SchedClassifier = plane.bpf.program(name).unwrap().try_into().unwrap();
            let measure = |program: &SchedClassifier| {
                let mut samples = Vec::with_capacity(1000);
                for _ in 0..1000 {
                    let mut output = vec![0u8; packet.len() + 64];
                    let result = program
                        .test_run(TestRunOptions {
                            data_in: Some(packet),
                            data_out: Some(&mut output),
                            repeat: 1,
                            ..Default::default()
                        })
                        .expect("run benchmark fresh packet");
                    output.truncate(result.data_size_out as usize);
                    assert_eq!(
                        result.return_value as i32, -1,
                        "benchmark must execute translating path"
                    );
                    let (address, port_offset, expected_ip, expected_port) = match family {
                        Family::V4 => (
                            if incoming { 30..34 } else { 26..30 },
                            if incoming { udp + 2 } else { udp },
                            if incoming {
                                family.internal_ip()
                            } else {
                                family.public_ip()
                            },
                            if incoming { source_port } else { public_port },
                        ),
                        Family::V6 => (
                            if incoming { 38..54 } else { 22..38 },
                            if incoming { udp + 2 } else { udp },
                            if incoming {
                                family.internal_ip()
                            } else {
                                family.public_ip()
                            },
                            if incoming { source_port } else { public_port },
                        ),
                    };
                    assert_eq!(&output[address.clone()], &expected_ip[..address.len()]);
                    assert_eq!(
                        &output[port_offset..port_offset + 2],
                        &expected_port.to_be_bytes()
                    );
                    samples.push(result.duration.as_nanos());
                }
                samples
            };
            let mut samples = if threads == 1 {
                measure(program)
            } else {
                // Each worker shares the program and mapping, with its own FD.
                // Clone before timing; workers are not pinned to CPUs.
                let workers: Vec<_> = (0..threads)
                    .map(|_| {
                        SchedClassifier::from_program_info(program.info().unwrap(), name.into())
                            .expect("clone classifier handle for benchmark worker")
                    })
                    .collect();
                let barrier = std::sync::Barrier::new(threads);
                std::thread::scope(|scope| {
                    let handles: Vec<_> = workers
                        .into_iter()
                        .map(|program| {
                            let barrier = &barrier;
                            let measure = &measure;
                            scope.spawn(move || {
                                barrier.wait();
                                measure(&program)
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .flat_map(|handle| handle.join().expect("benchmark worker panicked"))
                        .collect::<Vec<_>>()
                })
            };
            samples.sort_unstable();
            if threads == 1 {
                eprintln!(
                    "BENCH elf={path} mode={read_mode} port_change={port_change} family={} direction={} n={} median_ns={} p90_ns={}",
                    family.number(),
                    if incoming { "ingress" } else { "egress" },
                    samples.len(),
                    samples[samples.len() / 2],
                    samples[samples.len() * 9 / 10]
                );
            } else {
                eprintln!(
                    "BENCH elf={path} mode={read_mode} port_change={port_change} family={} direction={} threads={} n={} median_ns={} p90_ns={}",
                    family.number(),
                    if incoming { "ingress" } else { "egress" },
                    threads,
                    samples.len(),
                    samples[samples.len() / 2],
                    samples[samples.len() * 9 / 10]
                );
            }
        }
    }
}

#[path = "data_plane_packet_tests.rs"]
mod packet_paths;
