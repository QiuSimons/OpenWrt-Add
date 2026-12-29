use super::*;
use crate::netlink::{
    NLMSG_DONE,
    dump_tests::{frame, injected_pair},
};

fn injected_scanner(frames: &[Vec<u8>]) -> (LocalUdpScanner, std::os::unix::net::UnixDatagram) {
    let (reader, writer) = injected_pair(frames);
    let mut scanner = LocalUdpScanner::new();
    scanner.sock = Some(reader.into());
    (scanner, writer)
}

fn udp_frame(family: u8, port: u16, flags: u16, seq: u32) -> Vec<u8> {
    let mut payload = [0u8; 72];
    payload[0] = family;
    payload[1] = 7;
    payload[4..6].copy_from_slice(&port.to_be_bytes());
    frame(SOCK_DIAG_BY_FAMILY, flags, seq, &payload)
}

#[test]
fn dump_udp_rejects_negative_done_and_retires_socket() {
    let done = frame(NLMSG_DONE, 2, 1, &(-12i32).to_ne_bytes());
    let (mut scanner, _peer) = injected_scanner(&[done]);
    assert!(!scanner.scan_netlink_udp_ports_into(AF_INET, &mut Vec::new()));
    assert!(
        scanner.sock.is_none(),
        "failed dump must not leak queued frames into a later scan"
    );
}

#[test]
fn dump_udp_rejects_interrupted_done() {
    let done = frame(NLMSG_DONE, 2 | 0x10, 1, &0i32.to_ne_bytes());
    let (mut scanner, _peer) = injected_scanner(&[done]);
    assert!(!scanner.scan_netlink_udp_ports_into(AF_INET6, &mut Vec::new()));
}

#[test]
fn dump_udp_interruption_uses_existing_procfs_fallback() {
    let mut data = udp_frame(AF_INET, 5353, 2 | 0x10, 1);
    data.extend(frame(NLMSG_DONE, 2, 1, &0i32.to_ne_bytes()));
    let (mut scanner, _peer) = injected_scanner(&[data]);
    let path = std::env::temp_dir().join(format!("flowcone-dump-fallback-{}", std::process::id()));
    std::fs::write(
        &path,
        "sl local_address rem_address st\n0: 00000000:0035 00000000:0000 07\n",
    )
    .unwrap();
    let mut ports = Vec::new();
    let ok = scanner.scan_local_udp_ports_into(AF_INET, path.to_str().unwrap(), &mut ports);
    std::fs::remove_file(path).unwrap();
    assert!(ok);
    assert_eq!(
        ports,
        vec![53],
        "partial diag results must not replace a complete fallback"
    );
}

#[test]
fn dump_udp_rejects_malformed_record_and_wrong_sequence() {
    for data in [
        frame(SOCK_DIAG_BY_FAMILY, 2, 1, &[0; 71]),
        udp_frame(AF_INET, 5353, 2, 9),
    ] {
        let mut bytes = data;
        bytes.extend(frame(NLMSG_DONE, 2, 1, &[]));
        let (mut scanner, _peer) = injected_scanner(&[bytes]);
        assert!(!scanner.scan_netlink_udp_ports_into(AF_INET, &mut Vec::new()));
        assert!(scanner.sock.is_none());
    }
}

#[test]
fn dump_udp_failure_without_fallback_does_not_publish_partial_ports() {
    let (mut scanner, _peer) = injected_scanner(&[
        udp_frame(AF_INET, 5353, 2, 1),
        frame(NLMSG_DONE, 2, 1, &(-12i32).to_ne_bytes()),
    ]);
    let mut old_snapshot = vec![53];
    let mut candidate = Vec::new();
    if scanner.scan_local_udp_ports_into(AF_INET, "/nonexistent/flowcone-udp", &mut candidate) {
        old_snapshot = candidate;
    }
    assert_eq!(old_snapshot, [53]);
}

#[test]
fn dump_udp_large_datagram_preserves_all_ports_v4_and_v6() {
    for family in [AF_INET, AF_INET6] {
        let mut bytes = Vec::new();
        for port in 1024..1524 {
            bytes.extend(udp_frame(family, port, 2, 1));
        }
        let (mut scanner, _peer) = injected_scanner(&[bytes, frame(NLMSG_DONE, 2, 1, &[])]);
        let mut ports = Vec::new();
        assert!(scanner.scan_netlink_udp_ports_into(family, &mut ports));
        assert_eq!(ports, (1024..1524).collect::<Vec<_>>());
    }
}

#[test]
fn dump_live_udp_v4_v6_queries() {
    for (family, addr) in [(AF_INET, "127.0.0.1:0"), (AF_INET6, "[::1]:0")] {
        let sock = std::net::UdpSocket::bind(addr).unwrap();
        let port = sock.local_addr().unwrap().port();
        let mut scanner = LocalUdpScanner::new();
        let mut ports = Vec::new();
        assert!(scanner.scan_netlink_udp_ports_into(family, &mut ports));
        assert!(ports.contains(&port));
        assert!(
            scanner.scan_netlink_udp_ports_into(family, &mut ports),
            "reuse must advance sequence cleanly"
        );
        assert!(ports.contains(&port));
    }
}
