//! Fault injection at the real receive/parser boundary; no BPF privileges required.
#[allow(dead_code)]
mod netlink {
    include!("../src/netlink.rs");

    fn injected_addrs(
        frames: &[Vec<u8>],
        initial_len: usize,
    ) -> Result<Vec<IfaceAddr>, NetlinkError> {
        let (reader, writer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        reader
            .set_read_timeout(Some(std::time::Duration::from_millis(100)))
            .unwrap();
        for bytes in frames {
            writer.send(bytes).unwrap();
        }
        recv_iface_addrs(&reader.into(), &mut vec![0; initial_len], 7, 0)
    }

    #[test]
    fn dump_address_snapshot_requires_successful_matching_done() {
        let addr = super::addr_frame(7, 1);
        for done in [
            super::frame(NLMSG_DONE, 2, 1, &(-12i32).to_ne_bytes()),
            super::frame(NLMSG_DONE, 2 | 0x10, 1, &0i32.to_ne_bytes()),
            super::frame(NLMSG_DONE, 2, 2, &0i32.to_ne_bytes()),
            Vec::new(),
        ] {
            assert!(injected_addrs(&[addr.clone(), done], 8192).is_err());
        }
        assert!(
            injected_addrs(
                &[super::addr_frame(7, 2), super::frame(NLMSG_DONE, 2, 1, &[])],
                8192
            )
            .is_err()
        );
        let addrs = injected_addrs(
            &[addr, super::frame(NLMSG_DONE, 2, 1, &0i32.to_ne_bytes())],
            8192,
        )
        .unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(pick_global_v4(&addrs, None), Some([192, 0, 2, 7]));
    }

    #[test]
    fn dump_address_large_snapshot_does_not_drop_whole_messages() {
        // 8192 is exactly 256 aligned 32-byte address messages. Before the fix,
        // the next 144 whole messages were silently consumed and lost.
        let mut bytes = Vec::new();
        for _ in 0..400 {
            bytes.extend(super::addr_frame(7, 1));
        }
        assert_eq!(bytes.len(), 12800);
        let addrs = injected_addrs(&[bytes, super::frame(NLMSG_DONE, 2, 1, &[])], 8192).unwrap();
        assert_eq!(addrs.len(), 400);
    }

    #[test]
    fn dump_live_route_query() {
        get_iface_addrs(1, None, None).expect("loopback address dump must complete");
    }

    #[test]
    #[ignore = "requires a private netns with FC_DUMP_IFINDEX and FC_DUMP_ADDR_COUNT"]
    fn dump_live_many_addresses() {
        let idx: u32 = std::env::var("FC_DUMP_IFINDEX").unwrap().parse().unwrap();
        let count: usize = std::env::var("FC_DUMP_ADDR_COUNT")
            .unwrap()
            .parse()
            .unwrap();
        let addrs = dump_iface_addrs(idx, AF_INET).unwrap();
        assert_eq!(addrs.len(), count);
    }
}

#[allow(dead_code)]
#[path = "../src/quiescence.rs"]
mod quiescence;

use rustix::net::RecvFlags;
use std::os::unix::net::UnixDatagram;

fn frame(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 16];
    bytes[..4].copy_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
    bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
    bytes[8..12].copy_from_slice(&seq.to_ne_bytes());
    bytes.extend_from_slice(payload);
    bytes.resize((bytes.len() + 3) & !3, 0);
    bytes
}

fn addr_frame(ifindex: u32, seq: u32) -> Vec<u8> {
    let mut payload = vec![2, 24, 0, 0];
    payload.extend_from_slice(&ifindex.to_ne_bytes());
    payload.extend_from_slice(&8u16.to_ne_bytes());
    payload.extend_from_slice(&2u16.to_ne_bytes()); // IFA_LOCAL
    payload.extend_from_slice(&[192, 0, 2, 7]);
    frame(20, 2, seq, &payload)
}

#[test]
fn dump_receive_preserves_large_datagram() {
    let (reader, writer) = UnixDatagram::pair().unwrap();
    let reader = reader.into();
    let payload: Vec<u8> = (0..12000).map(|i| (i % 251) as u8).collect();
    writer.send(&payload).unwrap();
    let mut buf = vec![0; 8192];
    let n = netlink::recv_netlink_msg(&reader, &mut buf, RecvFlags::empty()).unwrap();
    assert_eq!(n, payload.len());
    assert_eq!(&buf[..n], payload);
    writer.send(b"next").unwrap();
    assert_eq!(
        netlink::recv_netlink_msg(&reader, &mut buf, RecvFlags::empty()).unwrap(),
        4
    );
    assert_eq!(&buf[..4], b"next");
}

#[test]
fn dump_parser_checks_status_flags_sequence_and_framing() {
    for bytes in [
        frame(3, 2, 1, &(-12i32).to_ne_bytes()),
        frame(3, 2 | 0x10, 1, &0i32.to_ne_bytes()),
        frame(20, 2 | 0x10, 1, &[0; 72]),
        frame(3, 2, 9, &0i32.to_ne_bytes()),
        frame(4, 0, 1, &[]),
        frame(2, 0, 1, &(-105i32).to_ne_bytes()),
        frame(3, 2, 1, &[0]),
        frame(3, 2, 1, &i32::MIN.to_ne_bytes()),
        frame(3, 2, 1, &1i32.to_ne_bytes()),
        vec![0; 15],
        Vec::new(),
    ] {
        assert!(
            netlink::parse_dump_datagram(&bytes, 1, |_, _| Ok(())).is_err(),
            "accepted {bytes:?}"
        );
    }
    let mut truncated = frame(20, 2, 1, &[0; 72]);
    truncated.truncate(84);
    assert!(netlink::parse_dump_datagram(&truncated, 1, |_, _| Ok(())).is_err());
    let mut tail = frame(20, 2, 1, &[0; 72]);
    tail.push(0);
    assert!(netlink::parse_dump_datagram(&tail, 1, |_, _| Ok(())).is_err());
}

#[test]
fn dump_parser_accepts_legacy_done_zero_status_extack_and_ack_before_done() {
    for payload in [
        vec![],
        0i32.to_ne_bytes().to_vec(),
        vec![0, 0, 0, 0, 4, 0, 1, 0],
    ] {
        assert_eq!(
            netlink::parse_dump_datagram(&frame(3, 2 | 0x200, 1, &payload), 1, |_, _| Ok(())),
            Ok(true)
        );
    }
    let ack = frame(2, 0, 1, &0i32.to_ne_bytes());
    assert_eq!(
        netlink::parse_dump_datagram(&ack, 1, |_, _| Ok(())),
        Ok(false)
    );
    let mut bytes = ack;
    bytes.extend(frame(20, 2, 1, &[0; 72]));
    bytes.extend(frame(3, 2, 1, &[]));
    let mut messages = 0;
    assert_eq!(
        netlink::parse_dump_datagram(&bytes, 1, |_, _| {
            messages += 1;
            Ok(())
        }),
        Ok(true)
    );
    assert_eq!(messages, 1);
}

#[allow(dead_code)]
#[path = "../src/gc.rs"]
mod gc;

#[allow(dead_code)]
mod session {
    include!("../src/session.rs");
    use crate::netlink::NLMSG_DONE;

    fn injected_scanner(frames: &[Vec<u8>]) -> (LocalUdpScanner, std::os::unix::net::UnixDatagram) {
        let (reader, writer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        reader
            .set_read_timeout(Some(std::time::Duration::from_millis(100)))
            .unwrap();
        for bytes in frames {
            writer.send(bytes).unwrap();
        }
        let mut scanner = LocalUdpScanner::new();
        scanner.sock = Some(reader.into());
        (scanner, writer)
    }

    fn udp_frame(family: u8, port: u16, flags: u16, seq: u32) -> Vec<u8> {
        let mut payload = [0u8; 72];
        payload[0] = family;
        payload[1] = 7;
        payload[4..6].copy_from_slice(&port.to_be_bytes());
        super::frame(SOCK_DIAG_BY_FAMILY, flags, seq, &payload)
    }

    #[test]
    fn dump_udp_rejects_negative_done_and_retires_socket() {
        let done = super::frame(NLMSG_DONE, 2, 1, &(-12i32).to_ne_bytes());
        let (mut scanner, _peer) = injected_scanner(&[done]);
        assert!(!scanner.scan_netlink_udp_ports_into(AF_INET, &mut Vec::new()));
        assert!(
            scanner.sock.is_none(),
            "failed dump must not leak queued frames into a later scan"
        );
    }

    #[test]
    fn dump_udp_rejects_interrupted_done() {
        let done = super::frame(NLMSG_DONE, 2 | 0x10, 1, &0i32.to_ne_bytes());
        let (mut scanner, _peer) = injected_scanner(&[done]);
        assert!(!scanner.scan_netlink_udp_ports_into(AF_INET6, &mut Vec::new()));
    }

    #[test]
    fn dump_udp_interruption_uses_existing_procfs_fallback() {
        let mut data = udp_frame(AF_INET, 5353, 2 | 0x10, 1);
        data.extend(super::frame(NLMSG_DONE, 2, 1, &0i32.to_ne_bytes()));
        let (mut scanner, _peer) = injected_scanner(&[data]);
        let path =
            std::env::temp_dir().join(format!("flowcone-dump-fallback-{}", std::process::id()));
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
            super::frame(SOCK_DIAG_BY_FAMILY, 2, 1, &[0; 71]),
            udp_frame(AF_INET, 5353, 2, 9),
        ] {
            let mut bytes = data;
            bytes.extend(super::frame(NLMSG_DONE, 2, 1, &[]));
            let (mut scanner, _peer) = injected_scanner(&[bytes]);
            assert!(!scanner.scan_netlink_udp_ports_into(AF_INET, &mut Vec::new()));
            assert!(scanner.sock.is_none());
        }
    }

    #[test]
    fn dump_udp_failure_without_fallback_does_not_publish_partial_ports() {
        let (mut scanner, _peer) = injected_scanner(&[
            udp_frame(AF_INET, 5353, 2, 1),
            super::frame(NLMSG_DONE, 2, 1, &(-12i32).to_ne_bytes()),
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
            let (mut scanner, _peer) =
                injected_scanner(&[bytes, super::frame(NLMSG_DONE, 2, 1, &[])]);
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
}
