use super::*;
use std::os::unix::net::UnixDatagram;

pub(crate) fn frame(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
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
    let n = recv_netlink_msg(&reader, &mut buf, RecvFlags::empty()).unwrap();
    assert_eq!(n, payload.len());
    assert_eq!(&buf[..n], payload);
    writer.send(b"next").unwrap();
    assert_eq!(
        recv_netlink_msg(&reader, &mut buf, RecvFlags::empty()).unwrap(),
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
            parse_dump_datagram(&bytes, 1, |_, _| Ok(())).is_err(),
            "accepted {bytes:?}"
        );
    }
    let mut truncated = frame(20, 2, 1, &[0; 72]);
    truncated.truncate(84);
    assert!(parse_dump_datagram(&truncated, 1, |_, _| Ok(())).is_err());
    let mut tail = frame(20, 2, 1, &[0; 72]);
    tail.push(0);
    assert!(parse_dump_datagram(&tail, 1, |_, _| Ok(())).is_err());
}

#[test]
fn dump_parser_accepts_legacy_done_zero_status_extack_and_ack_before_done() {
    for payload in [
        vec![],
        0i32.to_ne_bytes().to_vec(),
        vec![0, 0, 0, 0, 4, 0, 1, 0],
    ] {
        assert_eq!(
            parse_dump_datagram(&frame(3, 2 | 0x200, 1, &payload), 1, |_, _| Ok(())),
            Ok(true)
        );
    }
    let ack = frame(2, 0, 1, &0i32.to_ne_bytes());
    assert_eq!(parse_dump_datagram(&ack, 1, |_, _| Ok(())), Ok(false));
    let mut bytes = ack;
    bytes.extend(frame(20, 2, 1, &[0; 72]));
    bytes.extend(frame(3, 2, 1, &[]));
    let mut messages = 0;
    assert_eq!(
        parse_dump_datagram(&bytes, 1, |_, _| {
            messages += 1;
            Ok(())
        }),
        Ok(true)
    );
    assert_eq!(messages, 1);
}

pub(crate) fn injected_pair(frames: &[Vec<u8>]) -> (UnixDatagram, UnixDatagram) {
    let (reader, writer) = UnixDatagram::pair().unwrap();
    reader
        .set_read_timeout(Some(std::time::Duration::from_millis(100)))
        .unwrap();
    for bytes in frames {
        writer.send(bytes).unwrap();
    }
    (reader, writer)
}

fn injected_addrs(frames: &[Vec<u8>], initial_len: usize) -> Result<Vec<IfaceAddr>, NetlinkError> {
    let (reader, _writer) = injected_pair(frames);
    recv_iface_addrs(&reader.into(), &mut vec![0; initial_len], 7, 0)
}

#[test]
fn dump_address_snapshot_requires_successful_matching_done() {
    let addr = addr_frame(7, 1);
    for done in [
        frame(NLMSG_DONE, 2, 1, &(-12i32).to_ne_bytes()),
        frame(NLMSG_DONE, 2 | 0x10, 1, &0i32.to_ne_bytes()),
        frame(NLMSG_DONE, 2, 2, &0i32.to_ne_bytes()),
        Vec::new(),
    ] {
        assert!(injected_addrs(&[addr.clone(), done], 8192).is_err());
    }
    assert!(injected_addrs(&[addr_frame(7, 2), frame(NLMSG_DONE, 2, 1, &[])], 8192).is_err());
    let addrs =
        injected_addrs(&[addr, frame(NLMSG_DONE, 2, 1, &0i32.to_ne_bytes())], 8192).unwrap();
    assert_eq!(addrs.len(), 1);
    assert_eq!(pick_global_v4(&addrs, None), Some([192, 0, 2, 7]));
}

#[test]
fn dump_address_large_snapshot_does_not_drop_whole_messages() {
    // The 400-message dump exceeds the former 8192-byte receive buffer.
    let mut bytes = Vec::new();
    for _ in 0..400 {
        bytes.extend(addr_frame(7, 1));
    }
    assert_eq!(bytes.len(), 12800);
    let addrs = injected_addrs(&[bytes, frame(NLMSG_DONE, 2, 1, &[])], 8192).unwrap();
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
