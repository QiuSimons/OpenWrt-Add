//! In-process Netfilter Netlink batch updates for nftables liveness sets.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;
use std::time::Duration;

use rustix::fd::{AsFd, OwnedFd};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{
    AddressFamily, Protocol, RecvFlags, SendFlags, SocketFlags, SocketType, bind, recv, send,
    socket_with, sockopt,
};

const NETLINK_NETFILTER: u32 = 12;
const NFNL_SUBSYS_NFTABLES: u8 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 16;
const NFNL_MSG_BATCH_END: u16 = 17;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_DELSETELEM: u16 = 14;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_CREATE: u16 = 0x0400;
const NLA_F_NESTED: u16 = 0x8000;
const NLMSG_ERROR: u16 = 2;

const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;

const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_FLAGS: u16 = 3;
const NFTA_SET_ELEM_TIMEOUT: u16 = 4;
const NFTA_DATA_VALUE: u16 = 1;

const NFT_SET_ELEM_INTERVAL_END: u32 = 1;
pub(crate) const NFPROTO_INET: u8 = 1;
pub(crate) const NFPROTO_IPV4: u8 = 2;
pub(crate) const NFPROTO_IPV6: u8 = 10;

pub(crate) fn nfproto_for_family(family: &str) -> Option<u8> {
    match family {
        "inet" => Some(NFPROTO_INET),
        "ip" => Some(NFPROTO_IPV4),
        "ip6" => Some(NFPROTO_IPV6),
        _ => None,
    }
}

#[derive(Copy, Clone)]
pub(crate) struct LivenessRefreshSpec<'a> {
    pub family_proto: u8,
    pub table: &'a str,
    pub src_v4: bool,
    pub fwd_v4: bool,
    pub src_v6: bool,
    pub fwd_v6: bool,
    pub is_v6_masq: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct IpRange {
    pub(crate) start: [u8; 16],
    pub(crate) len: usize,
    pub(crate) end: Option<[u8; 16]>,
}

fn parse_v4_cidr(s: &str) -> Option<([u8; 4], Option<[u8; 4]>)> {
    let (ip_str, prefix_str) = s.split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u32 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let start = u32::from(ip);
    let host_bits = 32 - prefix;
    let end = if host_bits >= 32 {
        None
    } else {
        let next = start.wrapping_add(1u32 << host_bits);
        if next == 0 {
            None
        } else {
            Some(next.to_be_bytes())
        }
    };
    Some((start.to_be_bytes(), end))
}

fn parse_v6_cidr(s: &str) -> Option<([u8; 16], Option<[u8; 16]>)> {
    let (ip_str, prefix_str) = s.split_once('/')?;
    let ip: Ipv6Addr = ip_str.parse().ok()?;
    let prefix: u32 = prefix_str.parse().ok()?;
    if prefix > 128 {
        return None;
    }
    let start = u128::from(ip);
    let host_bits = 128 - prefix;
    let end = if host_bits >= 128 {
        None
    } else {
        let next = start.wrapping_add(1u128 << host_bits);
        if next == 0 {
            None
        } else {
            Some(next.to_be_bytes())
        }
    };
    Some((start.to_be_bytes(), end))
}

fn v4_range(cidr: &str) -> IpRange {
    let (start, end) = parse_v4_cidr(cidr).expect("valid v4 prefix");
    let mut s16 = [0u8; 16];
    s16[..4].copy_from_slice(&start);
    let e16 = end.map(|e| {
        let mut buf = [0u8; 16];
        buf[..4].copy_from_slice(&e);
        buf
    });
    IpRange {
        start: s16,
        len: 4,
        end: e16,
    }
}

fn v6_range(cidr: &str) -> IpRange {
    let (start, end) = parse_v6_cidr(cidr).expect("valid v6 prefix");
    IpRange {
        start,
        len: 16,
        end,
    }
}

static STATIC_V4_RANGES: LazyLock<Vec<IpRange>> = LazyLock::new(|| {
    flowcone_common::INTERNAL_V4_PREFIXES
        .iter()
        .map(|&p| v4_range(p))
        .collect()
});

static STATIC_FWD4_RANGE: LazyLock<[IpRange; 1]> = LazyLock::new(|| [v4_range("0.0.0.0/0")]);
static STATIC_V6_MASQ_RANGES: LazyLock<[IpRange; 2]> =
    LazyLock::new(|| [v6_range("2000::/3"), v6_range("fc00::/7")]);
static STATIC_V6_ULA_RANGES: LazyLock<[IpRange; 1]> = LazyLock::new(|| [v6_range("fc00::/7")]);
static STATIC_FWD6_RANGE: LazyLock<[IpRange; 1]> = LazyLock::new(|| [v6_range("::/0")]);

pub(crate) struct NetlinkBatch {
    buf: Vec<u8>,
    seq: u32,
}

impl NetlinkBatch {
    pub(crate) fn new() -> Self {
        let mut batch = Self {
            buf: Vec::with_capacity(1024),
            seq: 1,
        };
        batch.push_batch_begin();
        batch
    }

    pub(crate) fn reset(&mut self) {
        self.buf.clear();
        self.push_batch_begin();
    }

    fn push_batch_begin(&mut self) {
        self.buf.extend_from_slice(&20u32.to_ne_bytes());
        self.buf
            .extend_from_slice(&NFNL_MSG_BATCH_BEGIN.to_ne_bytes());
        self.buf.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
        self.buf.extend_from_slice(&self.seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes());
        // nfgenmsg: family=0, version=0, res_id=htons(NFNL_SUBSYS_NFTABLES)
        self.buf.push(0);
        self.buf.push(0);
        self.buf
            .extend_from_slice(&(NFNL_SUBSYS_NFTABLES as u16).to_be_bytes());
        self.seq = self.seq.wrapping_add(1).max(1);
    }

    fn push_nla(&mut self, nla_type: u16, data: &[u8]) {
        let len = (4 + data.len()) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&nla_type.to_ne_bytes());
        self.buf.extend_from_slice(data);
        let pad = (4 - (data.len() % 4)) % 4;
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn push_nla_str(&mut self, nla_type: u16, s: &str) {
        let raw = s.as_bytes();
        let len = (4 + raw.len() + 1) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&nla_type.to_ne_bytes());
        self.buf.extend_from_slice(raw);
        self.buf.push(0);
        let pad = (4 - ((raw.len() + 1) % 4)) % 4;
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn start_nested(&mut self, nla_type: u16) -> usize {
        let pos = self.buf.len();
        let placeholder_type = nla_type | NLA_F_NESTED;
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&placeholder_type.to_ne_bytes());
        pos
    }

    fn end_nested(&mut self, pos: usize) {
        let len = (self.buf.len() - pos) as u16;
        self.buf[pos..pos + 2].copy_from_slice(&len.to_ne_bytes());
        let pad = (4 - (self.buf.len() % 4)) % 4;
        self.buf.resize(self.buf.len() + pad, 0);
    }

    pub(crate) fn flush_set(&mut self, family_proto: u8, table: &str, set: &str) {
        let msg_start = self.buf.len();
        self.buf.resize(msg_start + 20, 0);

        self.push_nla_str(NFTA_SET_ELEM_LIST_TABLE, table);
        self.push_nla_str(NFTA_SET_ELEM_LIST_SET, set);

        let msg_len = (self.buf.len() - msg_start) as u32;
        let msg_type = ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_DELSETELEM;
        let flags = NLM_F_REQUEST;
        self.buf[msg_start..msg_start + 4].copy_from_slice(&msg_len.to_ne_bytes());
        self.buf[msg_start + 4..msg_start + 6].copy_from_slice(&msg_type.to_ne_bytes());
        self.buf[msg_start + 6..msg_start + 8].copy_from_slice(&flags.to_ne_bytes());
        self.buf[msg_start + 8..msg_start + 12].copy_from_slice(&self.seq.to_ne_bytes());
        self.buf[msg_start + 12..msg_start + 16].copy_from_slice(&0u32.to_ne_bytes());
        self.buf[msg_start + 16] = family_proto;
        self.buf[msg_start + 17] = 0;
        self.buf[msg_start + 18] = 0;
        self.buf[msg_start + 19] = 0;

        self.seq = self.seq.wrapping_add(1).max(1);
    }

    pub(crate) fn add_set_elements(
        &mut self,
        family_proto: u8,
        table: &str,
        set: &str,
        ranges: &[IpRange],
        timeout_ms: u64,
    ) {
        let msg_start = self.buf.len();
        self.buf.resize(msg_start + 20, 0);

        self.push_nla_str(NFTA_SET_ELEM_LIST_TABLE, table);
        self.push_nla_str(NFTA_SET_ELEM_LIST_SET, set);

        let elems_nest = self.start_nested(NFTA_SET_ELEM_LIST_ELEMENTS);
        let mut elem_idx: u16 = 1;

        for range in ranges {
            let e1 = self.start_nested(elem_idx);
            self.push_nla(NFTA_SET_ELEM_TIMEOUT, &timeout_ms.to_be_bytes());
            let k1 = self.start_nested(NFTA_SET_ELEM_KEY);
            self.push_nla(NFTA_DATA_VALUE, &range.start[..range.len]);
            self.end_nested(k1);
            self.end_nested(e1);
            elem_idx += 1;

            if let Some(end_bytes) = range.end {
                let e2 = self.start_nested(elem_idx);
                self.push_nla(
                    NFTA_SET_ELEM_FLAGS,
                    &NFT_SET_ELEM_INTERVAL_END.to_be_bytes(),
                );
                let k2 = self.start_nested(NFTA_SET_ELEM_KEY);
                self.push_nla(NFTA_DATA_VALUE, &end_bytes[..range.len]);
                self.end_nested(k2);
                self.end_nested(e2);
                elem_idx += 1;
            }
        }

        self.end_nested(elems_nest);

        let msg_len = (self.buf.len() - msg_start) as u32;
        let msg_type = ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_NEWSETELEM;
        let flags = NLM_F_REQUEST | NLM_F_CREATE;
        self.buf[msg_start..msg_start + 4].copy_from_slice(&msg_len.to_ne_bytes());
        self.buf[msg_start + 4..msg_start + 6].copy_from_slice(&msg_type.to_ne_bytes());
        self.buf[msg_start + 6..msg_start + 8].copy_from_slice(&flags.to_ne_bytes());
        self.buf[msg_start + 8..msg_start + 12].copy_from_slice(&self.seq.to_ne_bytes());
        self.buf[msg_start + 12..msg_start + 16].copy_from_slice(&0u32.to_ne_bytes());
        self.buf[msg_start + 16] = family_proto;
        self.buf[msg_start + 17] = 0;
        self.buf[msg_start + 18] = 0;
        self.buf[msg_start + 19] = 0;

        self.seq = self.seq.wrapping_add(1).max(1);
    }

    pub(crate) fn finish_in_place(&mut self) -> u32 {
        let ack_seq = self.seq;
        self.buf.extend_from_slice(&20u32.to_ne_bytes());
        self.buf
            .extend_from_slice(&NFNL_MSG_BATCH_END.to_ne_bytes());
        self.buf
            .extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        self.buf.extend_from_slice(&ack_seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes());
        self.buf.push(0);
        self.buf.push(0);
        self.buf
            .extend_from_slice(&(NFNL_SUBSYS_NFTABLES as u16).to_be_bytes());
        self.seq = self.seq.wrapping_add(1).max(1);
        ack_seq
    }

    #[cfg(test)]
    pub(crate) fn finish(mut self) -> (Vec<u8>, u32) {
        let ack_seq = self.finish_in_place();
        (self.buf, ack_seq)
    }
}

/// Reusable in-process Netfilter Netlink client avoiding per-tick socket and
/// buffer allocations.
pub(crate) struct NetlinkLivenessClient {
    sock: Option<OwnedFd>,
    batch: NetlinkBatch,
    reply_buf: [u8; 2048],
}

impl NetlinkLivenessClient {
    pub(crate) fn new() -> Self {
        Self {
            sock: None,
            batch: NetlinkBatch::new(),
            reply_buf: [0u8; 2048],
        }
    }

    fn ensure_socket(&mut self) -> Result<&OwnedFd, &'static str> {
        if self.sock.is_none() {
            let proto = Protocol::from_raw(
                std::num::NonZeroU32::new(NETLINK_NETFILTER)
                    .ok_or("invalid netlink netfilter proto")?,
            );
            let sock = socket_with(
                AddressFamily::NETLINK,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                Some(proto),
            )
            .map_err(|_| "netlink socket error")?;

            bind(&sock, &SocketAddrNetlink::new(0, 0)).map_err(|_| "netlink bind error")?;
            sockopt::set_socket_timeout(
                &sock,
                sockopt::Timeout::Recv,
                Some(Duration::from_millis(500)),
            )
            .map_err(|_| "netlink recv timeout error")?;
            self.sock = Some(sock);
        }
        Ok(self.sock.as_ref().unwrap())
    }

    pub(crate) fn refresh(&mut self, spec: &LivenessRefreshSpec<'_>) -> Result<(), &'static str> {
        if !(spec.src_v4 || spec.fwd_v4 || spec.src_v6 || spec.fwd_v6) {
            return Ok(());
        }

        let timeout_ms = super::nft::LIVENESS_TIMEOUT_SEC * 1000;
        self.batch.reset();
        let proto = spec.family_proto;

        if spec.src_v4 {
            self.batch.flush_set(proto, spec.table, super::nft::SET_V4);
            self.batch.add_set_elements(
                proto,
                spec.table,
                super::nft::SET_V4,
                &STATIC_V4_RANGES,
                timeout_ms,
            );
        }
        if spec.fwd_v4 {
            self.batch
                .flush_set(proto, spec.table, super::nft::SET_FWD4);
            self.batch.add_set_elements(
                proto,
                spec.table,
                super::nft::SET_FWD4,
                &*STATIC_FWD4_RANGE,
                timeout_ms,
            );
        }
        if spec.src_v6 {
            let v6_ranges: &[IpRange] = if spec.is_v6_masq {
                &*STATIC_V6_MASQ_RANGES
            } else {
                &*STATIC_V6_ULA_RANGES
            };
            self.batch.flush_set(proto, spec.table, super::nft::SET_V6);
            self.batch.add_set_elements(
                proto,
                spec.table,
                super::nft::SET_V6,
                v6_ranges,
                timeout_ms,
            );
        }
        if spec.fwd_v6 {
            self.batch
                .flush_set(proto, spec.table, super::nft::SET_FWD6);
            self.batch.add_set_elements(
                proto,
                spec.table,
                super::nft::SET_FWD6,
                &*STATIC_FWD6_RANGE,
                timeout_ms,
            );
        }

        let ack_seq = self.batch.finish_in_place();
        self.ensure_socket()?;
        let sock_fd = self.sock.as_ref().unwrap();
        let res = send_liveness_batch(sock_fd, &self.batch.buf, ack_seq, &mut self.reply_buf);
        if res.is_err() {
            // Drop socket after interrupted/timed-out/rejected batch so no stale
            // reply frames leak into the next call.
            self.sock = None;
        }
        res
    }
}

#[cfg(test)]
pub(crate) fn refresh_liveness_netlink(spec: &LivenessRefreshSpec<'_>) -> Result<(), &'static str> {
    let mut client = NetlinkLivenessClient::new();
    client.refresh(spec)
}

fn send_liveness_batch(
    sock: &OwnedFd,
    batch_bytes: &[u8],
    expected_seq: u32,
    reply_buf: &mut [u8; 2048],
) -> Result<(), &'static str> {
    loop {
        match send(sock.as_fd(), batch_bytes, SendFlags::empty()) {
            Ok(_) => break,
            Err(Errno::INTR) => continue,
            Err(_) => return Err("netlink send error"),
        }
    }

    loop {
        let n = loop {
            match recv(sock.as_fd(), &mut reply_buf[..], RecvFlags::empty()) {
                Ok((n, _)) => break n,
                Err(Errno::INTR) => continue,
                Err(_) => return Err("netlink recv error"),
            }
        };
        if n < 20 {
            return Err("netlink reply too short");
        }
        let mut offset = 0;
        while offset + 20 <= n {
            let nlmsg_len =
                u32::from_ne_bytes(reply_buf[offset..offset + 4].try_into().unwrap()) as usize;
            let nlmsg_type =
                u16::from_ne_bytes(reply_buf[offset + 4..offset + 6].try_into().unwrap());
            let nlmsg_seq =
                u32::from_ne_bytes(reply_buf[offset + 8..offset + 12].try_into().unwrap());
            if nlmsg_len < 16 || offset + nlmsg_len > n {
                return Err("netlink malformed reply");
            }
            if nlmsg_type == NLMSG_ERROR && offset + 20 <= n {
                let errno =
                    i32::from_ne_bytes(reply_buf[offset + 16..offset + 20].try_into().unwrap());
                if errno != 0 {
                    return Err("netlink batch rejected by kernel");
                }
                if nlmsg_seq == expected_seq {
                    return Ok(());
                }
            }
            let aligned = (nlmsg_len + 3) & !3;
            if aligned == 0 {
                return Err("netlink malformed header");
            }
            offset += aligned;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_v4_cidr() {
        let (start, end) = parse_v4_cidr("10.0.0.0/8").unwrap();
        assert_eq!(start, [10, 0, 0, 0]);
        assert_eq!(end, Some([11, 0, 0, 0]));

        let (start, end) = parse_v4_cidr("192.168.0.0/16").unwrap();
        assert_eq!(start, [192, 168, 0, 0]);
        assert_eq!(end, Some([192, 169, 0, 0]));

        let (start, end) = parse_v4_cidr("240.0.0.0/4").unwrap();
        assert_eq!(start, [240, 0, 0, 0]);
        assert_eq!(end, None); // Wraps around, interval extends to end of range

        let (start, end) = parse_v4_cidr("0.0.0.0/0").unwrap();
        assert_eq!(start, [0, 0, 0, 0]);
        assert_eq!(end, None);
    }

    #[test]
    fn test_parse_v6_cidr() {
        let (start, end) = parse_v6_cidr("fc00::/7").unwrap();
        assert_eq!(start[0], 0xfc);
        assert_eq!(end.unwrap()[0], 0xfe);

        let (start, end) = parse_v6_cidr("2000::/3").unwrap();
        assert_eq!(start[0], 0x20);
        assert_eq!(end.unwrap()[0], 0x40);

        let (start, end) = parse_v6_cidr("::/0").unwrap();
        assert_eq!(start, [0u8; 16]);
        assert_eq!(end, None);
    }

    #[test]
    fn test_batch_serialization_layout() {
        let mut batch = NetlinkBatch::new();
        batch.flush_set(NFPROTO_INET, "fw4", "flowcone_v4");
        let ranges = [v4_range("10.0.0.0/8")];
        batch.add_set_elements(NFPROTO_INET, "fw4", "flowcone_v4", &ranges, 15000);
        let (bytes, ack_seq) = batch.finish();

        // Must start with BATCH_BEGIN (type 16, len 20)
        assert!(bytes.len() > 80);
        assert_eq!(ack_seq, 4);
        let len0 = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let type0 = u16::from_ne_bytes([bytes[4], bytes[5]]);
        assert_eq!(len0, 20);
        assert_eq!(type0, NFNL_MSG_BATCH_BEGIN);

        // Next message is flush_set (NFT_MSG_DELSETELEM = 14)
        let flush_type = u16::from_ne_bytes([bytes[24], bytes[25]]);
        assert_eq!(
            flush_type,
            ((NFNL_SUBSYS_NFTABLES as u16) << 8) | NFT_MSG_DELSETELEM
        );

        // Ends with BATCH_END (type 17, len 20)
        let last_start = bytes.len() - 20;
        let last_len = u32::from_ne_bytes([
            bytes[last_start],
            bytes[last_start + 1],
            bytes[last_start + 2],
            bytes[last_start + 3],
        ]);
        let last_type = u16::from_ne_bytes([bytes[last_start + 4], bytes[last_start + 5]]);
        assert_eq!(last_len, 20);
        assert_eq!(last_type, NFNL_MSG_BATCH_END);
    }

    #[test]
    fn test_refresh_liveness_nonexistent_table_fails_gracefully() {
        let spec = LivenessRefreshSpec {
            family_proto: NFPROTO_INET,
            table: "non_existent_table_xyz",
            src_v4: true,
            fwd_v4: true,
            src_v6: false,
            fwd_v6: false,
            is_v6_masq: false,
        };
        let res = refresh_liveness_netlink(&spec);
        assert!(res.is_err());
    }

    #[test]
    fn test_refresh_liveness_atomic_reset() {
        let setup = std::process::Command::new("nft")
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                if let Some(ref mut stdin) = child.stdin {
                    let _ = stdin.write_all(
                        b"add table inet flowcone_nl_test\n\
                          add set inet flowcone_nl_test flowcone_v4 { type ipv4_addr; flags interval,timeout; }\n\
                          add set inet flowcone_nl_test flowcone_fwd4 { type ipv4_addr; flags interval,timeout; }\n\
                          add set inet flowcone_nl_test flowcone_v6 { type ipv6_addr; flags interval,timeout; }\n\
                          add set inet flowcone_nl_test flowcone_fwd6 { type ipv6_addr; flags interval,timeout; }\n"
                    );
                }
                child.wait()
            });

        let Ok(status) = setup else { return };
        if !status.success() {
            return;
        }

        let spec = LivenessRefreshSpec {
            family_proto: NFPROTO_INET,
            table: "flowcone_nl_test",
            src_v4: true,
            fwd_v4: true,
            src_v6: true,
            fwd_v6: true,
            is_v6_masq: false,
        };
        let res1 = refresh_liveness_netlink(&spec);
        assert!(res1.is_ok());

        std::thread::sleep(Duration::from_millis(300));

        let res2 = refresh_liveness_netlink(&spec);
        assert!(res2.is_ok());

        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "inet", "flowcone_nl_test"])
            .output();
    }

    // Read the actual NFT_MSG_GETSETELEM reply, including INTERVAL_END and
    // timeout attributes which nft's pretty printer combines into ranges.
    fn dump_test_elements(set: &str) -> Vec<(u32, Option<u64>)> {
        fn attrs(mut bytes: &[u8]) -> Vec<(u16, &[u8])> {
            let mut out = Vec::new();
            while bytes.len() >= 4 {
                let len = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as usize;
                assert!(len >= 4 && len <= bytes.len());
                let kind = u16::from_ne_bytes(bytes[2..4].try_into().unwrap()) & 0x3fff;
                out.push((kind, &bytes[4..len]));
                let step = (len + 3) & !3;
                if step > bytes.len() {
                    break;
                }
                bytes = &bytes[step..];
            }
            out
        }
        let mut req = NetlinkBatch::new();
        req.buf.clear();
        req.buf.resize(20, 0);
        req.push_nla_str(NFTA_SET_ELEM_LIST_TABLE, "flowcone_expiry_test");
        req.push_nla_str(NFTA_SET_ELEM_LIST_SET, set);
        let len = req.buf.len() as u32;
        req.buf[..4].copy_from_slice(&len.to_ne_bytes());
        req.buf[4..6].copy_from_slice(&(((NFNL_SUBSYS_NFTABLES as u16) << 8) | 13).to_ne_bytes());
        req.buf[6..8].copy_from_slice(&(NLM_F_REQUEST | 0x300).to_ne_bytes());
        req.buf[8..12].copy_from_slice(&101u32.to_ne_bytes());
        req.buf[16] = NFPROTO_INET;
        let mut client = NetlinkLivenessClient::new();
        let sock = client.ensure_socket().unwrap();
        send(sock, &req.buf, SendFlags::empty()).unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            let (n, _) = recv(sock, &mut buf[..], RecvFlags::empty()).unwrap();
            let mut offset = 0;
            while offset + 16 <= n {
                let len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
                let kind = u16::from_ne_bytes(buf[offset + 4..offset + 6].try_into().unwrap());
                assert!(len >= 16 && offset + len <= n);
                if kind == 3 {
                    return out;
                } // NLMSG_DONE
                assert_ne!(kind, NLMSG_ERROR, "raw set dump rejected");
                for (kind, data) in attrs(&buf[offset + 20..offset + len]) {
                    if kind != NFTA_SET_ELEM_LIST_ELEMENTS {
                        continue;
                    }
                    for (_, elem) in attrs(data) {
                        let mut flags = 0;
                        let mut timeout = None;
                        for (kind, value) in attrs(elem) {
                            match kind {
                                NFTA_SET_ELEM_FLAGS => {
                                    flags = u32::from_be_bytes(value.try_into().unwrap())
                                }
                                NFTA_SET_ELEM_TIMEOUT => {
                                    timeout = Some(u64::from_be_bytes(value.try_into().unwrap()))
                                }
                                _ => {}
                            }
                        }
                        out.push((flags, timeout));
                    }
                }
                offset += (len + 3) & !3;
            }
        }
    }

    #[test]
    #[ignore = "requires an isolated network namespace, nft, ip, and 16 seconds"]
    fn test_liveness_interval_expiry_kernel_lookup() {
        use super::super::nft::{SET_FWD4, SET_FWD6, SET_V4, SET_V6, nft_apply, nft_output};
        use std::net::UdpSocket;
        let command = |args: &[&str]| {
            let out = std::process::Command::new("ip")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        command(&["link", "set", "lo", "up"]);
        command(&["addr", "add", "10.0.0.1/32", "dev", "lo"]);
        command(&["-6", "addr", "add", "fd00::1/128", "dev", "lo", "nodad"]);
        command(&["-6", "addr", "add", "2001:db8::1/128", "dev", "lo", "nodad"]);
        let mut script = String::from("add table inet flowcone_expiry_test\n");
        for (set, ty, source) in [
            (SET_V4, "ipv4_addr", "ip saddr 10.0.0.1"),
            (SET_FWD4, "ipv4_addr", "ip saddr 10.0.0.1"),
            (SET_V6, "ipv6_addr", "ip6 saddr { fd00::1, 2001:db8::1 }"),
            (SET_FWD6, "ipv6_addr", "ip6 saddr { fd00::1, 2001:db8::1 }"),
        ] {
            let ip = if ty == "ipv4_addr" { "ip" } else { "ip6" };
            script.push_str(&format!("add set inet flowcone_expiry_test {set} {{ type {ty}; flags interval,timeout; gc-interval 1h; }}\nadd chain inet flowcone_expiry_test {set} {{ type filter hook output priority 0; }}\nadd rule inet flowcone_expiry_test {set} meta l4proto udp {source} {ip} saddr @{set} counter return comment \"live\"\nadd rule inet flowcone_expiry_test {set} meta l4proto udp {source} counter return comment \"fallback\"\n"));
        }
        nft_apply(&script).unwrap();
        let spec = LivenessRefreshSpec {
            family_proto: NFPROTO_INET,
            table: "flowcone_expiry_test",
            src_v4: true,
            fwd_v4: true,
            src_v6: true,
            fwd_v6: true,
            is_v6_masq: true,
        };
        refresh_liveness_netlink(&spec).unwrap();
        for set in [SET_V4, SET_FWD4, SET_V6, SET_FWD6] {
            let raw = dump_test_elements(set);
            eprintln!("before expiry {set}: {raw:?}");
            assert!(
                raw.iter()
                    .any(|(flags, timeout)| *flags == 0 && *timeout == Some(15000))
            );
            if set == SET_V4 || set == SET_V6 {
                assert!(raw.iter().any(
                    |(flags, timeout)| *flags == NFT_SET_ELEM_INTERVAL_END && timeout.is_none()
                ));
            }
        }
        let probe = || {
            for addr in ["10.0.0.1:0", "[fd00::1]:0", "[2001:db8::1]:0"] {
                let socket = UdpSocket::bind(addr).unwrap();
                let dest = socket.local_addr().unwrap();
                socket.send_to(b"probe", dest).unwrap();
                let mut buf = [0; 5];
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                assert_eq!(socket.recv(&mut buf).unwrap(), 5);
            }
        };
        probe();
        let before = nft_output(&["list", "table", "inet", "flowcone_expiry_test"]).unwrap();
        assert!(
            before
                .lines()
                .filter(|l| l.contains("comment \"fallback\""))
                .all(|l| l.contains("packets 0")),
            "{before}"
        );
        assert!(
            before
                .lines()
                .filter(|l| l.contains("comment \"live\""))
                .all(|l| !l.contains("packets 0")),
            "{before}"
        );
        std::thread::sleep(Duration::from_secs(16));
        for set in [SET_V4, SET_FWD4, SET_V6, SET_FWD6] {
            eprintln!("after expiry {set}: {:?}", dump_test_elements(set));
        }
        let expired = nft_output(&["list", "table", "inet", "flowcone_expiry_test"]).unwrap();
        eprintln!("after expiry list:\n{expired}");
        assert!(!expired.contains("elements ="), "{expired}");
        probe();
        let after = nft_output(&["list", "table", "inet", "flowcone_expiry_test"]).unwrap();
        assert!(
            after
                .lines()
                .filter(|l| l.contains("comment \"fallback\""))
                .all(|l| !l.contains("packets 0")),
            "{after}"
        );
        let live = |s: &str| {
            s.lines()
                .filter(|l| l.contains("comment \"live\""))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(live(&before), live(&after));
        refresh_liveness_netlink(&spec).unwrap();
        probe();
        assert!(
            nft_output(&["list", "table", "inet", "flowcone_expiry_test"])
                .unwrap()
                .contains("elements =")
        );
        nft_apply("delete table inet flowcone_expiry_test\n").unwrap();
    }
}
