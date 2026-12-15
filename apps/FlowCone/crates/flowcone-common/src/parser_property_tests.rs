use super::*;
extern crate std;
use std::vec;

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn reference_l2(bytes: &[u8], ethernet: bool) -> Option<L2Info> {
    if !ethernet {
        bytes.get(..2)?;
        return Some(L2Info {
            proto: match bytes[0] >> 4 {
                4 => ETH_P_IP,
                6 => ETH_P_IPV6,
                _ => return None,
            },
            ip_rel: 0,
        });
    }
    let mut proto = be16(bytes, 12)?;
    let mut at = 14;
    for _ in 0..2 {
        if proto != ETH_P_8021Q && proto != ETH_P_8021AD {
            break;
        }
        proto = be16(bytes, at + 2)?;
        at += 4;
    }
    if proto == ETH_P_PPPOE {
        bytes.get(at..at + 8)?;
        at += 6;
        if bytes.get(at..at + 2)? == [0xff, 3] {
            at += 2;
        }
        let first = *bytes.get(at)?;
        let ppp = if first & 1 == 1 {
            at += 1;
            u16::from(first)
        } else {
            let p = be16(bytes, at)?;
            at += 2;
            p
        };
        proto = match ppp {
            PPP_IPV4 => ETH_P_IP,
            PPP_IPV6 => ETH_P_IPV6,
            _ => return None,
        };
    }
    matches!(proto, ETH_P_IP | ETH_P_IPV6).then_some(L2Info { proto, ip_rel: at })
}

fn random(seed: &mut u64) -> u32 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed as u32
}

#[test]
fn packet_parser_deterministic_mutation_matches_checked_reference() {
    let mut seed = 0x8f67_902a_c3d1_450bu64;
    let protocols = [
        ETH_P_IP,
        ETH_P_IPV6,
        ETH_P_8021Q,
        ETH_P_8021AD,
        ETH_P_PPPOE,
        0,
        0x0806,
    ];
    for sample in 0..100_000 {
        let mut bytes = vec![0; (random(&mut seed) % 300) as usize];
        for byte in &mut bytes {
            *byte = random(&mut seed) as u8;
        }
        for at in [12, 16, 20] {
            if at + 2 <= bytes.len() {
                let proto = protocols[(random(&mut seed) as usize) % protocols.len()];
                bytes[at..at + 2].copy_from_slice(&proto.to_be_bytes());
            }
        }
        for at in [20, 24, 28] {
            if at + 4 <= bytes.len() {
                bytes[at..at + 4].copy_from_slice(if sample & 1 == 0 {
                    &[0xff, 3, 0, 0x21]
                } else {
                    &[0x57, 0, 0, 0]
                });
            }
        }
        let data = bytes.as_ptr() as usize;
        for ethernet in [false, true] {
            let actual =
                unsafe { parse_l2(data, data + bytes.len(), if ethernet { 14 } else { 0 }) };
            assert_eq!(
                actual,
                reference_l2(&bytes, ethernet),
                "sample={sample} ethernet={ethernet}"
            );
        }
    }
}

#[test]
fn ipv6_extension_mutation_matches_checked_reference() {
    let mut seed = 0xb4c3_517a_6f20_8d19u64;
    let protocols = [
        IPPROTO_HOPOPTS,
        IPPROTO_DSTOPTS,
        IPPROTO_ROUTING,
        IPPROTO_UDP,
        IPPROTO_ICMPV6,
        IPPROTO_FRAGMENT,
        6,
        59,
    ];
    for sample in 0..50_000 {
        let mut bytes = vec![0; 40 + (random(&mut seed) % 8193) as usize];
        for byte in &mut bytes[40..] {
            *byte = random(&mut seed) as u8;
        }
        let nh = protocols[random(&mut seed) as usize % protocols.len()];
        let mut next = nh;
        let mut at = 40;
        let mut valid = true;
        let mut limit = true;
        for _ in 0..4 {
            if !matches!(next, IPPROTO_HOPOPTS | IPPROTO_DSTOPTS | IPPROTO_ROUTING) {
                limit = false;
                break;
            }
            let Some(header) = bytes.get(at..at + 2) else {
                valid = false;
                break;
            };
            let length = (usize::from(header[1]) + 1) * 8;
            if bytes.get(at..at + length).is_none() {
                valid = false;
                break;
            }
            next = header[0];
            at += length;
        }
        let expected = if !valid {
            Ipv6L4::NonUdp
        } else {
            match next {
                IPPROTO_UDP => Ipv6L4::Udp(at),
                IPPROTO_ICMPV6 => Ipv6L4::Icmp6(at),
                IPPROTO_FRAGMENT => Ipv6L4::Fragment,
                _ if limit => Ipv6L4::Unsupported,
                _ => Ipv6L4::NonUdp,
            }
        };
        let data = bytes.as_ptr() as usize;
        assert_eq!(
            unsafe { locate_ipv6_l4(data, data + bytes.len(), 0, nh) },
            expected,
            "sample={sample}"
        );
        let fragment = (valid && next == IPPROTO_FRAGMENT && at + 8 <= bytes.len()).then_some(at);
        assert_eq!(
            unsafe { ipv6_fragment_offset(data, data + bytes.len(), 0, nh) },
            fragment
        );
    }
}
