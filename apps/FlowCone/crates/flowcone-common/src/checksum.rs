//! Incremental IP checksum arithmetic. Arguments preserve packet byte order.

/// Update an IPv4 header checksum without applying UDP zero mangling.
#[inline(always)]
pub fn ipv4_header_checksum(checksum: u16, old_ip: u32, new_ip: u32) -> u16 {
    let old = old_ip.to_ne_bytes();
    let new = new_ip.to_ne_bytes();
    let mut sum = u32::from(!u16::from_be(checksum))
        + u32::from(!u16::from_be_bytes([old[0], old[1]]))
        + u32::from(!u16::from_be_bytes([old[2], old[3]]))
        + u32::from(u16::from_be_bytes([new[0], new[1]]))
        + u32::from(u16::from_be_bytes([new[2], new[3]]));
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    (!(sum as u16)).to_be()
}

/// Return an unfolded native-order address difference for checksum helpers.
#[inline(always)]
pub fn ipv6_checksum_diff(old: &[u8; 16], new: &[u8; 16]) -> u32 {
    let mut sum = 0u64;
    let mut index = 0;
    while index < 16 {
        let from = u32::from_ne_bytes([old[index], old[index + 1], old[index + 2], old[index + 3]]);
        let to = u32::from_ne_bytes([new[index], new[index + 1], new[index + 2], new[index + 3]]);
        sum += u64::from(!from) + u64::from(to);
        index += 4;
    }
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folded(mut sum: u64) -> u16 {
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    fn difference_reference(old: &[u8], new: &[u8]) -> u16 {
        let from = old
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u64::from(!u16::from_ne_bytes([b[0], b[1]])))
            .sum::<u64>();
        let to = new
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u64::from(u16::from_ne_bytes([b[0], b[1]])))
            .sum::<u64>();
        folded(from + to)
    }

    #[test]
    fn ipv4_header_keeps_computed_zero() {
        let old = u32::from_ne_bytes([0x55, 0x55, 0, 0]);
        let new = u32::from_ne_bytes([0x32, 0x85, 0, 0]);
        assert_eq!(ipv4_header_checksum(0xdd2fu16.to_be(), old, new), 0);
    }

    #[test]
    fn ipv6_difference_preserves_both_zero_representations() {
        assert_eq!(ipv6_checksum_diff(&[0xff; 16], &[0; 16]), 0);
        assert_eq!(ipv6_checksum_diff(&[0; 16], &[0; 16]), u32::MAX);
        assert_eq!(ipv6_checksum_diff(&[0xff; 16], &[0xff; 16]), u32::MAX);
        assert_eq!(
            folded(u64::from(ipv6_checksum_diff(&[0; 16], &[0xff; 16]))),
            u16::MAX
        );
    }

    #[test]
    fn address_updates_match_word_reference() {
        let mut random = 0x94d0_49bb_1331_11ebu64;
        for _ in 0..4096 {
            let mut old = [0; 16];
            let mut new = [0; 16];
            for byte in old.iter_mut().chain(new.iter_mut()) {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                *byte = random as u8;
            }
            assert_eq!(
                folded(u64::from(ipv6_checksum_diff(&old, &new))),
                difference_reference(&old, &new)
            );
            let checksum = random as u16;
            let from = u32::from_ne_bytes(old[..4].try_into().unwrap());
            let to = u32::from_ne_bytes(new[..4].try_into().unwrap());
            let delta = u64::from(u16::from_be(difference_reference(&old[..4], &new[..4])));
            let expected = !folded(u64::from(!checksum) + delta);
            assert_eq!(
                ipv4_header_checksum(checksum.to_be(), from, to),
                expected.to_be()
            );
        }
    }
}
