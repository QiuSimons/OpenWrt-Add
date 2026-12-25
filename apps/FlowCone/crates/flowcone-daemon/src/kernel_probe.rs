//! One-shot, unattached TC probes. No request is sent to a network device.
use aya::maps::MapData;
use aya_obj::generated::{
    BPF_ADD, BPF_ALU64, BPF_ATOMIC, BPF_CALL, BPF_DW, BPF_EXIT, BPF_F_IPV6, BPF_F_MARK_MANGLED_0,
    BPF_F_PSEUDO_HDR, BPF_IMM, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_LOAD_ACQ, BPF_MEM, BPF_MOV,
    BPF_PSEUDO_MAP_FD, BPF_ST, BPF_STX, BPF_W, BPF_X, bpf_attr, bpf_cmd, bpf_func_id, bpf_insn,
    bpf_map_type, bpf_prog_info, bpf_prog_type,
};
use std::mem;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::OnceLock;

fn instruction(code: u32, dst: u8, src: u8, off: i16, imm: i32) -> bpf_insn {
    bpf_insn {
        code: code as u8,
        _bitfield_1: bpf_insn::new_bitfield_1(dst, src),
        off,
        imm,
    }
}

fn load_tc(instructions: &[bpf_insn]) -> Option<OwnedFd> {
    // SAFETY: bpf_attr accepts zeroed fields and padding.
    let mut attr: bpf_attr = unsafe { mem::zeroed() };
    // SAFETY: select the BPF_PROG_LOAD member; instruction and license storage stays live.
    let load = unsafe { &mut attr.__bindgen_anon_3 };
    load.prog_type = bpf_prog_type::BPF_PROG_TYPE_SCHED_CLS as u32;
    load.insn_cnt = instructions.len() as u32;
    load.insns = instructions.as_ptr() as u64;
    load.license = c"GPL".as_ptr() as u64;
    // SAFETY: attr and all referenced storage remain valid for the synchronous syscall.
    let fd = unsafe {
        syscalls::syscall3(
            syscalls::Sysno::bpf,
            bpf_cmd::BPF_PROG_LOAD as usize,
            &attr as *const bpf_attr as usize,
            mem::size_of::<bpf_attr>(),
        )
    }
    .ok()?;
    // SAFETY: BPF_PROG_LOAD returned a new descriptor.
    Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

pub(super) fn probe_standard_acquire() -> Option<()> {
    let definition =
        aya_obj::Map::new_from_params(bpf_map_type::BPF_MAP_TYPE_ARRAY as u32, 4, 8, 1, 0);
    let map = MapData::create(definition, "acquire_probe", None).ok()?;
    let instructions = [
        instruction(
            BPF_LD | BPF_DW | BPF_IMM,
            1,
            BPF_PSEUDO_MAP_FD as u8,
            0,
            map.fd().as_fd().as_raw_fd(),
        ),
        instruction(0, 0, 0, 0, 0),
        instruction(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        instruction(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
        instruction(BPF_ST | BPF_W | BPF_MEM, 10, 0, -4, 0),
        instruction(
            BPF_JMP | BPF_CALL,
            0,
            0,
            0,
            bpf_func_id::BPF_FUNC_map_lookup_elem as i32,
        ),
        instruction(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1, 0),
        instruction(BPF_STX | BPF_DW | BPF_ATOMIC, 0, 0, 0, BPF_LOAD_ACQ as i32),
        instruction(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    let fd = load_tc(&instructions)?;
    // SAFETY: both UAPI structures accept all-zero initialization.
    let mut info: bpf_prog_info = unsafe { mem::zeroed() };
    let mut attr: bpf_attr = unsafe { mem::zeroed() };
    attr.info.bpf_fd = fd.as_raw_fd() as u32;
    attr.info.info = &mut info as *mut bpf_prog_info as u64;
    attr.info.info_len = mem::size_of::<bpf_prog_info>() as u32;
    // SAFETY: the descriptor and writable info buffer remain valid for this syscall.
    unsafe {
        syscalls::syscall3(
            syscalls::Sysno::bpf,
            bpf_cmd::BPF_OBJ_GET_INFO_BY_FD as usize,
            &attr as *const bpf_attr as usize,
            mem::size_of::<bpf_attr>(),
        )
    }
    .ok()?;
    (info.jited_prog_len > 0).then_some(())
}

/// Only specialize for a confirmed old helper. If TEST_RUN is unavailable,
/// retain per-packet EINVAL fallback. Never infer support from uname.
pub(super) fn legacy_ipv6_csum() -> bool {
    static LEGACY: OnceLock<bool> = OnceLock::new();
    *LEGACY.get_or_init(|| detect_legacy(run_checksum) == Some(true))
}

const ORIGINAL: u16 = 0x1234;
const UPDATED: u16 = ORIGINAL - 1;

fn detect_legacy(mut run: impl FnMut(u32) -> Option<(i32, u16)>) -> Option<bool> {
    // UDP and ICMPv6 differ in their zero-checksum handling.
    for base in [BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0, BPF_F_PSEUDO_HDR] {
        match run(base | BPF_F_IPV6)? {
            (0, UPDATED) => return Some(false),
            (-22, ORIGINAL) if run(base)? == (0, UPDATED) => {}
            _ => return None,
        }
    }
    Some(true)
}

fn run_checksum(flags: u32) -> Option<(i32, u16)> {
    const OFFSET: usize = 14 + 40 + 6;
    let mov = |reg, imm| instruction(BPF_ALU64 | BPF_MOV | BPF_K, reg, 0, 0, imm);
    // R1 is the test skb. Pass an unfolded +1 diff, not a field replacement.
    let fd = load_tc(&[
        mov(2, OFFSET as i32),
        mov(3, 0),
        mov(4, u16::to_be(1) as i32),
        mov(5, flags as i32),
        instruction(
            BPF_JMP | BPF_CALL,
            0,
            0,
            0,
            bpf_func_id::BPF_FUNC_l4_csum_replace as i32,
        ),
        instruction(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ])?;
    let mut input = [0u8; OFFSET + 2];
    input[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    input[14] = 0x60;
    input[19] = 8;
    input[20] = 17;
    input[21] = 64;
    input[59] = 8;
    input[OFFSET..].copy_from_slice(&ORIGINAL.to_be_bytes());
    let mut output = [0u8; OFFSET + 2];
    // SAFETY: zero all unused UAPI fields and select the TEST_RUN member.
    let mut attr: bpf_attr = unsafe { mem::zeroed() };
    let test = unsafe { &mut attr.test };
    test.prog_fd = fd.as_raw_fd() as u32;
    test.data_in = input.as_ptr() as u64;
    test.data_size_in = input.len() as u32;
    test.data_out = output.as_mut_ptr() as u64;
    test.data_size_out = output.len() as u32;
    test.repeat = 1;
    // SAFETY: both buffers and the program fd live until the syscall returns.
    unsafe {
        syscalls::syscall3(
            syscalls::Sysno::bpf,
            bpf_cmd::BPF_PROG_TEST_RUN as usize,
            &mut attr as *mut bpf_attr as usize,
            mem::size_of::<bpf_attr>(),
        )
    }
    .ok()?;
    // SAFETY: TEST_RUN succeeded and populated the test result.
    let result = unsafe { attr.test };
    if result.data_size_out as usize != input.len() || output[..OFFSET] != input[..OFFSET] {
        return None;
    }
    Some((
        result.retval as i32,
        u16::from_be_bytes(output[OFFSET..].try_into().ok()?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_specialize_on_unmodified_einval_with_working_controls() {
        let old = |flags| {
            if flags & BPF_F_IPV6 != 0 {
                Some((-22, ORIGINAL))
            } else {
                Some((0, UPDATED))
            }
        };
        assert_eq!(detect_legacy(old), Some(true));
        assert_eq!(detect_legacy(|_| Some((0, UPDATED))), Some(false));
        for bad in [
            None,
            Some((-22, UPDATED)),
            Some((-1, ORIGINAL)),
            Some((0, ORIGINAL)),
        ] {
            for fail_at in 0..4 {
                let mut i = 0;
                let answer = detect_legacy(|flags| {
                    let result = if i == fail_at { bad } else { old(flags) };
                    i += 1;
                    result
                });
                assert_eq!(answer, None);
            }
        }
        assert_eq!(detect_legacy(|_| Some((-22, ORIGINAL))), None);
    }

    #[test]
    #[ignore = "requires BPF_PROG_TEST_RUN in a disposable network namespace"]
    fn ipv6_checksum_helper_probe() {
        let detected = detect_legacy(run_checksum).expect("inconclusive checksum probe");
        assert_eq!(legacy_ipv6_csum(), detected);
        eprintln!("IPv6 legacy checksum helper: {detected}");
    }
}
