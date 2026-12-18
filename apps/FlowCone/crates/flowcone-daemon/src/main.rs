#[cfg(not(target_pointer_width = "64"))]
compile_error!(
    "FlowCone requires a 64-bit architecture (e.g. x86_64, aarch64, riscv64) for lock-free 64-bit atomic bitmaps shared with eBPF."
);

#[cfg(test)]
mod attachment_recovery_tests;
mod btf;
mod config;
mod data_plane;
mod firewall;
mod gc;
mod netlink;
#[cfg(test)]
mod polling_fallback_tests;
mod quiescence;
mod session;

use aya::maps::{Array, HashMap, MapData, RingBuf};
use aya::{Ebpf, EbpfError, EbpfLoader, VerifierLogLevel};
use config::CliAction;
use data_plane::{AttachmentError, DataPlane};
use firewall::FirewallManager;
use flowcone_common::{
    ARENA_READ_CAS, ARENA_READ_STANDARD_ACQUIRE, ARENA_READ_X86_TSO, EndpointKey4, EndpointKey6,
    FragArena4, FragArena6, FragKey4, FragKey6, GlobalConfig, PortArena4, PortArena6,
};
use session::{LocalUdpScanner, SessionManager, SessionMaps};
use std::io::BufRead;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::time::Timespec;

const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const SIGHUP: i32 = 1;

/// Interval for periodic TCX tail verification.
const REATTACH_INTERVAL: Duration = Duration::from_secs(30);

const RESERVE_SCAN_INTERVAL: Duration = Duration::from_secs(5);

const IDLE_RESERVE_SCAN_INTERVAL: Duration = Duration::from_secs(60);

const LIVENESS_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

/// Coalesces periodic 5s maintenance timers within a single wakeup window.
const PERIODIC_COALESCE_SLACK: Duration = Duration::from_millis(500);

/// Backoff before retrying transient firewall/attach failures.
const RETRY_INTERVAL: Duration = Duration::from_secs(2);

macro_rules! take_map {
    ($bpf:expr, $name:literal, $ty:ty) => {
        <$ty>::try_from(
            $bpf.take_map($name)
                .ok_or(concat!("map ", $name, " not found"))?,
        )?
    };
}

static EBPF_BYTES: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/flowcone-ebpf.bin"));
static RUNNING: AtomicBool = AtomicBool::new(true);
static RESYNC_REQUESTED: AtomicBool = AtomicBool::new(false);

fn setup_signals(sig_write: OwnedFd, wake_write: OwnedFd) {
    let sig_write = Arc::new(sig_write);
    let wake_write = Arc::new(wake_write);

    for sig in [SIGINT, SIGTERM] {
        let sig_write = Arc::clone(&sig_write);
        let wake_write = Arc::clone(&wake_write);
        let handler = move || {
            RUNNING.store(false, Ordering::SeqCst);
            let _ = rustix::io::write(&*sig_write, &[1u8]);
            let _ = rustix::io::write(&*wake_write, &[1u8]);
        };
        let _ = unsafe { signal_hook_registry::register(sig, handler) };
    }

    // SIGHUP: resync state/rules without dropping mappings.
    let handler = move || {
        RESYNC_REQUESTED.store(true, Ordering::Relaxed);
        let _ = rustix::io::write(&*wake_write, &[1u8]);
    };
    let _ = unsafe { signal_hook_registry::register(SIGHUP, handler) };
}

fn get_monotonic_coarse_ns() -> u64 {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::MonotonicCoarse);
    (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
}

fn get_monotonic_coarse_sec() -> u32 {
    flowcone_common::monotonic_ns_to_sec(get_monotonic_coarse_ns())
}

pub fn resolve_effective_v6(enable_v6: bool, wan_ip6: [u8; 16], has_masq: bool) -> u32 {
    if !enable_v6 || wan_ip6 == [0u8; 16] {
        0
    } else if has_masq {
        2
    } else {
        1
    }
}

fn shrink_disabled_family_maps<'a>(loader: &mut EbpfLoader<'a>, enable_v4: bool, enable_v6: bool) {
    let ring_min = (rustix::param::page_size() as u32).max(4096);
    if !enable_v4 {
        for name in [
            "OUTBOUND_BINDINGS_V4",
            "PORT_ARENA_V4",
            "FRAG_IN_V4",
            "FRAG_OUT_V4",
            "FRAG_ARENA_IN_V4",
            "FRAG_ARENA_OUT_V4",
            "FRAG_BITMAP_IN_V4",
            "FRAG_BITMAP_OUT_V4",
            "BITMAP_EVEN_V4",
            "BITMAP_ODD_V4",
        ] {
            loader.map_max_entries(name, 1);
        }
        loader.map_max_entries("SESSION_EVENTS_V4", ring_min);
    }
    if !enable_v6 {
        for name in [
            "OUTBOUND_BINDINGS_V6",
            "PORT_ARENA_V6",
            "FRAG_IN_V6",
            "FRAG_OUT_V6",
            "FRAG_ARENA_IN_V6",
            "FRAG_ARENA_OUT_V6",
            "FRAG_BITMAP_IN_V6",
            "FRAG_BITMAP_OUT_V6",
            "BITMAP_EVEN_V6",
            "BITMAP_ODD_V6",
        ] {
            loader.map_max_entries(name, 1);
        }
        loader.map_max_entries("SESSION_EVENTS_V6", ring_min);
    }
}

fn kernel_supports_standard_acquire() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| probe_standard_acquire().is_some())
}

fn probe_standard_acquire() -> Option<()> {
    use aya_obj::generated::{
        BPF_ADD, BPF_ALU64, BPF_ATOMIC, BPF_CALL, BPF_DW, BPF_EXIT, BPF_IMM, BPF_JEQ, BPF_JMP,
        BPF_K, BPF_LD, BPF_LOAD_ACQ, BPF_MEM, BPF_MOV, BPF_PSEUDO_MAP_FD, BPF_ST, BPF_STX, BPF_W,
        BPF_X, bpf_attr, bpf_cmd, bpf_func_id, bpf_insn, bpf_map_type, bpf_prog_info,
        bpf_prog_type,
    };
    use std::mem;
    use std::os::fd::{AsRawFd, FromRawFd};

    fn instruction(code: u32, dst: u8, src: u8, off: i16, imm: i32) -> bpf_insn {
        bpf_insn {
            code: code as u8,
            _bitfield_1: bpf_insn::new_bitfield_1(dst, src),
            off,
            imm,
        }
    }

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
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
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

// Userspace architecture and uname can describe an emulator rather than the kernel.
fn kernel_supports_arena_tso() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        // This advisory sysctl is absent in private network namespaces.
        // Loaded programs still require a positive JIT size before execution.
        if let Ok(jit) = std::fs::read_to_string("/proc/sys/net/core/bpf_jit_enable")
            && !matches!(jit.trim().parse::<u32>(), Ok(value) if value > 0)
        {
            return false;
        }
        if let Ok(symbols) = std::fs::File::open("/proc/kallsyms")
            && kernel_has_x64_bpf(std::io::BufReader::new(symbols))
        {
            return true;
        }
        native_init_is_x86_64()
    })
}

fn kernel_has_x64_bpf(symbols: impl BufRead) -> bool {
    for line in symbols.lines() {
        let Ok(line) = line else {
            return false;
        };
        if line.split_whitespace().nth(2) == Some("__x64_sys_bpf") {
            return true;
        }
    }
    false
}

fn native_init_is_x86_64() -> bool {
    // Read another process: user-mode emulators may substitute their own guest identity.
    // This fallback assumes a trusted init and proc filesystem.
    if std::process::id() == 1 {
        return false;
    }
    let Ok(mut executable) = std::fs::File::open("/proc/1/exe") else {
        return false;
    };
    let mut header = [0; 20];
    if std::io::Read::read_exact(&mut executable, &mut header).is_err() {
        return false;
    }
    is_x86_64_elf(&header)
}

fn is_x86_64_elf(header: &[u8]) -> bool {
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const EM_X86_64: u16 = 62;
    header.len() >= 20
        && header.starts_with(b"\x7fELF")
        && header[4] == ELFCLASS64
        && header[5] == ELFDATA2LSB
        && u16::from_le_bytes([header[18], header[19]]) == EM_X86_64
}

#[cfg(test)]
mod arena_read_policy_tests {
    use super::{is_x86_64_elf, kernel_has_x64_bpf, with_arena_read_fallback};
    use flowcone_common::{ARENA_READ_CAS, ARENA_READ_X86_TSO};
    use std::io::{self, BufReader, Cursor, Read};

    #[test]
    fn init_identity_requires_a_complete_native_64bit_header() {
        let mut header = [0u8; 20];
        header[..4].copy_from_slice(b"\x7fELF");
        header[4] = 2;
        header[5] = 1;
        header[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert!(is_x86_64_elf(&header));
        assert!(!is_x86_64_elf(&header[..19]));
        for (offset, value) in [(0, 0), (4, 1), (5, 2), (18, 3), (18, 183)] {
            let mut other = header;
            other[offset] = value;
            assert!(!is_x86_64_elf(&other));
        }
    }

    #[test]
    fn architecture_requires_an_exact_kernel_symbol() {
        for symbol in [
            "__ia32_sys_bpf",
            "__arm64_sys_bpf",
            "__x64_sys_bpf.isra.0",
            "prefix__x64_sys_bpf",
        ] {
            assert!(!kernel_has_x64_bpf(Cursor::new(format!(
                "0000000000000000 T {symbol}\n"
            ))));
        }
        assert!(kernel_has_x64_bpf(Cursor::new(
            b"0000000000000000 T __x64_sys_bpf\n"
        )));
        assert!(!kernel_has_x64_bpf(Cursor::new(b"# __x64_sys_bpf\n")));
    }

    #[test]
    fn missing_jit_reloads_once_in_cas_mode() {
        let mut attempts = Vec::new();
        let result = with_arena_read_fallback(ARENA_READ_X86_TSO, |mode| {
            attempts.push(mode);
            if mode == ARENA_READ_X86_TSO {
                Err(Box::new(crate::data_plane::ArenaReadJitRequired {
                    program: "target".into(),
                }))
            } else {
                Ok(mode)
            }
        })
        .unwrap();
        assert_eq!(result, ARENA_READ_CAS);
        assert_eq!(attempts, [ARENA_READ_X86_TSO, ARENA_READ_CAS]);
    }

    #[test]
    fn unrelated_load_errors_do_not_select_another_mode() {
        let mut attempts = Vec::new();
        let result = with_arena_read_fallback::<()>(ARENA_READ_X86_TSO, |mode| {
            attempts.push(mode);
            Err(io::Error::other("verifier rejected packet access").into())
        });
        assert!(result.is_err());
        assert_eq!(attempts, [ARENA_READ_X86_TSO]);
    }

    #[test]
    fn unreadable_kernel_symbols_do_not_enable_tso() {
        struct Unreadable;
        impl Read for Unreadable {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("unreadable kallsyms"))
            }
        }
        assert!(!kernel_has_x64_bpf(BufReader::new(Unreadable)));
        assert!(!kernel_has_x64_bpf(Cursor::new(b"")));
    }
}

fn preferred_arena_read_mode() -> u32 {
    if kernel_supports_standard_acquire() {
        ARENA_READ_STANDARD_ACQUIRE
    } else if kernel_supports_arena_tso() {
        ARENA_READ_X86_TSO
    } else {
        ARENA_READ_CAS
    }
}

fn selected_arena_read_mode() -> u32 {
    #[cfg(test)]
    if let Ok(mode) = std::env::var("FLOWCONE_TEST_ARENA_READ_MODE") {
        return match mode.as_str() {
            "auto" => preferred_arena_read_mode(),
            "cas" => ARENA_READ_CAS,
            "x86-tso" => ARENA_READ_X86_TSO,
            "standard" => ARENA_READ_STANDARD_ACQUIRE,
            other => panic!("unknown arena read mode: {other}"),
        };
    }
    preferred_arena_read_mode()
}

fn arena_read_mode_name(mode: u32) -> &'static str {
    match mode {
        ARENA_READ_X86_TSO => "x86-tso",
        ARENA_READ_STANDARD_ACQUIRE => "load-acquire",
        _ => "cas",
    }
}

fn load_data_plane_with_read_mode(
    iface: &str,
    mode: u32,
    mut load: impl FnMut(u32) -> Result<Ebpf, Box<dyn std::error::Error>>,
) -> Result<DataPlane, Box<dyn std::error::Error>> {
    with_arena_read_fallback(mode, |mode| {
        DataPlane::load_with_read_mode(load(mode)?, iface, mode)
    })
}

fn with_arena_read_fallback<T>(
    mode: u32,
    mut load: impl FnMut(u32) -> Result<T, Box<dyn std::error::Error>>,
) -> Result<T, Box<dyn std::error::Error>> {
    let mut mode = mode;
    loop {
        match load(mode) {
            Err(error)
                if mode != ARENA_READ_CAS
                    && error
                        .downcast_ref::<data_plane::ArenaReadJitRequired>()
                        .is_some() =>
            {
                mode = if mode == ARENA_READ_STANDARD_ACQUIRE && kernel_supports_arena_tso() {
                    ARENA_READ_X86_TSO
                } else {
                    ARENA_READ_CAS
                };
                eprintln!(
                    "flowcone: arena reads falling back to {}: {error}",
                    arena_read_mode_name(mode)
                );
            }
            other => return other,
        }
    }
}

#[cfg(test)]
fn load_ebpf_object(
    custom_btf: Option<&aya::Btf>,
    enable_v4: bool,
    enable_v6: bool,
    level: VerifierLogLevel,
) -> Result<Ebpf, EbpfError> {
    load_ebpf_object_with_read_mode(
        custom_btf,
        enable_v4,
        enable_v6,
        level,
        selected_arena_read_mode(),
        u16::MAX,
    )
}

fn load_ebpf_object_with_read_mode(
    custom_btf: Option<&aya::Btf>,
    enable_v4: bool,
    enable_v6: bool,
    level: VerifierLogLevel,
    mode: u32,
    max_port: u16,
) -> Result<Ebpf, EbpfError> {
    let mode = match mode {
        ARENA_READ_X86_TSO | ARENA_READ_STANDARD_ACQUIRE => mode,
        _ => ARENA_READ_CAS,
    };
    let mut loader = EbpfLoader::new();
    loader.override_global("ARENA_READ_MODE", &mode, true);
    for (enabled, arena) in [(enable_v4, "PORT_ARENA_V4"), (enable_v6, "PORT_ARENA_V6")] {
        if enabled {
            loader.map_max_entries(arena, u32::from(max_port) + 1);
        }
    }
    shrink_disabled_family_maps(&mut loader, enable_v4, enable_v6);
    if let Some(b) = custom_btf {
        loader.btf(b);
    } else {
        loader.btf_source(btf::load_kernel_btf_with);
    }
    loader.verifier_log_level(level);
    loader.load(EBPF_BYTES)
}

/// Dispatcher availability, independent of enabled protocol families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttachmentHealth {
    Ready,
    TailRetry,
    Unavailable,
}

impl AttachmentHealth {
    fn available(self) -> bool {
        self != Self::Unavailable
    }

    fn needs_retry(self) -> bool {
        self != Self::Ready
    }
}

/// Polling deadline measured from the last address probe.
struct FallbackProbeTimer {
    last_probe: Instant,
}

impl FallbackProbeTimer {
    fn remaining(&self, now: Instant, has_wan_addr: bool) -> Duration {
        let interval = Duration::from_secs(if has_wan_addr { 5 } else { 1 });
        interval.saturating_sub(now.saturating_duration_since(self.last_probe))
    }

    fn record_probe(&mut self, now: Instant) {
        self.last_probe = now;
    }
}

/// Probe results cached across the 5 ms resumes of one sliced flush.
#[derive(Clone, Copy)]
struct FlushResume {
    started: Instant,
    wan_eligible: bool,
    is_v6_masq: bool,
    shrink_staged: bool,
    guards_ready: bool,
}

impl FlushResume {
    const MAX_AGE: Duration = Duration::from_millis(2000);

    fn fresh(&self) -> bool {
        self.started.elapsed() < Self::MAX_AGE
    }
}

fn link_type_text(ifname: &str) -> String {
    netlink::get_iface_arp_type(ifname)
        .map_or_else(|| "unreadable".to_string(), |kind| kind.to_string())
}

/// Applied configuration and interface state.
struct AppliedState {
    l2_len: u32,
    l2_known: bool,
    ip4: u32,
    ip6: [u8; 16],
    effective_v6: u32,
    v4_enabled: bool,
    v6_masq: bool,
    liveness: bool,
    ifindex: u32,
    present: bool,
    attachments: AttachmentHealth,
}

impl AppliedState {
    fn liveness_active(&self) -> bool {
        self.attachments.available() && self.liveness && (self.v4_enabled || self.effective_v6 != 0)
    }

    /// Return whether dispatcher recovery requires configuration publication.
    fn record_attachment_result(
        &mut self,
        result: Result<(), AttachmentError>,
        retry_deadline: &mut Option<Instant>,
        withdraw_bypass: impl FnOnce(),
        disable_families: impl FnOnce(),
    ) -> bool {
        let was_available = self.attachments.available();
        match result {
            Ok(()) => self.attachments = AttachmentHealth::Ready,
            Err(e) => {
                eprintln!("flowcone: attachment repair failed: {e}; will retry");
                *retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
                if e.pair_healthy {
                    self.attachments = AttachmentHealth::TailRetry;
                } else {
                    self.attachments = AttachmentHealth::Unavailable;
                    withdraw_bypass();
                    disable_families();
                    self.v4_enabled = false;
                    self.effective_v6 = 0;
                    self.liveness = false;
                }
            }
        }
        !was_available && self.attachments.available()
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = match config::parse_args() {
        Ok(CliAction::Run(c)) => c,
        Ok(CliAction::ExitOk) => return Ok(()),
        Err(e) => {
            eprintln!("flowcone: error: {}", e);
            std::process::exit(1);
        }
    };

    println!("flowcone: starting on interface {}", config.iface);
    println!(
        "flowcone: modes: v4={}, v6={}, port range {}-{}, timeout {}s",
        config.enable_v4, config.enable_v6, config.min_port, config.max_port, config.timeout_sec
    );

    let (sig_read_end, sig_write_end) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    let (wake_read_end, wake_write_end) = rustix::pipe::pipe_with(
        rustix::pipe::PipeFlags::CLOEXEC | rustix::pipe::PipeFlags::NONBLOCK,
    )?;

    let mut monitor = match netlink::EventMonitor::new() {
        Ok(monitor) => Some(monitor),
        Err(e) => {
            eprintln!(
                "flowcone: rtnetlink monitor unavailable ({:?}), falling back to polling",
                e
            );
            None
        }
    };
    setup_signals(sig_write_end, wake_write_end);

    let iface_path = format!("/sys/class/net/{}", config.iface);
    if !Path::new(&iface_path).exists() {
        println!(
            "flowcone: waiting for interface {} to be ready...",
            config.iface
        );
        while RUNNING.load(Ordering::Relaxed) && !Path::new(&iface_path).exists() {
            let mon_fd = monitor
                .as_ref()
                .map(|m| m.as_fd())
                .unwrap_or(sig_read_end.as_fd());
            let mut wait_fds = [
                PollFd::new(&sig_read_end, PollFlags::IN),
                PollFd::new(
                    &mon_fd,
                    if monitor.is_some() {
                        PollFlags::IN | PollFlags::ERR
                    } else {
                        PollFlags::empty()
                    },
                ),
            ];
            let wait_slice = if monitor.is_some() {
                &mut wait_fds[..2]
            } else {
                &mut wait_fds[..1]
            };
            let wait_ts = if monitor.is_some() {
                Timespec {
                    tv_sec: 2,
                    tv_nsec: 0,
                }
            } else {
                Timespec {
                    tv_sec: 0,
                    tv_nsec: 500_000_000,
                }
            };
            if let Ok(n) = poll(wait_slice, Some(&wait_ts))
                && n > 0
            {
                let sig_ready = wait_slice[0].revents().contains(PollFlags::IN);
                let mon_ready = monitor.is_some()
                    && wait_slice[1]
                        .revents()
                        .intersects(PollFlags::IN | PollFlags::ERR);
                if sig_ready {
                    break;
                }
                if mon_ready && let Some(ref mut m) = monitor {
                    let _ = m.drain_relevant(0, &config.iface);
                }
            }
        }
        if Path::new(&iface_path).exists() {
            println!("flowcone: interface {} is now ready", config.iface);
        }
    }
    if !RUNNING.load(Ordering::Relaxed) {
        return Ok(());
    }
    if let Some(ref mut m) = monitor {
        let _ = m.drain_relevant(0, &config.iface);
    }

    let verifier_log = std::env::var_os("FLOWCONE_VERIFIER_LOG").is_some();
    let mut data_plane = {
        let custom_btf = btf::load_custom_btf(config.btf_path.as_deref())?;
        let first_level = if verifier_log {
            VerifierLogLevel::DEBUG
        } else {
            VerifierLogLevel::DISABLE
        };
        let try_load = |level| -> Result<DataPlane, Box<dyn std::error::Error>> {
            load_data_plane_with_read_mode(&config.iface, selected_arena_read_mode(), |mode| {
                Ok(load_ebpf_object_with_read_mode(
                    custom_btf.as_ref(),
                    config.enable_v4,
                    config.enable_v6,
                    level,
                    mode,
                    config.max_port,
                )?)
            })
        };
        match try_load(first_level) {
            Ok(dp) => dp,
            Err(first) if !verifier_log => {
                eprintln!(
                    "flowcone: eBPF load without verifier log failed ({}), retrying with log",
                    first
                );
                try_load(VerifierLogLevel::DEBUG)?
            }
            Err(first) => return Err(first),
        }
    };

    println!(
        "flowcone: arena reads: {}",
        arena_read_mode_name(data_plane.arena_read_mode())
    );

    let mut session_mgr = {
        let bpf = data_plane.bpf_mut();
        let gc = gc::GcRunner::new(bpf)?;
        SessionManager::new(
            SessionMaps {
                config_map: take_map!(bpf, "CONFIG", Array<MapData, GlobalConfig>),
                active_map: take_map!(bpf, "ACTIVE_CONFIG", Array<MapData, u32>),
                ob_map4: take_map!(bpf, "OUTBOUND_BINDINGS_V4", HashMap<MapData, EndpointKey4, u64>),
                port_arena4: take_map!(bpf, "PORT_ARENA_V4", Array<MapData, PortArena4>),
                frag_in4: take_map!(bpf, "FRAG_IN_V4", HashMap<MapData, FragKey4, u64>),
                frag_arena_in4: take_map!(bpf, "FRAG_ARENA_IN_V4", Array<MapData, FragArena4>),
                frag_bitmap_in4: take_map!(bpf, "FRAG_BITMAP_IN_V4", Array<MapData, u64>),
                frag_out4: take_map!(bpf, "FRAG_OUT_V4", HashMap<MapData, FragKey4, u64>),
                frag_arena_out4: take_map!(bpf, "FRAG_ARENA_OUT_V4", Array<MapData, FragArena4>),
                frag_bitmap_out4: take_map!(bpf, "FRAG_BITMAP_OUT_V4", Array<MapData, u64>),
                ob_map6: take_map!(bpf, "OUTBOUND_BINDINGS_V6", HashMap<MapData, EndpointKey6, u64>),
                port_arena6: take_map!(bpf, "PORT_ARENA_V6", Array<MapData, PortArena6>),
                frag_in6: take_map!(bpf, "FRAG_IN_V6", HashMap<MapData, FragKey6, u64>),
                frag_arena_in6: take_map!(bpf, "FRAG_ARENA_IN_V6", Array<MapData, FragArena6>),
                frag_bitmap_in6: take_map!(bpf, "FRAG_BITMAP_IN_V6", Array<MapData, u64>),
                frag_out6: take_map!(bpf, "FRAG_OUT_V6", HashMap<MapData, FragKey6, u64>),
                frag_arena_out6: take_map!(bpf, "FRAG_ARENA_OUT_V6", Array<MapData, FragArena6>),
                frag_bitmap_out6: take_map!(bpf, "FRAG_BITMAP_OUT_V6", Array<MapData, u64>),
                events4: take_map!(bpf, "SESSION_EVENTS_V4", RingBuf<MapData>),
                events6: take_map!(bpf, "SESSION_EVENTS_V6", RingBuf<MapData>),
                gc_flags: take_map!(bpf, "GC_FLAGS", Array<MapData, u32>),
                bitmap_even4: take_map!(bpf, "BITMAP_EVEN_V4", Array<MapData, u64>),
                bitmap_odd4: take_map!(bpf, "BITMAP_ODD_V4", Array<MapData, u64>),
                bitmap_even6: take_map!(bpf, "BITMAP_EVEN_V6", Array<MapData, u64>),
                bitmap_odd6: take_map!(bpf, "BITMAP_ODD_V6", Array<MapData, u64>),
                port_flags: take_map!(bpf, "PORT_FLAGS", Array<MapData, u32>),
            },
            config.enable_v4,
            config.enable_v6,
            quiescence::BpfQuiescence::new()?,
            gc,
        )?
    };

    let mut udp_scanner = LocalUdpScanner::new();
    session_mgr.configure_port_pool(config.min_port, config.max_port);
    session_mgr.init_port_pool(config.enable_v4, config.enable_v6);

    let initial_l2 = netlink::get_iface_l2_len(&config.iface);
    match initial_l2 {
        Some(l2_len) => {
            if config.verbose {
                println!(
                    "flowcone: detected L2 header length: {} bytes for interface {}",
                    l2_len, config.iface
                );
            }
        }
        None => eprintln!(
            "flowcone: interface {} ARPHRD type {} is not an Ethernet/PPP/RAWIP device; NAT stays disabled (supported: Ethernet, VLAN, PPPoE, RAWIP, TUN, WireGuard)",
            config.iface,
            link_type_text(&config.iface)
        ),
    }

    data_plane.attach(true, true)?;
    let mut firewall_mgr = FirewallManager::new();
    let start_ifindex = netlink::get_ifindex(&config.iface).unwrap_or(0);

    let mut applied = AppliedState {
        l2_len: initial_l2.unwrap_or(0),
        l2_known: initial_l2.is_some(),
        ip4: 0,
        ip6: [0u8; 16],
        effective_v6: 0,
        v4_enabled: false,
        v6_masq: false,
        liveness: false,
        ifindex: start_ifindex,
        present: start_ifindex != 0,
        attachments: AttachmentHealth::Ready,
    };
    let mut frag_epoch4: u32 = 0;
    let mut frag_epoch6: u32 = 0;
    let mut clear_frag4 = false;
    let mut clear_frag6 = false;
    let mut flush_v4 = false;
    let mut flush_v6 = false;
    let mut flush_resume: Option<FlushResume> = None;
    let mut offload_warned = false;
    let mut l2_warned = initial_l2.is_none();
    let mut last_attach_check = Instant::now();
    let mut last_reserve_scan = Instant::now();
    let mut last_liveness_refresh = Instant::now();
    let mut last_gc_run = Instant::now();
    let gc_base_interval = Duration::from_secs(config.gc_interval_sec.max(1));
    let mut gc_interval = gc_base_interval;
    let mut rng_state = get_monotonic_coarse_ns() ^ 0x9e3779b97f4a7c15;
    let mut has_net_event = true;
    let mut retry_deadline: Option<Instant> = None;
    let mut fallback_probe_timer = monitor.is_none().then(|| FallbackProbeTimer {
        last_probe: Instant::now(),
    });

    let report_status = std::env::var_os("FLOWCONE_PROCD_STATUS").is_some();
    let mut last_report = None;
    while RUNNING.load(Ordering::SeqCst) {
        let now_instant = Instant::now();
        let time_to_gc = gc_interval.saturating_sub(last_gc_run.elapsed());
        let liveness_active_cur = config.manage_nft && applied.liveness_active();
        let active_reserve_interval = if session_mgr.is_idle() && !liveness_active_cur {
            IDLE_RESERVE_SCAN_INTERVAL
        } else {
            RESERVE_SCAN_INTERVAL
        };
        let reserve_active = applied.v4_enabled || applied.effective_v6 != 0;
        let time_to_reserve = if reserve_active {
            active_reserve_interval.saturating_sub(last_reserve_scan.elapsed())
        } else {
            Duration::from_secs(3600)
        };
        let time_to_attach = if applied.present {
            REATTACH_INTERVAL.saturating_sub(last_attach_check.elapsed())
        } else {
            Duration::from_secs(3600)
        };
        let time_to_liveness = if liveness_active_cur {
            LIVENESS_REFRESH_INTERVAL.saturating_sub(last_liveness_refresh.elapsed())
        } else {
            Duration::from_secs(3600)
        };
        let time_to_retry = retry_deadline
            .map(|d| d.saturating_duration_since(now_instant))
            .unwrap_or(Duration::from_secs(3600));
        let mut next_wake = time_to_gc
            .min(time_to_reserve)
            .min(time_to_attach)
            .min(time_to_liveness)
            .min(time_to_retry);

        if let Some(timer) = &fallback_probe_timer {
            let has_wan_addr = (!config.enable_v4 || applied.ip4 != 0)
                && (!config.enable_v6 || applied.ip6 != [0u8; 16]);
            next_wake = next_wake.min(timer.remaining(now_instant, has_wan_addr));
        }

        let immediate_probe = has_net_event
            || RESYNC_REQUESTED.load(Ordering::Relaxed)
            || retry_deadline.is_some_and(|d| now_instant >= d);
        let next_wake = if immediate_probe {
            Duration::ZERO
        } else {
            next_wake.clamp(Duration::from_millis(1), Duration::from_secs(60))
        };
        let ts = Timespec {
            tv_sec: next_wake.as_secs() as i64,
            tv_nsec: next_wake.subsec_nanos() as i64,
        };

        let (sig_ready, wake_ready, ev4_ready, ev6_ready, mon_ready) = {
            let (ev4_fd, ev6_fd) = session_mgr.event_fds();
            let mon_borrowed = monitor
                .as_ref()
                .map(|m| m.as_fd())
                .unwrap_or(sig_read_end.as_fd());
            let mut poll_fds = [
                PollFd::new(&sig_read_end, PollFlags::IN),
                PollFd::new(&wake_read_end, PollFlags::IN),
                PollFd::new(
                    &ev4_fd,
                    PollFlags::IN, // IPv4 ring also carries shared fragment-pressure notifications.
                ),
                PollFd::new(
                    &ev6_fd,
                    if config.enable_v6 {
                        PollFlags::IN
                    } else {
                        PollFlags::empty()
                    },
                ),
                PollFd::new(
                    &mon_borrowed,
                    if monitor.is_some() {
                        PollFlags::IN | PollFlags::ERR
                    } else {
                        PollFlags::empty()
                    },
                ),
            ];
            let poll_slice = if monitor.is_some() {
                &mut poll_fds[..5]
            } else {
                &mut poll_fds[..4]
            };

            match poll(poll_slice, Some(&ts)) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => {
                    if !RUNNING.load(Ordering::SeqCst) {
                        break;
                    }
                }
                Err(e) => {
                    eprintln!("flowcone: poll error: {:?}", e);
                    break;
                }
            }

            (
                poll_fds[0].revents().contains(PollFlags::IN),
                poll_fds[1].revents().contains(PollFlags::IN),
                poll_fds[2].revents().contains(PollFlags::IN),
                poll_fds[3].revents().contains(PollFlags::IN),
                monitor.is_some()
                    && poll_fds[4]
                        .revents()
                        .intersects(PollFlags::IN | PollFlags::ERR),
            )
        };

        if sig_ready || !RUNNING.load(Ordering::SeqCst) {
            break;
        }

        if wake_ready {
            let mut buf = [0u8; 32];
            let mut eof = false;
            while let Ok(n) = rustix::io::read(&wake_read_end, &mut buf) {
                if n == 0 {
                    eof = true;
                    break;
                }
            }
            if eof {
                eprintln!("flowcone: wake pipe closed, exiting reactor");
                break;
            }
            has_net_event = true;
        }

        let link_event = mon_ready
            && monitor
                .as_mut()
                .is_some_and(|m| m.drain_relevant(applied.ifindex, &config.iface));
        if link_event {
            has_net_event = true;
        }

        if ev4_ready || ev6_ready {
            let now_sec = get_monotonic_coarse_sec();
            let was_idle = session_mgr.is_idle();
            let drained = session_mgr.drain_events(now_sec, config.timeout_sec as u32);
            if ((was_idle && !session_mgr.is_idle()) || drained > 0)
                && gc_interval > gc_base_interval
            {
                gc_interval = gc_base_interval;
            }
        }

        if last_gc_run.elapsed() >= gc_interval {
            let now_sec = get_monotonic_coarse_sec();
            let (v4_swept, v6_swept, backlog) =
                session_mgr.gc_tick(now_sec, config.timeout_sec as u32);
            if config.verbose && (v4_swept > 0 || v6_swept > 0) {
                println!(
                    "flowcone: swept {} v4 and {} v6 expired sessions",
                    v4_swept, v6_swept
                );
            }
            if backlog {
                gc_interval = Duration::from_millis(5);
            } else if session_mgr.is_idle() {
                gc_interval = Duration::from_secs(300);
            } else {
                rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1);
                let jitter_ms = ((rng_state >> 33) % 501) as i64 - 250;
                let target_ms = (gc_base_interval.as_millis() as i64 + jitter_ms).max(500) as u64;
                let maintenance = Duration::from_millis(target_ms);
                gc_interval = session_mgr
                    .next_expiry_delay(now_sec)
                    .map_or(maintenance, |expiry| expiry.min(maintenance));
            }
            last_gc_run = Instant::now();
        }

        let liveness_active = config.manage_nft && applied.liveness_active();
        let reserve_interval = if session_mgr.is_idle() && !liveness_active {
            IDLE_RESERVE_SCAN_INTERVAL
        } else {
            RESERVE_SCAN_INTERVAL
        };
        let reserve_elapsed = last_reserve_scan.elapsed();
        let liveness_elapsed = last_liveness_refresh.elapsed();
        let reserve_due = reserve_elapsed >= reserve_interval
            || (liveness_active
                && liveness_elapsed >= LIVENESS_REFRESH_INTERVAL
                && reserve_elapsed + PERIODIC_COALESCE_SLACK >= reserve_interval);
        if reserve_active && reserve_due {
            session_mgr.reserve_local_ports(
                &mut udp_scanner,
                applied.v4_enabled,
                applied.effective_v6 != 0,
            );
            last_reserve_scan = Instant::now();
        }

        let resync = RESYNC_REQUESTED.swap(false, Ordering::Relaxed);
        let retry_due = retry_deadline.is_some_and(|d| Instant::now() >= d);
        if retry_due {
            retry_deadline = None;
        }
        let reattach_due = applied.present && last_attach_check.elapsed() >= REATTACH_INTERVAL;
        let fallback_probe_due = fallback_probe_timer.as_ref().is_some_and(|timer| {
            let has_wan_addr = (!config.enable_v4 || applied.ip4 != 0)
                && (!config.enable_v6 || applied.ip6 != [0u8; 16]);
            timer.remaining(Instant::now(), has_wan_addr).is_zero()
        });
        let needs_probe = has_net_event || resync || retry_due || fallback_probe_due;

        let mut rotated_on_probe = false;
        if needs_probe {
            has_net_event = false;
            if let Some(timer) = &mut fallback_probe_timer {
                timer.record_probe(Instant::now());
            }
            let mut config_dirty = resync || retry_due;
            let mut reattach = retry_due && applied.attachments.needs_retry();
            let mut force_new_attach = false;
            let mut notable = false;
            let mut resolved_ip4 = applied.ip4;
            let mut resolved_ip6 = applied.ip6;

            match netlink::get_iface_l2_len(&config.iface) {
                Some(l2) => {
                    if !applied.l2_known || applied.l2_len != l2 {
                        applied.l2_len = l2;
                        applied.l2_known = true;
                        l2_warned = false;
                        config_dirty = true;
                    }
                }
                None => {
                    if applied.l2_known {
                        applied.l2_known = false;
                        config_dirty = true;
                    }
                    if !l2_warned {
                        eprintln!(
                            "flowcone: interface {} ARPHRD type {} is not an Ethernet/PPP/RAWIP device; NAT stays disabled (supported: Ethernet, VLAN, PPPoE, RAWIP, TUN, WireGuard)",
                            config.iface,
                            link_type_text(&config.iface)
                        );
                        l2_warned = true;
                    }
                }
            }

            let cur_ifindex = netlink::get_ifindex(&config.iface).unwrap_or(0);
            let present = cur_ifindex != 0;
            if present && (!applied.present || cur_ifindex != applied.ifindex) {
                println!(
                    "flowcone: interface {} re-created (ifindex {} -> {}), re-attaching",
                    config.iface, applied.ifindex, cur_ifindex
                );
                reattach = true;
                force_new_attach = true;
                notable = true;
                config_dirty = true;
                last_attach_check = Instant::now();
            } else if !present {
                applied.ifindex = 0;
            } else if reattach_due || (present && (link_event || resync)) {
                last_attach_check = Instant::now();
                reattach = true;
            }
            applied.present = present;

            let cur_v4 = if applied.ip4 != 0 {
                Some(applied.ip4.to_ne_bytes())
            } else {
                None
            };
            let cur_v6 = if applied.ip6 != [0u8; 16] {
                Some(applied.ip6)
            } else {
                None
            };
            let iface_addrs = netlink::get_iface_addrs(cur_ifindex, cur_v4, cur_v6);
            if config.enable_v4 {
                match iface_addrs.as_ref().map(|a| a.v4) {
                    Ok(Some(ip4_bytes)) => {
                        let ip4 = u32::from_ne_bytes(ip4_bytes);
                        if ip4 != applied.ip4 {
                            println!(
                                "flowcone: WAN IPv4 updated to {}",
                                Ipv4Addr::from(ip4_bytes)
                            );
                            if applied.ip4 != 0 {
                                println!("flowcone: flushing stale v4 mappings");
                            }
                            flush_v4 = true;
                            frag_epoch4 = frag_epoch4.wrapping_add(1);
                            clear_frag4 |= frag_epoch4 == 0;
                            applied.ip4 = ip4;
                            resolved_ip4 = ip4;
                            config_dirty = true;
                        }
                    }
                    Ok(None) => {
                        if applied.ip4 != 0 {
                            println!("flowcone: WAN interface lost IPv4");
                            flush_v4 = true;
                            frag_epoch4 = frag_epoch4.wrapping_add(1);
                            clear_frag4 |= frag_epoch4 == 0;
                            applied.ip4 = 0;
                            resolved_ip4 = 0;
                            config_dirty = true;
                        }
                    }
                    Err(e) => {
                        retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
                        if config.verbose {
                            eprintln!(
                                "flowcone: warning: transient netlink address query error: {:?}",
                                e
                            );
                        }
                    }
                }
            }

            if config.enable_v6 {
                match iface_addrs.as_ref().map(|a| a.v6) {
                    Ok(Some(ip6)) => {
                        if ip6 != applied.ip6 {
                            println!("flowcone: WAN IPv6 updated to {}", Ipv6Addr::from(ip6));
                            if applied.ip6 != [0u8; 16] {
                                println!("flowcone: flushing stale v6 mappings");
                            }
                            flush_v6 = true;
                            frag_epoch6 = frag_epoch6.wrapping_add(1);
                            clear_frag6 |= frag_epoch6 == 0;
                            applied.ip6 = ip6;
                            resolved_ip6 = ip6;
                            config_dirty = true;
                        }
                    }
                    Ok(None) => {
                        if applied.ip6 != [0u8; 16] {
                            println!("flowcone: WAN interface lost IPv6");
                            flush_v6 = true;
                            frag_epoch6 = frag_epoch6.wrapping_add(1);
                            clear_frag6 |= frag_epoch6 == 0;
                            applied.ip6 = [0u8; 16];
                            resolved_ip6 = [0u8; 16];
                            config_dirty = true;
                        }
                    }
                    Err(e) => {
                        retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
                        if config.verbose {
                            eprintln!(
                                "flowcone: warning: transient netlink address query error: {:?}",
                                e
                            );
                        }
                    }
                }
            }

            if force_new_attach {
                rotated_on_probe = true;
                let result = data_plane.attach(true, false);
                if result.is_ok() {
                    applied.ifindex = cur_ifindex;
                    if notable {
                        println!(
                            "flowcone: TCX programs re-attached to {} (ifindex {})",
                            config.iface, cur_ifindex
                        );
                    }
                }
                config_dirty |= applied.record_attachment_result(
                    result.map_err(|e| AttachmentError::new(e, false)),
                    &mut retry_deadline,
                    || {
                        if config.manage_nft {
                            let _ = firewall_mgr.suspend_liveness(true, true);
                            firewall_mgr.remove_rules(config.verbose);
                        }
                    },
                    || session_mgr.disable_fail_open(),
                );
            }

            if reattach && !rotated_on_probe {
                rotated_on_probe = true;
                let recovered = applied.record_attachment_result(
                    data_plane.ensure_last(config.verbose),
                    &mut retry_deadline,
                    || {
                        if config.manage_nft {
                            let _ = firewall_mgr.suspend_liveness(true, true);
                            firewall_mgr.remove_rules(config.verbose);
                        }
                    },
                    || session_mgr.disable_fail_open(),
                );
                config_dirty |= recovered;
            }

            // Enable translation only when both dispatchers are attached.
            if config_dirty && applied.attachments.available() {
                let resume = flush_resume.filter(FlushResume::fresh);
                if resume.is_none() {
                    flush_resume = None;
                }
                'apply: {
                    let wan_eligible = if config.manage_nft && applied.l2_known {
                        match resume.map(|r| r.wan_eligible) {
                            Some(eligible) => eligible,
                            None => match firewall::prepare_hardware_offload_wan(&config.iface) {
                                Ok(Some(false)) => {
                                    offload_warned = false;
                                    true
                                }
                                Ok(Some(true)) => {
                                    if !offload_warned {
                                        eprintln!(
                                            "flowcone: unsupported hardware offload on {}, suspending UDP translation; adjust hardware offload rules or disable hardware offload",
                                            config.iface
                                        );
                                        offload_warned = true;
                                    }
                                    false
                                }
                                Ok(None) => {
                                    eprintln!(
                                        "flowcone: cannot enumerate nft rules, deferring data-plane update"
                                    );
                                    retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
                                    break 'apply;
                                }
                                Err(e) => {
                                    if !offload_warned {
                                        eprintln!(
                                            "flowcone: could not safely split hardware flowtable on {}; disabling UDP translation and retrying: {e}",
                                            config.iface
                                        );
                                        offload_warned = true;
                                    }
                                    retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
                                    false
                                }
                            },
                        }
                    } else {
                        applied.l2_known
                    };
                    let is_v6_masq =
                        if config.enable_v6 && resolved_ip6 != [0u8; 16] && wan_eligible {
                            match resume.map(|r| r.is_v6_masq) {
                                Some(masq) => masq,
                                None => firewall::is_ipv6_masq_enabled(&config.iface),
                            }
                        } else {
                            false
                        };
                    let effective_v6 = if wan_eligible {
                        resolve_effective_v6(config.enable_v6, resolved_ip6, is_v6_masq)
                    } else {
                        0
                    };

                    if effective_v6 != applied.effective_v6 {
                        let desc = match effective_v6 {
                            0 => "disabled (no WAN IPv6 address)",
                            1 => "auto-adaptive (ULA NAT66 + Native GUA wire-speed routing)",
                            2 => "full NAT66 (masquerade detected in nftables)",
                            _ => "custom",
                        };
                        println!("flowcone: IPv6 operational mode: {}", desc);
                    }

                    let active_v4 = config.enable_v4 && resolved_ip4 != 0 && wan_eligible;
                    let shrinking =
                        (applied.v4_enabled && !active_v4) || (applied.effective_v6 > effective_v6);
                    let mut stage_ok = true;
                    let mut rules_staged = false;
                    let fw_cfg = firewall::FirewallConfig {
                        iface: &config.iface,
                        enable_v4: active_v4,
                        enable_v6: effective_v6 != 0,
                        is_v6_masq,
                        mark: config.flowcone_mark,
                        bypass_mask: config.bypass_mark_mask,
                        bypass_val: config.bypass_mark_val,
                        verbose: config.verbose,
                    };

                    if config.manage_nft && shrinking {
                        if resume.is_some_and(|r| r.shrink_staged) {
                            rules_staged = true;
                        } else {
                            stage_ok = firewall_mgr.sync_rules(&fw_cfg);
                            if !stage_ok {
                                eprintln!(
                                    "flowcone: could not stage new firewall rules; keeping old data plane"
                                );
                                retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
                            } else {
                                rules_staged = true;
                            }
                        }
                    }

                    if stage_ok {
                        let g_cfg = GlobalConfig {
                            wan_ip4: resolved_ip4,
                            bypass_mark_mask: config.bypass_mark_mask,
                            bypass_mark_val: config.bypass_mark_val,
                            l2_len: applied.l2_len,
                            wan_ip6: resolved_ip6,
                            min_port4: config.min_port,
                            max_port4: config.max_port,
                            min_port6: config.min_port,
                            max_port6: config.max_port,
                            enabled_v4: if active_v4 { 1 } else { 0 },
                            enabled_v6: effective_v6,
                            flowcone_mark: config.flowcone_mark,
                            frag_epoch4,
                            frag_epoch6,
                            timeout_sec: config.timeout_sec as u32,
                        };
                        let had_v4_flush = flush_v4;
                        let had_v6_flush = flush_v6;
                        let guards_ready = if resume.is_some_and(|r| r.guards_ready) {
                            true
                        } else {
                            !config.manage_nft
                                || !(had_v4_flush || had_v6_flush)
                                || firewall_mgr.suspend_liveness(had_v4_flush, had_v6_flush)
                        };
                        if guards_ready
                            && resume.is_none()
                            && ((active_v4 && !applied.v4_enabled)
                                || (effective_v6 != 0 && applied.effective_v6 == 0))
                        {
                            session_mgr.reserve_local_ports(
                                &mut udp_scanner,
                                active_v4,
                                effective_v6 != 0,
                            );
                        }
                        let set_ok = guards_ready
                            && session_mgr.apply_config(
                                g_cfg,
                                had_v4_flush,
                                had_v6_flush,
                                clear_frag4,
                                clear_frag6,
                            );
                        if set_ok {
                            flush_v4 = false;
                            flush_v6 = false;
                            clear_frag4 = false;
                            clear_frag6 = false;
                            flush_resume = None;
                        }

                        if !set_ok {
                            if guards_ready && session_mgr.flush_yielded {
                                flush_resume = Some(FlushResume {
                                    started: resume.map_or_else(Instant::now, |r| r.started),
                                    wan_eligible,
                                    is_v6_masq,
                                    shrink_staged: rules_staged,
                                    guards_ready,
                                });
                                retry_deadline = Some(Instant::now() + Duration::from_millis(5));
                            } else {
                                flush_resume = None;
                                eprintln!("flowcone: could not publish data-plane config");
                                retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
                            }
                        } else if config.manage_nft {
                            let sync_ok = rules_staged || firewall_mgr.sync_rules(&fw_cfg);
                            if sync_ok {
                                firewall_mgr.resume_liveness();
                                applied.v4_enabled = active_v4;
                                applied.effective_v6 = effective_v6;
                                applied.v6_masq = is_v6_masq;
                                applied.liveness =
                                    firewall_mgr.liveness_supported(active_v4, effective_v6 != 0);
                                if applied.liveness {
                                    if !firewall_mgr.refresh_liveness(
                                        active_v4,
                                        effective_v6 != 0,
                                        is_v6_masq,
                                        config.verbose,
                                    ) {
                                        retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
                                    }
                                    last_liveness_refresh = Instant::now();
                                }
                            } else {
                                eprintln!(
                                    "flowcone: firewall sync failed; rolling back un-synced families"
                                );
                                let keep_v4 = applied.v4_enabled && !had_v4_flush;
                                let keep_v6 = if !had_v6_flush {
                                    applied.effective_v6
                                } else {
                                    0
                                };
                                let mut rollback_cfg = g_cfg;
                                rollback_cfg.enabled_v4 = if keep_v4 { 1 } else { 0 };
                                rollback_cfg.enabled_v6 = keep_v6;
                                if session_mgr.set_config(rollback_cfg) {
                                    applied.v4_enabled = keep_v4;
                                    applied.effective_v6 = keep_v6;
                                } else {
                                    eprintln!(
                                        "flowcone: rollback publication failed; retaining the published config and retrying firewall sync"
                                    );
                                    applied.v4_enabled = active_v4;
                                    applied.effective_v6 = effective_v6;
                                    applied.v6_masq = is_v6_masq;
                                }
                                retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
                            }
                        } else {
                            applied.v4_enabled = active_v4;
                            applied.effective_v6 = effective_v6;
                            applied.v6_masq = is_v6_masq;
                            applied.liveness = false;
                        }
                    } else {
                        flush_resume = None;
                    }
                }
            }
        }

        if reattach_due && !rotated_on_probe {
            last_attach_check = Instant::now();
            let recovered = applied.record_attachment_result(
                data_plane.ensure_last(config.verbose),
                &mut retry_deadline,
                || {
                    if config.manage_nft {
                        let _ = firewall_mgr.suspend_liveness(true, true);
                        firewall_mgr.remove_rules(config.verbose);
                    }
                },
                || session_mgr.disable_fail_open(),
            );
            // Republish configuration after dispatcher recovery.
            if recovered {
                retry_deadline = Some(Instant::now());
            }
        }

        if config.manage_nft
            && applied.liveness_active()
            && (last_liveness_refresh.elapsed() >= LIVENESS_REFRESH_INTERVAL
                || (reserve_due
                    && last_liveness_refresh.elapsed() + PERIODIC_COALESCE_SLACK
                        >= LIVENESS_REFRESH_INTERVAL))
        {
            if !firewall_mgr.refresh_liveness(
                applied.v4_enabled,
                applied.effective_v6 != 0,
                applied.v6_masq,
                config.verbose,
            ) {
                if config.verbose {
                    eprintln!("flowcone: liveness refresh failed; scheduling resync");
                }
                retry_deadline = Some(Instant::now() + RETRY_INTERVAL);
            }
            last_liveness_refresh = Instant::now();
        }
        if report_status {
            let ready = retry_deadline.is_none()
                && applied.attachments.available()
                && (!config.manage_nft || applied.liveness);
            let state = (
                ready && applied.v4_enabled,
                ready && applied.effective_v6 != 0,
            );
            if last_report != Some(state)
                && firewall::write_atomic_if_changed(
                    "/var/run/flowcone.status",
                    &format!(
                        "{} {} {}\n",
                        std::process::id(),
                        u8::from(state.0),
                        u8::from(state.1)
                    ),
                )
            {
                last_report = Some(state);
            }
        }
    }
    if report_status {
        let _ = std::fs::remove_file("/var/run/flowcone.status");
    }

    println!("flowcone: stopping");
    if config.manage_nft {
        firewall_mgr.remove_rules(config.verbose);
    }
    session_mgr.disable_fail_open();
    data_plane.detach();
    if config.verbose {
        println!("flowcone: detached TCX classifiers");
    }
    println!("flowcone: stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aya::maps::IterableMap;

    fn take_session_maps(bpf: &mut Ebpf) -> Result<SessionMaps, Box<dyn std::error::Error>> {
        macro_rules! take {
            ($name:literal, $ty:ty) => {
                <$ty>::try_from(bpf.take_map($name).ok_or($name)?)?
            };
        }
        Ok(SessionMaps {
            config_map: take!("CONFIG", Array<MapData, GlobalConfig>),
            active_map: take!("ACTIVE_CONFIG", Array<MapData, u32>),
            ob_map4: take!("OUTBOUND_BINDINGS_V4", HashMap<MapData, EndpointKey4, u64>),
            port_arena4: take!("PORT_ARENA_V4", Array<MapData, PortArena4>),
            frag_in4: take!("FRAG_IN_V4", HashMap<MapData, FragKey4, u64>),
            frag_arena_in4: take!("FRAG_ARENA_IN_V4", Array<MapData, FragArena4>),
            frag_bitmap_in4: take!("FRAG_BITMAP_IN_V4", Array<MapData, u64>),
            frag_out4: take!("FRAG_OUT_V4", HashMap<MapData, FragKey4, u64>),
            frag_arena_out4: take!("FRAG_ARENA_OUT_V4", Array<MapData, FragArena4>),
            frag_bitmap_out4: take!("FRAG_BITMAP_OUT_V4", Array<MapData, u64>),
            ob_map6: take!("OUTBOUND_BINDINGS_V6", HashMap<MapData, EndpointKey6, u64>),
            port_arena6: take!("PORT_ARENA_V6", Array<MapData, PortArena6>),
            frag_in6: take!("FRAG_IN_V6", HashMap<MapData, FragKey6, u64>),
            frag_arena_in6: take!("FRAG_ARENA_IN_V6", Array<MapData, FragArena6>),
            frag_bitmap_in6: take!("FRAG_BITMAP_IN_V6", Array<MapData, u64>),
            frag_out6: take!("FRAG_OUT_V6", HashMap<MapData, FragKey6, u64>),
            frag_arena_out6: take!("FRAG_ARENA_OUT_V6", Array<MapData, FragArena6>),
            frag_bitmap_out6: take!("FRAG_BITMAP_OUT_V6", Array<MapData, u64>),
            events4: take!("SESSION_EVENTS_V4", RingBuf<MapData>),
            events6: take!("SESSION_EVENTS_V6", RingBuf<MapData>),
            gc_flags: take!("GC_FLAGS", Array<MapData, u32>),
            bitmap_even4: take!("BITMAP_EVEN_V4", Array<MapData, u64>),
            bitmap_odd4: take!("BITMAP_ODD_V4", Array<MapData, u64>),
            bitmap_even6: take!("BITMAP_EVEN_V6", Array<MapData, u64>),
            bitmap_odd6: take!("BITMAP_ODD_V6", Array<MapData, u64>),
            port_flags: take!("PORT_FLAGS", Array<MapData, u32>),
        })
    }

    #[test]
    #[ignore = "requires root and disposable netns"]
    fn recovery_scan_cost_benchmark() -> Result<(), Box<dyn std::error::Error>> {
        use flowcone_common::{
            ARENA_ACTIVE, LEASE_ACTIVE, LEASE_PUBLISH_DONE, arena_header, pack_lease,
        };
        use std::time::Instant;
        for occupied in [0u32, 64, flowcone_common::FRAG_MAP_ENTRIES] {
            let mut bpf = load_ebpf_object(None, true, true, VerifierLogLevel::STATS)?;
            let gc = gc::GcRunner::new(&mut bpf)?;
            let mut maps = take_session_maps(&mut bpf)?;
            for index in 0..occupied {
                let header = arena_header(1, ARENA_ACTIVE, 0);
                let lease = pack_lease(100, LEASE_ACTIVE | LEASE_PUBLISH_DONE);
                // These fixtures contain only integer fields.
                let mut a4: FragArena4 = unsafe { std::mem::zeroed() };
                let mut a6: FragArena6 = unsafe { std::mem::zeroed() };
                a4.header = header;
                a4.lease = lease;
                a6.header = header;
                a6.lease = lease;
                maps.frag_arena_in4.set(index, &a4, 0)?;
                maps.frag_arena_out4.set(index, &a4, 0)?;
                maps.frag_arena_in6.set(index, &a6, 0)?;
                maps.frag_arena_out6.set(index, &a6, 0)?;
            }
            let mut manager =
                SessionManager::new(maps, true, true, quiescence::BpfQuiescence::new()?, gc)?;
            let mut samples = Vec::new();
            for _ in 0..17 {
                let start = Instant::now();
                let selected = manager.recovery_scan_for_test(200, 120);
                let ns = start.elapsed().as_nanos();
                assert_eq!(selected, (occupied as usize * 4, None));
                samples.push(ns);
            }
            assert_eq!(
                manager.recovery_scan_for_test(100, 120),
                (
                    0,
                    (occupied != 0).then_some(100 + flowcone_common::FRAG_TIMEOUT_SEC)
                )
            );
            samples.remove(0);
            samples.sort_unstable();
            eprintln!(
                "RECOVERY_SCAN occupied_per_map={occupied} records={} median_ns={} p90_ns={}",
                occupied * 4,
                samples[8],
                samples[14]
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires root and disposable netns"]
    fn port_reconcile_cost_benchmark() -> Result<(), Box<dyn std::error::Error>> {
        use flowcone_common::{ARENA_ACTIVE, arena_header};
        use std::time::Instant;
        for step in [0u32, 2, 1] {
            let mut bpf = load_ebpf_object(None, true, true, VerifierLogLevel::STATS)?;
            let gc = gc::GcRunner::new(&mut bpf)?;
            let mut maps = take_session_maps(&mut bpf)?;
            if step != 0 {
                for port in (1024..=65535).step_by(step as usize) {
                    let mut a4: PortArena4 = unsafe { std::mem::zeroed() };
                    let mut a6: PortArena6 = unsafe { std::mem::zeroed() };
                    a4.header = arena_header(1, ARENA_ACTIVE, 0);
                    a6.header = a4.header;
                    maps.port_arena4.set(port, &a4, 0)?;
                    maps.port_arena6.set(port, &a6, 0)?;
                }
            }
            let mut manager =
                SessionManager::new(maps, true, true, quiescence::BpfQuiescence::new()?, gc)?;
            manager.configure_port_pool(1024, 65535);
            manager.init_port_pool(true, true);
            let mut samples = Vec::new();
            for _ in 0..33 {
                let start = Instant::now();
                manager.reconcile_for_test();
                samples.push(start.elapsed().as_nanos());
            }
            samples.remove(0);
            samples.sort_unstable();
            eprintln!(
                "PORT_RECONCILE occupied_step={step} median_ns={} p90_ns={}",
                samples[16], samples[28]
            );
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires root and disposable netns"]
    fn fragment_arena_mmap_supports_disabled_families() -> Result<(), Box<dyn std::error::Error>> {
        for (v4, v6) in [(true, false), (false, true), (false, false)] {
            let mut bpf = load_ebpf_object(None, v4, v6, VerifierLogLevel::STATS)?;
            let gc = gc::GcRunner::new(&mut bpf)?;
            let maps = take_session_maps(&mut bpf)?;
            assert_eq!(
                maps.frag_arena_in4.len(),
                if v4 {
                    flowcone_common::FRAG_MAP_ENTRIES
                } else {
                    1
                }
            );
            assert_eq!(
                maps.frag_arena_out6.len(),
                if v6 {
                    flowcone_common::FRAG_MAP_ENTRIES
                } else {
                    1
                }
            );
            let mut manager =
                SessionManager::new(maps, v4, v6, quiescence::BpfQuiescence::new()?, gc)?;
            assert_eq!(manager.recovery_scan_for_test(100, 120), (0, None));
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires root and disposable netns"]
    fn reconcile_repairs_false_free_and_false_occupied_hints()
    -> Result<(), Box<dyn std::error::Error>> {
        use flowcone_common::{
            ARENA_ACTIVE, ARENA_FREE, ARENA_INITIALIZING, ARENA_RETIRED, arena_header,
            port_to_bitmap_coords, reserved_state_next_added,
        };
        let mut bpf = load_ebpf_object_with_read_mode(
            None,
            true,
            true,
            VerifierLogLevel::STATS,
            ARENA_READ_CAS,
            2047,
        )?;
        let gc = gc::GcRunner::new(&mut bpf)?;
        let mut maps = take_session_maps(&mut bpf)?;
        for (port, phase, reserved) in [
            (1002, ARENA_ACTIVE, 0),
            (1003, ARENA_FREE, reserved_state_next_added(0)),
            (1004, ARENA_INITIALIZING, 0),
            (1005, ARENA_RETIRED, 0),
        ] {
            let mut a4: PortArena4 = unsafe { std::mem::zeroed() };
            let mut a6: PortArena6 = unsafe { std::mem::zeroed() };
            a4.header = arena_header(1, phase, reserved);
            a6.header = a4.header;
            maps.port_arena4.set(port, &a4, 0)?;
            maps.port_arena6.set(port, &a6, 0)?;
        }
        let mut verify = Vec::new();
        for array in [
            &maps.bitmap_even4,
            &maps.bitmap_odd4,
            &maps.bitmap_even6,
            &maps.bitmap_odd6,
        ] {
            let fd = array.map().fd().as_fd().try_clone_to_owned()?;
            verify.push(Array::<_, u64>::try_from(aya::maps::Map::Array(
                MapData::from_fd(fd)?,
            ))?);
        }
        let mut manager =
            SessionManager::new(maps, true, true, quiescence::BpfQuiescence::new()?, gc)?;
        manager.configure_port_pool(1001, 1068);
        manager.init_port_pool(true, true);
        for wrong in [0, u64::MAX] {
            for bitmap in &mut verify {
                for word in 0..flowcone_common::PORT_BITMAP_SLOTS {
                    bitmap.set(word, &wrong, 0)?;
                }
            }
            manager.reconcile_for_test();
            manager.reconcile_for_test();
            for port in 1001..=1068 {
                let (even, word, mask) = port_to_bitmap_coords(port);
                for family in [0, 2] {
                    let bitmap = &verify[family + usize::from(!even)];
                    assert_eq!(
                        bitmap.get(&word, 0)? & mask != 0,
                        (1002..=1005).contains(&port),
                        "port={port}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn test_resolve_effective_v6() {
        let dummy_ip = [
            0x24, 0x0e, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab,
        ];
        let zero_ip = [0u8; 16];

        assert_eq!(resolve_effective_v6(false, dummy_ip, false), 0);
        assert_eq!(resolve_effective_v6(false, dummy_ip, true), 0);

        assert_eq!(resolve_effective_v6(true, zero_ip, false), 0);
        assert_eq!(resolve_effective_v6(true, zero_ip, true), 0);

        assert_eq!(resolve_effective_v6(true, dummy_ip, false), 1);
        assert_eq!(resolve_effective_v6(true, dummy_ip, true), 2);
    }

    #[test]
    fn test_ebpf_bytes_elf_and_alignment() {
        assert!(EBPF_BYTES.len() > 64);
        assert_eq!(&EBPF_BYTES[0..4], b"\x7fELF");
        assert_eq!((EBPF_BYTES.as_ptr() as usize) % 4, 0);
    }

    #[test]
    #[ignore = "requires root, a disposable netns, and mmapable BPF arrays"]
    fn gc_flush_uses_shared_batch_and_releases_exact_slots()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut bpf = load_ebpf_object_with_read_mode(
            None,
            true,
            true,
            VerifierLogLevel::STATS,
            flowcone_common::ARENA_READ_CAS,
            2047,
        )?;
        let gc = gc::GcRunner::new(&mut bpf)?;
        let mut maps = take_session_maps(&mut bpf)?;
        let cfg = GlobalConfig {
            timeout_sec: 60,
            ..Default::default()
        };
        maps.config_map.set(0, &cfg, 0)?;
        maps.active_map.set(0, &0, 0)?;
        for index in 100..174u32 {
            maps.port_arena4.set(
                index,
                &PortArena4 {
                    header: flowcone_common::arena_header(1, flowcone_common::ARENA_ACTIVE, 0),
                    binding: flowcone_common::BindingValue4 {
                        ip: u32::from_ne_bytes([10, 0, 0, 2]),
                        port: (index as u16).to_be(),
                        meta: 0,
                        last_seen: 1,
                        lease_state: flowcone_common::LEASE_LONG_LIVED
                            | flowcone_common::LEASE_PUBLISH_DONE,
                    },
                    wan_ip: 0,
                    config_identity: 0,
                },
                0,
            )?;
        }
        let fd = maps.port_arena4.map().fd().as_fd().try_clone_to_owned()?;
        let verify =
            Array::<_, PortArena4>::try_from(aya::maps::Map::Array(MapData::from_fd(fd)?))?;
        let mut manager =
            SessionManager::new(maps, true, true, quiescence::BpfQuiescence::new()?, gc)?;
        assert!(manager.apply_config(cfg, true, false, false, false));
        for index in 100..174 {
            let slot = verify.get(&index, 0)?;
            assert_eq!(
                flowcone_common::arena_phase(slot.header),
                flowcone_common::ARENA_FREE
            );
        }
        Ok(())
    }
}
