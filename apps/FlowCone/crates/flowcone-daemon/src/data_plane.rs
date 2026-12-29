//! TCX data plane loading, attachment and A/B dispatcher rotation.

#[cfg(test)]
#[path = "data_plane_gc_tests.rs"]
mod game_gc_tests;

use aya::maps::{MapData, ProgramArray};
use aya::programs::links::LinkOrder;
use aya::programs::tc::{
    NlOptions, SchedClassifier, SchedClassifierLinkId, TcAttach, TcAttachType, qdisc_add_clsact,
};
use std::ffi::CString;
use std::io;

#[derive(Debug)]
pub(crate) struct ArenaReadJitRequired {
    pub(crate) program: String,
}

impl std::fmt::Display for ArenaReadJitRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "arena acquire reads require JIT code for {}",
            self.program
        )
    }
}

impl std::error::Error for ArenaReadJitRequired {}

fn validate_arena_read_mode(mode: u32) -> Result<(), Box<dyn std::error::Error>> {
    match mode {
        flowcone_common::ARENA_READ_CAS => Ok(()),
        flowcone_common::ARENA_READ_X86_TSO if crate::kernel_supports_arena_tso() => Ok(()),
        flowcone_common::ARENA_READ_STANDARD_ACQUIRE
            if crate::kernel_supports_standard_acquire() =>
        {
            Ok(())
        }
        _ => Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported arena read mode").into()),
    }
}

fn validate_arena_jit(bpf: &aya::Ebpf, mode: u32) -> Result<(), Box<dyn std::error::Error>> {
    if mode == flowcone_common::ARENA_READ_CAS {
        return Ok(());
    }
    for (name, program) in bpf.programs() {
        if let aya::programs::Program::SchedClassifier(program) = program {
            require_arena_jit(name, program.info().ok().map(|info| info.size_jitted()))?;
        }
    }
    Ok(())
}

fn require_arena_jit(name: &str, size: Option<u32>) -> Result<(), ArenaReadJitRequired> {
    match size {
        Some(size) if size > 0 => Ok(()),
        _ => Err(ArenaReadJitRequired {
            program: name.into(),
        }),
    }
}

#[cfg(test)]
mod arena_jit_tests {
    use super::require_arena_jit;

    #[test]
    fn unknown_or_interpreted_programs_require_cas_reload() {
        assert!(require_arena_jit("target", None).is_err());
        assert!(require_arena_jit("target", Some(0)).is_err());
        assert!(require_arena_jit("target", Some(1)).is_ok());
    }
}

#[derive(Clone, Copy)]
enum AttachBackend {
    Tcx,
    Netlink,
}

struct Attachment {
    id: SchedClassifierLinkId,
    backend: AttachBackend,
}

fn load_classifier(bpf: &mut aya::Ebpf, prog_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let prog: &mut SchedClassifier = bpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("program {} not found", prog_name))?
        .try_into()?;
    prog.load()
        .map_err(|e| -> Box<dyn std::error::Error> { format!("load {prog_name}: {e}").into() })
}

fn attach_tcx_or_netlink(
    prog: &mut SchedClassifier,
    c_iface: &CString,
    attach_type: TcAttachType,
    log_success: bool,
) -> Result<Attachment, Box<dyn std::error::Error>> {
    let type_name = match attach_type {
        TcAttachType::Ingress => "ingress",
        TcAttachType::Egress => "egress",
    };

    match prog.attach(
        c_iface,
        TcAttach::Tcx {
            attach_type,
            order: LinkOrder::last(),
        },
    ) {
        Ok(id) => {
            if log_success {
                println!("flowcone: {} attached via TCX (last)", type_name);
            }
            Ok(Attachment {
                id,
                backend: AttachBackend::Tcx,
            })
        }
        Err(e) => {
            if log_success {
                eprintln!(
                    "flowcone: TCX {} unavailable ({}), falling back to netlink clsact",
                    type_name, e
                );
            }
            let _ = qdisc_add_clsact(c_iface);
            let id = prog.attach(
                c_iface,
                TcAttach::Netlink {
                    parent: attach_type.into(),
                    options: NlOptions::default(),
                },
            )?;
            if log_success {
                println!("flowcone: {} attached via netlink clsact", type_name);
            }
            Ok(Attachment {
                id,
                backend: AttachBackend::Netlink,
            })
        }
    }
}

fn attach_classifier(
    bpf: &mut aya::Ebpf,
    prog_name: &str,
    iface: &str,
    attach_type: TcAttachType,
    previous: &mut Option<Attachment>,
    force_new: bool,
    log_success: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let prog: &mut SchedClassifier = bpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("program {} not found", prog_name))?
        .try_into()?;

    // Reuse existing link if valid and interface instance has not changed.
    if let Some(old) = previous.take() {
        let backend = old.backend;
        if let Ok(link) = prog.take_link(old.id)
            && !force_new
            && let Ok(id) = prog.attach_to_link(link)
        {
            *previous = Some(Attachment { id, backend });
            return Ok(());
        }
    }

    let c_iface = CString::new(iface)?;
    let link_id = attach_tcx_or_netlink(prog, &c_iface, attach_type, log_success)?;
    *previous = Some(link_id);
    Ok(())
}

fn loaded_program_id(bpf: &aya::Ebpf, prog_name: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let prog: &SchedClassifier = bpf
        .program(prog_name)
        .ok_or_else(|| format!("program {} not found", prog_name))?
        .try_into()?;
    Ok(prog.info()?.id())
}

fn attach_new_classifier(
    bpf: &mut aya::Ebpf,
    prog_name: &str,
    iface: &str,
    attach_type: TcAttachType,
) -> Result<Attachment, Box<dyn std::error::Error>> {
    let prog: &mut SchedClassifier = bpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("program {} not found", prog_name))?
        .try_into()?;
    let c_iface = CString::new(iface)?;
    attach_tcx_or_netlink(prog, &c_iface, attach_type, false)
}

fn detach_classifier(bpf: &mut aya::Ebpf, prog_name: &str, attachment: Attachment) {
    if let Some(prog) = bpf.program_mut(prog_name)
        && let Ok(prog) = TryInto::<&mut SchedClassifier>::try_into(prog)
    {
        let _ = prog.take_link(attachment.id);
    }
}

fn forget_missing_netlink(
    bpf: &mut aya::Ebpf,
    prog_name: &str,
    attachment: &mut Option<Attachment>,
    healthy: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if !healthy
        && matches!(
            attachment.as_ref().map(|a| a.backend),
            Some(AttachBackend::Netlink)
        )
    {
        let prog: &mut SchedClassifier = bpf
            .program_mut(prog_name)
            .ok_or_else(|| format!("program {prog_name} not found"))?
            .try_into()?;
        let old = attachment.take().unwrap();
        std::mem::forget(prog.take_link(old.id)?);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttachmentStatus {
    Missing,
    Present,
    Last,
}

impl AttachmentStatus {
    fn is_attached(self) -> bool {
        self != Self::Missing
    }
}

fn tcx_status_from_ids(ids: impl Iterator<Item = u32>, prog_id: u32) -> AttachmentStatus {
    let mut status = AttachmentStatus::Missing;
    for id in ids {
        status = if id == prog_id {
            AttachmentStatus::Last
        } else if status.is_attached() {
            AttachmentStatus::Present
        } else {
            AttachmentStatus::Missing
        };
    }
    status
}

fn tcx_status(
    iface: &str,
    attach_type: TcAttachType,
    prog_id: u32,
) -> Result<AttachmentStatus, Box<dyn std::error::Error>> {
    let c_iface = CString::new(iface)?;
    let (_, programs) = SchedClassifier::query_tcx(&c_iface, attach_type)?;
    Ok(tcx_status_from_ids(
        programs.iter().map(|p| p.id()),
        prog_id,
    ))
}

/// A failed tail repair is safe only if both active dispatchers are still
/// confirmed attached. Query errors cannot establish that guarantee.
#[derive(Debug)]
pub(crate) struct AttachmentError {
    source: Box<dyn std::error::Error>,
    pub(crate) pair_healthy: bool,
}

impl AttachmentError {
    pub(crate) fn new(source: Box<dyn std::error::Error>, pair_healthy: bool) -> Self {
        Self {
            source,
            pair_healthy,
        }
    }
}

impl std::fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.source, f)
    }
}

impl std::error::Error for AttachmentError {}

fn invalid_dump() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TC filter dump")
}

fn nl_attr(mut bytes: &[u8], kind: u16) -> io::Result<Option<&[u8]>> {
    let mut found = None;
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(invalid_dump());
        }
        let len = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(bytes[2..4].try_into().unwrap()) & 0x3fff;
        if len < 4 || len > bytes.len() {
            return Err(invalid_dump());
        }
        if ty == kind {
            found = Some(&bytes[4..len]);
        }
        bytes = &bytes[((len + 3) & !3).min(bytes.len())..];
    }
    Ok(found)
}

// A matching ID is valid only after the dump completes without errors.
fn read_filter_dump(
    mut bytes: &[u8],
    ifindex: u32,
    parent: u32,
    prog_id: u32,
    found: &mut bool,
) -> io::Result<bool> {
    while !bytes.is_empty() {
        if bytes.len() < 16 {
            return Err(invalid_dump());
        }
        let len = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize;
        if len < 16 || len > bytes.len() {
            return Err(invalid_dump());
        }
        let msg = &bytes[..len];
        let ty = u16::from_ne_bytes(msg[4..6].try_into().unwrap());
        let flags = u16::from_ne_bytes(msg[6..8].try_into().unwrap());
        let seq = u32::from_ne_bytes(msg[8..12].try_into().unwrap());
        if seq != 1 || flags & 0x10 != 0 {
            // NLM_F_DUMP_INTR
            return Err(invalid_dump());
        }
        match ty {
            2 | 3 => {
                // NLMSG_ERROR / NLMSG_DONE
                if len != 16 || ty == 2 {
                    let code = msg.get(16..20).ok_or_else(invalid_dump)?;
                    let code = i32::from_ne_bytes(code.try_into().unwrap());
                    if code != 0 {
                        return Err(io::Error::from_raw_os_error(
                            code.checked_neg().ok_or_else(invalid_dump)?,
                        ));
                    }
                }
                if ty == 3 {
                    return Ok(true);
                }
            }
            44 => {
                // RTM_NEWTFILTER: nlmsghdr + tcmsg + attributes
                if len < 36 {
                    return Err(invalid_dump());
                }
                let index = u32::from_ne_bytes(msg[20..24].try_into().unwrap());
                let filter_parent = u32::from_ne_bytes(msg[28..32].try_into().unwrap());
                if index == ifindex && filter_parent == parent
                    && nl_attr(&msg[36..], 1)? == Some(b"bpf\0") // TCA_KIND
                    && let Some(options) = nl_attr(&msg[36..], 2)? // TCA_OPTIONS
                    && let Some(id) = nl_attr(options, 11)?
                // TCA_BPF_ID
                {
                    let id: [u8; 4] = id.try_into().map_err(|_| invalid_dump())?;
                    *found |= u32::from_ne_bytes(id) == prog_id;
                }
            }
            4 => return Err(invalid_dump()), // NLMSG_OVERRUN
            _ => {}
        }
        bytes = &bytes[((len + 3) & !3).min(bytes.len())..];
    }
    Ok(false)
}

fn netlink_is_attached(
    iface: &str,
    attach_type: TcAttachType,
    prog_id: u32,
) -> Result<bool, Box<dyn std::error::Error>> {
    use rustix::net::{
        AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, connect,
        netlink::SocketAddrNetlink, send, socket_with, sockopt,
    };
    let ifindex = crate::netlink::get_ifindex(iface)
        .ok_or_else(|| format!("cannot resolve interface {iface}"))?;
    // TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS / TC_H_MIN_EGRESS).
    let parent: u32 = match attach_type {
        TcAttachType::Ingress => 0xfffffff2,
        TcAttachType::Egress => 0xfffffff3,
    };
    let sock = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )?;
    connect(&sock, &SocketAddrNetlink::new(0, 0))?;
    sockopt::set_socket_timeout(
        &sock,
        sockopt::Timeout::Recv,
        Some(std::time::Duration::from_secs(1)),
    )?;
    let mut req = [0u8; 36];
    req[..4].copy_from_slice(&36u32.to_ne_bytes());
    req[4..6].copy_from_slice(&46u16.to_ne_bytes()); // RTM_GETTFILTER
    req[6..8].copy_from_slice(&0x301u16.to_ne_bytes()); // REQUEST | DUMP
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[20..24].copy_from_slice(&ifindex.to_ne_bytes());
    req[28..32].copy_from_slice(&parent.to_ne_bytes());
    loop {
        match send(&sock, &req, SendFlags::empty()) {
            Ok(n) if n == req.len() => break,
            Ok(_) => return Err(invalid_dump().into()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let mut found = false;
    let mut buf = vec![0u8; 8192];
    loop {
        let n = crate::netlink::recv_netlink_msg(&sock, &mut buf, RecvFlags::empty())?;
        if n == 0 {
            return Err(invalid_dump().into());
        }
        if read_filter_dump(&buf[..n], ifindex, parent, prog_id, &mut found)? {
            return Ok(found);
        }
    }
}

fn attachment_status(
    iface: &str,
    attachment: Option<&Attachment>,
    attach_type: TcAttachType,
    prog_id: u32,
) -> Result<AttachmentStatus, Box<dyn std::error::Error>> {
    match attachment.map(|link| link.backend) {
        Some(AttachBackend::Tcx) => tcx_status(iface, attach_type, prog_id),
        Some(AttachBackend::Netlink) => Ok(if netlink_is_attached(iface, attach_type, prog_id)? {
            AttachmentStatus::Last
        } else {
            AttachmentStatus::Missing
        }),
        None => Ok(AttachmentStatus::Missing),
    }
}

#[cfg(test)]
fn attachment_is_healthy(
    iface: &str,
    attachment: Option<&Attachment>,
    attach_type: TcAttachType,
    prog_id: u32,
) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(attachment_status(iface, attachment, attach_type, prog_id)? == AttachmentStatus::Last)
}

fn load_target_slots(
    bpf: &mut aya::Ebpf,
    map_name: &str,
    slots: &[(u32, &str)],
) -> Result<ProgramArray<MapData>, Box<dyn std::error::Error>> {
    let mut map = ProgramArray::try_from(
        bpf.take_map(map_name)
            .ok_or_else(|| format!("map {map_name} not found"))?,
    )?;
    for &(idx, prog_name) in slots {
        let prog: &SchedClassifier = bpf
            .program(prog_name)
            .ok_or_else(|| format!("program {prog_name} not found"))?
            .try_into()?;
        let fd = prog
            .fd()
            .map_err(|e| -> Box<dyn std::error::Error> { format!("{prog_name} fd: {e}").into() })?;
        map.set(idx, fd, 0)
            .map_err(|e| -> Box<dyn std::error::Error> {
                format!("{map_name}[{idx}] <- {prog_name}: {e}").into()
            })?;
    }
    Ok(map)
}

/// Loaded programs, target maps and A/B dispatchers.
pub(crate) struct DataPlane {
    bpf: aya::Ebpf,
    arena_read_mode: u32,
    iface: String,
    ingress: Option<Attachment>,
    egress: Option<Attachment>,
    ingress_ids: [u32; 2],
    egress_ids: [u32; 2],
    active: usize,
    _ingress_target: ProgramArray<MapData>,
    _egress_target: ProgramArray<MapData>,
    _egress_alloc_target: ProgramArray<MapData>,
    _frag_target: ProgramArray<MapData>,
    _frag6_target: ProgramArray<MapData>,
    _icmp_target: ProgramArray<MapData>,
    _icmp6_target: ProgramArray<MapData>,
}

impl DataPlane {
    fn disp_names(&self) -> (&'static str, &'static str) {
        if self.active == 0 {
            ("flowcone_tcx_ingress_a", "flowcone_tcx_egress_a")
        } else {
            ("flowcone_tcx_ingress_b", "flowcone_tcx_egress_b")
        }
    }

    pub(crate) fn bpf_mut(&mut self) -> &mut aya::Ebpf {
        &mut self.bpf
    }

    pub(crate) fn arena_read_mode(&self) -> u32 {
        self.arena_read_mode
    }

    #[cfg(test)]
    pub(crate) fn load(bpf: aya::Ebpf, iface: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Self::load_with_read_mode(bpf, iface, crate::selected_arena_read_mode())
    }

    pub(crate) fn load_with_read_mode(
        mut bpf: aya::Ebpf,
        iface: &str,
        mode: u32,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        validate_arena_read_mode(mode)?;
        for name in [
            "flowcone_ingress_v4",
            "flowcone_ingress_v6",
            "flowcone_egress_v4",
            "flowcone_egress_v6",
            "flowcone_egress_alloc_v4",
            "flowcone_egress_alloc_v6",
            "flowcone_frag_v4_ingress",
            "flowcone_frag_v4_egress",
            "flowcone_frag_v4_egress_alloc",
            "flowcone_frag_v6_ingress",
            "flowcone_frag_v6_egress",
            "flowcone_frag_v6_egress_alloc",
            "flowcone_icmp_target",
            "flowcone_icmp_egress_target",
            "flowcone_icmp6_target",
            "flowcone_icmp6_egress_target",
            "flowcone_tcx_ingress_a",
            "flowcone_tcx_ingress_b",
            "flowcone_tcx_egress_a",
            "flowcone_tcx_egress_b",
        ] {
            load_classifier(&mut bpf, name)?;
        }

        // Legacy test objects lack the separate IPv6 first-fragment target.
        #[cfg(test)]
        let arena_fragments = bpf.map("PORT_ARENA_V6").is_some();
        #[cfg(not(test))]
        let arena_fragments = true;
        if arena_fragments {
            load_classifier(&mut bpf, "flowcone_frag_v6_ingress_first")?;
        }

        // An interpreter does not establish the x86 load-ordering guarantee.
        validate_arena_jit(&bpf, mode)?;

        let ingress_target = load_target_slots(
            &mut bpf,
            "INGRESS_TARGET",
            &[(0, "flowcone_ingress_v4"), (1, "flowcone_ingress_v6")],
        )?;
        let egress_target = load_target_slots(
            &mut bpf,
            "EGRESS_TARGET",
            &[(0, "flowcone_egress_v4"), (1, "flowcone_egress_v6")],
        )?;
        let egress_alloc_target = load_target_slots(
            &mut bpf,
            "EGRESS_ALLOC_TARGET",
            &[
                (0, "flowcone_egress_alloc_v4"),
                (1, "flowcone_egress_alloc_v6"),
            ],
        )?;
        let frag_target = load_target_slots(
            &mut bpf,
            "FRAG_TARGET",
            &[
                (0, "flowcone_frag_v4_ingress"),
                (1, "flowcone_frag_v4_egress"),
                (2, "flowcone_frag_v4_egress_alloc"),
            ],
        )?;
        let mut frag6_slots = vec![
            (0, "flowcone_frag_v6_ingress"),
            (1, "flowcone_frag_v6_egress"),
            (2, "flowcone_frag_v6_egress_alloc"),
        ];
        if arena_fragments {
            frag6_slots.push((3, "flowcone_frag_v6_ingress_first"));
        }
        let frag6_target = load_target_slots(&mut bpf, "FRAG6_TARGET", &frag6_slots)?;
        let icmp_target = load_target_slots(
            &mut bpf,
            "ICMP_TARGET",
            &[
                (0, "flowcone_icmp_target"),
                (1, "flowcone_icmp_egress_target"),
            ],
        )?;
        let icmp6_target = load_target_slots(
            &mut bpf,
            "ICMP6_TARGET",
            &[
                (0, "flowcone_icmp6_target"),
                (1, "flowcone_icmp6_egress_target"),
            ],
        )?;

        let mut data_plane = Self {
            bpf,
            arena_read_mode: mode,
            iface: iface.to_string(),
            ingress: None,
            egress: None,
            ingress_ids: [0; 2],
            egress_ids: [0; 2],
            active: 0,
            _ingress_target: ingress_target,
            _egress_target: egress_target,
            _egress_alloc_target: egress_alloc_target,
            _frag_target: frag_target,
            _frag6_target: frag6_target,
            _icmp_target: icmp_target,
            _icmp6_target: icmp6_target,
        };
        data_plane.ingress_ids[0] = loaded_program_id(&data_plane.bpf, "flowcone_tcx_ingress_a")?;
        data_plane.ingress_ids[1] = loaded_program_id(&data_plane.bpf, "flowcone_tcx_ingress_b")?;
        data_plane.egress_ids[0] = loaded_program_id(&data_plane.bpf, "flowcone_tcx_egress_a")?;
        data_plane.egress_ids[1] = loaded_program_id(&data_plane.bpf, "flowcone_tcx_egress_b")?;
        Ok(data_plane)
    }

    /// Attach both dispatchers, rolling back ingress if egress fails.
    pub(crate) fn attach(
        &mut self,
        force_new: bool,
        log_success: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let iface = self.iface.clone();
        let (in_name, out_name) = self.disp_names();
        attach_classifier(
            &mut self.bpf,
            in_name,
            &iface,
            TcAttachType::Ingress,
            &mut self.ingress,
            force_new,
            log_success,
        )?;
        if let Err(e) = attach_classifier(
            &mut self.bpf,
            out_name,
            &iface,
            TcAttachType::Egress,
            &mut self.egress,
            force_new,
            log_success,
        ) {
            if let Some(id) = self.ingress.take() {
                detach_classifier(&mut self.bpf, in_name, id);
            }
            return Err(e);
        }
        Ok(())
    }

    /// Rotates active and standby dispatchers to reclaim TCX tail position.
    fn rotate(&mut self, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
        let new = 1 - self.active;
        let (new_in_name, new_out_name) = if new == 0 {
            ("flowcone_tcx_ingress_a", "flowcone_tcx_egress_a")
        } else {
            ("flowcone_tcx_ingress_b", "flowcone_tcx_egress_b")
        };
        let (old_in_name, old_out_name) = self.disp_names();
        let iface = self.iface.clone();

        let new_in =
            attach_new_classifier(&mut self.bpf, new_in_name, &iface, TcAttachType::Ingress)?;
        let new_out = match attach_new_classifier(
            &mut self.bpf,
            new_out_name,
            &iface,
            TcAttachType::Egress,
        ) {
            Ok(id) => id,
            Err(e) => {
                detach_classifier(&mut self.bpf, new_in_name, new_in);
                return Err(e);
            }
        };

        let old_in = self.ingress.replace(new_in);
        let old_out = self.egress.replace(new_out);
        self.active = new;
        if let Some(id) = old_in {
            detach_classifier(&mut self.bpf, old_in_name, id);
        }
        if let Some(id) = old_out {
            detach_classifier(&mut self.bpf, old_out_name, id);
        }
        if verbose {
            println!("flowcone: TCX dispatcher rotated A/B");
        }
        Ok(())
    }

    fn pair_status(
        &self,
    ) -> Result<(AttachmentStatus, AttachmentStatus), Box<dyn std::error::Error>> {
        let ingress = attachment_status(
            &self.iface,
            self.ingress.as_ref(),
            TcAttachType::Ingress,
            self.ingress_ids[self.active],
        )
        .map_err(|e| format!("ingress attachment query: {e}"))?;
        let egress = attachment_status(
            &self.iface,
            self.egress.as_ref(),
            TcAttachType::Egress,
            self.egress_ids[self.active],
        )
        .map_err(|e| format!("egress attachment query: {e}"))?;
        Ok((ingress, egress))
    }

    pub(crate) fn ensure_last(&mut self, verbose: bool) -> Result<(), AttachmentError> {
        self.repair_tail(verbose).map_err(|source| {
            // Retained links may have been removed externally. Confirm both
            // directions before keeping the firewall exemption active.
            let pair_healthy = self
                .pair_status()
                .map(|(ingress, egress)| ingress.is_attached() && egress.is_attached())
                .unwrap_or(false);
            AttachmentError::new(source, pair_healthy)
        })
    }

    fn repair_tail(&mut self, verbose: bool) -> Result<(), Box<dyn std::error::Error>> {
        let (ingress, egress) = self.pair_status()?;
        let ingress_tail = ingress == AttachmentStatus::Last;
        let egress_tail = egress == AttachmentStatus::Last;
        if ingress_tail && egress_tail {
            return Ok(());
        }
        // Stale Netlink handles own no fd. Drop would delete a replacement
        // filter if the kernel reused the priority/handle after qdisc removal.
        let (in_name, out_name) = self.disp_names();
        forget_missing_netlink(
            &mut self.bpf,
            in_name,
            &mut self.ingress,
            ingress.is_attached(),
        )?;
        forget_missing_netlink(
            &mut self.bpf,
            out_name,
            &mut self.egress,
            egress.is_attached(),
        )?;
        if verbose {
            println!(
                "flowcone: dispatcher missing or no longer last (ingress_ok={}, egress_ok={}), rotating A/B",
                ingress_tail, egress_tail
            );
        }
        self.rotate(verbose)?;
        let (ingress, egress) = self.pair_status()?;
        if ingress != AttachmentStatus::Last || egress != AttachmentStatus::Last {
            return Err("dispatcher pair not healthy after reattachment".into());
        }
        Ok(())
    }

    pub(crate) fn detach(&mut self) {
        let (in_name, out_name) = self.disp_names();
        if let Some(id) = self.ingress.take() {
            detach_classifier(&mut self.bpf, in_name, id);
        }
        if let Some(id) = self.egress.take() {
            detach_classifier(&mut self.bpf, out_name, id);
        }
    }
}

impl Drop for DataPlane {
    fn drop(&mut self) {
        self.detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exercise the combined stack limit without requiring a TC attachment.
    // Older kernels account for BPF-to-BPF calls and loop callbacks differently.
    #[test]
    #[ignore = "requires BPF program loading in a disposable kernel"]
    fn egress_allocators_pass_kernel_stack_checks() -> Result<(), Box<dyn std::error::Error>> {
        let mut bpf = crate::load_ebpf_object(None, true, true, aya::VerifierLogLevel::STATS)?;
        for name in [
            "flowcone_frag_v6_egress_alloc",
            "flowcone_frag_v4_egress_alloc",
            "flowcone_egress_alloc_v6",
            "flowcone_egress_alloc_v4",
        ] {
            load_classifier(&mut bpf, name)?;
        }
        Ok(())
    }

    #[test]
    fn tcx_presence_survives_a_later_classifier_but_not_removal() {
        // A later classifier requires tail rotation, but the old dispatcher
        // still processes packets if rotation fails. Removing it is unsafe.
        assert_eq!(
            tcx_status_from_ids([11, 42].into_iter(), 42),
            AttachmentStatus::Last
        );
        assert_eq!(
            tcx_status_from_ids([11, 42, 99].into_iter(), 42),
            AttachmentStatus::Present
        );
        assert_eq!(
            tcx_status_from_ids([11, 99].into_iter(), 42),
            AttachmentStatus::Missing
        );
        assert_eq!(
            tcx_status_from_ids([].into_iter(), 42),
            AttachmentStatus::Missing
        );
    }

    fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = 4 + payload.len();
        let mut bytes = vec![0; (len + 3) & !3];
        bytes[..2].copy_from_slice(&(len as u16).to_ne_bytes());
        bytes[2..4].copy_from_slice(&kind.to_ne_bytes());
        bytes[4..len].copy_from_slice(payload);
        bytes
    }

    fn message(kind: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let len = 16 + payload.len();
        let mut bytes = vec![0; (len + 3) & !3];
        bytes[..4].copy_from_slice(&(len as u32).to_ne_bytes());
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
        bytes[16..len].copy_from_slice(payload);
        bytes
    }

    fn filter(ifindex: u32, parent: u32, id: u32) -> Vec<u8> {
        let mut tcmsg = vec![0; 20];
        tcmsg[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        tcmsg[12..16].copy_from_slice(&parent.to_ne_bytes());
        tcmsg.extend(attr(1, b"bpf\0"));
        tcmsg.extend(attr(2, &attr(11, &id.to_ne_bytes())));
        message(44, 2, &tcmsg)
    }

    #[test]
    fn netlink_dump_requires_correct_direction_interface_and_program() {
        let mut found = false;
        let mut dump = filter(2, 0xfffffff2, 42);
        dump.extend(filter(1, 0xfffffff3, 42));
        dump.extend(filter(1, 0xfffffff2, 43));
        dump.extend(message(3, 2, &0i32.to_ne_bytes()));
        assert!(read_filter_dump(&dump, 1, 0xfffffff2, 42, &mut found).unwrap());
        assert!(!found);
        let mut dump = filter(1, 0xfffffff2, 42);
        dump.extend(message(3, 2, &0i32.to_ne_bytes()));
        assert!(read_filter_dump(&dump, 1, 0xfffffff2, 42, &mut found).unwrap());
        assert!(found);
    }

    #[test]
    fn netlink_dump_requires_completion_even_after_match() {
        let mut found = false;
        assert!(
            !read_filter_dump(&filter(1, 0xfffffff2, 42), 1, 0xfffffff2, 42, &mut found).unwrap()
        );
        assert!(found);
        for kind in [2, 3] {
            let err = read_filter_dump(
                &message(kind, 2, &(-1i32).to_ne_bytes()),
                1,
                0xfffffff2,
                42,
                &mut found,
            )
            .unwrap_err();
            assert_eq!(err.raw_os_error(), Some(1));
        }
        assert!(
            read_filter_dump(
                &message(3, 0x12, &0i32.to_ne_bytes()),
                1,
                0xfffffff2,
                42,
                &mut found
            )
            .is_err()
        );
    }

    #[test]
    fn netlink_dump_rejects_truncated_messages_and_attributes() {
        let valid = filter(1, 0xfffffff2, 42);
        for end in 1..valid.len() {
            assert!(read_filter_dump(&valid[..end], 1, 0xfffffff2, 42, &mut false).is_err());
        }
        let mut corrupt = valid.clone();
        corrupt[36..38].copy_from_slice(&3u16.to_ne_bytes());
        assert!(read_filter_dump(&corrupt, 1, 0xfffffff2, 42, &mut false).is_err());
        let mut corrupt = valid;
        corrupt[48..50].copy_from_slice(&u16::MAX.to_ne_bytes());
        assert!(read_filter_dump(&corrupt, 1, 0xfffffff2, 42, &mut false).is_err());
    }

    #[test]
    fn netlink_missing_interface_is_an_error() {
        assert!(
            netlink_is_attached("flowcone-missing-interface", TcAttachType::Ingress, 42).is_err()
        );
    }

    #[test]
    #[ignore = "requires disposable network namespace and root"]
    fn netlink_qdisc_rebuild_recovers_both_directions() {
        let iface = std::env::var("FLOWCONE_TEST_IFACE")
            .expect("set FLOWCONE_TEST_IFACE to the disposable test interface");
        assert!(
            iface.starts_with("fc-"),
            "expected a disposable fc-* interface"
        );
        let ifindex = crate::netlink::get_ifindex(&iface).expect("test interface must exist");
        let run_tc = |operation: &str| {
            let output = std::process::Command::new("tc")
                .args(["qdisc", operation, "dev", &iface, "clsact"])
                .output()
                .expect("tc must be installed");
            assert!(
                output.status.success(),
                "tc qdisc {operation}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        let bpf = crate::load_ebpf_object(None, true, true, aya::VerifierLogLevel::DEBUG)
            .expect("load the real embedded BPF object");
        let mut plane = DataPlane::load(bpf, &iface).expect("load dispatcher and target programs");
        run_tc("add");
        let c_iface = CString::new(iface.as_str()).unwrap();
        let (in_name, out_name) = plane.disp_names();
        for (name, direction) in [
            (in_name, TcAttachType::Ingress),
            (out_name, TcAttachType::Egress),
        ] {
            // Exercise clsact even when TCX is available.
            let prog: &mut SchedClassifier =
                plane.bpf.program_mut(name).unwrap().try_into().unwrap();
            let id = prog
                .attach(
                    &c_iface,
                    TcAttach::Netlink {
                        parent: direction.into(),
                        options: NlOptions::default(),
                    },
                )
                .expect("attach forced Netlink dispatcher");
            let attachment = Some(Attachment {
                id,
                backend: AttachBackend::Netlink,
            });
            match direction {
                TcAttachType::Ingress => plane.ingress = attachment,
                TcAttachType::Egress => plane.egress = attachment,
            }
        }
        for (direction, id) in [
            (TcAttachType::Ingress, plane.ingress_ids[0]),
            (TcAttachType::Egress, plane.egress_ids[0]),
        ] {
            assert!(netlink_is_attached(&iface, direction, id).unwrap());
        }
        plane
            .ensure_last(true)
            .expect("healthy fallback pair must pass inspection");
        assert_eq!(plane.active, 0, "a healthy fallback pair must not rotate");

        run_tc("del");
        run_tc("add");
        assert_eq!(crate::netlink::get_ifindex(&iface), Some(ifindex));
        for (direction, id) in [
            (TcAttachType::Ingress, plane.ingress_ids[0]),
            (TcAttachType::Egress, plane.egress_ids[0]),
        ] {
            assert!(!netlink_is_attached(&iface, direction, id).unwrap());
        }
        plane
            .ensure_last(true)
            .expect("recover after same-ifindex qdisc recreation");
        assert_eq!(plane.active, 1, "missing fallback pair must rotate");
        let active = plane.active;
        for (direction, link, id) in [
            (
                TcAttachType::Ingress,
                plane.ingress.as_ref(),
                plane.ingress_ids[active],
            ),
            (
                TcAttachType::Egress,
                plane.egress.as_ref(),
                plane.egress_ids[active],
            ),
        ] {
            assert!(link.is_some());
            assert!(attachment_is_healthy(&iface, link, direction, id).unwrap());
        }
        plane
            .ensure_last(true)
            .expect("recovered pair must remain healthy");
        assert_eq!(
            plane.active, active,
            "healthy recovery must not rotate again"
        );
        // Lose only egress, then make the next ingress dispatcher impossible
        // to attach. This must report a broken pair despite retained ingress.
        let (_, out_name) = plane.disp_names();
        let missing = plane.egress.take().unwrap();
        detach_classifier(&mut plane.bpf, out_name, missing);
        let next = active ^ 1;
        let next_in = if next == 0 {
            "flowcone_tcx_ingress_a"
        } else {
            "flowcone_tcx_ingress_b"
        };
        let prog: &mut SchedClassifier =
            plane.bpf.program_mut(next_in).unwrap().try_into().unwrap();
        prog.unload().expect("inject dispatcher attach failure");
        let error = plane.ensure_last(true).expect_err("repair must fail");
        assert!(
            !error.pair_healthy,
            "retained ingress cannot justify nft bypass"
        );
        assert_eq!(
            plane.active, active,
            "failed rotation must retain the active slot"
        );
        let (ingress, egress) = plane.pair_status().unwrap();
        assert!(ingress.is_attached());
        assert_eq!(egress, AttachmentStatus::Missing);

        load_classifier(&mut plane.bpf, next_in).expect("remove injected failure");
        let prog: &mut SchedClassifier =
            plane.bpf.program_mut(next_in).unwrap().try_into().unwrap();
        // Reloading changes the kernel program ID; restore the test's cache.
        plane.ingress_ids[next] = prog.info().unwrap().id();
        plane
            .ensure_last(true)
            .expect("retry must restore the pair");
        let (ingress, egress) = plane.pair_status().unwrap();
        assert_eq!(
            (ingress, egress),
            (AttachmentStatus::Last, AttachmentStatus::Last)
        );
        plane.detach();
        run_tc("del");
    }

    #[test]
    fn netlink_empty_loopback_dump() {
        for direction in [TcAttachType::Ingress, TcAttachType::Egress] {
            assert!(!netlink_is_attached("lo", direction, u32::MAX).unwrap());
        }
    }
}
