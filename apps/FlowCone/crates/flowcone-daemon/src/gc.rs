//! Runs the owning BPF collector on the control thread without attaching it.
//!
//! `BPF_PROG_TEST_RUN` supplies one request as synthetic packet data. No packet
//! is sent to a socket, TC hook, or network interface.

use aya::Ebpf;
use aya::maps::{Array, MapData};
use aya::programs::{SocketFilter, TestRun, TestRunOptions};
use flowcone_common::{
    BINDING_GATE_CLOSED, BINDING_GATE_OPEN, GC_KEEP, GC_PORT_REMOVED, GC_REMOVED, GC_RETRY,
    GcRequest,
};
use std::cell::Cell;

const PROGRAM_NAME: &str = "flowcone_gc";

/// An owned handle to the collector, independent of the loaded data-plane object.
pub struct GcRunner {
    program: SocketFilter,
    gate: Array<MapData, u32>,
    allocator_epoch: Array<MapData, u64>,
    closed: bool,
    batch_failed: Cell<bool>,
    reclaimed_families: Cell<u8>,
}

impl GcRunner {
    /// Loads the collector once and retains an owned program handle.
    pub fn new(bpf: &mut Ebpf) -> Result<Self, String> {
        let program: &mut SocketFilter = bpf
            .program_mut(PROGRAM_NAME)
            .ok_or_else(|| format!("program {PROGRAM_NAME} not found"))?
            .try_into()
            .map_err(|e| format!("collector {PROGRAM_NAME} has unexpected program type: {e}"))?;
        program
            .load()
            .map_err(|e| format!("load {PROGRAM_NAME}: {e}"))?;

        // Aya does not expose take_program. Its public reconstruction API gives
        // this control-plane owner a cloned FD to the same loaded program.
        let info = program
            .info()
            .map_err(|e| format!("inspect {PROGRAM_NAME}: {e}"))?;
        let program = SocketFilter::from_program_info(info, PROGRAM_NAME.into())
            .map_err(|e| format!("retain {PROGRAM_NAME}: {e}"))?;
        let gate: Array<MapData, u32> = bpf
            .take_map("BINDING_GATE")
            .ok_or("map BINDING_GATE not found")?
            .try_into()
            .map_err(|e| format!("open binding admission gate: {e}"))?;
        let allocator_epoch = bpf
            .take_map("ALLOC_RETRY_EPOCH")
            .ok_or("map ALLOC_RETRY_EPOCH not found")?
            .try_into()
            .map_err(|e| format!("open allocator retry epoch: {e}"))?;
        let closed = gate
            .get(&0, 0)
            .map_err(|e| format!("read binding admission gate: {e}"))?
            != BINDING_GATE_OPEN;
        Ok(Self {
            program,
            gate,
            allocator_epoch,
            closed,
            batch_failed: Cell::new(false),
            reclaimed_families: Cell::new(0),
        })
    }

    /// Close before GP1. No collector invocation is legal until GP1 succeeds.
    pub(crate) fn close_gate(&mut self) -> Result<(), String> {
        self.gate
            .set(0, &BINDING_GATE_CLOSED, 0)
            .map_err(|e| format!("close binding admission gate: {e}"))?;
        self.closed = true;
        self.batch_failed.set(false);
        Ok(())
    }

    /// Open only after the final unlink and a successful GP2.
    pub(crate) fn open_gate(&mut self) -> Result<(), String> {
        self.gate
            .set(0, &BINDING_GATE_OPEN, 0)
            .map_err(|e| format!("open binding admission gate: {e}"))?;
        self.closed = false;
        Ok(())
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    /// Transfer true port releases to the owner; closing a retry never clears them.
    pub(crate) fn take_reclaimed_families(&self) -> u8 {
        self.reclaimed_families.replace(0)
    }

    pub(crate) fn fail_batch(&self) {
        self.batch_failed.set(true);
    }

    /// Wake cold allocators after a pool change or physical binding reclamation.
    pub(crate) fn advance_allocator_epoch(&mut self, family: u32) -> Result<(), String> {
        let epoch = self
            .allocator_epoch
            .get(&family, 0)
            .map_err(|e| format!("read allocator retry epoch: {e}"))?;
        self.allocator_epoch
            .set(family, &epoch.wrapping_add(1), 0)
            .map_err(|e| format!("advance allocator retry epoch: {e}"))
    }

    pub(crate) fn batch_failed(&self) -> bool {
        self.batch_failed.get()
    }

    /// Processes exactly one candidate and returns KEEP, REMOVED, or RETRY.
    /// The caller owns close -> GP1 -> batch -> GP2 -> open, including retries.
    pub fn run(&self, request: &GcRequest) -> Result<u32, String> {
        // Keep this native-endian UAPI encoding explicit instead of borrowing
        // the struct's object representation through an unsafe byte slice.
        // The internal port is already in network byte order; copying its
        // native bytes preserves that representation without converting twice.
        // Socket-filter TEST_RUN strips Ethernet before calling the program.
        // Supply a local experimental EtherType and put the request at the
        // resulting skb data offset, where SkBuffContext::load(0) reads it.
        const ETH_HEADER_LEN: usize = 14;
        let mut input = [0u8; ETH_HEADER_LEN + core::mem::size_of::<GcRequest>()];
        input[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
        let payload = &mut input[ETH_HEADER_LEN..];
        payload[..16].copy_from_slice(&request.ip);
        payload[16..18].copy_from_slice(&request.port.to_ne_bytes());
        payload[18..20].copy_from_slice(&request.external_port.to_ne_bytes());
        payload[20..24].copy_from_slice(&request.family.to_ne_bytes());
        payload[24..28].copy_from_slice(&request.now.to_ne_bytes());
        payload[28..32].copy_from_slice(&request.timeout.to_ne_bytes());

        let result = self
            .program
            .test_run(TestRunOptions {
                data_in: Some(&input),
                repeat: 1,
                ..Default::default()
            })
            .map_err(|e| {
                self.batch_failed.set(true);
                format!("run {PROGRAM_NAME}: {e}")
            })?;
        match result.return_value {
            GC_PORT_REMOVED => {
                let family = match request.family {
                    4 => 1,
                    6 => 2,
                    _ => 0,
                };
                self.reclaimed_families
                    .set(self.reclaimed_families.get() | family);
                // Preserve existing session-removal counts without waking
                // allocators for outbound-only cleanup.
                Ok(GC_REMOVED)
            }
            GC_KEEP | GC_REMOVED => Ok(result.return_value),
            GC_RETRY => {
                self.batch_failed.set(true);
                Ok(GC_RETRY)
            }
            other => {
                self.batch_failed.set(true);
                Err(format!("{PROGRAM_NAME} returned unexpected status {other}"))
            }
        }
    }
}
