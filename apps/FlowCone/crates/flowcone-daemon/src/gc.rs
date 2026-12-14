//! Control-thread BPF collector invoked through BPF_PROG_TEST_RUN.

use aya::Ebpf;
use aya::maps::{Array, IterableMap, MapData};
use aya::programs::{SocketFilter, TestRun, TestRunOptions};
use flowcone_common::{
    GC_BATCH_CAPACITY, GC_KEEP, GC_OP_BATCH, GC_PORT_REMOVED, GC_REMOVED, GC_RETIRED, GC_RETRY,
    GcBatchPage, GcRequest,
};
use rustix::fd::AsFd;
use rustix::mm::{MapFlags, ProtFlags};
use std::cell::Cell;
use std::sync::atomic::{Ordering, fence};

const PROGRAM_NAME: &str = "flowcone_gc";

struct BatchMap {
    _array: Array<MapData, GcBatchPage>,
    ptr: *mut GcBatchPage,
    bytes: usize,
}

impl BatchMap {
    fn new(array: Array<MapData, GcBatchPage>) -> Result<Self, String> {
        if array.len() != 1 {
            return Err(format!(
                "collector batch map has {} entries, expected one",
                array.len()
            ));
        }
        let page = rustix::param::page_size();
        let bytes = core::mem::size_of::<GcBatchPage>().div_ceil(page) * page;
        let ptr = unsafe {
            rustix::mm::mmap(
                core::ptr::null_mut(),
                bytes,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                array.map().fd().as_fd(),
                0,
            )
        }
        .map_err(|e| format!("mmap collector batch: {e}"))?
        .cast::<GcBatchPage>();
        Ok(Self {
            _array: array,
            ptr,
            bytes,
        })
    }

    fn write(&mut self, requests: &[GcRequest]) {
        unsafe {
            core::ptr::copy_nonoverlapping(
                requests.as_ptr(),
                core::ptr::addr_of_mut!((*self.ptr).requests).cast::<GcRequest>(),
                requests.len(),
            );
            core::ptr::addr_of_mut!((*self.ptr).count).write_volatile(requests.len() as u32);
        }
        fence(Ordering::Release);
    }
}

impl Drop for BatchMap {
    fn drop(&mut self) {
        let _ = unsafe { rustix::mm::munmap(self.ptr.cast(), self.bytes) };
    }
}

/// Collector program and allocator wakeup state.
pub struct GcRunner {
    program: SocketFilter,
    batch: BatchMap,
    allocator_epoch: Array<MapData, u64>,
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

        // Retain a program FD independently of the loaded data plane.
        let info = program
            .info()
            .map_err(|e| format!("inspect {PROGRAM_NAME}: {e}"))?;
        let program = SocketFilter::from_program_info(info, PROGRAM_NAME.into())
            .map_err(|e| format!("retain {PROGRAM_NAME}: {e}"))?;
        let allocator_epoch = bpf
            .take_map("ALLOC_RETRY_EPOCH")
            .ok_or("map ALLOC_RETRY_EPOCH not found")?
            .try_into()
            .map_err(|e| format!("open allocator retry epoch: {e}"))?;
        let batch = BatchMap::new(
            bpf.take_map("GC_BATCH")
                .ok_or("map GC_BATCH not found")?
                .try_into()
                .map_err(|e| format!("open collector batch: {e}"))?,
        )?;
        Ok(Self {
            program,
            batch,
            allocator_epoch,
            batch_failed: Cell::new(false),
            reclaimed_families: Cell::new(0),
        })
    }

    pub(crate) fn begin_batch(&self) {
        self.batch_failed.set(false);
    }

    /// Consume the protocol-family mask of released ports.
    pub(crate) fn take_reclaimed_families(&self) -> u8 {
        self.reclaimed_families.replace(0)
    }

    /// Invalidate allocation backoff after a pool change or port release.
    pub(crate) fn advance_allocator_epoch(&mut self, family: u32) -> Result<(), String> {
        let epoch = self
            .allocator_epoch
            .get(&family, 0)
            .map_err(|e| format!("read allocator retry epoch: {e}"))?;
        self.allocator_epoch
            .set(family, &epoch.wrapping_add(1), 0)
            .map_err(|e| format!("advance allocator retry epoch: {e}"))
    }

    /// Run one operation. A retired token requires a grace period before RELEASE.
    pub fn run(&self, request: &GcRequest) -> Result<u32, String> {
        let result = self
            .execute(request)
            .inspect_err(|_| self.batch_failed.set(true))?;
        self.record_result(request, result)
    }

    /// Run a bounded chunk. Only the first requests.len() results are populated.
    /// Failed transport leaves every request retryable.
    pub fn run_batch(
        &mut self,
        requests: &[GcRequest],
    ) -> Result<[u32; GC_BATCH_CAPACITY], String> {
        let result = self.execute_batch(requests);
        if result.is_err() {
            self.batch_failed.set(true);
        }
        result
    }

    fn execute_batch(
        &mut self,
        requests: &[GcRequest],
    ) -> Result<[u32; GC_BATCH_CAPACITY], String> {
        if requests.is_empty() || requests.len() > GC_BATCH_CAPACITY {
            return Err(format!("invalid collector batch size {}", requests.len()));
        }
        let mut results = [GC_RETRY; GC_BATCH_CAPACITY];
        if requests.len() == 1 {
            for (request, result) in requests.iter().zip(&mut results) {
                *result = self.run(request)?;
            }
            return Ok(results);
        }
        self.batch.write(requests);
        let marker = GcRequest {
            family: 0,
            operation: GC_OP_BATCH,
            ..Default::default()
        };
        if self.execute(&marker)? != GC_KEEP {
            return Err("collector batch did not complete".into());
        }
        fence(Ordering::Acquire);
        let count =
            unsafe { core::ptr::addr_of!((*self.batch.ptr).count).read_volatile() } as usize;
        if count != requests.len() {
            return Err("collector batch count changed".into());
        }
        for (index, result) in results.iter_mut().take(count).enumerate() {
            let raw =
                unsafe { core::ptr::addr_of!((*self.batch.ptr).results[index]).read_volatile() };
            normalize_result(0, raw)?;
            *result = raw;
        }
        for (request, result) in requests.iter().zip(&mut results) {
            *result = self.record_result(request, *result)?;
        }
        Ok(results)
    }

    fn execute(&self, request: &GcRequest) -> Result<u32, String> {
        // TEST_RUN strips Ethernet; the collector reads the request at skb offset zero.
        // Encode the native-endian ABI explicitly, preserving network-order ports.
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
        payload[32..40].copy_from_slice(&request.token.to_ne_bytes());
        payload[40..44].copy_from_slice(&request.operation.to_ne_bytes());
        payload[44..48].copy_from_slice(&request._pad.to_ne_bytes());

        let result = self
            .program
            .test_run(TestRunOptions {
                data_in: Some(&input),
                repeat: 1,
                ..Default::default()
            })
            .map_err(|e| format!("run {PROGRAM_NAME}: {e}"))?;
        Ok(result.return_value)
    }

    fn record_result(&self, request: &GcRequest, result: u32) -> Result<u32, String> {
        let (status, family) = normalize_result(request.family, result)
            .inspect_err(|_| self.batch_failed.set(true))?;
        self.reclaimed_families
            .set(self.reclaimed_families.get() | family);
        if status == GC_RETRY {
            self.batch_failed.set(true);
        }
        Ok(status)
    }
}

fn normalize_result(family: u32, result: u32) -> Result<(u32, u8), String> {
    match result {
        GC_PORT_REMOVED => Ok((
            GC_REMOVED,
            match family {
                4 => 1,
                6 => 2,
                _ => 0,
            },
        )),
        GC_KEEP | GC_REMOVED | GC_RETIRED | GC_RETRY => Ok((result, 0)),
        other => Err(format!("{PROGRAM_NAME} returned unexpected status {other}")),
    }
}

#[cfg(test)]
fn validate_batch_results(page: &GcBatchPage, count: usize) -> Result<(), String> {
    if page.count as usize != count || count == 0 || count > GC_BATCH_CAPACITY {
        return Err("collector batch count changed".into());
    }
    for &result in &page.results[..count] {
        normalize_result(0, result)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_batch_results_keep_request_order_and_release_families() {
        let families = [4, 6, 4, 6, 14, 4];
        let mut page = GcBatchPage {
            count: families.len() as u32,
            ..Default::default()
        };
        page.results[..families.len()].copy_from_slice(&[
            GC_RETIRED,
            GC_RETRY,
            GC_PORT_REMOVED,
            GC_PORT_REMOVED,
            GC_REMOVED,
            GC_KEEP,
        ]);
        validate_batch_results(&page, families.len()).unwrap();
        let mapped: Vec<_> = families
            .iter()
            .zip(page.results)
            .map(|(&family, result)| normalize_result(family, result).unwrap())
            .collect();
        assert_eq!(
            mapped,
            [
                (GC_RETIRED, 0),
                (GC_RETRY, 0),
                (GC_REMOVED, 1),
                (GC_REMOVED, 2),
                (GC_REMOVED, 0),
                (GC_KEEP, 0)
            ]
        );
    }

    #[test]
    fn invalid_count_or_status_discards_the_batch_before_accounting() {
        let mut page = GcBatchPage {
            count: 2,
            ..Default::default()
        };
        page.results[0] = GC_PORT_REMOVED;
        page.results[1] = u32::MAX;
        assert!(validate_batch_results(&page, 2).is_err());
        page.results[1] = GC_RETRY;
        assert!(validate_batch_results(&page, 2).is_ok());
        assert!(validate_batch_results(&page, 1).is_err());
        assert!(validate_batch_results(&page, 0).is_err());
        assert!(validate_batch_results(&page, GC_BATCH_CAPACITY + 1).is_err());
    }
}
