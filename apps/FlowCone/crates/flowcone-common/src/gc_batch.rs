//! Bounded control-thread collector batches.
use crate::{GC_RETRY, GcRequest};

pub const GC_BATCH_CAPACITY: usize = 64;
pub const GC_OP_BATCH: u32 = 3;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct GcBatchPage {
    pub count: u32,
    pub _pad: u32,
    pub requests: [GcRequest; GC_BATCH_CAPACITY],
    pub results: [u32; GC_BATCH_CAPACITY],
}

impl Default for GcBatchPage {
    fn default() -> Self {
        Self {
            count: 0,
            _pad: 0,
            requests: [GcRequest::default(); GC_BATCH_CAPACITY],
            results: [GC_RETRY; GC_BATCH_CAPACITY],
        }
    }
}

#[cfg(not(target_arch = "bpf"))]
unsafe impl aya::Pod for GcBatchPage {}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn batch_page_layout_and_unvisited_results() {
        assert_eq!(size_of::<GcRequest>(), 48);
        assert_eq!(size_of::<GcBatchPage>(), 3336);
        assert_eq!(align_of::<GcBatchPage>(), 8);
        assert_eq!(offset_of!(GcBatchPage, requests), 8);
        assert_eq!(offset_of!(GcBatchPage, results), 3080);
        let page = GcBatchPage::default();
        assert_eq!(page.count, 0);
        assert!(page.results.iter().all(|&status| status == GC_RETRY));
    }
}
