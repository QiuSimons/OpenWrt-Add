//! Atomic access to mmap-backed arena headers.
use aya::maps::{Array, IterableMap, MapData};
use rustix::fd::AsFd;
use rustix::mm::{MapFlags, ProtFlags};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct ArenaArray<T: aya::Pod> {
    array: Array<MapData, T>,
    ptr: *mut u8,
    bytes: usize,
}
impl<T: aya::Pod> ArenaArray<T> {
    pub fn new(array: Array<MapData, T>) -> Result<Self, String> {
        if array.len() == 0
            || std::mem::size_of::<T>() < 8
            || !std::mem::size_of::<T>().is_multiple_of(8)
            || std::mem::align_of::<T>() < 8
        {
            return Err("arena slots require an aligned u64 header and 8-byte stride".into());
        }
        let page = rustix::param::page_size();
        let bytes = (array.len() as usize * std::mem::size_of::<T>()).div_ceil(page) * page;
        let ptr = unsafe {
            rustix::mm::mmap(
                std::ptr::null_mut(),
                bytes,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                array.map().fd().as_fd(),
                0,
            )
        }
        .map_err(|e| format!("mmap arena: {e}"))?
        .cast::<u8>();
        Ok(Self { array, ptr, bytes })
    }
    pub fn len(&self) -> u32 {
        self.array.len()
    }
    pub fn get(&self, index: u32) -> Result<T, aya::maps::MapError> {
        self.array.get(&index, 0)
    }
    fn header(&self, index: u32) -> &AtomicU64 {
        assert!(index < self.len());
        // SAFETY: new() checks alignment and stride; the slot header is at offset zero.
        unsafe {
            &*self
                .ptr
                .add(index as usize * std::mem::size_of::<T>())
                .cast::<AtomicU64>()
        }
    }
    pub fn load_header(&self, index: u32) -> u64 {
        self.header(index).load(Ordering::Acquire)
    }
    pub fn update_reserved(&self, index: u32, reserved: u16) -> bool {
        if index >= self.len() {
            return false;
        }
        let atomic = self.header(index);
        let mut before = atomic.load(Ordering::Acquire);
        loop {
            let after = (before & !0xffff) | u64::from(reserved);
            match atomic.compare_exchange_weak(before, after, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(current) => before = current,
            }
        }
    }
}
impl<T: aya::Pod> Drop for ArenaArray<T> {
    fn drop(&mut self) {
        let _ = unsafe { rustix::mm::munmap(self.ptr.cast(), self.bytes) };
    }
}
