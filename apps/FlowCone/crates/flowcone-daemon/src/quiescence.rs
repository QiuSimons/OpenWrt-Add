//! RCU grace periods for non-sleepable TC programs, including tail calls.
//!
//! On Linux 6.6, 6.12 and 6.18, a successful array-of-maps update calls
//! maybe_wait_bpf_programs() -> synchronize_rcu() in kernel/bpf/syscall.c.
//! This relies on that kernel implementation, not a UAPI guarantee, and does
//! not cover sleepable programs. New invocations remain allowed during the wait.
//! Retired slots and inactive configuration slots require a successful wait
//! before reuse.

use std::{
    mem,
    os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd},
};

use aya::maps::{ArrayOfMaps, Map, MapData};
use aya_obj::generated::{bpf_attr, bpf_cmd, bpf_map_type};

/// A reusable userspace-triggered RCU grace period, owned by one control thread.
pub struct BpfQuiescence {
    outer: ArrayOfMaps<MapData, MapData>,
    inner: MapData,
}

impl BpfQuiescence {
    pub fn new() -> Result<Self, String> {
        let inner_def = aya_obj::Map::new_from_params(
            bpf_map_type::BPF_MAP_TYPE_ARRAY as u32,
            mem::size_of::<u32>() as u32,
            mem::size_of::<u32>() as u32,
            1,
            0,
        );
        let inner = MapData::create(inner_def, "flowcone_rcu", None)
            .map_err(|e| format!("create quiescence inner map: {e}"))?;

        // Aya 0.16 requires the raw UAPI to create an array-of-maps with a template FD.
        // SAFETY: bpf_attr accepts zeroed fields and padding.
        let mut attr: bpf_attr = unsafe { mem::zeroed() };
        // SAFETY: select and initialize the BPF_MAP_CREATE union member.
        let create = unsafe { &mut attr.__bindgen_anon_1 };
        create.map_type = bpf_map_type::BPF_MAP_TYPE_ARRAY_OF_MAPS as u32;
        create.key_size = mem::size_of::<u32>() as u32;
        create.value_size = mem::size_of::<u32>() as u32;
        create.max_entries = 1;
        create.inner_map_fd = inner.fd().as_fd().as_raw_fd() as u32;

        // SAFETY: attr and the template FD remain valid for the synchronous syscall.
        let fd = unsafe {
            syscalls::syscall3(
                syscalls::Sysno::bpf,
                bpf_cmd::BPF_MAP_CREATE as usize,
                &attr as *const bpf_attr as usize,
                mem::size_of::<bpf_attr>(),
            )
        }
        .map_err(|e| format!("create quiescence outer map: {e}"))?;
        // SAFETY: BPF_MAP_CREATE returned a new owned file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as _) };
        let data = MapData::from_fd(fd).map_err(|e| format!("read quiescence outer map: {e}"))?;
        let outer = ArrayOfMaps::try_from(Map::ArrayOfMaps(data))
            .map_err(|e| format!("open quiescence outer map: {e}"))?;
        Ok(Self { outer, inner })
    }

    /// Drain earlier TC invocations. Failed updates provide no grace period.
    /// Replacing the slot with the same map still runs the kernel wait.
    pub fn wait(&mut self) -> Result<(), String> {
        self.outer
            .set(0, &self.inner, 0)
            .map_err(|e| format!("wait for non-sleepable BPF programs: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::BpfQuiescence;

    #[test]
    #[ignore = "requires CAP_BPF or CAP_SYS_ADMIN and Linux 6.6+"]
    fn kernel_barrier_can_be_created_and_reused() {
        let mut barrier = BpfQuiescence::new().expect("create real kernel maps");
        barrier.wait().expect("populate outer map and wait");
        barrier.wait().expect("update the same inner map and wait");
    }
}
