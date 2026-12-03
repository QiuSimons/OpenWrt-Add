//! A cold-path grace period for the daemon's non-sleepable TC programs.
//!
//! Linux 6.6, 6.12 and 6.18 wait in maybe_wait_bpf_programs() after a successful
//! userspace update of an array-of-maps. That function calls
//! synchronize_rcu(), so its return drains every earlier non-sleepable BPF
//! invocation, including its tail calls. These dummy maps are never read by
//! the data plane: waiting adds no packet work or map indirection.
//!
//! This is not a gate for new invocations. Publish the disabled configuration
//! before waiting to drain writers; after a configuration flip, wait before
//! reusing its former slot. An error proves no grace period and callers must
//! retain the old slot or refrain from clearing shared state.
//!
//! Kernel implementation evidence: kernel/bpf/syscall.c,
//! maybe_wait_bpf_programs() and map_update_elem(). This depends on that
//! implementation rather than a generic syscall UAPI grace-period promise.
//! Sleepable programs are deliberately not covered.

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

        // Aya 0.16 exposes ArrayOfMaps::set, but its outer-map constructor
        // accepting an inner-map FD is private. Use the generated kernel UAPI
        // for this one creation call, then let Aya own and operate the FD.
        // SAFETY: every all-zero bpf_attr union member has a valid bit pattern.
        // Zeroing the whole union also zeroes padding and future UAPI fields.
        let mut attr: bpf_attr = unsafe { mem::zeroed() };
        // SAFETY: select and initialize the BPF_MAP_CREATE union member.
        let create = unsafe { &mut attr.__bindgen_anon_1 };
        create.map_type = bpf_map_type::BPF_MAP_TYPE_ARRAY_OF_MAPS as u32;
        create.key_size = mem::size_of::<u32>() as u32;
        create.value_size = mem::size_of::<u32>() as u32;
        create.max_entries = 1;
        create.inner_map_fd = inner.fd().as_fd().as_raw_fd() as u32;

        // SAFETY: attr is initialized, readable for its full size, and contains
        // a valid borrowed inner-map FD throughout this synchronous syscall.
        // syscalls supplies the target ABI and decodes negative kernel errno
        // directly; its default features are disabled to avoid libc errno FFI.
        let fd = unsafe {
            syscalls::syscall3(
                syscalls::Sysno::bpf,
                bpf_cmd::BPF_MAP_CREATE as usize,
                &attr as *const bpf_attr as usize,
                mem::size_of::<bpf_attr>(),
            )
        }
        .map_err(|e| format!("create quiescence outer map: {e}"))?;
        // SAFETY: successful BPF_MAP_CREATE returns a new owned, nonnegative
        // int file descriptor, which fits RawFd. Errors returned above create no
        // OwnedFd; from_fd takes ownership and closes it on any later failure.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as _) };
        let data = MapData::from_fd(fd).map_err(|e| format!("read quiescence outer map: {e}"))?;
        let outer = ArrayOfMaps::try_from(Map::ArrayOfMaps(data))
            .map_err(|e| format!("open quiescence outer map: {e}"))?;
        Ok(Self { outer, inner })
    }

    /// Wait for invocations predating this call, including their tail calls.
    ///
    /// The map update must succeed: newer kernels skip the grace period on
    /// update failure. Replacing the slot with the same inner map still goes
    /// through the successful update and its synchronous grace period.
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
