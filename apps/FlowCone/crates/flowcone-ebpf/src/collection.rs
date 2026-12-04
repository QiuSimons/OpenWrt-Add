//! Retire and unlink an incarnation before its grace period; release it afterwards.
use crate::engine::{atomic_cmpxchg_u64, atomic_load_u64};
use crate::*;
use aya_ebpf::programs::SkBuffContext;
use flowcone_common::*;
#[inline(always)]
unsafe fn acquire(p: *mut u64) -> u64 {
    unsafe { atomic_cmpxchg_u64(p, 0, 0) }
}
#[inline(always)]
fn expired(now: u32, seen: u32, timeout: u32) -> bool {
    let age = now.wrapping_sub(seen);
    age > timeout && (age as i32) >= 0
}
#[inline(always)]
fn change_phase(p: *mut u64, generation: u64, from: u64, to: u64) -> bool {
    for _ in 0..4 {
        let old = unsafe { acquire(p) };
        if arena_generation(old) != generation || arena_phase(old) != from {
            return false;
        }
        let next = arena_header(generation, to, arena_reserved(old));
        if unsafe { atomic_cmpxchg_u64(p, old, next) } == old {
            return true;
        }
    }
    false
}
#[inline(always)]
fn clear_bit(
    map: &aya_ebpf::maps::Array<u64>,
    word: u32,
    mask: u64,
    hp: *mut u64,
    reservation: bool,
) -> bool {
    let Some(p) = map.get_ptr_mut(word) else {
        return false;
    };
    unsafe {
        core::arch::asm!("{v} = atomic_fetch_and((u64 *)({p} + 0), {v})",p=in(reg)p,v=inout(reg)!mask=>_,options(nostack));
    }
    let h = unsafe { acquire(hp) };
    if arena_phase(h) != ARENA_FREE || reservation && arena_reserved(h) & RESERVED_PORT_BIT != 0 {
        unsafe {
            core::arch::asm!("{v} = atomic_fetch_or((u64 *)({p} + 0), {v})",p=in(reg)p,v=inout(reg)mask=>_,options(nostack));
        }
        false
    } else {
        true
    }
}
#[inline(always)]
fn port_bit4(index: u32, hp: *mut u64) -> bool {
    let (e, w, m) = port_to_bitmap_coords(index as u16);
    clear_bit(
        if e { &BITMAP_EVEN_V4 } else { &BITMAP_ODD_V4 },
        w,
        m,
        hp,
        true,
    )
}
#[inline(always)]
fn port_bit6(index: u32, hp: *mut u64) -> bool {
    let (e, w, m) = port_to_bitmap_coords(index as u16);
    clear_bit(
        if e { &BITMAP_EVEN_V6 } else { &BITMAP_ODD_V6 },
        w,
        m,
        hp,
        true,
    )
}
macro_rules! collector {
    ($name:ident,$arena:ident,$map:ident,$key:ty,$lease:expr,$keyof:expr,$limit:expr,$release:expr,$capacity:expr,$port:expr,$invalid:expr) => {
        #[inline(never)]
        fn $name(r: &GcRequest) -> u32 {
            let generation = arena_token_generation(r.token);
            let index = arena_token_index(r.token) as u32;
            if generation == 0 || index >= $capacity {
                return GC_KEEP;
            }
            let Some(ptr) = $arena.get_ptr_mut(index) else {
                return GC_KEEP;
            };
            let hp = unsafe { core::ptr::addr_of_mut!((*ptr).header) };
            let mut header = unsafe { acquire(hp) };
            if arena_generation(header) != generation {
                return GC_KEEP;
            }
            let lp = unsafe { ($lease)(ptr) };
            if r.operation == GC_OP_RELEASE {
                let l = unsafe { acquire(lp) };
                if arena_phase(header) != ARENA_RETIRED
                    || lease_phase(l) != LEASE_RETIRED
                    || lease_state(l) & LEASE_PUBLISH_DONE == 0
                {
                    return GC_KEEP;
                }
                if !change_phase(hp, generation, ARENA_RETIRED, ARENA_FREE) {
                    return GC_RETRY;
                }
                let free = ($release)(index, hp);
                return if $port && free {
                    GC_PORT_REMOVED
                } else {
                    GC_REMOVED
                };
            }
            if r.operation != GC_OP_RETIRE && r.operation != GC_OP_RECOVER {
                return GC_RETRY;
            }
            if r.operation == GC_OP_RECOVER {
                // Recovery covers this incarnation's publisher, not later ACTIVE slots.
                if arena_phase(header) == ARENA_ACTIVE || arena_phase(header) == ARENA_FREE {
                    return GC_KEEP;
                }
                if arena_phase(header) == ARENA_INITIALIZING {
                    if !change_phase(hp, generation, ARENA_INITIALIZING, ARENA_RETIRED) {
                        return GC_RETRY;
                    }
                } else if arena_phase(header) != ARENA_RETIRED {
                    return GC_KEEP;
                }
                for _ in 0..4 {
                    let old = unsafe { acquire(lp) };
                    let next = pack_lease(lease_seen(old), LEASE_RETIRED | LEASE_PUBLISH_DONE);
                    if unsafe { atomic_cmpxchg_u64(lp, old, next) } == old {
                        break;
                    }
                }
            } else {
                match arena_phase(header) {
                    ARENA_ACTIVE => {
                        let old = unsafe { acquire(lp) };
                        if lease_phase(old) == LEASE_ACTIVE {
                            if !($invalid)(ptr, header)
                                && !expired(r.now, lease_seen(old), ($limit)(old, r))
                            {
                                return GC_KEEP;
                            }
                            let next = pack_lease(
                                lease_seen(old),
                                lease_state(old) | LEASE_RETIRED | LEASE_PUBLISH_DONE,
                            );
                            if unsafe { atomic_cmpxchg_u64(lp, old, next) } != old {
                                return GC_RETRY;
                            }
                        } else if lease_phase(old) != LEASE_RETIRED
                            || lease_state(old) & LEASE_PUBLISH_DONE == 0
                        {
                            return GC_KEEP;
                        }
                        if !change_phase(hp, generation, ARENA_ACTIVE, ARENA_RETIRED) {
                            return GC_RETRY;
                        }
                    }
                    ARENA_RETIRED => {}
                    _ => return GC_KEEP,
                }
            }
            header = unsafe { acquire(hp) };
            let l = unsafe { acquire(lp) };
            if arena_generation(header) != generation
                || arena_phase(header) != ARENA_RETIRED
                || lease_phase(l) != LEASE_RETIRED
                || lease_state(l) & LEASE_PUBLISH_DONE == 0
            {
                return GC_KEEP;
            }
            // Userspace snapshots are hints; derive the key from the retired slot.
            let key: $key = unsafe { ($keyof)(ptr) };
            if let Some(tp) = $map.get_ptr(&key) {
                let token = unsafe { atomic_load_u64(tp) };
                if arena_token_generation(token) == generation
                    && arena_token_index(token) == index as u16
                {
                    // Only GC deletes keys, so NOEXIST prevents replacement before unlink.
                    // RELEASE must not repeat this delete.
                    if $map.remove(&key).is_err() {
                        return GC_RETRY;
                    }
                }
            }
            GC_RETIRED
        }
    };
}
collector!(
    collect4,
    PORT_ARENA_V4,
    OUTBOUND_BINDINGS_V4,
    EndpointKey4,
    |p: *mut PortArena4| core::ptr::addr_of_mut!((*p).binding.last_seen).cast::<u64>(),
    |p: *mut PortArena4| EndpointKey4 {
        ip: (*p).binding.ip,
        port: (*p).binding.port,
        _pad: 0
    },
    |l: u64, r: &GcRequest| if lease_state(l) & LEASE_LONG_LIVED == 0 {
        DEFAULT_SHORT_LIVED_TIMEOUT_SEC
    } else {
        r.timeout
    },
    port_bit4,
    PORT_STATE_ENTRIES,
    true,
    |p: *mut PortArena4, h: u64| !binding_matches_reserved(arena_reserved(h), unsafe {
        (*p).binding.reserved_meta()
    })
);
collector!(
    collect6,
    PORT_ARENA_V6,
    OUTBOUND_BINDINGS_V6,
    EndpointKey6,
    |p: *mut PortArena6| core::ptr::addr_of_mut!((*p).binding.last_seen).cast::<u64>(),
    |p: *mut PortArena6| EndpointKey6 {
        ip: (*p).binding.ip,
        port: (*p).binding.port,
        _pad: 0
    },
    |l: u64, r: &GcRequest| if lease_state(l) & LEASE_LONG_LIVED == 0 {
        DEFAULT_SHORT_LIVED_TIMEOUT_SEC
    } else {
        r.timeout
    },
    port_bit6,
    PORT_STATE_ENTRIES,
    true,
    |p: *mut PortArena6, h: u64| !binding_matches_reserved(arena_reserved(h), unsafe {
        (*p).binding.reserved_meta()
    })
);
collector!(
    frag_in4,
    FRAG_ARENA_IN_V4,
    FRAG_IN_V4,
    FragKey4,
    |p: *mut FragArena4| core::ptr::addr_of_mut!((*p).lease),
    |p: *mut FragArena4| (*p).key,
    |_: u64, _: &GcRequest| FRAG_TIMEOUT_SEC,
    |i: u32, h: *mut u64| clear_bit(&FRAG_BITMAP_IN_V4, i / 64, 1u64 << (i % 64), h, false),
    FRAG_MAP_ENTRIES,
    false,
    |_: *mut FragArena4, _: u64| false
);
collector!(
    frag_out4,
    FRAG_ARENA_OUT_V4,
    FRAG_OUT_V4,
    FragKey4,
    |p: *mut FragArena4| core::ptr::addr_of_mut!((*p).lease),
    |p: *mut FragArena4| (*p).key,
    |_: u64, _: &GcRequest| FRAG_TIMEOUT_SEC,
    |i: u32, h: *mut u64| clear_bit(&FRAG_BITMAP_OUT_V4, i / 64, 1u64 << (i % 64), h, false),
    FRAG_MAP_ENTRIES,
    false,
    |_: *mut FragArena4, _: u64| false
);
collector!(
    frag_in6,
    FRAG_ARENA_IN_V6,
    FRAG_IN_V6,
    FragKey6,
    |p: *mut FragArena6| core::ptr::addr_of_mut!((*p).lease),
    |p: *mut FragArena6| (*p).key,
    |_: u64, _: &GcRequest| FRAG_TIMEOUT_SEC,
    |i: u32, h: *mut u64| clear_bit(&FRAG_BITMAP_IN_V6, i / 64, 1u64 << (i % 64), h, false),
    FRAG_MAP_ENTRIES,
    false,
    |_: *mut FragArena6, _: u64| false
);
collector!(
    frag_out6,
    FRAG_ARENA_OUT_V6,
    FRAG_OUT_V6,
    FragKey6,
    |p: *mut FragArena6| core::ptr::addr_of_mut!((*p).lease),
    |p: *mut FragArena6| (*p).key,
    |_: u64, _: &GcRequest| FRAG_TIMEOUT_SEC,
    |i: u32, h: *mut u64| clear_bit(&FRAG_BITMAP_OUT_V6, i / 64, 1u64 << (i % 64), h, false),
    FRAG_MAP_ENTRIES,
    false,
    |_: *mut FragArena6, _: u64| false
);
#[inline(always)]
fn dispatch(r: &GcRequest) -> u32 {
    match r.family {
        4 => collect4(r),
        6 => collect6(r),
        GC_FAMILY_FRAG_IN4 => frag_in4(r),
        GC_FAMILY_FRAG_OUT4 => frag_out4(r),
        GC_FAMILY_FRAG_IN6 => frag_in6(r),
        GC_FAMILY_FRAG_OUT6 => frag_out6(r),
        _ => GC_RETRY,
    }
}

struct BatchContext {
    page: *mut GcBatchPage,
}

unsafe extern "C" fn collect_batch_item(index: u32, raw: *mut core::ffi::c_void) -> i64 {
    if index >= GC_BATCH_CAPACITY as u32 {
        return 1;
    }
    let page = unsafe { (*raw.cast::<BatchContext>()).page };
    // The map value remains live for this synchronous bpf_loop invocation.
    unsafe {
        let request = core::ptr::addr_of!((*page).requests[index as usize]);
        (*page).results[index as usize] = dispatch(&*request);
    }
    0
}

#[inline(always)]
pub fn run(ctx: &SkBuffContext) -> i64 {
    let Ok(r) = ctx.load::<GcRequest>(0) else {
        return GC_RETRY as i64;
    };
    if r.family == 0 && r.operation == GC_OP_BATCH {
        let Some(page) = GC_BATCH.get_ptr_mut(0) else {
            return GC_RETRY as i64;
        };
        let count = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*page).count)) };
        if count == 0 || count > GC_BATCH_CAPACITY as u32 {
            return GC_RETRY as i64;
        }
        let mut context = BatchContext { page };
        let visited = unsafe {
            aya_ebpf::helpers::bpf_loop(
                count,
                collect_batch_item as *mut core::ffi::c_void,
                (&mut context as *mut BatchContext).cast(),
                0,
            )
        };
        return if visited == i64::from(count) {
            GC_KEEP
        } else {
            GC_RETRY
        } as i64;
    }
    dispatch(&r) as i64
}
