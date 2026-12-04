//! Fragment indices refer to stable slots retired after a reader grace period.
use crate::engine::{acquire_arena_header, atomic_cmpxchg_u64, atomic_load_u64};
use crate::*;
use flowcone_common::*;

#[inline(always)]
unsafe fn acquire(p: *mut u64) -> u64 {
    unsafe { acquire_arena_header(p) }
}
#[inline(always)]
fn refresh(p: *mut u64, now: u32, first: bool) -> bool {
    let mut old = unsafe { acquire(p) };
    for _ in 0..4 {
        if lease_phase(old) != LEASE_ACTIVE {
            return false;
        }
        let age = now.wrapping_sub(lease_seen(old));
        // Delayed packets must not backdate a concurrent refresh.
        if (age as i32) <= 0 {
            return true;
        }
        if !first && age > FRAG_TIMEOUT_SEC {
            return false;
        }
        let next = pack_lease(now, lease_state(old));
        let seen = unsafe { atomic_cmpxchg_u64(p, old, next) };
        if seen == old {
            return true;
        }
        old = seen;
    }
    false
}

// Return a scalar token through the request to avoid aggregate BPF return values.
struct FirstRequest<'a, K, V> {
    key: &'a K,
    value: &'a V,
    match_id: bool,
    result: u64,
}

#[inline(always)]
fn key_equal<K>(a: &K, b: &K) -> bool {
    let mut difference = 0u32;
    // Keys have initialized padding and a four-byte stride. Avoid short-circuit
    // comparisons, which multiply verifier states in the IPv6 parser.
    for index in 0..core::mem::size_of::<K>() / 4 {
        unsafe {
            difference |= core::ptr::read_unaligned((a as *const K).cast::<u32>().add(index))
                ^ core::ptr::read_unaligned((b as *const K).cast::<u32>().add(index));
        }
    }
    difference == 0
}

macro_rules! family {
    ($first:ident,$cold:ident,$tail:ident,$key:ty,$value:ty,$slot:ty,$map:ident,$arena:ident,$bits:ident,$matches:expr) => {
        #[inline(always)]
        fn $tail(
            key: &$key,
            now: u32,
            first: bool,
            expected: Option<(&$value, bool)>,
        ) -> Option<$value> {
            let token = unsafe { atomic_load_u64($map.get_ptr(key)?) };
            let index = arena_token_index(token) as u32;
            if index >= FRAG_MAP_ENTRIES || arena_token_generation(token) == 0 {
                return None;
            }
            let ptr = $arena.get_ptr_mut(index)?;
            let header = unsafe { acquire(core::ptr::addr_of_mut!((*ptr).header)) };
            if arena_phase(header) != ARENA_ACTIVE
                || arena_generation(header) != arena_token_generation(token)
            {
                return None;
            }
            if !key_equal(unsafe { &(*ptr).key }, key) {
                return None;
            }
            let value = unsafe { (*ptr).value };
            if let Some((wanted, match_id)) = expected {
                if !($matches)(&value, wanted, match_id) {
                    return None;
                }
            }
            if !refresh(unsafe { core::ptr::addr_of_mut!((*ptr).lease) }, now, first) {
                return None;
            }
            Some(value)
        }
        #[inline(always)]
        pub fn $first(key: &$key, value: &$value, match_id: bool) -> Option<$value> {
            let mut request = FirstRequest {
                key,
                value,
                match_id,
                result: 0,
            };
            $cold(&mut request);
            let token = request.result;
            let index = arena_token_index(token) as u32;
            if token == 0 || arena_token_generation(token) == 0 || index >= FRAG_MAP_ENTRIES {
                return None;
            }
            let ptr = $arena.get_ptr_mut(index)?;
            let header = unsafe { acquire(core::ptr::addr_of_mut!((*ptr).header)) };
            if arena_phase(header) != ARENA_ACTIVE
                || arena_generation(header) != arena_token_generation(token)
                || !key_equal(unsafe { &(*ptr).key }, key)
            {
                return None;
            }
            let found = unsafe { (*ptr).value };
            if !($matches)(&found, value, match_id) {
                return None;
            }
            if arena_token_phase(token) == ARENA_INITIALIZING {
                // Validate the winner outside the allocator callback to limit stack depth.
                if !refresh(
                    unsafe { core::ptr::addr_of_mut!((*ptr).lease) },
                    value.last_seen,
                    true,
                ) {
                    return None;
                }
            }
            Some(found)
        }
        #[inline(never)]
        fn $cold(request: &mut FirstRequest<'_, $key, $value>) {
            let request = core::hint::black_box(request);
            request.result = run(request.key, request.value, request.match_id);
            #[inline(always)]
            fn run(key: &$key, value: &$value, match_id: bool) -> u64 {
                let key = core::hint::black_box(key);
                let value = core::hint::black_box(value);
                if let Some(token_ptr) = $map.get_ptr(key) {
                    let token = unsafe { atomic_load_u64(token_ptr) };
                    let index = arena_token_index(token) as u32;
                    if index >= FRAG_MAP_ENTRIES {
                        signal_fragment_pressure();
                        return 0;
                    }
                    let Some(ptr) = $arena.get_ptr_mut(index) else {
                        return 0;
                    };
                    let header = unsafe { acquire(core::ptr::addr_of_mut!((*ptr).header)) };
                    if arena_phase(header) != ARENA_ACTIVE
                        || arena_generation(header) != arena_token_generation(token)
                        || arena_token_generation(token) == 0
                        || unsafe { (*ptr).key } != *key
                    {
                        signal_fragment_pressure();
                        return 0;
                    }
                    let old = unsafe { (*ptr).value };
                    if !($matches)(&old, value, match_id) {
                        let lease = unsafe { acquire(core::ptr::addr_of_mut!((*ptr).lease)) };
                        let age = value.last_seen.wrapping_sub(lease_seen(lease));
                        if (age as i32) >= 0 && age > FRAG_TIMEOUT_SEC {
                            signal_fragment_pressure();
                        }
                        return 0;
                    }
                    if refresh(
                        unsafe { core::ptr::addr_of_mut!((*ptr).lease) },
                        value.last_seen,
                        true,
                    ) {
                        return token;
                    }
                    signal_fragment_pressure();
                    return 0;
                }
                let mut allocation = FirstRequest {
                    key,
                    value,
                    match_id,
                    result: 0,
                };
                unsafe {
                    aya_ebpf::helpers::bpf_loop(
                        FRAG_MAP_ENTRIES / 64,
                        allocate_word as *mut core::ffi::c_void,
                        (&mut allocation as *mut FirstRequest<'_, $key, $value>).cast(),
                        0,
                    );
                }
                if allocation.result != 0 {
                    return allocation.result;
                }
                signal_fragment_pressure();
                0
            }
            // Each callback examines one word to bound verifier state growth.
            unsafe extern "C" fn allocate_word(word: u32, raw: *mut core::ffi::c_void) -> i64 {
                let word = word & ((FRAG_MAP_ENTRIES / 64) - 1);
                let request = unsafe { &mut *raw.cast::<FirstRequest<'_, $key, $value>>() };
                let key = request.key;
                let value = request.value;
                let Some(bp) = $bits.get_ptr_mut(word) else {
                    return 0;
                };
                let before = unsafe { atomic_load_u64(bp) };
                if before == u64::MAX {
                    return 0;
                }
                let bit = (!before).trailing_zeros();
                let mask = 1u64 << bit;
                if unsafe { atomic_cmpxchg_u64(bp, before, before | mask) } != before {
                    return 0;
                }
                let index = word * 64 + bit;
                let Some(ptr) = $arena.get_ptr_mut(index) else {
                    return 0;
                };
                let hp = unsafe { core::ptr::addr_of_mut!((*ptr).header) };
                let old = unsafe { acquire(hp) };
                if arena_phase(old) != ARENA_FREE || arena_generation(old) == ARENA_GENERATION_MAX {
                    return 0;
                }
                let generation = arena_generation(old) + 1;
                let initializing = arena_header(generation, ARENA_INITIALIZING, 0);
                if unsafe { atomic_cmpxchg_u64(hp, old, initializing) } != old {
                    return 0;
                }
                unsafe {
                    (*ptr).key = *key;
                    (*ptr).value = *value;
                    (*ptr).lease = pack_lease(value.last_seen, LEASE_ACTIVE | LEASE_PUBLISH_DONE);
                }
                let token = arena_token(index as u16, generation, ARENA_ACTIVE);
                if $map.insert(key, &token, BPF_NOEXIST).is_err() {
                    // Recovery finds the losing slot without disturbing the winner.
                    unsafe {
                        (*ptr).lease =
                            pack_lease(value.last_seen, LEASE_RETIRED | LEASE_PUBLISH_DONE);
                        atomic_cmpxchg_u64(
                            hp,
                            initializing,
                            arena_header(generation, ARENA_RETIRED, 0),
                        );
                    }
                    signal_fragment_pressure();
                    if let Some(candidate) = $map.get_ptr(key) {
                        request.result = arena_token_with_phase(
                            unsafe { atomic_load_u64(candidate) },
                            ARENA_INITIALIZING,
                        );
                    }
                    return 1;
                }
                if unsafe {
                    atomic_cmpxchg_u64(hp, initializing, arena_header(generation, ARENA_ACTIVE, 0))
                } != initializing
                {
                    signal_fragment_pressure();
                    return 1;
                }
                request.result = token;
                return 1;
            }
        }
    };
}
family!(
    first_in4,
    first_in4_cold,
    tail_in4_impl,
    FragKey4,
    FragValue4,
    FragArena4,
    FRAG_IN_V4,
    FRAG_ARENA_IN_V4,
    FRAG_BITMAP_IN_V4,
    |a: &FragValue4, b: &FragValue4, id: bool| a.ip == b.ip && (!id || a.wan_id == b.wan_id)
);
family!(
    first_out4,
    first_out4_cold,
    tail_out4_impl,
    FragKey4,
    FragValue4,
    FragArena4,
    FRAG_OUT_V4,
    FRAG_ARENA_OUT_V4,
    FRAG_BITMAP_OUT_V4,
    |a: &FragValue4, b: &FragValue4, id: bool| a.ip == b.ip && (!id || a.wan_id == b.wan_id)
);
family!(
    first_in6,
    first_in6_cold,
    tail_in6_impl,
    FragKey6,
    FragValue6,
    FragArena6,
    FRAG_IN_V6,
    FRAG_ARENA_IN_V6,
    FRAG_BITMAP_IN_V6,
    |a: &FragValue6, b: &FragValue6, id: bool| a.ip == b.ip && (!id || a.wan_id == b.wan_id)
);
family!(
    first_out6,
    first_out6_cold,
    tail_out6_impl,
    FragKey6,
    FragValue6,
    FragArena6,
    FRAG_OUT_V6,
    FRAG_ARENA_OUT_V6,
    FRAG_BITMAP_OUT_V6,
    |a: &FragValue6, b: &FragValue6, id: bool| a.ip == b.ip && (!id || a.wan_id == b.wan_id)
);
#[inline(always)]
pub fn tail_in4(k: &FragKey4, n: u32) -> Option<FragValue4> {
    tail_in4_impl(k, n, false, None)
}
#[inline(always)]
pub fn tail_out4(k: &FragKey4, n: u32) -> Option<FragValue4> {
    tail_out4_impl(k, n, false, None)
}
#[inline(always)]
pub fn tail_in6(k: &FragKey6, n: u32) -> Option<FragValue6> {
    tail_in6_impl(k, n, false, None)
}
#[inline(always)]
pub fn tail_out6(k: &FragKey6, n: u32) -> Option<FragValue6> {
    tail_out6_impl(k, n, false, None)
}
