//! Native instruction tracing for the independent Unicorn startup verifier.
use std::ffi::c_void;

const LIMIT: usize = 0x2000000;
type Hook = unsafe extern "C" fn(*mut c_void, u64, u32, *mut c_void);

struct Trace {
    seen: Vec<u64>,
    events: Vec<u64>,
    addresses: Vec<u64>,
    callback: Hook,
}

#[no_mangle]
unsafe extern "C" fn trace_new(events: *const u64, count: usize, callback: Hook) -> *mut Trace {
    let mut trace = Box::new(Trace {
        seen: vec![0; LIMIT / 64],
        events: vec![0; LIMIT / 64],
        addresses: Vec::with_capacity(65536),
        callback,
    });
    for &pc in std::slice::from_raw_parts(events, count) {
        if pc >= LIMIT as u64 {
            return std::ptr::null_mut();
        }
        let pc = pc as usize;
        trace.events[pc / 64] |= 1 << (pc % 64);
    }
    Box::into_raw(trace)
}

#[no_mangle]
unsafe extern "C" fn trace_hook(engine: *mut c_void, pc: u64, size: u32, user: *mut c_void) {
    let trace = &mut *user.cast::<Trace>();
    if pc >= LIMIT as u64 {
        // Preserve exact tracing even if the guest mapping changes later.
        trace.addresses.push(pc);
        (trace.callback)(engine, pc, size, std::ptr::null_mut());
        return;
    }
    let index = pc as usize / 64;
    let mask = 1u64 << (pc % 64);
    if trace.seen[index] & mask == 0 {
        trace.seen[index] |= mask;
        trace.addresses.push(pc);
    }
    if trace.events[index] & mask != 0 {
        (trace.callback)(engine, pc, size, std::ptr::null_mut());
    }
}

#[no_mangle]
unsafe extern "C" fn trace_addresses(trace: *const Trace, count: *mut usize) -> *const u64 {
    let trace = &*trace;
    *count = trace.addresses.len();
    trace.addresses.as_ptr()
}

#[no_mangle]
unsafe extern "C" fn trace_free(trace: *mut Trace) {
    drop(Box::from_raw(trace));
}
