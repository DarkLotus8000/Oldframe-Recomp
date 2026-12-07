//! Native instruction tracing for the independent Unicorn startup verifier.
use std::ffi::{c_void,c_char,CString};

#[path = "../src/dirty_pages.rs"]
mod dirty_pages;

const LIMIT: usize = 0x2000000;
type Hook = unsafe extern "C" fn(*mut c_void, u64, u32, *mut c_void);

pub(crate) struct Trace {
    seen: Vec<u64>,
    events: Vec<u64>,
    addresses: Vec<u64>,
    callback: Hook,
}

#[no_mangle]
pub(crate) unsafe extern "C" fn trace_new(events: *const u64, count: usize, callback: Hook) -> *mut Trace {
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
pub(crate) unsafe extern "C" fn trace_hook(engine: *mut c_void, pc: u64, size: u32, user: *mut c_void) {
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
pub(crate) unsafe extern "C" fn trace_addresses(trace: *const Trace, count: *mut usize) -> *const u64 {
    let trace = &*trace;
    *count = trace.addresses.len();
    trace.addresses.as_ptr()
}

#[no_mangle]
pub(crate) unsafe extern "C" fn trace_free(trace: *mut Trace) {
    drop(Box::from_raw(trace));
}

/// Hash snapshots from the independently executed original x86 guest.
#[no_mangle]
pub(crate) unsafe extern "C" fn trace_dirty_pages(before:*const u8,after:*const u8,len:usize,
    live_stack:usize,page_size:usize,detailed:usize)->*mut c_char{
    if page_size==0||before.is_null()||after.is_null(){return std::ptr::null_mut();}
    let before=std::slice::from_raw_parts(before,len);
    let after=std::slice::from_raw_parts(after,len);
    let detailed=(detailed!=usize::MAX).then_some(detailed);
    CString::new(dirty_pages::dirty_page_hashes(before,after,live_stack,page_size,detailed))
        .map_or(std::ptr::null_mut(),CString::into_raw)
}

#[no_mangle]
pub(crate) unsafe extern "C" fn trace_free_text(text:*mut c_char){
    if !text.is_null(){drop(CString::from_raw(text));}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    unsafe extern "C" fn record(engine:*mut c_void,pc:u64,_size:u32,_data:*mut c_void){
        (*engine.cast::<Vec<u64>>()).push(pc);
    }

    #[test]
    fn snapshot_hash_abi_preserves_detailed_and_empty_results(){
        let before=[0u8,0,0,0];
        let after=[0u8,1,2,0];
        unsafe{
            let value=trace_dirty_pages(before.as_ptr(),after.as_ptr(),before.len(),0,2,2);
            assert!(!value.is_null());
            let actual=std::ffi::CStr::from_ptr(value).to_str().unwrap();
            assert_eq!(actual,dirty_pages::dirty_page_hashes(&before,&after,0,2,Some(2)));
            assert!(actual.ends_with(":0200"));
            trace_free_text(value);
            let empty=trace_dirty_pages(before.as_ptr(),before.as_ptr(),before.len(),0,2,usize::MAX);
            assert_eq!(std::ffi::CStr::from_ptr(empty).to_bytes(),b"");
            trace_free_text(empty);
            assert!(trace_dirty_pages(before.as_ptr(),after.as_ptr(),before.len(),0,0,usize::MAX).is_null());
        }
    }

    #[test]
    fn trace_keeps_unique_coverage_and_repeated_events(){
        let events=[0x1005,0x1009];
        let mut observed=Vec::<u64>::new();
        unsafe {
            let trace=trace_new(events.as_ptr(),events.len(),record);
            assert!(!trace.is_null());
            for pc in [0x1000,0x1005,0x1006,0x1005,0x1006,0x1005,0x1006,0x1008,0x1009]{
                trace_hook((&mut observed as *mut Vec<u64>).cast(),pc,1,trace.cast());
            }
            let mut count=0;
            let addresses=std::slice::from_raw_parts(trace_addresses(trace,&mut count),count).to_vec();
            trace_free(trace);
            assert_eq!(addresses,[0x1000,0x1005,0x1006,0x1008,0x1009]);
            assert_eq!(observed,[0x1005,0x1005,0x1005,0x1009]);
            let invalid=[LIMIT as u64];
            assert_eq!(trace_new(invalid.as_ptr(),1,record),ptr::null_mut());
        }
    }
}
