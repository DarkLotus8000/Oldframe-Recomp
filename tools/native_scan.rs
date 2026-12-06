//! Bulk executable inspection using the same Capstone C decoder as Python.
use std::collections::HashSet;
use std::ffi::c_void;
use std::ptr;

type Disasm = unsafe extern "C" fn(usize, *const u8, usize, u64, usize, *mut *mut c_void) -> usize;
type Free = unsafe extern "C" fn(*mut c_void, usize);
type Errno = unsafe extern "C" fn(usize) -> i32;

#[no_mangle]
pub unsafe extern "C" fn decode_lengths(
    body: *const u8, len: usize, start: u64,
    addresses: *const u64, count: usize, lengths: *mut u8,
    handle: usize, disasm: Disasm, free: Free, errno: Errno,
    address_offset: usize, size_offset: usize,
) -> i32 {
    let addresses = std::slice::from_raw_parts(addresses, count);
    let lengths = std::slice::from_raw_parts_mut(lengths, count);
    for (&address, length) in addresses.iter().zip(lengths) {
        *length = 0;
        let Some(offset) = address.checked_sub(start).and_then(|n| usize::try_from(n).ok()) else {
            continue;
        };
        if offset >= len {
            continue;
        }
        let mut instruction = ptr::null_mut();
        let decoded = disasm(handle, body.add(offset), (len - offset).min(15), address, 1, &mut instruction);
        if decoded == 0 {
            let error = errno(handle);
            if error != 0 {
                return error;
            }
            continue;
        }
        let bytes = instruction.cast::<u8>();
        let decoded_address = ptr::read_unaligned(bytes.add(address_offset).cast::<u64>());
        let size = usize::from(ptr::read_unaligned(bytes.add(size_offset).cast::<u16>()));
        free(instruction, decoded);
        if decoded_address == address && size != 0 && size <= 15 && size <= len - offset {
            *length = size as u8;
        }
    }
    0
}

#[repr(C)]
pub struct Hit {
    offset: usize,
    value: u32,
}

#[no_mangle]
pub unsafe extern "C" fn scan_pointers(
    data: *const u8, len: usize, targets: *const u32, count: usize,
    output: *mut Hit, capacity: usize,
) -> usize {
    let targets: HashSet<u32> = std::slice::from_raw_parts(targets, count).iter().copied().collect();
    let data = std::slice::from_raw_parts(data, len);
    let mut found = 0;
    for (offset, bytes) in data.windows(4).enumerate() {
        let value = u32::from_le_bytes(bytes.try_into().unwrap());
        if targets.contains(&value) {
            if found < capacity {
                output.add(found).write(Hit { offset, value });
            }
            found += 1;
        }
    }
    found
}
