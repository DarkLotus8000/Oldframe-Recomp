//! Bounded Rust-side guest memory and explicit fallthrough for the Remill ABI probe.
use std::ffi::c_void;
use std::io::{self, BufRead};

const BASE: u32 = 0x20800;
const SIZE: usize = 256;

include!(env!("OLDFRAME_NATIVE_PROBE"));

#[repr(C)]
struct Memory {
    bytes: [u8; SIZE],
    next_pc: u32,
    exits: u32,
}

impl Memory {
    fn offset(address: u32) -> usize {
        match address.checked_sub(BASE) {
            Some(offset) if offset as usize <= SIZE - 4 => offset as usize,
            _ => {
                eprintln!("Remill probe memory access outside bounded guest window: {address:#x}");
                std::process::abort();
            }
        }
    }
}

#[no_mangle]
extern "C" fn __remill_read_memory_32(memory: &Memory, address: u32) -> u32 {
    let offset = Memory::offset(address);
    u32::from_le_bytes(memory.bytes[offset..offset + 4].try_into().unwrap())
}

#[no_mangle]
extern "C" fn __remill_write_memory_32(
    memory: &mut Memory, address: u32, value: u32,
) -> *mut Memory {
    let offset = Memory::offset(address);
    memory.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    memory
}

#[no_mangle]
extern "C" fn __remill_missing_block(
    _state: *mut c_void, next_pc: u32, memory: &mut Memory,
) -> *mut Memory {
    // This is a real return-to-dispatch boundary, not a successful guest call.
    memory.next_pc = next_pc;
    memory.exits += 1;
    memory
}

extern "C" {
    fn oldframe_remill_step(
        regs: *mut u32, flags: *mut u32, pc: u32, memory: *mut Memory,
    ) -> u32;
}

fn main() {
    assert_eq!(std::mem::size_of::<usize>(), 4);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let values: Vec<u32> = line.split_whitespace().map(|n| n.parse().unwrap()).collect();
        assert_eq!(values.len(), 11);
        let mut registers: [u32; 8] = values[..8].try_into().unwrap();
        let mut flags = values[8];
        let pc = values[9];
        let seed = values[10];
        let mut memory = Memory {
            bytes: std::array::from_fn(|i| (i as u32 * 37 + seed * 53) as u8),
            next_pc: 0,
            exits: 0,
        };
        native_before(&mut registers);
        let success = unsafe {
            oldframe_remill_step(registers.as_mut_ptr(), &mut flags, pc, &mut memory)
        };
        assert_eq!(success, 1, "unexpected Remill memory token");
        assert_eq!(memory.exits, 1, "expected exactly one dispatcher handoff");
        native_after(&mut registers);
        for value in registers {
            print!("{value} ");
        }
        print!("{flags} {}", memory.next_pc);
        for byte in memory.bytes {
            print!(" {byte}");
        }
        println!();
    }
}
