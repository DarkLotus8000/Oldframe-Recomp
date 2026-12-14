//! Bounded Rust-side guest memory and explicit fallthrough for the Remill ABI probe.
use std::ffi::c_void;
use std::io::{self, BufRead, Write};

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
    fn read8(&self, address: u32) -> u32 {
        u32::from(__remill_read_memory_8(self, address))
    }

    fn read16(&self, address: u32) -> u32 {
        u32::from(__remill_read_memory_16(self, address))
    }

    fn read32(&self, address: u32) -> u32 {
        __remill_read_memory_32(self, address)
    }

    fn offset(address: u32, width: usize) -> usize {
        match address.checked_sub(BASE) {
            Some(offset) if offset as usize <= SIZE - width => offset as usize,
            _ => {
                eprintln!("Remill probe memory access outside bounded guest window: {address:#x}");
                std::process::abort();
            }
        }
    }
}

macro_rules! memory_helpers {
    ($read:ident, $write:ident, $ty:ty) => {
        #[no_mangle]
        extern "C" fn $read(memory: &Memory, address: u32) -> $ty {
            let width = std::mem::size_of::<$ty>();
            let offset = Memory::offset(address, width);
            <$ty>::from_le_bytes(memory.bytes[offset..offset + width].try_into().unwrap())
        }

        #[no_mangle]
        extern "C" fn $write(memory: &mut Memory, address: u32, value: $ty) -> *mut Memory {
            let width = std::mem::size_of::<$ty>();
            let offset = Memory::offset(address, width);
            memory.bytes[offset..offset + width].copy_from_slice(&value.to_le_bytes());
            memory
        }
    };
}

memory_helpers!(__remill_read_memory_8, __remill_write_memory_8, u8);
memory_helpers!(__remill_read_memory_16, __remill_write_memory_16, u16);
memory_helpers!(__remill_read_memory_32, __remill_write_memory_32, u32);
memory_helpers!(__remill_read_memory_64, __remill_write_memory_64, u64);

// Remill's packed floating-point moves can request f32 memory callbacks.
// Use the actual C float ABI, not a u32 argument with the same byte width:
// Win64 passes those types in different register classes.
memory_helpers!(__remill_read_memory_f32, __remill_write_memory_f32, f32);

#[no_mangle]
extern "C" fn __remill_missing_block(
    _state: *mut c_void, next_pc: u32, memory: &mut Memory,
) -> *mut Memory {
    // This is a real return-to-dispatch boundary, not a successful guest call.
    memory.next_pc = next_pc;
    memory.exits += 1;
    memory
}

#[no_mangle]
extern "C" fn oldframe_native_callee(regs: &mut [u32; 8], memory: &Memory) -> u32 {
    native_callee(regs);
    let return_pc = __remill_read_memory_32(memory, regs[4]);
    regs[4] = regs[4].wrapping_add(4);
    return_pc
}

#[no_mangle]
extern "C" fn oldframe_native_leaf(pc: u32, regs: &mut [u32; 8], memory: &Memory) -> u32 {
    native_leaf(pc, regs, memory)
}

extern "C" {
    fn oldframe_remill_step(
        regs: *mut u32, flags: *mut u32, pc: u32, memory: *mut Memory, xmm: *mut u32,
    ) -> u32;
}

fn main() {
    assert_eq!(std::mem::size_of::<usize>(), if cfg!(oldframe_x64_probe) { 8 } else { 4 });
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let values: Vec<u32> = line.split_whitespace().map(|n| n.parse().unwrap()).collect();
        assert_eq!(values.len(), 43 + SIZE);
        let mut registers: [u32; 8] = values[..8].try_into().unwrap();
        let mut flags = values[8];
        let pc = values[9];
        let seed = values[10];
        let mut xmm: [u32; 32] = values[11..43].try_into().unwrap();
        let mut memory = Memory {
            bytes: std::array::from_fn(|i| values[43 + i] as u8),
            next_pc: 0,
            exits: 0,
        };
        let raw_block=seed&0x80000000!=0;
        if !raw_block{native_before(&mut registers);}
        let success = unsafe {
            oldframe_remill_step(registers.as_mut_ptr(), &mut flags, pc, &mut memory, xmm.as_mut_ptr())
        };
        assert_eq!(success, 1, "unexpected Remill memory token at {pc:#x}; case {seed}");
        assert_eq!(memory.exits, 1, "expected exactly one dispatcher handoff at {pc:#x}; case {seed}");
        if !raw_block{native_after(&mut registers);}
        for value in registers {
            write!(output, "{value} ").unwrap();
        }
        write!(output, "{flags} {}", memory.next_pc).unwrap();
        for word in xmm {
            write!(output, " {word}").unwrap();
        }
        for byte in memory.bytes {
            write!(output, " {byte}").unwrap();
        }
        writeln!(output).unwrap();
    }
    output.flush().unwrap();
}
