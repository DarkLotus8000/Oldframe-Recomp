//! Shared x86 guest CPU state for native Rust and compiled lifting backends.
//! GPRs are always 32-bit, regardless of the native executable's target.
//! SSE and floating-point values retain their own instruction-defined widths.
//! The native repr(C) layout is not a serialized guest memory structure or
//! the external Remill State ABI; bridge code must marshal fields explicitly.

#[repr(C)]
pub struct CpuState {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub esi: u32,
    pub edi: u32,
    pub ebp: u32,
    pub esp: u32,
    pub xmm0: u128,
    pub xmm1: u128,
    pub xmm2: u128,
    pub xmm3: u128,
    pub xmm4: u128,
    pub xmm5: u128,
    pub xmm6: u128,
    pub xmm7: u128,
    pub x87_st0: f64,
    pub x87_st1: f64,
    pub mxcsr: u32,
    pub x87_control: u16,
    pub x87_exception_pending: bool,
    pub carry: bool,
    pub zero: bool,
    pub parity: bool,
    pub sign: bool,
    pub overflow: bool,
    pub direction: bool,
}

impl Default for CpuState {
    fn default() -> Self {
        Self {
            eax: 0, ebx: 0, ecx: 0, edx: 0, esi: 0, edi: 0, ebp: 0, esp: 0,
            xmm0: 0, xmm1: 0, xmm2: 0, xmm3: 0, xmm4: 0, xmm5: 0, xmm6: 0, xmm7: 0,
            x87_st0: 0.0, x87_st1: 0.0, mxcsr: 0x1f80, x87_control: 0x037f,
            x87_exception_pending: false,
            carry: false, zero: false, parity: false, sign: false, overflow: false,
            direction: false,
        }
    }
}
