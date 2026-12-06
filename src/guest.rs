//! Shared guest CPU state used by native Rust and compiled lifting backends.

#[repr(C)]
#[derive(Default)]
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
    pub carry: bool,
    pub zero: bool,
    pub parity: bool,
    pub sign: bool,
    pub overflow: bool,
    pub direction: bool,
}
