//! Opt-in AMD64 Remill execution against the actual PE32 production register state.
//! Only complete register-only fallthrough blocks are eligible. Rust dispatch
//! independently checks the live result before any native-only admission.
use crate::guest::CpuState;

include!(concat!(env!("OUT_DIR"), "/remill_blocks.rs"));

// A previously generated unsorted table cannot be used with binary search.
// Check this once at compile time, with no production lookup overhead.
const _: () = {
    let mut i=1;
    while i<BLOCKS.len(){
        assert!(BLOCKS[i-1].0<BLOCKS[i].0,"regenerate AMD64 production blocks with --prepare-production");
        i+=1;
    }
};

#[repr(C)]
struct Boundary {
    next_pc: u32,
    exits: u32,
}

#[no_mangle]
extern "C" fn __remill_missing_block(
    _state: *mut std::ffi::c_void, next_pc: u32, memory: &mut Boundary,
) -> *mut Boundary {
    memory.next_pc = next_pc;
    memory.exits += 1;
    memory
}

extern "C" {
    fn oldframe_remill_step(
        regs: *mut u32, flags: *mut u32, pc: u32, memory: *mut Boundary, xmm: *mut u32,
    ) -> u32;
}

fn registers(r: &CpuState) -> [u32; 8] {
    [r.eax,r.ecx,r.edx,r.ebx,r.esp,r.ebp,r.esi,r.edi]
}

fn flags(r: &CpuState) -> u32 {
    u32::from(r.carry) | (u32::from(r.parity)<<2) | (u32::from(r.zero)<<6) |
        (u32::from(r.sign)<<7) | (u32::from(r.direction)<<10) | (u32::from(r.overflow)<<11)
}

fn vectors(r: &CpuState) -> [u32; 32] {
    let source=[r.xmm0,r.xmm1,r.xmm2,r.xmm3,r.xmm4,r.xmm5,r.xmm6,r.xmm7];
    std::array::from_fn(|i| (source[i/4] >> ((i%4)*32)) as u32)
}

pub(super) struct ResultState {
    start:u32,
    end:u32,
    pub(super) steps:usize,
    regs:[u32;8],
    flags:u32,
    xmm:[u32;32],
}

impl ResultState {
    pub(super) fn verify(&self, pc:u32, r:&CpuState)->Result<(),String>{
        if pc!=self.end||registers(r)!=self.regs||flags(r)!=(self.flags&0xcc5)||vectors(r)!=self.xmm{
            return Err(format!("native Remill production comparison diverged at {:#x}; expected exit {:#x}; Rust exit {pc:#x}",self.start,self.end));
        }
        Ok(())
    }
}

pub(super) fn execute(pc:u32,stop:u32,budget:usize,r:&CpuState,image_sha:&str)->Result<Option<ResultState>,String>{
    if image_sha!=IMAGE_SHA256{return Err("native Remill archive belongs to another original executable".into());}
    let Ok(index)=BLOCKS.binary_search_by_key(&pc,|row|row.0)else{return Ok(None);};
    let (start,end,steps)=BLOCKS[index];
    if steps>budget||(start..end).contains(&stop){return Ok(None);}
    let mut regs=registers(r);
    let mut flags=flags(r);
    let mut xmm=vectors(r);
    let mut boundary=Boundary{next_pc:0,exits:0};
    let success=unsafe{oldframe_remill_step(regs.as_mut_ptr(),&mut flags,pc,&mut boundary,xmm.as_mut_ptr())};
    if success!=1||boundary.exits!=1||boundary.next_pc!=end{
        return Err(format!("native Remill block {start:#x} returned an invalid dispatcher boundary"));
    }
    Ok(Some(ResultState{start,end,steps,regs,flags,xmm}))
}
