//! Original PE/CRT startup translated to Rust, with deterministic Win32 fixtures.
#[path = "startup_lifted.rs"]
mod translated;
#[cfg(oldframe_native_remill)]
#[path = "remill_native.rs"]
mod remill_native;
use std::collections::BTreeMap;
const COOKIE: u32 = 0x1310b30;
// Reversible stand-in used only by the deterministic startup fixture.
const STARTUP_FIXTURE_POINTER_XOR: u32 = 0xa5a55a5a;
const INITIAL_STACK: u32 = 0x20000;

// A native x64 process has a wider address range than its original PE32 guest.
// IMAGE_FILE_LARGE_ADDRESS_AWARE controls the x86 limit under 64-bit Windows.
#[cfg(windows)]
fn pe32_maximum_application_address(headers: &[u8]) -> u32 {
    let pe = u32::from_le_bytes(headers[0x3c..0x40].try_into().unwrap()) as usize;
    let characteristics = u16::from_le_bytes(headers[pe + 22..pe + 24].try_into().unwrap());
    if characteristics & 0x20 != 0 { 0xfffeffff } else { 0x7ffeffff }
}
const ENTROPY_XOR: u32 = 0x11223344 ^ 0x55667788 ^ 0x1234 ^ 0x5678 ^ 0x01020304 ^ 0x05060708;

// Optional, process-local observations; no fixture state is shared between checkpoints.
struct DispatchTrace{
    all:Vec<u64>,
    checkpoint:Option<Vec<u64>>,
}

struct ProductionGuestThread{
    token:u32,
    id:u32,
    start:u32,
    parameter:u32,
    stack_base:u32,
    stack_size:u32,
    state:crate::guest::CpuState,
    suspend_count:u32,
    priority:i32,
    name:Option<String>,
    handle_open:bool,
}

thread_local! {
    static DISPATCH_TRACE: std::cell::RefCell<Option<DispatchTrace>> = const { std::cell::RefCell::new(None) };
}

fn emit_checkpoint_trace(){
    DISPATCH_TRACE.with(|trace|{
        if let Some(words)=trace.borrow_mut().as_mut().and_then(|trace|trace.checkpoint.as_mut()){
            let line=trace_text(words);
            println!("OLDFRAME_CHECKPOINT_TRACE {line}");
            words.fill(0);
        }
    });
}

macro_rules! checkpoint_println{
    ($($arg:tt)*)=>{{println!($($arg)*);emit_checkpoint_trace();}};
}

fn trace_text(words:&[u64])->String{
    use std::fmt::Write;
    let mut text=String::new();
    for (index,&word) in words.iter().enumerate(){
        let mut bits=word;
        while bits!=0{
            let bit=bits.trailing_zeros();
            if !text.is_empty(){text.push(',');}
            write!(text,"{:x}",index as u32*64+bit).unwrap();
            bits&=bits-1;
        }
    }
    text
}

#[cfg(test)]
fn trace_addresses(words:&[u64])->Vec<u32>{
    let mut result=Vec::new();
    for (index,&word) in words.iter().enumerate(){
        let mut bits=word;
        while bits!=0{
            let bit=bits.trailing_zeros();
            result.push(index as u32*64+bit);
            bits&=bits-1;
        }
    }
    result
}

#[derive(Debug,PartialEq,Eq)]
struct GuestMemoryFault {
    pc: u32,
    address: u32,
    width: usize,
    write: bool,
    registers: [u32;8],
}

impl std::fmt::Display for GuestMemoryFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "guest memory {} fault at {:#x}: address {:#x}, {} bytes; eax={:#010x} ebx={:#010x} ecx={:#010x} edx={:#010x} esi={:#010x} edi={:#010x} esp={:#010x} ebp={:#010x}",
            if self.write { "write" } else { "read" }, self.pc, self.address, self.width,
            self.registers[0],self.registers[1],self.registers[2],self.registers[3],
            self.registers[4],self.registers[5],self.registers[6],self.registers[7])
    }
}

// Host-only CRITICAL_SECTION storage. The PE32 guest still owns a
// separate 24-byte structure; never pass its address to the host API.
#[repr(C)]
#[derive(Default)]
struct NativeCriticalSection {
    _debug_info: usize,
    _lock_count: i32,
    _recursion_count: i32,
    _owning_thread: usize,
    _lock_semaphore: usize,
    _spin_count: usize,
}

const _: () = {
    let pointer = std::mem::size_of::<usize>();
    assert!(std::mem::size_of::<NativeCriticalSection>() == 4 * pointer + 8);
    assert!(std::mem::align_of::<NativeCriticalSection>() == pointer);
    assert!(std::mem::offset_of!(NativeCriticalSection, _spin_count) == 3 * pointer + 8);
};

struct Memory {
    bytes: Vec<u8>,
    entropy: u32,
    calls: Vec<u32>,
    stack: u32,
    frame: u32,
    fs_base: u32,
    eax: u32,
    ecx: u32,
    esi: u32,
    heap_result: u32,
    fls_mask: u32,
    module_present: bool,
    tls_index: u32,
    tls_success: bool,
    tls_value: u32,
    last_error: u32,
    locks: Vec<u32>,
    lock_failure: usize,
    tls_allocations: u32,
    thread_slot_failure: bool,
    allocation_failures: usize,
    allocation_calls: usize,
    heap_next: u32,
    game_allocations: Vec<(u32, u32)>,
    thread_value: u32,
    tls_thread_value: Option<u32>,
    thread_set_success: bool,
    allocation_fail_at: usize,
    stdio_variant: u32,
    environment_variant: u32,
    // Some post-WinMain checks compare writes from WinMain entry so stale CRT
    // stack scratch cannot hide or fabricate initialized-memory differences.
    dirty_baseline: Option<Vec<u8>>,
    production: bool,
    dispatch_trace: Option<DispatchTrace>,
    production_pc: std::cell::Cell<u32>,
    production_previous_pc: std::cell::Cell<u32>,
    production_registers: std::cell::Cell<[u32;8]>,
    production_heap: isize,
    production_allocations: BTreeMap<u32, u32>,
    production_free_ranges: BTreeMap<u32, u32>,
    production_command_line: Option<u32>,
    production_virtual_allocations: Vec<(u32, u32)>,
    production_virtual_top: u32,
    #[cfg(windows)]
    production_module_tokens: Vec<(u32, isize)>,
    production_encoded_pointers: Vec<(u32, u32)>,
    production_critical_sections: Vec<(u32, Box<NativeCriticalSection>)>,
    production_handles: Vec<(u32, isize)>,
    #[cfg(windows)]
    production_owned_handles: Vec<isize>,
    production_next_handle: u32,
    production_next_thread_id:u32,
    production_guest_threads:Vec<ProductionGuestThread>,
    #[cfg(oldframe_native_remill)]
    production_native_blocks:usize,
    production_modules: Vec<isize>,
    production_fls_indices: Vec<u32>,
    production_tls_indices: Vec<u32>,
    production_exception_filter: u32,
    #[cfg(windows)]
    production_timer_periods: Vec<u32>,
    #[cfg(windows)]
    production_ole_initializations: usize,
    #[cfg(windows)]
    production_actctx_handles: Vec<(u32, isize)>,
    #[cfg(windows)]
    production_owned_actctx: Vec<isize>,
    #[cfg(windows)]
    production_actctx_cookies: Vec<(u32, usize)>,
    #[cfg(windows)]
    production_init_common_controls: Option<(isize, unsafe extern "system" fn(*const [u32; 2]) -> i32)>,
}
impl Memory {
    fn new(production: bool) -> Self {
        let memory = Self {
            bytes: vec![0; 0x1400000],
            entropy: 0x12345678,
            calls: Vec::new(),
            stack: 0,
            frame: 0,
            fs_base: 0x10000,
            eax: 0,
            ecx: 0,
            esi: 0,
            heap_result: 0x60000,
            fls_mask: 15,
            module_present: true,
            tls_index: 7,
            tls_success: true,
            tls_value: 0,
            last_error: 0,
            locks: Vec::new(),
            lock_failure: usize::MAX,
            tls_allocations: 0,
            thread_slot_failure: false,
            allocation_failures: 0,
            allocation_calls: 0,
            heap_next: 0x80000,
            game_allocations: Vec::new(),
            thread_value: 0,
            tls_thread_value: None,
            thread_set_success: true,
            allocation_fail_at: usize::MAX,
            stdio_variant: 0,
            environment_variant: 0,
            dirty_baseline: None,
            production,
            dispatch_trace: None,
            production_pc: std::cell::Cell::new(0),
            production_previous_pc: std::cell::Cell::new(0),
            production_registers: std::cell::Cell::new([0;8]),
            production_heap: 0,
            production_allocations: BTreeMap::new(),
            production_free_ranges: BTreeMap::new(),
            production_command_line: None,
            production_virtual_allocations: Vec::new(),
            production_virtual_top: 0x400000,
            #[cfg(windows)]
            production_module_tokens: Vec::new(),
            production_encoded_pointers: Vec::new(),
            production_critical_sections: Vec::new(),
            production_handles: Vec::new(),
            #[cfg(windows)]
            production_owned_handles: Vec::new(),
            production_next_handle: 0x71000000,
            production_next_thread_id:0x10000,
            production_guest_threads:Vec::new(),
            #[cfg(oldframe_native_remill)]
            production_native_blocks:0,
            production_modules: Vec::new(),
            production_fls_indices: Vec::new(),
            production_tls_indices: Vec::new(),
            production_exception_filter: 0,
            #[cfg(windows)]
            production_timer_periods: Vec::new(),
            #[cfg(windows)]
            production_ole_initializations: 0,
            #[cfg(windows)]
            production_actctx_handles: Vec::new(),
            #[cfg(windows)]
            production_owned_actctx: Vec::new(),
            #[cfg(windows)]
            production_actctx_cookies: Vec::new(),
            #[cfg(windows)]
            production_init_common_controls: None,
        };
        memory
    }

    #[inline]
    fn observe_dispatch(&mut self,pc:u32){
        if self.production{self.production_previous_pc.set(self.production_pc.replace(pc));return;}
        if let Some(trace)=self.dispatch_trace.as_mut(){
            let index=pc as usize/64;
            let bit=1u64<<(pc%64);
            if let Some(word)=trace.all.get_mut(index){*word|=bit;}
            if let Some(word)=trace.checkpoint.as_mut().and_then(|words|words.get_mut(index)){*word|=bit;}
        }
    }

    fn observe_dispatch_state(&mut self,pc:u32,r:&crate::guest::CpuState){
        if self.production{
            self.production_previous_pc.set(self.production_pc.replace(pc));
            self.production_registers.set([r.eax,r.ebx,r.ecx,r.edx,r.esi,r.edi,r.esp,r.ebp]);
        }else{self.observe_dispatch(pc);}
    }

    // A dispatch miss is not a memory fault; capture the last observed stack
    // without performing guest reads that could obscure the original error.
    fn production_dispatch_error(&self,error:String)->String{
        if !error.starts_with("unresolved startup address "){return error;}
        let esp=self.production_registers.get()[6];
        let words=self.bytes.get(esp as usize..).into_iter().flat_map(|bytes|bytes.chunks_exact(4))
            .take(8).map(|word|format!("{:#010x}",u32::from_le_bytes(word.try_into().unwrap()))).collect::<Vec<_>>();
        let stack=if words.is_empty(){"unavailable".into()}else{words.join(" ")};
        let previous=self.production_previous_pc.get();
        let mut detail=format!("{error}: esp={esp:#010x}; stack={stack}");
        if previous!=0{detail.push_str(&format!("; previous={previous:#010x}"));}
        detail
    }

    // Move the existing trace into the running fixture, without copying its bitmaps.
    // Avoid a thread-local lookup and RefCell borrow for every translated instruction.
    fn with_dispatch_trace(&mut self,run:impl FnOnce(&mut Self)->Result<(),String>)->Result<(),String>{
        self.dispatch_trace=DISPATCH_TRACE.with(|trace|trace.borrow_mut().take());
        let result=run(self);
        DISPATCH_TRACE.with(|trace|*trace.borrow_mut()=self.dispatch_trace.take());
        result
    }

    fn run(&mut self,stop:u32)->Result<(),String>{
        self.with_dispatch_trace(|m|translated::run(m,stop))
    }

    fn run_from(&mut self,start:u32,stop:u32)->Result<(),String>{
        self.with_dispatch_trace(|m|translated::run_from(m,start,stop))
    }

    fn load_image(&mut self) {
        self.bytes[0x400000..0x400000 + translated::PE_HEADERS.len()]
            .copy_from_slice(translated::PE_HEADERS);
        for &(addr, offset, size) in translated::DATA_RANGES {
            self.bytes[addr as usize..addr as usize + size]
                .copy_from_slice(&translated::IMAGE_DATA[offset..offset + size]);
        }
        if self.production {
            for &slot in translated::IMPORT_SLOTS {
                self.write32(slot, slot);
            }
        }
    }

    fn production_handle_token(&mut self, handle: isize) -> u32 {
        if handle == 0 || handle == -1 {
            return handle as u32;
        }
        if let Some((token, _)) = self.production_handles.iter().find(|(_, value)| *value == handle) {
            return *token;
        }
        // A released token must never alias a still-live or subsequently opened handle.
        let token = self.production_new_token();
        self.production_handles.push((token, handle));
        token
    }

    fn production_new_token(&mut self) -> u32 {
        let token = self.production_next_handle;
        self.production_next_handle = token.checked_add(1).expect("guest handle token space exhausted");
        token
    }

    #[cfg(windows)]
    fn production_actctx_token(&mut self, handle: isize) -> u32 {
        if handle == 0 || handle == -1 { return handle as u32; }
        if let Some((token, _)) = self.production_actctx_handles.iter().find(|(_, value)| *value == handle) {
            return *token;
        }
        let token = self.production_new_token();
        self.production_actctx_handles.push((token, handle));
        token
    }

    #[cfg(windows)]
    fn production_actctx_handle(&self, token: u32) -> Result<isize, String> {
        if token == 0 || token == u32::MAX { return Ok(token as i32 as isize); }
        self.production_actctx_handles.iter().find(|(candidate, _)| *candidate == token)
            .map(|(_, handle)| *handle).ok_or_else(|| format!("unknown guest activation context {token:#x}"))
    }

    fn production_host_handle(&self, token: u32) -> Result<isize, String> {
        if token == 0 || token == u32::MAX {
            return Ok(token as i32 as isize);
        }
        self.production_handles.iter().find(|(candidate, _)| *candidate == token)
            .map(|(_, handle)| *handle)
            .ok_or_else(|| format!("unknown guest handle {token:#x}"))
    }

    #[cfg(windows)]
    fn production_module_token(&mut self, module: isize) -> u32 {
        if module == 0 { return 0; }
        if let Some((token, _)) = self.production_module_tokens.iter().find(|(_, value)| *value == module) {
            return *token;
        }
        let token = self.production_new_token();
        self.production_module_tokens.push((token, module));
        token
    }

    #[cfg(windows)]
    fn production_host_module(&self, token: u32) -> Result<isize, String> {
        self.production_module_tokens.iter().find(|(candidate, _)| *candidate == token)
            .map(|(_, module)| *module).ok_or_else(|| format!("unknown guest module {token:#x}"))
    }

    #[cfg(windows)]
    fn production_owned_handle_token(&mut self, handle: isize) -> u32 {
        if handle != 0 && handle != -1 && !self.production_owned_handles.contains(&handle) {
            self.production_owned_handles.push(handle);
        }
        self.production_handle_token(handle)
    }

    #[cfg(windows)]
    fn production_inherited_file_block(&mut self, data: &[u8]) -> Result<(u32, u16), String> {
        // CRT inheritance: a DWORD count, one flag byte per descriptor,
        // followed by the parent's pointer-width HANDLE values. The original
        // x86 CRT requires the same count/flags and four-byte guest handles.
        let count = u32::from_le_bytes(data.get(..4).ok_or("short inherited CRT descriptor block")?
            .try_into().unwrap()) as usize;
        if count > (data.len() - 4) / 5 { return Err("invalid inherited CRT descriptor count".into()); }
        let width = if data.len() == 4 + count * 5 { 4 }
            else if data.len() == 4 + count * 9 { 8 }
            else { return Err("unrecognized inherited CRT descriptor layout".into()); };
        let size = u16::try_from(4 + count * 5).map_err(|_| "inherited PE32 descriptors exceed WORD size")?;
        let (prefix, handles) = data.split_at(4 + count);
        let mut guest = Vec::with_capacity(size as usize);
        guest.extend_from_slice(prefix);
        for bytes in handles.chunks_exact(width) {
            let handle = if width == 4 {
                i32::from_le_bytes(bytes.try_into().unwrap()) as isize
            } else {
                isize::try_from(i64::from_le_bytes(bytes.try_into().unwrap()))
                    .map_err(|_| "inherited handle exceeds native pointer width")?
            };
            // CRT's invalid descriptor sentinels must keep their x86 bit
            // patterns. Real handles use the shared guest token table.
            let token = if handle == -2 { 0xffff_fffe } else { self.production_handle_token(handle) };
            guest.extend_from_slice(&token.to_le_bytes());
        }
        let destination = self.production_allocate(u32::from(size), false)?;
        let range = self.guest_range(destination, guest.len(), true);
        self.bytes[range].copy_from_slice(&guest);
        Ok((destination, size))
    }

    fn production_wide_string(&self, address: u32) -> Result<Vec<u16>, String> {
        let mut value=Vec::new();
        for index in 0..32768 {
            let character=self.read16(address + index * 2) as u16;
            value.push(character);
            if character==0{return Ok(value);}
        }
        Err(format!("unterminated guest wide string at {address:#x}"))
    }

    fn guest_ansi_string(&self, address: u32) -> Result<Vec<u8>, String> {
        let range=self.guest_range(address,1,false);
        let available=&self.bytes[range.start..];
        let length=available.iter().take(32768).position(|byte|*byte==0)
            .ok_or_else(||format!("unterminated guest ANSI string at {address:#x}"))?;
        Ok(available[..=length].to_vec())
    }

    fn production_vector_insert_u32(&mut self,stack:u32,object:u32)->Result<u32,String>{
        self.production_vector_insert(stack,object,4)
    }

    fn production_vector_insert_u8(&mut self,stack:u32,object:u32)->Result<u32,String>{
        self.production_vector_insert(stack,object,1)
    }

    fn production_vector_insert(&mut self,stack:u32,object:u32,width:u32)->Result<u32,String>{
        let(position,count,source)=(self.read32(stack),self.read32(stack + 4),self.read32(stack + 8));
        let(begin,end,capacity)=(self.read32(object),self.read32(object + 4),self.read32(object + 8));
        if begin>end||end>capacity||position<begin||position>end||
            [begin,end,capacity,position].into_iter().any(|value|value%width!=0){
            return Err("invalid vector insertion range".into());
        }
        if count==0{return Ok(0);}
        let existing=end-begin;
        let insertion=(position-begin) as usize;
        let added=count.checked_mul(width).ok_or("vector insertion size overflow")?;
        let required=existing.checked_add(added).ok_or("vector length overflow")?;
        let old_range=self.guest_range(begin,existing as usize,false);
        // Snapshot only the insertion source: it may alias the old vector,
        // including the tail that is moved or the allocation that is released.
        let source_range=self.guest_range(source,added as usize,false);
        let inserted=self.bytes[source_range].to_vec();
        let available=capacity-begin;
        let (destination,new_capacity)=if required<=available{(begin,available)}else{
            let units=available/width;
            let grown=units.checked_add(units/2).unwrap_or(u32::MAX).max(required/width);
            let bytes=grown.checked_mul(width).ok_or("vector capacity overflow")?;
            (self.production_allocate(bytes,false)?,bytes)
        };
        let start=self.guest_range(destination,required as usize,true).start;
        if destination!=begin{self.bytes.copy_within(old_range,start);}
        let gap=start+insertion;
        self.bytes.copy_within(gap..start+existing as usize,gap+added as usize);
        self.bytes[gap..gap+added as usize].copy_from_slice(&inserted);
        if destination!=begin{
            self.write32(object,destination);
            self.write32(object + 8,destination + new_capacity);
        }
        self.write32(object + 4,destination + required);
        if destination!=begin&&begin!=0&&self.production_allocations.contains_key(&begin){
            self.production_release(begin);
        }
        Ok(0)
    }

    fn production_allocate(&mut self, size: u32, zero: bool) -> Result<u32, String> {
        let aligned = size.max(1).checked_add(15).ok_or("guest heap size overflow")? & !15;
        let free = self.production_free_ranges.iter().find(|(_, length)| **length >= aligned)
            .map(|(&start, &length)| (start, length));
        let pointer = if let Some((start, length)) = free {
            self.production_free_ranges.remove(&start);
            if length > aligned {
                self.production_free_ranges.insert(start + aligned, length - aligned);
            }
            start
        } else {
            let start = self.heap_next;
            let end = start.checked_add(aligned).ok_or("guest heap size overflow")?;
            if end > self.production_virtual_top {
                return Err("production guest heap arena exhausted".into());
            }
            self.heap_next = end;
            start
        };
        if zero {
            self.bytes[pointer as usize..(pointer + aligned) as usize].fill(0);
        }
        self.production_allocations.insert(pointer, aligned);
        Ok(pointer)
    }

    fn production_reallocate(&mut self, pointer: u32, size: u32) -> Result<u32, String> {
        if pointer == 0 {
            return Ok(self.production_allocate(size, false).unwrap_or(0));
        }
        let old_size = self.production_allocations.get(&pointer).copied()
            .filter(|_| self.production_command_line != Some(pointer))
            .ok_or_else(|| format!("realloc of unknown or permanent guest allocation {pointer:#x}"))?;
        if size == 0 {
            self.production_release(pointer);
            return Ok(0);
        }
        if size <= old_size {
            return Ok(pointer);
        }
        let Ok(destination) = self.production_allocate(size, false) else { return Ok(0); };
        self.bytes.copy_within(pointer as usize..(pointer + old_size) as usize, destination as usize);
        self.production_release(pointer);
        Ok(destination)
    }

    fn production_release(&mut self, pointer: u32) -> bool {
        if self.production_command_line == Some(pointer) { return false; }
        let Some(length) = self.production_allocations.remove(&pointer) else { return false; };
        let mut start = pointer;
        let mut end = pointer + length;
        if let Some((&previous, &size)) = self.production_free_ranges.range(..pointer).next_back() {
            if previous + size == pointer {
                start = previous;
                self.production_free_ranges.remove(&previous);
            }
        }
        if let Some(size) = self.production_free_ranges.remove(&end) {
            end += size;
        }
        // Do not move heap_next across bottom-up virtual allocations or alignment gaps.
        self.production_free_ranges.insert(start, end - start);
        true
    }

    #[inline]
    fn guest_range(&self, addr: u32, width: usize, write: bool) -> std::ops::Range<usize> {
        let start = addr as usize;
        if let Some(end) = start.checked_add(width).filter(|&end| end <= self.bytes.len()) {
            return start..end;
        }
        self.guest_fault(addr, width, write)
    }

    #[cold]
    #[inline(never)]
    fn guest_fault(&self, address: u32, width: usize, write: bool) -> ! {
        let fault = GuestMemoryFault { pc: self.production_pc.get(), address, width, write,
            registers: self.production_registers.get() };
        if self.production {
            // Terminate only the translated Rust execution. Never resume the faulting guest instruction.
            std::panic::resume_unwind(Box::new(fault));
        }
        panic!("{fault}");
    }

    fn read8(&self, addr: u32) -> u32 {
        self.bytes[self.guest_range(addr, 1, false).start] as u32
    }
    fn write8(&mut self, addr: u32, value: u32) {
        let range = self.guest_range(addr, 1, true);
        self.bytes[range.start] = value as u8;
    }
    fn read16(&self, addr: u32) -> u32 {
        u16::from_le_bytes(self.bytes[self.guest_range(addr, 2, false)].try_into().unwrap()) as u32
    }
    fn write16(&mut self, addr: u32, value: u32) {
        let range = self.guest_range(addr, 2, true);
        self.bytes[range].copy_from_slice(&(value as u16).to_le_bytes());
    }
    fn read32(&self, addr: u32) -> u32 {
        u32::from_le_bytes(self.bytes[self.guest_range(addr, 4, false)].try_into().unwrap())
    }
    fn write32(&mut self, addr: u32, value: u32) {
        let range = self.guest_range(addr, 4, true);
        self.bytes[range].copy_from_slice(&value.to_le_bytes());
    }
    fn read64(&self, addr: u32) -> u64 {
        u64::from_le_bytes(self.bytes[self.guest_range(addr, 8, false)].try_into().unwrap())
    }
    fn write64(&mut self, addr: u32, value: u64) {
        let range = self.guest_range(addr, 8, true);
        self.bytes[range].copy_from_slice(&value.to_le_bytes());
    }
    fn read128(&self, addr: u32) -> u128 {
        u128::from_le_bytes(self.bytes[self.guest_range(addr, 16, false)].try_into().unwrap())
    }
    fn write128(&mut self, addr: u32, value: u128) {
        let range = self.guest_range(addr, 16, true);
        self.bytes[range].copy_from_slice(&value.to_le_bytes());
    }
    // Fixture-only cdecl concat_two_strings contract (sub_415e10).
    // Production executes the original function with its original allocator.
    fn guest_concat_two_strings(&mut self, stack: u32) -> Result<u32, String> {
        let object = self.read32(stack);
        let left = self.read32(stack + 4);
        let right = self.read32(stack + 8);
        for (name,address) in [("result",object),("left",left),("right",right)] {
            if address.checked_add(28).is_none_or(|end|end as usize>self.bytes.len()) {
                return Err(format!("concat string {name} object outside guest memory: {address:#x}; stack {stack:#x}"));
            }
        }
        let left_ptr = self.read32(left);
        let left_len = self.read32(left + 4);
        let right_ptr = self.read32(right);
        let right_len = self.read32(right + 4);
        let length = left_len.checked_add(right_len).ok_or("combined string length overflow")?;
        let size = length.checked_add(1).ok_or("combined string allocation overflow")?;
        let left_range = self.guest_range(left_ptr, left_len as usize, false);
        let right_range = self.guest_range(right_ptr, right_len as usize, false);
        self.guest_range(object, 28, true);
        let destination = if length <= 15 {
            object + 12
        } else {
            let ptr = self.heap_next;
            let end = ptr.checked_add(size).ok_or("combined string allocation overflow")?;
            if end > 0x100000 { return Err("guest heap arena exhausted during string combination".into()); }
            self.heap_next = (end + 15) & !15;
            ptr
        };
        let target = self.guest_range(destination, size as usize, true);
        // The normal constructor uses a distinct result object. Snapshot
        // source bytes only if the inline destination overlaps either range.
        let overlap = |range: &std::ops::Range<usize>| target.start < range.end && range.start < target.end;
        if overlap(&left_range) || overlap(&right_range) {
            let mut joined = Vec::with_capacity(length as usize);
            joined.extend_from_slice(&self.bytes[left_range]);
            joined.extend_from_slice(&self.bytes[right_range]);
            self.bytes[target.start..target.end - 1].copy_from_slice(&joined);
        } else {
            self.bytes.copy_within(left_range, target.start);
            self.bytes.copy_within(right_range, target.start + left_len as usize);
        }
        self.bytes[target.end - 1] = 0;
        self.write32(object, destination);
        self.write32(object + 4, length);
        self.write32(object + 8, length.max(15));
        Ok(object)
    }

    // sub_e14250 loop at e14261: repeatedly read [EDX], write [EAX],
    // increment EAX by four, compare against ECX, and branch back.
    // Only batch complete, in-bounds iterations with an invariant source.
    #[cfg(any(test, oldframe_repeat_dword_fill))]
    fn repeat_dword_fill(&mut self, r: &mut crate::guest::CpuState, remaining: usize) -> Option<usize> {
        let start = r.eax as usize;
        let end = r.ecx as usize;
        let source = r.edx as usize;
        let length = end.checked_sub(start)?;
        if length == 0 || length % 4 != 0 || end > self.bytes.len() ||
            source.checked_add(4)? > self.bytes.len() || (source < end && start < source + 4) {
            return None;
        }
        let steps = (length / 4).checked_mul(5)?;
        if steps > remaining { return None; }
        let value = self.read32(r.edx);
        let pattern = value.to_le_bytes();
        for word in self.bytes[start..end].chunks_exact_mut(4) {
            word.copy_from_slice(&pattern);
        }
        r.eax = r.ecx;
        r.esi = value;
        // Final CMP compares EAX and ECX equal; preserve unrelated flags.
        r.carry = false;
        r.zero = true;
        r.parity = true;
        r.sign = false;
        r.overflow = false;
        Some(steps)
    }

    fn guest_memset(&mut self, stack: u32) -> Result<u32, String> {
        let destination = self.read32(stack);
        let value = self.read32(stack + 4) as u8;
        let count = self.read32(stack + 8) as usize;
        if count != 0 {
            let start = destination as usize;
            let end = start.checked_add(count).ok_or("guest memset range overflow")?;
            self.bytes.get_mut(start..end).ok_or("guest memset outside mapped memory")?.fill(value);
        }
        Ok(destination)
    }

    // Existing registry lower-bound fixture contract for sub_4a4ec0.
    // The result is a pointer into the sorted range, written through output.
    fn guest_registry_lower_bound(&mut self, stack: u32) -> Result<u32, String> {
        let output = self.read32(stack);
        let begin = self.read32(stack + 4);
        let end = self.read32(stack + 8);
        let key = self.read32(self.read32(stack + 12));
        let span = end.checked_sub(begin).ok_or("reversed registry range")?;
        if span % 4 != 0 || end as usize > self.bytes.len() {
            return Err("invalid registry pointer range".into());
        }
        let string = |address: u32| -> Result<&[u8], String> {
            let bytes = self.bytes.get(address as usize..).ok_or("registry string outside memory")?;
            let length = bytes.iter().position(|byte| *byte == 0).ok_or("unterminated registry string")?;
            Ok(&bytes[..length])
        };
        let mut low = 0;
        let mut high = span / 4;
        if high != 0 {
            let first = string(self.read32(key + 4))?;
            let mut second = None;
            while low < high {
                let mid = low + (high - low) / 2;
                let candidate = self.read32(begin + mid * 4);
                let mut ordering = string(self.read32(candidate + 4))?.cmp(first);
                if ordering.is_eq() {
                    // As in the original fixture model, the secondary
                    // key is needed only when the primary strings match.
                    let second = match second {
                        Some(value) => value,
                        None => {
                            let value = string(self.read32(key + 8))?;
                            second = Some(value);
                            value
                        }
                    };
                    ordering = string(self.read32(candidate + 8))?.cmp(second);
                }
                if ordering.is_lt() { low = mid + 1; } else { high = mid; }
            }
        }
        self.write32(output, begin + low * 4);
        Ok(output)
    }

    // Existing fixture contract for sub_43fd40: cdecl(dst, capacity, src),
    // returning the number of bytes copied, with a trailing NUL.
    fn guest_bounded_copy(&mut self, stack: u32) -> Result<u32, String> {
        let destination = self.read32(stack);
        let capacity = self.read32(stack + 4) as usize;
        let source = self.read32(stack + 8);
        if capacity == 0 { return Ok(0); }
        let source_start = source as usize;
        let input = self.bytes.get(source_start..).ok_or("bounded-copy source outside memory")?;
        let length = input.iter().position(|byte| *byte == 0)
            .ok_or("unterminated bounded-copy input")?.min(capacity - 1);
        let end = destination.checked_add(length as u32).ok_or("bounded-copy destination overflow")?;
        if end as usize >= self.bytes.len() { return Err("bounded-copy destination outside memory".into()); }
        self.bytes.copy_within(source_start..source_start + length, destination as usize);
        self.write8(end, 0);
        Ok(length as u32)
    }

    fn guest_copy(&mut self, stack: u32, allow_overlap: bool) -> Result<u32, String> {
        let destination = self.read32(stack);
        let source = self.read32(stack + 4);
        let count = self.read32(stack + 8);
        if count == 0 { return Ok(destination); }
        let source_end = source.checked_add(count).ok_or("guest copy source overflow")?;
        let destination_end = destination.checked_add(count).ok_or("guest copy destination overflow")?;
        if source_end as usize > self.bytes.len() || destination_end as usize > self.bytes.len() {
            return Err("guest copy exceeds memory".into());
        }
        if !allow_overlap && source < destination_end && destination < source_end {
            return Err("overlapping guest memcpy ranges".into());
        }
        self.bytes.copy_within(source as usize..source_end as usize, destination as usize);
        Ok(destination)
    }

    // strchr searches guest bytes and returns a guest pointer, including
    // the terminating NUL when the low byte of the needle is zero.
    fn guest_strchr(&self, stack: u32) -> Result<u32, String> {
        let start = self.read32(stack);
        let needle = self.read32(stack + 4) as u8;
        let range = self.guest_range(start, 1, false);
        for (offset, &byte) in self.bytes[range.start..].iter().enumerate() {
            if byte == needle { return Ok(start + offset as u32); }
            if byte == 0 { return Ok(0); }
        }
        self.guest_fault(self.bytes.len() as u32, 1, false)
    }

    fn production_toupper(&self, stack: u32) -> Result<u32, String> {
        if self.read32(0x1358ca4) != 0 {
            return Err("production toupper requires untranslated locale tables".into());
        }
        let value = self.read32(stack);
        if value == u32::MAX { return Ok(value); }
        if value > u8::MAX.into() {
            return Err(format!("production toupper argument outside unsigned-char domain: {value:#x}"));
        }
        Ok(u32::from((value as u8).to_ascii_uppercase()))
    }

    fn production_tolower(&self, stack: u32) -> Result<u32, String> {
        if self.read32(0x1358ca4) != 0 {
            return Err("production tolower requires untranslated locale tables".into());
        }
        let value = self.read32(stack);
        if value == u32::MAX { return Ok(value); }
        if value > u8::MAX.into() {
            return Err(format!("production tolower argument outside unsigned-char domain: {value:#x}"));
        }
        Ok(u32::from((value as u8).to_ascii_lowercase()))
    }

    fn import(&mut self, slot: u32, stack: u32, ecx: u32) -> Result<u32, String> {
        if self.production {
            return self.production_import(slot, stack, ecx);
        }
        self.calls.push(slot);
        match slot {
            0x10a7268 | 0x10a709c => {
                let ptr = self.read32(stack);
                let (low, high) = if slot == 0x10a7268 {
                    (0x55667788, 0x11223344)
                } else {
                    (0x05060708, 0x01020304)
                };
                self.write32(ptr, low);
                self.write32(ptr + 4, high);
                Ok(1)
            }
            0x10a7138 => Ok(0x1234),
            0x10a7154 => Ok(0x5678),
            0x10a70b0 => Ok(0x0006_0001),
            0x10a70bc => {
                let module = self.read32(stack);
                let output = self.read32(stack + 4);
                let capacity = self.read32(stack + 8) as usize;
                if module != 0x400000 || capacity != 260 {
                    return Err(format!("unexpected GetModuleFileNameW arguments [{module:#x}, {output:#x}, {capacity}]"));
                }
                let path: Vec<u16> = "D:\\Warframe 2012\\Warframe.exe".encode_utf16().collect();
                for (index, ch) in path.iter().copied().chain(std::iter::once(0)).enumerate() {
                    self.write16(output + index as u32 * 2, ch as u32);
                }
                Ok(path.len() as u32)
            }
            0x10a70b8 | 0x10a70b4 => {
                let input = self.read32(stack);
                let (capacity, output, extra) = if slot == 0x10a70b8 {
                    (self.read32(stack + 4) as usize, self.read32(stack + 8), self.read32(stack + 12))
                } else {
                    (self.read32(stack + 8) as usize, self.read32(stack + 4), 0)
                };
                if capacity != 260 || extra != 0 {
                    return Err("unexpected path-normalization arguments".into());
                }
                let mut path = Vec::new();
                for index in 0..capacity {
                    let ch = self.read16(input + index as u32 * 2) as u16;
                    if ch == 0 { break; }
                    path.push(ch);
                }
                for (index, ch) in path.iter().copied().chain(std::iter::once(0)).enumerate() {
                    self.write16(output + index as u32 * 2, ch as u32);
                }
                Ok(path.len() as u32)
            }
            0x10a7304 => Ok(self.entropy ^ ENTROPY_XOR),
            0x10a7280 => {
                let ptr = self.read32(stack);
                self.bytes[ptr as usize..ptr as usize + 68].fill(0);
                self.write32(ptr, 68);
                if self.stdio_variant == 28 {
                    self.write16(ptr + 50, 1);
                }
                if self.stdio_variant == 33 {
                    self.write16(ptr + 50, 1);
                    self.write32(ptr + 52, 0x18000);
                }
                Ok(0)
            }
            0x10a727c => {
                let args = (0..4)
                    .map(|n| self.read32(stack + 4 * n))
                    .collect::<Vec<_>>();
                if args != [0, 1, 0, 0] {
                    return Err(format!("unexpected HeapSetInformation arguments {args:?}"));
                }
                Ok(1)
            }
            0x10a7300 => {
                if (0..3)
                    .map(|n| self.read32(stack + 4 * n))
                    .collect::<Vec<_>>()
                    != [0, 0x1000, 0]
                {
                    return Err("unexpected HeapCreate arguments".into());
                }
                Ok(self.heap_result)
            }
            0x10a70d0 => {
                let info = self.read32(stack);
                self.bytes[info as usize..info as usize + 36].fill(0);
                self.write32(info + 20, 4);
                Ok(0)
            }
            0x10a711c => {
                let args = (0..4).map(|n| self.read32(stack + n * 4)).collect::<Vec<_>>();
                if args != [0xffff_ffff, 0, 0, 4] {
                    return Err(format!("unexpected CreateIoCompletionPort arguments {args:?}"));
                }
                Ok(0x70001)
            }
            0x10a71a0 => {
                let args = (0..4).map(|n| self.read32(stack + n * 4)).collect::<Vec<_>>();
                if args != [0, 1, 1, 0x11d4180] {
                    return Err(format!("unexpected CreateSemaphoreW arguments {args:?}"));
                }
                Ok(0x70002)
            }
            0x10a7248 => {
                let args = (0..3).map(|n| self.read32(stack + n * 4)).collect::<Vec<_>>();
                if args[0] != 0 || args[1] != 1 || args[2] == 0 {
                    return Err(format!("unexpected CreateMutexW arguments {args:?}"));
                }
                let mut length = 0u32;
                while self.read16(args[2] + length * 2) != 0 {
                    length += 1;
                    if length > 0x104 { return Err("unterminated mutex name".into()); }
                }
                let name = (0..length)
                    .map(|index| self.read16(args[2] + index * 2) as u16)
                    .collect::<Vec<_>>();
                if String::from_utf16_lossy(&name) != "D:_Warframe 2012_" {
                    return Err(format!("unexpected mutex name {:?}", String::from_utf16_lossy(&name)));
                }
                Ok(0x70005)
            }
            0x10a70dc => Ok(self.last_error),
            0x10a7134 => {
                let handle=self.read32(stack);
                if handle==0{return Err("unexpected null WaitForSingleObject handle".into());}
                Ok(0)
            }
            0x10a7120 => {
                if self.read32(stack)==0{return Err("unexpected null PostQueuedCompletionStatus handle".into());}
                Ok(1)
            }
            0x10a7518 => {
                if self.read32(stack)==0||self.read32(stack+4)==0 {
                    return Err("unexpected GetFileVersionInfoSizeW arguments".into());
                }
                self.write32(self.read32(stack+4),0);
                Ok(0)
            }
            0x10a70f4 => {
                let args=(0..6).map(|index|self.read32(stack+index*4)).collect::<Vec<_>>();
                if args[0]!=0||args[1]<0x10000||args[2]!=0xf1cb73||args[3]==0||args[4]!=4||args[5]==0 {
                    return Err(format!("unexpected CreateThread arguments {args:?}"));
                }
                self.write32(args[5],0x1234);
                Ok(0x70006)
            }
            0x10a71b0 => {
                let args=[self.read32(stack),self.read32(stack+4)];
                if args[0]!=0x70006||!matches!(args[1] as i32,-1|1){
                    return Err(format!("unexpected SetThreadPriority arguments {args:?}"));
                }
                Ok(1)
            }
            0x10a71ac => {
                if self.read32(stack)!=0x70006{return Err("unexpected ResumeThread handle".into());}
                Ok(1)
            }
            0x10a71b4 => {
                let args=[self.read32(stack),self.read32(stack+4),self.read32(stack+8),self.read32(stack+12)];
                let data=args[3];
                if args[..3]!=[0x406d1388,0,4]||self.read32(data)!=0x1000||self.read32(data+8)!=0x1234||self.read32(data+12)!=0 {
                    return Err(format!("unexpected thread-name exception arguments {args:?}"));
                }
                Ok(0)
            }
            0x10a7114 => {
                let args=(0..7).map(|index|self.read32(stack+index*4)).collect::<Vec<_>>();
                if args[0]==0||args[1..]!=[0xc0000000,1,0,2,0x80,0] {
                    return Err(format!("unexpected CreateFileW arguments {args:?}"));
                }
                Ok(0x9000c)
            }
            0x10a7298 => {
                let path=self.guest_ansi_string(self.read32(stack))?;
                if !path[..path.len()-1].ends_with(b"\\Warframe\\EE.log") {
                    return Err(format!("unexpected DeleteFileA path {:?}",String::from_utf8_lossy(&path[..path.len()-1])));
                }
                Ok(1)
            }
            0x10a70e0 => {
                self.last_error = self.read32(stack);
                Ok(0)
            }
            0x10a70d4 => Ok(1),
            0x10a75f8 => {
                if self.read32(stack) != 0 {
                    return Err("unexpected OleInitialize argument".into());
                }
                Ok(0)
            }
            0x10a70a4 => {
                let ptr = self.read32(stack);
                let name = (0..13)
                    .map(|n| self.read16(ptr + 2 * n) as u16)
                    .collect::<Vec<_>>();
                if !String::from_utf16_lossy(&name).eq_ignore_ascii_case("KERNEL32.DLL\0") {
                    return Err("unexpected module name".into());
                }
                Ok(if self.module_present { 0x70000000 } else { 0 })
            }
            0x10a70d8 => {
                let ptr = self.read32(stack);
                let name = (0..13)
                    .map(|n| self.read16(ptr + 2 * n) as u16)
                    .collect::<Vec<_>>();
                if !String::from_utf16_lossy(&name).eq_ignore_ascii_case("COMCTL32.DLL\0") {
                    return Err("unexpected library name".into());
                }
                Ok(0x70010000)
            }
            0x10a70a8 => {
                let module = self.read32(stack);
                let ptr = self.read32(stack + 4) as usize;
                let len = self.bytes[ptr..]
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or("unterminated API name")?;
                let name = &self.bytes[ptr..ptr + len];
                let index = [
                    b"FlsAlloc".as_slice(),
                    b"FlsGetValue",
                    b"FlsSetValue",
                    b"FlsFree",
                    b"GetFinalPathNameByHandleW",
                    b"QueryActCtxW",
                    b"ActivateActCtx",
                    b"FindActCtxSectionStringW",
                    b"DeactivateActCtx",
                    b"InitCommonControlsEx",
                ]
                .iter()
                .position(|candidate| *candidate == name)
                .ok_or("unexpected dynamic API name")?;
                let expected_module = match index {
                    4 => 0x90000,
                    9 => 0x70010000,
                    _ => 0x70000000,
                };
                if module != expected_module
                {
                    return Err("unexpected module token".into());
                }
                Ok(if index >= 4 || self.fls_mask & (1 << index) != 0 {
                    0x50000 + index as u32 * 16
                } else {
                    0
                })
            }
            0x10a7088 => {
                let result = if self.tls_allocations == 0 {
                    self.tls_index
                } else if self.thread_slot_failure {
                    0xffffffff
                } else {
                    8
                };
                self.tls_allocations += 1;
                Ok(result)
            }
            0x10a72ec => {
                let index = self.read32(stack);
                let value = if index == 8 {
                    self.tls_thread_value.unwrap_or(0)
                } else if index == self.tls_index {
                    self.tls_value
                } else {
                    return Err("unexpected TLS index".into());
                };
                self.last_error = 0;
                Ok(value)
            }
            0x10a72f0 => {
                if self.read32(stack) == 8 {
                    if self.thread_set_success {
                        self.tls_thread_value = Some(self.read32(stack + 4));
                    }
                    return Ok(u32::from(self.thread_set_success));
                }
                if self.read32(stack) != self.tls_index {
                    return Err("unexpected TLS index".into());
                }
                if self.tls_success {
                    self.tls_value = self.read32(stack + 4);
                }
                Ok(u32::from(self.tls_success))
            }
            0x10a7284 | 0x10a7288 => Ok(self.read32(stack) ^ STARTUP_FIXTURE_POINTER_XOR),
            0xf26500 => Ok(1),
            0xf18111 => Ok(0),
            0x10a7308 => Ok(1),
            0x10a7160 => Ok(0),
            0x10a7558 => {
                let caps = self.read32(stack);
                if self.read32(stack + 4) != 8 {
                    return Err("unexpected timeGetDevCaps size".into());
                }
                self.write32(caps, 1);
                self.write32(caps + 4, 1);
                Ok(0)
            }
            0x10a756c => {
                if self.read32(stack) != 1 {
                    return Err("unexpected timer period".into());
                }
                Ok(0)
            }
            0x41d560 => {
                let input = self.read32(stack);
                let value = match (ecx, input) {
                    (0x131d5f0, 0x3f800000) => 42,
                    (0x1327590, 0x3f000000) => 21,
                    (0x1332468, 0x3fc00000) => 63,
                    (0x1345fb0, 0x3d888889) => 2,
                    (0x1359c30, 0x40000000) => 84,
                    (0x1359c40, 0x40000000) => 84,
                    (0x1359c50, 0x40000000) => 84,
                    (0x1359c60, 0x43960000) => 12600,
                    _ => {
                    return Err(format!("unexpected duration initializer {ecx:#x}, {:#x}", self.read32(stack)));
                    }
                };
                self.write64(ecx, value);
                self.write8(ecx + 8, 0);
                Ok(ecx)
            }
            0xf23cff => Ok(128),
            0xf2209f => {
                let old = self.read32(stack);
                let size = self.read32(stack + 4);
                if size != 256 { return Err(format!("unexpected atexit growth size {size}")); }
                let new = self.heap_next;
                let end = new.checked_add(size).ok_or("atexit growth overflow")?;
                if end > 0x100000 { return Err("guest heap arena exhausted during atexit growth".into()); }
                self.bytes.copy_within(old as usize..old as usize + 128, new as usize);
                self.bytes[new as usize + 128..end as usize].fill(0);
                self.heap_next = (end + 15) & !15;
                Ok(new)
            }
            0x4132a0 => {
                let descriptor = self.read32(stack);
                let size = self.read32(stack + 4);
                let count = self.read32(stack + 8);
                if ![0x128cad0, 0x128cd2c, 0x128f238, 0x129a4c8, 0x129ea6c, 0x12a18a8, 0x1313c98, 0x12a79f0, 0x12cacec, 0x12cdb7c, 0x12cde28, 0x12d0b1c, 0x12e1930, 0x12ea368, 0x130f57c, 0x12f2278].contains(&descriptor) || count != 1 || size == 0
                    || (descriptor == 0x128cad0 && size != 28)
                    || (descriptor == 0x129a4c8 && size != 8)
                    || (descriptor == 0x129ea6c && ![4, 8, 12, 16, 24, 36, 52, 76, 112].contains(&size))
                    || (descriptor == 0x12a18a8 && size != 0x30)
                    || (descriptor == 0x1313c98 && size != 0x38)
                    || (descriptor == 0x12a79f0 && size != 0x30)
                    || (descriptor == 0x12cacec && ![8, 44].contains(&size))
                    || (descriptor == 0x12cdb7c && size != 8)
                    || (descriptor == 0x12cde28 && ![8, 20, 24, 36].contains(&size))
                    || (descriptor == 0x12d0b1c && size != 32)
                    || (descriptor == 0x12e1930 && size != 8)
                    || (descriptor == 0x12ea368 && size != 8)
                    || (descriptor == 0x130f57c && size != 8)
                    || (descriptor == 0x12f2278 && ![0x2c, 0x30, 0x48, 0x130].contains(&size))
                {
                    return Err(format!("unexpected game allocation {descriptor:#x}, {size}, {count}"));
                }
                if descriptor == 0x129a4c8 && self.allocation_fail_at == 0
                {
                    return Ok(0);
                }
                let total = size.checked_mul(count).ok_or("game allocation overflow")?;
                let ptr = self.heap_next;
                let end = ptr.checked_add(total).ok_or("guest heap size overflow")?;
                if end > 0x100000 { return Err("guest heap arena exhausted".into()); }
                self.bytes[ptr as usize..end as usize].fill(0);
                self.heap_next = (end + 15) & !15;
                self.game_allocations.push((ptr, total));
                Ok(ptr)
            }
            0x415310 => {
                let descriptor = self.read32(stack);
                let old = self.read32(stack + 4);
                let size = self.read32(stack + 8);
                let count = self.read32(stack + 12);
                if descriptor != 0x128cad0 || count != 1 || size == 0 {
                    return Err(format!("unexpected game reallocation {descriptor:#x}, {old:#x}, {size}, {count}"));
                }
                let index = self.game_allocations.iter().position(|&(ptr, _)| ptr == old)
                    .ok_or_else(|| format!("unknown game allocation {old:#x}"))?;
                let old_size = self.game_allocations[index].1;
                let ptr = self.heap_next;
                let end = ptr.checked_add(size).ok_or("game reallocation overflow")?;
                if end > 0x100000 { return Err("guest heap arena exhausted".into()); }
                let copied = old_size.min(size);
                self.bytes.copy_within(old as usize..(old + copied) as usize, ptr as usize);
                self.bytes[(ptr + copied) as usize..end as usize].fill(0);
                self.heap_next = (end + 15) & !15;
                self.game_allocations[index] = (ptr, size);
                Ok(ptr)
            }
            0x418e10 => {
                let ptr = self.read32(stack);
                let mut name = Vec::new();
                for n in 0..260 {
                    let ch = self.read16(ptr + n * 2) as u16;
                    if ch == 0 { break; }
                    name.push(ch);
                }
                let name = String::from_utf16_lossy(&name);
                if !name.eq_ignore_ascii_case("KERNEL32.DLL")
                    && !name.eq_ignore_ascii_case("Riched20.dll")
                {
                    return Err(format!("unexpected library name {name}"));
                }
                Ok(0x90000)
            }
            0x43fd40 => self.guest_bounded_copy(stack),
            0x4a4ec0 => self.guest_registry_lower_bound(stack),
            0x460ac0 => {
                let position = self.read32(stack);
                let count = self.read32(stack + 4);
                let source = self.read32(stack + 8);
                let begin = self.read32(ecx);
                let end = self.read32(ecx + 4);
                let capacity = self.read32(ecx + 8);
                if ecx != self.read32(0x131c580) || position < begin || position > end
                    || (position - begin) % 4 != 0 || count != 1 || end + 4 > capacity {
                    return Err(format!("unexpected registry-vector insertion {ecx:#x}, {position:#x}, {count}"));
                }
                self.bytes.copy_within(position as usize..end as usize, position as usize + 4);
                self.write32(position, self.read32(source));
                self.write32(ecx + 4, end + 4);
                if begin == 0 { return Err("registry vector has no storage".into()); }
                Ok(0)
            }
            0x43eb90 => {
                let object = self.read32(stack);
                let name = self.read32(stack + 4);
                if ecx != self.read32(0x131ad88)
                    || ![0x131ad98, 0x131ae20, 0x131aec0, 0x131af48].contains(&object)
                    || ![0x10b0a38, 0x10b07d4].contains(&name)
                {
                    return Err(format!("unexpected manager registration {ecx:#x}, {object:#x}, {name:#x}"));
                }
                let mut item = self.read32(ecx);
                let cursor = self.read32(ecx + 4);
                while item < cursor {
                    let node = self.read32(item);
                    if self.read32(node + 0x14) == name {
                        self.write32(object + 0x10, node);
                        return Ok(0);
                    }
                    item += 4;
                }
                let node = self.heap_next;
                let end = node + 0x20;
                self.bytes[node as usize..end as usize].fill(0);
                self.write32(node + 0x14, name);
                self.write32(node + 0x1c, 0xffffffff);
                if cursor == 0 || cursor + 4 > self.read32(ecx + 8) {
                    return Err("manager vector was not initialized".into());
                }
                self.write32(cursor, node);
                self.write32(ecx + 4, cursor + 4);
                self.write32(object + 0x10, node);
                self.heap_next = (end + 15) & !15;
                Ok(0)
            }
            0x44aae0 => {
                let position = self.read32(stack);
                let count = self.read32(stack + 4);
                let source = self.read32(stack + 8);
                let begin = self.read32(ecx);
                let end = self.read32(ecx + 4);
                let capacity = self.read32(ecx + 8);
                if ecx != 0x131b1f0 || position != end || count != 1 || end != capacity {
                    return Err(format!("unexpected singleton vector insertion {ecx:#x}, {position:#x}, {count}, {source:#x}"));
                }
                let existing = if begin == 0 { 0 } else { end.wrapping_sub(begin) / 4 };
                let ptr = self.heap_next;
                let length = existing + 1;
                let capacity_items = if existing >= 2 {
                    length.checked_mul(2).ok_or("vector capacity overflow")?
                } else {
                    length
                };
                let allocation_end = ptr.checked_add(capacity_items * 4).ok_or("vector allocation overflow")?;
                if allocation_end > 0x100000 { return Err("guest heap arena exhausted during singleton insertion".into()); }
                for index in 0..existing {
                    self.write32(ptr + index * 4, self.read32(begin + index * 4));
                }
                self.write32(ptr + existing * 4, self.read32(source));
                self.write32(ecx, ptr);
                self.write32(ecx + 4, ptr + length * 4);
                self.write32(ecx + 8, allocation_end);
                self.heap_next = (allocation_end + 15) & !15;
                Ok(0)
            }
            0x478d10 => {
                let position = self.read32(stack);
                let count = self.read32(stack + 4);
                let source = self.read32(stack + 8);
                let begin = self.read32(ecx);
                let end = self.read32(ecx + 4);
                let capacity = self.read32(ecx + 8);
                if ![0x131c2ac, 0x131c2c4].contains(&ecx)
                    || position != begin || count != 1 || begin != end || end != capacity
                {
                    return Err(format!("unexpected byte-vector insertion {ecx:#x}, {position:#x}, {count}, {source:#x}"));
                }
                let ptr = self.heap_next;
                let allocation_end = ptr.checked_add(1).ok_or("byte-vector allocation overflow")?;
                if allocation_end > 0x100000 { return Err("guest heap arena exhausted during byte-vector insertion".into()); }
                self.write8(ptr, self.read8(source));
                self.write32(ecx, ptr);
                self.write32(ecx + 4, ptr + 1);
                self.write32(ecx + 8, ptr + 1);
                self.heap_next = (allocation_end + 15) & !15;
                Ok(0)
            }
            0xf1abc0 => {
                let ptr = self.read32(stack);
                let needle = self.read32(stack + 4) as u8;
                let start = ptr as usize;
                let len = self.bytes[start..].iter().position(|byte| *byte == 0)
                    .ok_or("unterminated strrchr input")?;
                Ok(self.bytes[start..start + len].iter().rposition(|byte| *byte == needle)
                    .map(|offset| ptr + offset as u32).unwrap_or(0))
            }
            0xf18390 => self.guest_memset(stack),
            0x415b30 => {
                let source = self.read32(stack);
                let start = source as usize;
                let length = self.bytes[start..].iter().position(|byte| *byte == 0)
                    .ok_or("unterminated small string input")?;
                let destination = if length > 15 {
                    let ptr = self.heap_next;
                    let end = ptr.checked_add(length as u32 + 1).ok_or("small string allocation overflow")?;
                    if end > 0x100000 { return Err("guest heap arena exhausted during string allocation".into()); }
                    self.heap_next = (end + 15) & !15;
                    ptr
                } else {
                    ecx + 12
                };
                self.write32(ecx, destination);
                self.write32(ecx + 4, length as u32);
                self.write32(ecx + 8, if length > 15 { length as u32 } else { 15 });
                self.bytes.copy_within(start..start + length + 1, destination as usize);
                Ok(ecx)
            }
            0x4158d0 => {
                let requested = self.read32(stack);
                let current = self.read32(ecx);
                let length = self.read32(ecx + 4);
                let capacity = self.read32(ecx + 8);
                if requested <= capacity { return Ok(ecx); }
                let ptr = self.heap_next;
                let end = ptr.checked_add(requested + 1).ok_or("small string reserve overflow")?;
                if end > 0x100000 { return Err("guest heap arena exhausted during string reserve".into()); }
                self.bytes.copy_within(current as usize..current as usize + length as usize + 1, ptr as usize);
                self.write32(ecx, ptr);
                self.write32(ecx + 8, requested);
                self.heap_next = (end + 15) & !15;
                self.game_allocations.push((ptr, requested + 1));
                Ok(ecx)
            }
            0xf18440 | 0xf17d50 => self.guest_copy(stack, true),
            0x415ae0 => {
                let source = self.read32(stack);
                let source_ptr = self.read32(source);
                let length = self.read32(source + 4);
                let destination = if length > 15 {
                    let ptr = self.heap_next;
                    let end = ptr.checked_add(length + 1).ok_or("copied string allocation overflow")?;
                    if end > 0x100000 { return Err("guest heap arena exhausted during string copy".into()); }
                    self.heap_next = (end + 15) & !15;
                    ptr
                } else {
                    ecx + 12
                };
                self.write32(ecx, destination);
                self.write32(ecx + 4, length);
                self.write32(ecx + 8, if length > 15 { length } else { 15 });
                self.bytes.copy_within(source_ptr as usize..source_ptr as usize + length as usize + 1, destination as usize);
                Ok(ecx)
            }
            0x415e80 => {
                let destination_object = self.read32(stack);
                let source_object = self.read32(stack + 4);
                let suffix_ptr = self.read32(stack + 8);
                let source_ptr = self.read32(source_object);
                let source_len = self.read32(source_object + 4) as usize;
                let suffix_start = suffix_ptr as usize;
                let suffix_len = self.bytes[suffix_start..].iter().position(|byte| *byte == 0)
                    .ok_or("unterminated concatenation suffix")?;
                let length = source_len + suffix_len;
                let destination = if length > 15 {
                    let ptr = self.heap_next;
                    let end = ptr.checked_add(length as u32 + 1).ok_or("concatenated string allocation overflow")?;
                    if end > 0x100000 { return Err("guest heap arena exhausted during string concatenation".into()); }
                    self.heap_next = (end + 15) & !15;
                    ptr
                } else {
                    destination_object + 12
                };
                self.write32(destination_object, destination);
                self.write32(destination_object + 4, length as u32);
                self.write32(destination_object + 8, if length > 15 { length as u32 } else { 15 });
                self.bytes.copy_within(source_ptr as usize..source_ptr as usize + source_len, destination as usize);
                self.bytes.copy_within(suffix_start..suffix_start + suffix_len, destination as usize + source_len);
                self.write8(destination + length as u32, 0);
                Ok(destination_object)
            }
            0x415e10 => self.guest_concat_two_strings(stack),
            0x4137d0 => {
                if ![0, 0x128cad0, 0x128cd2c].contains(&self.read32(stack)) {
                    return Err("unexpected game-free descriptor".into());
                }
                Ok(0)
            }
            0xf17ba1 => {
                if ecx != self.read32(COOKIE) {
                    return Err("security cookie mismatch".into());
                }
                Ok(ecx)
            }
            0x423280 => Ok(0x131a960),
            0x423730 => Ok(self.read32(stack)),
            0x50000 => {
                if self.read32(stack) != 0xf22d03 {
                    return Err("unexpected FLS cleanup callback".into());
                }
                Ok(if self.thread_slot_failure {
                    0xffffffff
                } else {
                    9
                })
            }
            0x50010 => {
                if self.read32(stack) != 9 {
                    return Err("unexpected FLS index".into());
                }
                self.last_error = 0;
                Ok(self.thread_value)
            }
            0x50020 => {
                if self.read32(stack) != 9 {
                    return Err("unexpected FLS index".into());
                }
                if self.thread_set_success {
                    self.thread_value = self.read32(stack + 4);
                }
                Ok(u32::from(self.thread_set_success))
            }
            0x50050 => {
                let args = (0..7).map(|n| self.read32(stack + n * 4)).collect::<Vec<_>>();
                if args[0..4] != [0x8000_0010, 0x128b000, 0, 1]
                    || args[5..7] != [8, 0]
                {
                    return Err(format!("unexpected QueryActCtxW arguments {args:?}"));
                }
                self.write32(args[4], 0x70003);
                self.write32(args[4] + 4, 0);
                Ok(1)
            }
            0x50060 => {
                let handle = self.read32(stack);
                let cookie = self.read32(stack + 4);
                if handle != 0x70003 {
                    return Err(format!("unexpected activation-context handle {handle:#x}"));
                }
                self.write32(cookie, 0x70004);
                Ok(1)
            }
            0x50070 => {
                let args = (0..5).map(|n| self.read32(stack + n * 4)).collect::<Vec<_>>();
                if args[0..4] != [0, 0, 2, 0x10abcc4] {
                    return Err(format!("unexpected FindActCtxSectionStringW arguments {args:?}"));
                }
                Ok(0)
            }
            0x50080 => {
                let flags = self.read32(stack);
                let cookie = self.read32(stack + 4);
                if flags != 0 || cookie != 0x70004 {
                    return Err(format!("unexpected DeactivateActCtx arguments [{flags:#x}, {cookie:#x}]"));
                }
                Ok(1)
            }
            0x50090 => {
                let controls = self.read32(stack);
                let args = [self.read32(controls), self.read32(controls + 4)];
                if args != [8, 0x6ff] {
                    return Err(format!("unexpected InitCommonControlsEx arguments {args:?}"));
                }
                Ok(1)
            }
            0x421860 => {
                if self.read32(stack) != 0x12940b4 {
                    return Err("unexpected registry assertion descriptor".into());
                }
                Ok(0)
            }
            0x10a72f8 => {
                let ptr = self.read32(stack);
                let value = self.read32(ptr).wrapping_add(1);
                self.write32(ptr, value);
                Ok(value)
            }
            0x10a70c8 | 0x10a70c4 => {
                let ptr = self.read32(stack);
                if !self.locks.contains(&ptr) {
                    return Err(format!("uninitialized critical section {ptr:#x}"));
                }
                let entering = slot == 0x10a70c8;
                let delta = if entering { 1 } else { u32::MAX };
                if !entering && self.read32(ptr + 8) == 0 {
                    return Err("unbalanced critical section release".into());
                }
                self.write32(ptr + 4, self.read32(ptr + 4).wrapping_add(delta));
                self.write32(ptr + 8, self.read32(ptr + 8).wrapping_add(delta));
                self.write32(ptr + 12, if self.read32(ptr + 8) == 0 { 0 } else { 0x5678 });
                Ok(0)
            }
            0x10a7328 => {
                let flags = self.read32(stack + 4);
                if self.read32(stack) != self.heap_result || ![0, 8].contains(&flags) {
                    return Err("unexpected HeapAlloc handle or flags".into());
                }
                self.allocation_calls += 1;
                if self.allocation_calls <= self.allocation_failures
                    || self.allocation_calls == self.allocation_fail_at
                {
                    return Ok(0);
                }
                let size = self.read32(stack + 8);
                let ptr = self.heap_next;
                let end = ptr.checked_add(size).ok_or("guest heap size overflow")?;
                if end > 0x100000 {
                    return Err("guest heap arena exhausted".into());
                }
                if flags & 8 != 0 {
                    self.bytes[ptr as usize..end as usize].fill(0);
                }
                self.heap_next = (end + 15) & !15;
                Ok(ptr)
            }
            0x10a71d8 => Ok(0), // Deterministic Sleep fixture; recorded in the API trace.
            0x10a72d4 => {
                let index = match self.read32(stack) {
                    0xfffffff6 => 0,
                    0xfffffff5 => 1,
                    0xfffffff4 => 2,
                    _ => return Err("unexpected std handle selector".into()),
                };
                Ok(if self.stdio_variant == 29 {
                    0
                } else if self.stdio_variant == 30 {
                    0xffffffff
                } else {
                    0x90000 + index * 4
                })
            }
            0x10a72d8 => {
                let index = match self.read32(stack) {
                    0x90000 => 0,
                    0x90004 => 1,
                    0x90008 => 2,
                    _ => return Err("unexpected std handle token".into()),
                };
                Ok(if self.stdio_variant == 31 {
                    0
                } else {
                    [2, 3, 1][index]
                })
            }
            0x10a72d0 => {
                if self.read32(stack) != 32 {
                    return Err("unexpected handle count".into());
                }
                Ok(32)
            }
            0x10a7278 => Ok(0x18000),
            0x10a72e4 => Ok(if self.environment_variant == 1 { 0 } else { 0x18100 }),
            0x10a72c4 => {
                let args = (0..8).map(|n| self.read32(stack + 4 * n)).collect::<Vec<_>>();
                if args[0] != 0 || args[1] != 0 || args[2] != 0x18100
                    || args[3] != 13 || args[6] != 0 || args[7] != 0
                {
                    return Err(format!("unexpected WideCharToMultiByte arguments {args:?}"));
                }
                if self.environment_variant == 2 {
                    return Ok(0);
                }
                let converted = b"A=B\0LANG=ru\0\0";
                if args[4] != 0 {
                    if args[5] < converted.len() as u32 {
                        return Ok(0);
                    }
                    let start = args[4] as usize;
                    self.bytes[start..start + converted.len()].copy_from_slice(converted);
                }
                Ok(converted.len() as u32)
            }
            0x10a72e0 => {
                if self.read32(stack) != 0x18100 {
                    return Err("unexpected environment block token".into());
                }
                Ok(1)
            }
            0x10a72dc => {
                if self.read32(stack) != 0 || self.read32(stack + 4) != 0x1358b60
                    || self.read32(stack + 8) != 0x104
                {
                    return Err("unexpected GetModuleFileNameA arguments".into());
                }
                let name = b"Warframe.exe\0";
                self.bytes[0x1358b60..0x1358b60 + name.len()].copy_from_slice(name);
                Ok((name.len() - 1) as u32)
            }
            0xf25852 => {
                self.write32(0x1359dac, 1);
                Ok(0)
            }
            0xf30820 => Ok(0),
            0xf26890 => {
                let ptr = self.read32(stack) as usize;
                let length = self.bytes[ptr..].iter().position(|byte| *byte == 0)
                    .ok_or("unterminated strlen input")?;
                Ok(length as u32)
            }
            0xf18ad0 => self.guest_strchr(stack),
            0xf18dd7 => {
                let value = self.read32(stack) as u8;
                Ok(u32::from(value.to_ascii_uppercase()))
            }
            0xf18f18 => {
                let value = self.read32(stack) as u8;
                Ok(u32::from(value.to_ascii_lowercase()))
            }
            0x4482b0 => {
                let ptr = self.read32(stack);
                let length = self.bytes[ptr as usize..].iter().position(|byte| *byte == 0)
                    .ok_or("unterminated thread name")?;
                if &self.bytes[ptr as usize..ptr as usize + length] != b"ServerFramework" {
                    return Err("unexpected thread name".into());
                }
                Ok(0)
            }
            0xf28c15 => {
                let destination = self.read32(stack);
                let size = self.read32(stack + 4);
                let source = self.read32(stack + 8);
                if size == 0 {
                    return Ok(22);
                }
                let start = source as usize;
                let length = self.bytes[start..].iter().position(|byte| *byte == 0)
                    .ok_or("unterminated copy input")? + 1;
                if length > size as usize {
                    return Ok(34);
                }
                self.bytes.copy_within(start..start + length, destination as usize);
                Ok(0)
            }
            0xf1f0dc => Ok(0),
            0x10a71a4 => {
                let ptr = self.read32(stack);
                if self.read32(stack + 4) != 4000 {
                    return Err("unexpected lock spin count".into());
                }
                self.locks.push(ptr);
                if self.locks.len() == self.lock_failure {
                    return Ok(0);
                }
                for (n, value) in [0, 0xffffffff, 0, 0, 0, 4000].into_iter().enumerate() {
                    self.write32(ptr + n as u32 * 4, value);
                }
                Ok(1)
            }
            0x10a7110 => {
                let ptr=self.read32(stack);
                if self.locks.contains(&ptr){return Err(format!("critical section {ptr:#x} initialized twice"));}
                self.locks.push(ptr);
                for (n,value) in [0,0xffffffff,0,0,0,0].into_iter().enumerate(){
                    self.write32(ptr+n as u32*4,value);
                }
                Ok(0)
            }
            0x10a710c => {
                let ptr=self.read32(stack);
                let index=self.locks.iter().position(|candidate|*candidate==ptr)
                    .ok_or_else(||format!("unknown fixture critical section {ptr:#x}"))?;
                self.locks.swap_remove(index);
                Ok(0)
            }
            _ => Err(format!("unresolved startup import slot {slot:#x}")),
        }
    }

    #[cfg(windows)]
    fn locale_source(&self, address: u32, length: i32, width: usize) -> Result<&[u8], String> {
        let bytes = self.bytes.get(address as usize..)
            .filter(|_| address != 0)
            .ok_or("invalid guest locale input pointer")?;
        let count = if length < 0 {
            bytes.chunks_exact(width).position(|word| word.iter().all(|&byte| byte == 0))
                .map(|index| (index + 1) * width)
                .ok_or("unterminated guest locale input")?
        } else {
            (length as usize).checked_mul(width).ok_or("guest locale input size overflow")?
        };
        bytes.get(..count).ok_or_else(|| "guest locale input exceeds memory".into())
    }

    #[cfg(windows)]
    fn locale_wide_source(&self, address: u32, length: i32) -> Result<Vec<u16>, String> {
        Ok(self.locale_source(address, length, 2)?.chunks_exact(2)
            .map(|word| u16::from_le_bytes([word[0], word[1]])).collect())
    }

    #[cfg(windows)]
    fn locale_output_size(&self, address: u32, length: i32, width: usize) -> Result<usize, String> {
        if address == 0 || length <= 0 {
            return Ok(0);
        }
        let count = (length as usize).checked_mul(width).ok_or("guest locale output size overflow")?;
        if self.bytes.len().checked_sub(address as usize).is_none_or(|available| available < count) {
            return Err("guest locale output exceeds memory".into());
        }
        Ok(count)
    }

    #[cfg(windows)]
    fn production_import(&mut self, slot: u32, stack: u32, ecx: u32) -> Result<u32, String> {
        #[repr(C)]
        struct StartupInfoW {
            cb: u32,
            reserved: *mut u16,
            desktop: *mut u16,
            title: *mut u16,
            x: u32,
            y: u32,
            x_size: u32,
            y_size: u32,
            x_chars: u32,
            y_chars: u32,
            fill: u32,
            flags: u32,
            show: u16,
            reserved_size: u16,
            reserved_bytes: *mut u8,
            stdin_handle: isize,
            stdout_handle: isize,
            stderr_handle: isize,
        }
        // Native host structure; the PE32 guest result is always two DWORDs.
        #[repr(C)]
        struct ActCtxBasic {
            handle: isize,
            flags: u32,
        }
        #[repr(C)]
        struct ActCtxAssemblyMetadata {
            information: *mut std::ffi::c_void,
            section_base: *mut std::ffi::c_void,
            section_length: u32,
            global_data_base: *mut std::ffi::c_void,
            global_data_length: u32,
        }
        #[repr(C)]
        struct ActCtxKeyedData {
            size: u32,
            format_version: u32,
            data: *mut std::ffi::c_void,
            length: u32,
            global_data: *mut std::ffi::c_void,
            global_length: u32,
            section_base: *mut std::ffi::c_void,
            section_length: u32,
            context: isize,
            roster_index: u32,
            flags: u32,
            metadata: ActCtxAssemblyMetadata,
        }
        #[repr(C)]
        struct NativeActCtxW {
            size: u32,
            flags: u32,
            source: *const u16,
            processor_architecture: u16,
            language: u16,
            assembly_directory: *const u16,
            resource_name: *const u16,
            application_name: *const u16,
            module: isize,
        }
        #[repr(C)]
        struct CpInfo {
            max_character_size: u32,
            default_character: [u8; 2],
            lead_byte: [u8; 12],
        }
        #[repr(C)]
        struct SystemInfo {
            architecture: [u16; 2],
            page_size: u32,
            minimum_address: *mut std::ffi::c_void,
            maximum_address: *mut std::ffi::c_void,
            active_processor_mask: usize,
            processor_count: u32,
            processor_type: u32,
            allocation_granularity: u32,
            processor_level: u16,
            processor_revision: u16,
        }
        // Check the host layouts independently of the fixed-width PE32 guest output.
        const _: () = {
            use std::mem::{offset_of, size_of};
            let pointer = size_of::<usize>();
            assert!(size_of::<StartupInfoW>() == 32 + 9 * pointer);
            assert!(offset_of!(StartupInfoW, reserved) == pointer);
            assert!(offset_of!(StartupInfoW, x) == 4 * pointer);
            assert!(offset_of!(StartupInfoW, flags) == 4 * pointer + 28);
            assert!(offset_of!(StartupInfoW, reserved_bytes) == 32 + 5 * pointer);
            assert!(offset_of!(StartupInfoW, stderr_handle) == 32 + 8 * pointer);
            assert!(size_of::<SystemInfo>() == 24 + 3 * pointer);
            assert!(offset_of!(SystemInfo, minimum_address) == 8);
            assert!(offset_of!(SystemInfo, active_processor_mask) == 8 + 2 * pointer);
            assert!(offset_of!(SystemInfo, processor_count) == 8 + 3 * pointer);
            assert!(offset_of!(SystemInfo, processor_revision) == 22 + 3 * pointer);
        };
        #[link(name = "kernel32")]
        extern "system" {
            fn GetSystemTimeAsFileTime(value: *mut u64);
            fn QueryPerformanceCounter(value: *mut i64) -> i32;
            fn QueryPerformanceFrequency(value: *mut i64) -> i32;
            fn GetCurrentProcessId() -> u32;
            fn GetCurrentThread() -> isize;
            fn GetCurrentThreadId() -> u32;
            fn SetThreadDescription(thread: isize, description: *const u16) -> i32;
            fn GetTickCount() -> u32;
            fn IsProcessorFeaturePresent(feature: u32) -> i32;
            fn SleepEx(milliseconds: u32, alertable: i32) -> u32;
            fn GetLastError() -> u32;
            fn SetLastError(value: u32);
            fn GetVersion() -> u32;
            fn GetACP() -> u32;
            fn GetOEMCP() -> u32;
            fn IsValidCodePage(code_page: u32) -> i32;
            fn GetCPInfo(code_page: u32, info: *mut CpInfo) -> i32;
            fn GetSystemInfo(info: *mut SystemInfo);
            fn GetStartupInfoW(value: *mut StartupInfoW);
            fn GetStdHandle(kind: u32) -> isize;
            fn GetFileType(handle: isize) -> u32;
            fn CreateIoCompletionPort(file: isize, existing: isize, key: usize, threads: u32) -> isize;
            fn CreateSemaphoreW(attributes: *const std::ffi::c_void, initial: i32, maximum: i32, name: *const u16) -> isize;
            fn CreateMutexW(attributes: *const std::ffi::c_void, initial_owner: i32, name: *const u16) -> isize;
            fn CloseHandle(handle: isize) -> i32;
            fn SetHandleCount(count: u32) -> u32;
            fn GetModuleFileNameA(module: isize, filename: *mut u8, size: u32) -> u32;
            fn GetModuleFileNameW(module: isize, filename: *mut u16, size: u32) -> u32;
            fn GetFullPathNameW(input: *const u16, capacity: u32, output: *mut u16, file_part: *mut *mut u16) -> u32;
            fn GetLongPathNameW(input: *const u16, output: *mut u16, capacity: u32) -> u32;
            fn GetCommandLineA() -> *const u8;
            fn GetEnvironmentStringsW() -> *mut u16;
            fn FreeEnvironmentStringsW(value: *mut u16) -> i32;
            fn WideCharToMultiByte(code_page: u32, flags: u32, source: *const u16,
                source_length: i32, destination: *mut u8,
                destination_length: i32, default_character: *const u8,
                used_default: *mut i32) -> i32;
            fn MultiByteToWideChar(code_page: u32, flags: u32, source: *const u8,
                source_length: i32, destination: *mut u16,
                destination_length: i32) -> i32;
            fn LCMapStringW(locale: u32, flags: u32, source: *const u16,
                source_length: i32, destination: *mut u16,
                destination_length: i32) -> i32;
            fn GetStringTypeW(info_type: u32, source: *const u16,
                source_length: i32, character_types: *mut u16) -> i32;
            fn GetModuleHandleW(name: *const u16) -> isize;
            fn GetModuleHandleExW(flags: u32, address: *const u16, module: *mut isize) -> i32;
            fn LoadLibraryW(name: *const u16) -> isize;
            fn FreeLibrary(module: isize) -> i32;
            fn GetFinalPathNameByHandleW(handle: isize, path: *mut u16, length: u32,
                flags: u32) -> u32;
            fn GetFileAttributesW(path: *const u16) -> u32;
            fn CreateDirectoryW(path: *const u16, security: *const std::ffi::c_void) -> i32;
            fn CreateFileW(path: *const u16, access: u32, share: u32,
                security: *const std::ffi::c_void, disposition: u32, attributes: u32,
                template: isize) -> isize;
            fn DeleteFileA(path: *const u8) -> i32;
            fn GetProcAddress(module: isize, name: *const u8) -> *const std::ffi::c_void;
            fn QueryActCtxW(flags: u32, context: isize, sub: *const std::ffi::c_void,
                class: u32, buffer: *mut ActCtxBasic, size: usize, written: *mut usize) -> i32;
            fn CreateActCtxW(context: *const NativeActCtxW) -> isize;
            fn FindActCtxSectionStringW(flags: u32, extension: *const std::ffi::c_void,
                section: u32, key: *const u16, data: *mut ActCtxKeyedData) -> i32;
            fn ActivateActCtx(context: isize, cookie: *mut usize) -> i32;
            fn DeactivateActCtx(flags: u32, cookie: usize) -> i32;
            fn HeapSetInformation(heap: isize, class: u32, value: *const u8, size: usize) -> i32;
            fn HeapCreate(options: u32, initial_size: usize, maximum_size: usize) -> isize;
            fn FlsAlloc(callback: *const std::ffi::c_void) -> u32;
            fn FlsGetValue(index: u32) -> *mut std::ffi::c_void;
            fn FlsSetValue(index: u32, value: *mut std::ffi::c_void) -> i32;
            fn FlsFree(index: u32) -> i32;
            fn TlsAlloc() -> u32;
            fn TlsGetValue(index: u32) -> *mut std::ffi::c_void;
            fn TlsSetValue(index: u32, value: *mut std::ffi::c_void) -> i32;
            fn TlsFree(index: u32) -> i32;
            fn InitializeCriticalSectionAndSpinCount(section: *mut NativeCriticalSection,
                spin: u32) -> i32;
            fn InitializeCriticalSection(section: *mut NativeCriticalSection);
            fn DeleteCriticalSection(section: *mut NativeCriticalSection);
            fn EnterCriticalSection(section: *mut NativeCriticalSection);
            fn LeaveCriticalSection(section: *mut NativeCriticalSection);
            fn TryEnterCriticalSection(section: *mut NativeCriticalSection) -> i32;
            fn WaitForSingleObject(handle: isize, timeout: u32) -> u32;
            fn PostQueuedCompletionStatus(port: isize, bytes: u32, key: usize,
                overlapped: *mut std::ffi::c_void) -> i32;
        }
        #[link(name = "winmm")]
        extern "system" {
            fn timeGetDevCaps(caps: *mut u32, size: u32) -> u32;
            fn timeBeginPeriod(period: u32) -> u32;
        }
        #[link(name = "ole32")]
        extern "system" {
            fn OleInitialize(reserved: *mut std::ffi::c_void) -> i32;
        }
        #[link(name = "version")]
        extern "system" {
            fn GetFileVersionInfoSizeW(path: *const u16, handle: *mut u32) -> u32;
        }
        #[link(name = "shell32")]
        extern "system" {
            fn SHGetFolderPathW(window: isize, folder: i32, token: isize, flags: u32,
                path: *mut u16) -> i32;
        }
        match slot {
            0xf18ad0 => self.guest_strchr(stack),
            0xf18dd7 => self.production_toupper(stack),
            0xf18f18 => self.production_tolower(stack),
            0x4482b0 => {
                let address = self.read32(stack);
                let range = self.guest_range(address, 1, false);
                let available = &self.bytes[range.start..];
                let length = available.iter().take(1024).position(|byte| *byte == 0)
                    .ok_or("unterminated or oversized production thread name")?;
                let name = std::str::from_utf8(&available[..length])
                    .map_err(|_| "production thread name is not UTF-8")?;
                let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
                let result = unsafe { SetThreadDescription(GetCurrentThread(), wide.as_ptr()) };
                if result < 0 {
                    return Err(format!("SetThreadDescription failed with HRESULT {result:#x}"));
                }
                Ok(0)
            }
            0x10a7378 => {
                let window = self.read32(stack);
                let folder = self.read32(stack + 4) as i32;
                let token = self.read32(stack + 8);
                let flags = self.read32(stack + 12);
                let destination = self.read32(stack + 16);
                if window != 0 || token != 0 {
                    return Err("SHGetFolderPathW requires observed null window and token".into());
                }
                let mut path = [0u16; 260];
                let result = unsafe { SHGetFolderPathW(0, folder, 0, flags, path.as_mut_ptr()) };
                if result >= 0 {
                    let length = path.iter().position(|word| *word == 0)
                        .ok_or("SHGetFolderPathW returned an unterminated path")?;
                    let range = self.guest_range(destination, (length + 1) * 2, true);
                    for (bytes, word) in self.bytes[range].chunks_exact_mut(2).zip(&path[..=length]) {
                        bytes.copy_from_slice(&word.to_le_bytes());
                    }
                }
                Ok(result as u32)
            }
            0x10a70ac => {
                let path=self.production_wide_string(self.read32(stack))?;
                let result=unsafe{GetFileAttributesW(path.as_ptr())};
                let error=unsafe{GetLastError()};
                drop(path);
                unsafe{SetLastError(error)};
                Ok(result)
            }
            0x10a70c0 => {
                let path=self.production_wide_string(self.read32(stack))?;
                if self.read32(stack+4)!=0{
                    return Err("CreateDirectoryW requires observed null security attributes".into());
                }
                let result=unsafe{CreateDirectoryW(path.as_ptr(),std::ptr::null())};
                let error=unsafe{GetLastError()};
                drop(path);
                unsafe{SetLastError(error)};
                Ok(result as u32)
            }
            0x10a7114 => {
                let path=self.production_wide_string(self.read32(stack))?;
                let security=self.read32(stack+12);
                let template=self.production_host_handle(self.read32(stack+24))?;
                if security!=0 {
                    return Err("guest CreateFileW security attributes are not implemented".into());
                }
                let handle=unsafe{CreateFileW(path.as_ptr(),self.read32(stack+4),self.read32(stack+8),
                    std::ptr::null(),self.read32(stack+16),self.read32(stack+20),template)};
                let error=unsafe{GetLastError()};
                drop(path);
                let token=self.production_owned_handle_token(handle);
                unsafe{SetLastError(error)};
                Ok(token)
            }
            0x10a7298 => {
                let path=self.guest_ansi_string(self.read32(stack))?;
                let result=unsafe{DeleteFileA(path.as_ptr())};
                let error=unsafe{GetLastError()};
                drop(path);
                unsafe{SetLastError(error)};
                Ok(result as u32)
            }
            0x10a75f8 => {
                if self.read32(stack) != 0 {
                    return Err("OleInitialize reserved argument must be null".into());
                }
                let result = unsafe { OleInitialize(std::ptr::null_mut()) };
                // Both S_OK and S_FALSE acquire a reference on this apartment.
                if result >= 0 {
                    self.production_ole_initializations += 1;
                }
                Ok(result as u32)
            }
            0x10a7558 => {
                let destination = self.read32(stack);
                let size = self.read32(stack + 4);
                if destination == 0 || size != 8 {
                    return Err("unsupported guest timeGetDevCaps buffer".into());
                }
                self.guest_range(destination, 8, true);
                let mut caps = [0u32; 2];
                let result = unsafe { timeGetDevCaps(caps.as_mut_ptr(), size) };
                if result == 0 {
                    self.write32(destination, caps[0]);
                    self.write32(destination + 4, caps[1]);
                }
                Ok(result)
            }
            0x10a756c => {
                let period = self.read32(stack);
                let result = unsafe { timeBeginPeriod(period) };
                if result == 0 {
                    self.production_timer_periods.push(period);
                }
                Ok(result)
            }
            0x43fd40 => self.guest_bounded_copy(stack),
            0x4a4ec0 => self.guest_registry_lower_bound(stack),
            0x44aae0 => self.production_vector_insert_u32(stack,ecx),
            0x478d10 => self.production_vector_insert_u8(stack,ecx),
            0xf1f0dc => {
                let pointer = self.read32(stack);
                if pointer == 0 {
                    return Ok(0);
                }
                if !self.production_release(pointer) {
                    return Err(format!("free of unknown or permanent guest allocation {pointer:#x}"));
                }
                Ok(0)
            }
            0xf17ba1 => {
                if ecx != self.read32(COOKIE) {
                    return Err("security cookie mismatch".into());
                }
                Ok(ecx)
            }
            0x10a7268 => {
                let mut value = 0u64;
                unsafe { GetSystemTimeAsFileTime(&mut value) };
                self.write64(self.read32(stack), value);
                Ok(0)
            }
            0x10a709c | 0x10a7128 => {
                let mut value = 0i64;
                let result = unsafe {
                    if slot == 0x10a7128 { QueryPerformanceFrequency(&mut value) }
                    else { QueryPerformanceCounter(&mut value) }
                };
                self.write64(self.read32(stack), value as u64);
                Ok(result as u32)
            }
            0x10a7138 => Ok(unsafe { GetCurrentProcessId() }),
            0x10a7154 => Ok(unsafe { GetCurrentThreadId() }),
            0x10a7304 => Ok(unsafe { GetTickCount() }),
            0x10a7308 => Ok(unsafe { IsProcessorFeaturePresent(self.read32(stack)) } as u32),
            0x10a7090 => Ok(unsafe { SleepEx(self.read32(stack), self.read32(stack + 4) as i32) }),
            0x10a7160 => {
                let previous = self.production_exception_filter;
                self.production_exception_filter = self.read32(stack);
                Ok(previous)
            }
            0x10a70b0 => Ok(unsafe { GetVersion() }),
            0x10a7280 => {
                let destination = self.read32(stack);
                let mut value: StartupInfoW = unsafe { std::mem::zeroed() };
                unsafe { GetStartupInfoW(&mut value) };
                let range = self.guest_range(destination, 68, true);
                let (reserved, reserved_size) = if value.reserved_size != 0 && !value.reserved_bytes.is_null() {
                    let bytes = unsafe { std::slice::from_raw_parts(value.reserved_bytes, usize::from(value.reserved_size)) };
                    self.production_inherited_file_block(bytes)?
                } else { (0, value.reserved_size) };
                self.bytes[range].fill(0);
                for (offset, field) in [
                    (0, 68), (16, value.x), (20, value.y), (24, value.x_size),
                    (28, value.y_size), (32, value.x_chars), (36, value.y_chars),
                    (40, value.fill), (44, value.flags),
                ] {
                    self.write32(destination + offset, field);
                }
                self.write16(destination + 48, value.show.into());
                self.write16(destination + 50, u32::from(reserved_size));
                self.write32(destination + 52, reserved);
                // STARTF_USESTDHANDLES makes these three fields meaningful.
                // They are borrowed host handles, never native pointer bytes.
                if value.flags & 0x100 != 0 {
                    for (offset, handle) in [(56, value.stdin_handle), (60, value.stdout_handle), (64, value.stderr_handle)] {
                        let token = self.production_handle_token(handle);
                        self.write32(destination + offset, token);
                    }
                }
                Ok(0)
            }
            0x10a72d4 => {
                let handle = unsafe { GetStdHandle(self.read32(stack)) };
                Ok(self.production_handle_token(handle))
            }
            0x10a72d8 => Ok(unsafe {
                GetFileType(self.production_host_handle(self.read32(stack))?)
            }),
            0x10a711c => {
                let file = self.production_host_handle(self.read32(stack))?;
                let existing = self.production_host_handle(self.read32(stack + 4))?;
                let key = self.read32(stack + 8) as usize;
                let threads = self.read32(stack + 12);
                let handle = unsafe { CreateIoCompletionPort(file, existing, key, threads) };
                let error = unsafe { GetLastError() };
                // Association returns the existing port, not a new owned handle.
                let token = if existing == 0 { self.production_owned_handle_token(handle) }
                    else { self.production_handle_token(handle) };
                unsafe { SetLastError(error) };
                Ok(token)
            }
            0x10a71a0 | 0x10a7248 => {
                if self.read32(stack) != 0 {
                    return Err("guest synchronization security attributes are not implemented".into());
                }
                let name = self.read32(stack + if slot == 0x10a71a0 { 12 } else { 8 });
                let name = if name == 0 { None } else { Some(self.production_wide_string(name)?) };
                let name_ptr = name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr());
                let handle = unsafe {
                    if slot == 0x10a71a0 {
                        CreateSemaphoreW(std::ptr::null(), self.read32(stack + 4) as i32,
                            self.read32(stack + 8) as i32, name_ptr)
                    } else {
                        CreateMutexW(std::ptr::null(), self.read32(stack + 4) as i32, name_ptr)
                    }
                };
                let error = unsafe { GetLastError() };
                let token = self.production_owned_handle_token(handle);
                unsafe { SetLastError(error) };
                Ok(token)
            }
            0x10a70d4 => {
                let token = self.read32(stack);
                if let Some(thread)=self.production_guest_threads.iter_mut().find(|thread|thread.token==token&&thread.handle_open){
                    thread.handle_open=false;
                    return Ok(1);
                }
                let handle = self.production_host_handle(token).ok();
                let Some(handle) = handle.filter(|handle| *handle != 0 && *handle != -1) else {
                    unsafe { SetLastError(6) }; // ERROR_INVALID_HANDLE
                    return Ok(0);
                };
                let result = unsafe { CloseHandle(handle) };
                let error = unsafe { GetLastError() };
                if result != 0 {
                    self.production_owned_handles.retain(|candidate| *candidate != handle);
                    self.production_handles.retain(|(candidate, _)| *candidate != token);
                }
                unsafe { SetLastError(error) };
                Ok(result as u32)
            }
            0x10a72d0 => Ok(unsafe { SetHandleCount(self.read32(stack)) }),
            0x10a72dc => {
                let module = self.read32(stack);
                let destination = self.read32(stack + 4);
                let size = self.read32(stack + 8);
                if module != 0 {
                    return Err("GetModuleFileNameA received a non-process module".into());
                }
                if size == 0 {
                    return Ok(unsafe { GetModuleFileNameA(0, std::ptr::null_mut(), 0) });
                }
                if destination == 0 {
                    return Err("null guest GetModuleFileNameA destination".into());
                }
                let start = destination as usize;
                let end = start.checked_add(size as usize).ok_or("guest filename buffer overflow")?;
                let buffer = self.bytes.get_mut(start..end).ok_or("guest filename buffer exceeds memory")?;
                Ok(unsafe { GetModuleFileNameA(0, buffer.as_mut_ptr(), size) })
            }
            0x10a7278 => {
                if let Some(pointer) = self.production_command_line { return Ok(pointer); }
                let source = unsafe { GetCommandLineA() };
                if source.is_null() {
                    return Ok(0);
                }
                let mut length = 0usize;
                while length < 32768 && unsafe { *source.add(length) } != 0 {
                    length += 1;
                }
                if length == 32768 {
                    return Err("process command line exceeds production limit".into());
                }
                let destination = self.production_allocate((length + 1) as u32, false)?;
                let bytes = unsafe { std::slice::from_raw_parts(source, length + 1) };
                self.bytes[destination as usize..destination as usize + length + 1]
                    .copy_from_slice(bytes);
                self.production_command_line = Some(destination);
                Ok(destination)
            }
            0x10a72e4 => {
                let source = unsafe { GetEnvironmentStringsW() };
                if source.is_null() {
                    return Ok(0);
                }
                let mut length = 0usize;
                loop {
                    if length >= 1 << 20 {
                        unsafe { FreeEnvironmentStringsW(source) };
                        return Err("process environment exceeds production limit".into());
                    }
                    if unsafe { *source.add(length) } == 0
                        && unsafe { *source.add(length + 1) } == 0
                    {
                        length += 2;
                        break;
                    }
                    length += 1;
                }
                let destination = match self.production_allocate((length * 2) as u32, false) {
                    Ok(pointer) => pointer,
                    Err(error) => {
                        unsafe { FreeEnvironmentStringsW(source) };
                        return Err(error);
                    }
                };
                let words = unsafe { std::slice::from_raw_parts(source, length) };
                for (index, word) in words.iter().copied().enumerate() {
                    self.write16(destination + index as u32 * 2, word.into());
                }
                unsafe { FreeEnvironmentStringsW(source) };
                Ok(destination)
            }
            0x10a72e0 => {
                let pointer = self.read32(stack);
                Ok(u32::from(self.production_release(pointer)))
            }
            0x10a72c4 => {
                let code_page = self.read32(stack);
                let flags = self.read32(stack + 4);
                let source_address = self.read32(stack + 8);
                let source_length = self.read32(stack + 12) as i32;
                let destination_address = self.read32(stack + 16);
                let destination_length = self.read32(stack + 20) as i32;
                let default_address = self.read32(stack + 24);
                let used_address = self.read32(stack + 28);
                let source = self.locale_wide_source(source_address, source_length)?;
                let capacity = self.locale_output_size(destination_address, destination_length, 1)?;
                let mut destination = vec![0u8; capacity];
                // A code-page default character may occupy two bytes.
                let default_character = if default_address == 0 {
                    None
                } else {
                    let bytes = self.locale_source(default_address, 1, 1)?;
                    Some([bytes[0], self.bytes.get(default_address as usize + 1).copied().unwrap_or(0)])
                };
                if used_address != 0 {
                    self.locale_output_size(used_address, 1, 4)?;
                }
                let mut used_default = 0i32;
                let result = unsafe {
                    WideCharToMultiByte(
                        code_page, flags, source.as_ptr(), source_length,
                        if capacity == 0 { std::ptr::null_mut() } else { destination.as_mut_ptr() },
                        destination_length,
                        default_character.as_ref().map_or(std::ptr::null(), |value| value.as_ptr()),
                        if used_address == 0 { std::ptr::null_mut() } else { &mut used_default },
                    )
                };
                if result > 0 && capacity != 0 {
                    let count = result as usize;
                    self.bytes[destination_address as usize..destination_address as usize + count]
                        .copy_from_slice(&destination[..count]);
                }
                if result > 0 && used_address != 0 {
                    self.write32(used_address, used_default as u32);
                }
                Ok(result as u32)
            }
            0x10a7324 => {
                let source_address = self.read32(stack + 8);
                let source_length = self.read32(stack + 12) as i32;
                let destination_address = self.read32(stack + 16);
                let destination_length = self.read32(stack + 20) as i32;
                let source = self.locale_source(source_address, source_length, 1)?.to_vec();
                let capacity = self.locale_output_size(destination_address, destination_length, 2)?;
                let mut destination = vec![0u16; capacity / 2];
                let result = unsafe {
                    MultiByteToWideChar(
                        self.read32(stack), self.read32(stack + 4), source.as_ptr(), source_length,
                        if capacity == 0 { std::ptr::null_mut() } else { destination.as_mut_ptr() },
                        destination_length,
                    )
                };
                if result > 0 && capacity != 0 {
                    for (index, value) in destination[..result as usize].iter().enumerate() {
                        self.write16(destination_address + index as u32 * 2, u32::from(*value));
                    }
                }
                Ok(result as u32)
            }
            0x10a7320 => {
                let flags = self.read32(stack + 4);
                let source_address = self.read32(stack + 8);
                let source_length = self.read32(stack + 12) as i32;
                let destination_address = self.read32(stack + 16);
                let destination_length = self.read32(stack + 20) as i32;
                let source = self.locale_wide_source(source_address, source_length)?;
                let sort_key = flags & 0x400 != 0; // LCMAP_SORTKEY: byte count, not UTF-16 words.
                let capacity = self.locale_output_size(destination_address, destination_length,
                    if sort_key { 1 } else { 2 })?;
                let mut destination = vec![0u16; capacity.div_ceil(2)];
                let result = unsafe {
                    LCMapStringW(
                        self.read32(stack), flags, source.as_ptr(), source_length,
                        if capacity == 0 { std::ptr::null_mut() } else { destination.as_mut_ptr() },
                        destination_length,
                    )
                };
                if result > 0 && capacity != 0 {
                    if sort_key {
                        for (index, value) in destination.iter().flat_map(|word| word.to_le_bytes())
                            .take(result as usize).enumerate()
                        {
                            self.write8(destination_address + index as u32, u32::from(value));
                        }
                    } else {
                        for (index, value) in destination[..result as usize].iter().enumerate() {
                            self.write16(destination_address + index as u32 * 2, u32::from(*value));
                        }
                    }
                }
                Ok(result as u32)
            }
            0x10a7334 => {
                let source_address = self.read32(stack + 4);
                let source_length = self.read32(stack + 8) as i32;
                let destination_address = self.read32(stack + 12);
                let source = self.locale_wide_source(source_address, source_length)?;
                self.locale_output_size(destination_address, source.len() as i32, 2)?;
                let mut character_types = vec![0u16; source.len()];
                let result = unsafe {
                    GetStringTypeW(self.read32(stack), source.as_ptr(), source_length,
                        if destination_address == 0 { std::ptr::null_mut() }
                        else { character_types.as_mut_ptr() })
                };
                if result != 0 && destination_address != 0 {
                    for (index, value) in character_types.into_iter().enumerate() {
                        self.write16(destination_address + index as u32 * 2, u32::from(value));
                    }
                }
                Ok(result as u32)
            }
            0x10a727c => {
                let heap = self.read32(stack);
                let class = self.read32(stack + 4);
                let value = self.read32(stack + 8);
                let size = self.read32(stack + 12) as usize;
                if heap != 0 || value != 0 {
                    return Err("HeapSetInformation pointer marshalling is not implemented".into());
                }
                Ok(unsafe { HeapSetInformation(0, class, std::ptr::null(), size) } as u32)
            }
            0x418e10 | 0x10a70d8 => {
                let name = self.production_wide_string(self.read32(stack))?;
                let module = unsafe { LoadLibraryW(name.as_ptr()) };
                let error = unsafe { GetLastError() };
                if module == 0 {
                    if error == 193 {
                        eprintln!("WARNING: native LoadLibraryW rejected {}; ERROR_BAD_EXE_FORMAT (check DLL architecture)", String::from_utf16_lossy(&name[..name.len()-1]));
                    }
                    unsafe { SetLastError(error) };
                    return Ok(0);
                }
                self.production_modules.push(module);
                let token = self.production_module_token(module);
                unsafe { SetLastError(error) };
                Ok(token)
            }
            0x10a70e4 => {
                let module = self.production_host_module(self.read32(stack))?;
                let index = self.production_modules.iter().position(|candidate| *candidate == module)
                    .ok_or("FreeLibrary received a module without an owned reference")?;
                let result = unsafe { FreeLibrary(module) };
                let error = unsafe { GetLastError() };
                if result != 0 {
                    self.production_modules.swap_remove(index);
                    if !self.production_modules.contains(&module) {
                        // A DLL may still be loaded through an independent native
                        // reference. Check without acquiring another reference.
                        let mut current = 0;
                        let loaded = unsafe { GetModuleHandleExW(6, module as *const u16, &mut current) };
                        if loaded == 0 || current != module {
                            self.production_module_tokens.retain(|(_, handle)| *handle != module);
                            if self.production_init_common_controls.is_some_and(|(owner, _)| owner == module) {
                                self.production_init_common_controls = None;
                            }
                        }
                    }
                }
                unsafe { SetLastError(error) };
                Ok(result as u32)
            }
            0x10a70a4 => {
                let source = self.read32(stack);
                let name = if source == 0 { None } else { Some(self.production_wide_string(source)?) };
                let handle = unsafe { GetModuleHandleW(name.as_ref().map_or(std::ptr::null(), |name| name.as_ptr())) };
                let error = unsafe { GetLastError() };
                let token = self.production_module_token(handle);
                unsafe { SetLastError(error) };
                Ok(token)
            }
            0x10a70a8 => {
                let module = self.production_host_module(self.read32(stack))?;
                let source = self.read32(stack + 4);
                if source <= 0xffff {
                    return Err(format!("unimplemented production dynamic import ordinal {source:#x}"));
                }
                let bytes = self.bytes.get(source as usize..).ok_or("dynamic import name outside guest memory")?;
                let length = bytes.iter().position(|byte| *byte == 0).ok_or("unterminated API name")?;
                let name = &bytes[..length];
                // The original fallback resolves this exact address-based API.
                // A/W are equivalent for FROM_ADDRESS, and only the verified
                // original string location is admitted.
                if source == 0x10abce0 && matches!(name, b"GetModuleHandleExW" | b"GetModuleHandleExA") {
                    let address = unsafe { GetProcAddress(module, bytes.as_ptr()) };
                    return Ok(if address.is_null() { 0 } else { 0x500a0 });
                }
                if source == 0x10abc64 && name == b"CreateActCtxW" {
                    let address = unsafe { GetProcAddress(module, bytes.as_ptr()) };
                    return Ok(if address.is_null() { 0 } else { 0x500b0 });
                }
                let candidates:[(&[u8],u32);10]=[(b"FlsAlloc",0x50000),(b"FlsGetValue",0x50010),
                    (b"FlsSetValue",0x50020),(b"FlsFree",0x50030),(b"QueryActCtxW",0x50050),
                    (b"ActivateActCtx",0x50060),(b"FindActCtxSectionStringW",0x50070),
                    (b"DeactivateActCtx",0x50080),(b"InitCommonControlsEx",0x50090),
                    (b"GetFinalPathNameByHandleW",0x50040)];
                let Some((_,guest)) = candidates.iter().find(|(candidate,_)|*candidate==name) else {
                    return Err(format!("unimplemented production dynamic import {}",
                        String::from_utf8_lossy(name)));
                };
                let address = unsafe { GetProcAddress(module,bytes.as_ptr()) };
                if !address.is_null() && *guest == 0x50090 {
                    // Keep the real resolved host function, not a guest
                    // address cast or an eagerly linked comctl32 dependency.
                    let function = unsafe { std::mem::transmute::<*const std::ffi::c_void,
                        unsafe extern "system" fn(*const [u32; 2]) -> i32>(address) };
                    self.production_init_common_controls = Some((module, function));
                }
                Ok(if address.is_null(){0}else{*guest})
            }
            0x10a70dc => Ok(unsafe { GetLastError() }),
            0x10a7134 => {
                let token=self.read32(stack);
                let timeout=self.read32(stack+4);
                if let Some(thread)=self.production_guest_threads.iter().find(|thread|thread.token==token){
                    if !thread.handle_open{
                        unsafe{SetLastError(6)};
                        return Ok(u32::MAX);
                    }
                    if timeout==0{return Ok(258);}
                    return Err(format!("unresolved guest-thread wait: entry {:#x}; thread {:#x}",thread.start,thread.id));
                }
                let handle=self.production_host_handle(token)?;
                if timeout!=0{
                    if let Some(thread)=self.production_guest_threads.iter().find(|thread|thread.suspend_count==0){
                        let result=unsafe{WaitForSingleObject(handle,0)};
                        if result!=258{return Ok(result);}
                        return Err(format!("unresolved guest-thread scheduling before blocking wait: entry {:#x}; thread {:#x}",thread.start,thread.id));
                    }
                }
                Ok(unsafe { WaitForSingleObject(handle,timeout) })
            }
            0x10a7120 => {
                let port=self.production_host_handle(self.read32(stack))?;
                let bytes=self.read32(stack+4);
                let key=self.read32(stack+8) as usize;
                let overlapped=self.read32(stack+12) as usize as *mut std::ffi::c_void;
                Ok(unsafe { PostQueuedCompletionStatus(port,bytes,key,overlapped) } as u32)
            }
            0x10a7518 => {
                let path=self.production_wide_string(self.read32(stack))?;
                let output=self.read32(stack+4);
                self.guest_range(output,4,true);
                let mut handle=0;
                let result=unsafe { GetFileVersionInfoSizeW(path.as_ptr(),&mut handle) };
                let error=unsafe{GetLastError()};
                drop(path);
                self.write32(output,handle);
                unsafe{SetLastError(error)};
                Ok(result)
            }
            0x10a70f4 => {
                let args=(0..6).map(|index|self.read32(stack+index*4)).collect::<Vec<_>>();
                if args[0]!=0||args[1]<0x10000||args[2]!=0xf1cb73||args[3]==0||args[4]!=4||args[5]==0 {
                    return Err(format!("unsupported production CreateThread arguments {args:?}"));
                }
                self.guest_range(args[5],4,true);
                let id=self.production_next_thread_id;
                let next_id=id.checked_add(1).ok_or("guest thread ID space exhausted")?;
                let stack_size=args[1].checked_add(0xfff).ok_or("guest thread stack size overflow")?&!0xfff;
                let stack_base=self.production_virtual_top.checked_sub(stack_size)
                    .ok_or("production guest thread stack arena exhausted")?;
                if stack_base<self.heap_next{return Err("production guest thread stack arena exhausted".into());}
                self.production_virtual_top=stack_base;
                self.production_virtual_allocations.push((stack_base,stack_size));
                self.bytes[stack_base as usize..(stack_base+stack_size) as usize].fill(0);
                let esp=stack_base+stack_size-8;
                self.write32(esp,0);
                self.write32(esp+4,args[3]);
                let token=self.production_new_token();
                self.production_next_thread_id=next_id;
                self.production_guest_threads.push(ProductionGuestThread{token,id,start:args[2],parameter:args[3],
                    stack_base,stack_size,state:crate::guest::CpuState{esp,..Default::default()},suspend_count:1,
                    priority:0,name:None,handle_open:true});
                self.write32(args[5],id);
                Ok(token)
            }
            0x10a71b0 => {
                let token=self.read32(stack);
                let priority=self.read32(stack+4) as i32;
                if !matches!(priority,-1|1){return Err(format!("unsupported guest thread priority {priority}"));}
                let thread=self.production_guest_threads.iter_mut().find(|thread|thread.token==token&&thread.handle_open)
                    .ok_or_else(||format!("unknown guest thread handle {token:#x}"))?;
                thread.priority=priority;
                Ok(1)
            }
            0x10a71ac => {
                let token=self.read32(stack);
                let index=self.production_guest_threads.iter().position(|thread|thread.token==token&&thread.handle_open)
                    .ok_or_else(||format!("unknown guest thread handle {token:#x}"))?;
                let thread=&self.production_guest_threads[index];
                if thread.suspend_count==0{return Ok(0);}
                let end=thread.stack_base.checked_add(thread.stack_size).ok_or("guest thread stack overflow")?;
                if thread.start!=0xf1cb73||thread.state.esp<thread.stack_base||thread.state.esp.checked_add(8).is_none_or(|esp|esp>end)||
                    self.read32(thread.state.esp+4)!=thread.parameter{return Err("invalid suspended guest thread state".into());}
                let thread=&mut self.production_guest_threads[index];
                let previous=thread.suspend_count;
                thread.suspend_count-=1;
                Ok(previous)
            }
            0x10a71b4 => {
                let code=self.read32(stack);
                let flags=self.read32(stack+4);
                let count=self.read32(stack+8);
                let data=self.read32(stack+12);
                if code!=0x406d1388||flags!=0||count!=4||self.read32(data)!=0x1000||self.read32(data+12)!=0 {
                    return Err(format!("unsupported production RaiseException contract code={code:#x} flags={flags:#x} count={count}"));
                }
                let name_pointer=self.read32(data+4);
                let thread_id=self.read32(data+8);
                let bytes=self.guest_ansi_string(name_pointer)?;
                let name=String::from_utf8(bytes[..bytes.len()-1].to_vec())
                    .map_err(|_|"thread name is not UTF-8")?;
                let thread=self.production_guest_threads.iter_mut().find(|thread|thread.id==thread_id)
                    .ok_or_else(||format!("unknown guest thread ID {thread_id:#x}"))?;
                thread.name=Some(name);
                Ok(0)
            }
            0x10a70e0 => {
                unsafe { SetLastError(self.read32(stack)); }
                Ok(0)
            }
            0x50000 => {
                let index = unsafe { FlsAlloc(std::ptr::null()) };
                if index != u32::MAX {
                    self.production_fls_indices.push(index);
                }
                Ok(index)
            }
            0x50010 => u32::try_from(unsafe { FlsGetValue(self.read32(stack)) } as usize)
                .map_err(|_| "FlsGetValue returned a value outside the PE32 guest address space".into()),
            0x50020 => Ok(unsafe {
                FlsSetValue(self.read32(stack), self.read32(stack + 4) as usize as *mut _)
            } as u32),
            0x50030 => {
                let index = self.read32(stack);
                let result = unsafe { FlsFree(index) } as u32;
                if result != 0 {
                    self.production_fls_indices.retain(|candidate| *candidate != index);
                }
                Ok(result)
            }
            0x500b0 => {
                let input = self.read32(stack);
                self.guest_range(input, 32, false);
                let size = self.read32(input);
                let flags = self.read32(input + 4);
                let source = self.read32(input + 8);
                let resource = self.read32(input + 20);
                let token = self.read32(input + 28);
                // Only the original 32-byte ACTCTXW, resource ID 3,
                // HMODULE_VALID | RESOURCE_NAME_VALID form is evidenced.
                if size != 32 || flags != 0x88 || resource != 3 || source == 0 {
                    return Err(format!("unsupported production CreateActCtxW arguments: size {size}; flags {flags:#x}; resource {resource:#x}"));
                }
                let module = self.production_host_module(token)?;
                let source = self.production_wide_string(source)?;
                // Unflagged guest fields are not initialized by the caller.
                // Never read them or copy guest pointers directly to Windows.
                let context = NativeActCtxW {
                    size: std::mem::size_of::<NativeActCtxW>() as u32,
                    flags, source: source.as_ptr(), processor_architecture: 0,
                    language: 0, assembly_directory: std::ptr::null(),
                    resource_name: resource as usize as *const u16,
                    application_name: std::ptr::null(), module,
                };
                let handle = unsafe { CreateActCtxW(&context) };
                let error = unsafe { GetLastError() };
                let token = if handle == -1 { u32::MAX } else {
                    if handle != 0 { self.production_owned_actctx.push(handle); }
                    self.production_actctx_token(handle)
                };
                unsafe { SetLastError(error) };
                Ok(token)
            }
            0x500a0 => {
                let (flags, address, output) = (self.read32(stack), self.read32(stack + 4), self.read32(stack + 8));
                if flags != 6 || address != 0x128b000 || output == 0 {
                    return Err(format!("unsupported production GetModuleHandleEx arguments [{flags:#x}, {address:#x}, {output:#x}]"));
                }
                self.guest_range(output, 4, true);
                // FROM_ADDRESS | UNCHANGED_REFCOUNT: map the original image
                // address to the loaded native main module without taking
                // ownership or writing a native pointer into guest memory.
                let base = unsafe { GetModuleHandleW(std::ptr::null()) };
                if base == 0 { return Err("cannot identify the native main module".into()); }
                let mut module = 0;
                let result = unsafe { GetModuleHandleExW(flags, base as *const u16, &mut module) };
                let error = unsafe { GetLastError() };
                if result != 0 {
                    let token = self.production_module_token(module);
                    self.write32(output, token);
                }
                unsafe { SetLastError(error) };
                Ok(result as u32)
            }
            0x10a70b8 | 0x10a70b4 => {
                let input = self.read32(stack);
                let full = slot == 0x10a70b8;
                let (capacity, output, file_part) = if full {
                    (self.read32(stack + 4), self.read32(stack + 8), self.read32(stack + 12))
                } else {
                    (self.read32(stack + 8), self.read32(stack + 4), 0)
                };
                // Observed caller passes a null file-part output. A nonnull
                // output requires separate guest-pointer marshalling evidence.
                if input == 0 || output == 0 || capacity == 0 || file_part != 0 {
                    return Err(format!("unsupported production path import {slot:#x} arguments [{input:#x}, {capacity}, {output:#x}, {file_part:#x}]"));
                }
                let source = self.production_wide_string(input)?;
                let length = usize::try_from(capacity).map_err(|_| "path capacity exceeds host size")?;
                let range = self.guest_range(output, length.checked_mul(2).ok_or("path buffer overflow")?, true);
                let mut buffer: Vec<u16> = self.bytes[range.clone()].chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0],pair[1]])).collect();
                let result = unsafe {
                    if full {
                        GetFullPathNameW(source.as_ptr(), capacity, buffer.as_mut_ptr(), std::ptr::null_mut())
                    } else {
                        GetLongPathNameW(source.as_ptr(), buffer.as_mut_ptr(), capacity)
                    }
                };
                let error = unsafe { GetLastError() };
                // On short buffers the result is the required capacity, not
                // a count of initialized output characters. Copy only the
                // bounded native buffer, preserving bytes Windows left alone.
                for (dst, unit) in self.bytes[range].chunks_exact_mut(2).zip(&buffer) {
                    dst.copy_from_slice(&unit.to_le_bytes());
                }
                drop(buffer);
                drop(source);
                unsafe { SetLastError(error) };
                Ok(result)
            }
            0x10a70bc => {
                let (token, output, capacity) = (self.read32(stack), self.read32(stack + 4), self.read32(stack + 8));
                let module = if token == 0 || token == 0x400000 { 0 } else { self.production_host_module(token)? };
                if capacity == 0 || output == 0 {
                    return Err("unsupported empty production GetModuleFileNameW buffer".into());
                }
                let length = usize::try_from(capacity).map_err(|_| "filename capacity exceeds host size")?;
                let range = self.guest_range(output, length.checked_mul(2).ok_or("filename buffer overflow")?, true);
                let mut buffer = vec![0u16; length];
                let result = unsafe { GetModuleFileNameW(module, buffer.as_mut_ptr(), capacity) };
                let error = unsafe { GetLastError() };
                if result != 0 {
                    let written = (result as usize + 1).min(length);
                    for (dst, unit) in self.bytes[range].chunks_exact_mut(2).zip(&buffer[..written]) {
                        dst.copy_from_slice(&unit.to_le_bytes());
                    }
                }
                unsafe { SetLastError(error) };
                Ok(result)
            }
            0x50050 => {
                let args: [u32; 7] = std::array::from_fn(|i| self.read32(stack + i as u32 * 4));
                // Original call at 0x418bfd: module address, NO_ADDREF,
                // basic information, eight-byte x86 result, no length output.
                if args[..4] != [0x8000_0010, 0x128b000, 0, 1] ||
                    args[4] == 0 || args[5..] != [8, 0] {
                    return Err(format!("unsupported production QueryActCtxW arguments {args:?}"));
                }
                self.guest_range(args[4], 8, true);
                let mut info = ActCtxBasic { handle: 0, flags: 0 };
                // The original address denotes the main image, not a host
                // pointer into the guest heap. Query the corresponding loaded
                // recompiled module; never cast the PE32 virtual address.
                // Use the actual loaded module base, not an address of a
                // Rust constant that merely stores the original PE headers.
                let module_address = unsafe { GetModuleHandleW(std::ptr::null()) };
                if module_address == 0 { return Err("cannot identify the native main module".into()); }
                let result = unsafe { QueryActCtxW(args[0], module_address, std::ptr::null(),
                    args[3], &mut info, std::mem::size_of::<ActCtxBasic>(), std::ptr::null_mut()) };
                let error = unsafe { GetLastError() };
                if result != 0 {
                    let token = self.production_actctx_token(info.handle);
                    self.write32(args[4], token);
                    self.write32(args[4] + 4, info.flags);
                }
                unsafe { SetLastError(error) };
                Ok(result as u32)
            }
            0x50060 => {
                let handle = self.production_actctx_handle(self.read32(stack))?;
                let destination = self.read32(stack + 4);
                if destination == 0 { return Err("null guest activation cookie output".into()); }
                self.guest_range(destination, 4, true);
                let mut cookie = 0usize;
                let result = unsafe { ActivateActCtx(handle, &mut cookie) };
                let error = unsafe { GetLastError() };
                if result != 0 {
                    let token = self.production_new_token();
                    self.production_actctx_cookies.push((token, cookie));
                    self.write32(destination, token);
                }
                unsafe { SetLastError(error) };
                Ok(result as u32)
            }
            0x50070 => {
                let args: [u32; 5] = std::array::from_fn(|i| self.read32(stack + i as u32 * 4));
                // 0x418d09 calls the tail wrapper at 0x418b59 with a
                // 64-byte x86 ACTCTX_SECTION_KEYED_DATA. It tests EAX,
                // conditionally loads the DLL and never reads the output.
                // This narrow adapter implements the evidenced predicate;
                // do not expose native section pointers to guest memory.
                if self.production_pc.get() != 0x418b59 || args[..4] != [0, 0, 2, 0x10abcc4]
                    || args[4] == 0 || self.read32(args[4]) != 64 {
                    return Err(format!("unsupported production FindActCtxSectionStringW arguments {args:?}"));
                }
                self.guest_range(args[4], 64, true);
                let key = self.production_wide_string(args[3])?;
                // All fields are integers or nullable raw pointers.
                let mut data: ActCtxKeyedData = unsafe { std::mem::zeroed() };
                data.size = std::mem::size_of::<ActCtxKeyedData>() as u32;
                // Flags zero: no additional activation context reference.
                debug_assert_eq!(std::mem::size_of::<ActCtxKeyedData>(), if cfg!(target_pointer_width = "64") { 112 } else { 64 });
                let result = unsafe { FindActCtxSectionStringW(0, std::ptr::null(), 2, key.as_ptr(), &mut data) };
                let error = unsafe { GetLastError() };
                drop(key);
                unsafe { SetLastError(error) };
                Ok(result as u32)
            }
            0x50080 => {
                let flags = self.read32(stack);
                let token = self.read32(stack + 4);
                if flags != 0 { return Err(format!("unsupported DeactivateActCtx flags {flags:#x}")); }
                let Some(&(_, cookie)) = self.production_actctx_cookies.last().filter(|(candidate, _)| *candidate == token) else {
                    return Err(format!("invalid or out-of-order activation cookie {token:#x}"));
                };
                let result = unsafe { DeactivateActCtx(flags, cookie) };
                if result != 0 { self.production_actctx_cookies.pop(); }
                Ok(result as u32)
            }
            0x50090 => {
                let input = self.read32(stack);
                if input == 0 { return Err("null InitCommonControlsEx guest structure".into()); }
                self.guest_range(input, 8, false);
                let controls = [self.read32(input), self.read32(input + 4)];
                if controls != [8, 0x6ff] {
                    return Err(format!("unsupported production InitCommonControlsEx arguments {controls:?}"));
                }
                let (_, function) = self.production_init_common_controls.ok_or("InitCommonControlsEx not resolved by guest GetProcAddress")?;
                // INITCOMMONCONTROLSEX is exactly two DWORDs on both hosts.
                Ok(unsafe { function(&controls) } as u32)
            }
            0x50040 => {
                let handle=self.production_host_handle(self.read32(stack))?;
                let destination=self.read32(stack + 4);
                let capacity=self.read32(stack + 8);
                if capacity>32768{return Err("GetFinalPathNameByHandleW capacity is too large".into());}
                let mut path=vec![0u16;capacity as usize];
                let result=unsafe { GetFinalPathNameByHandleW(handle,
                    if destination==0{std::ptr::null_mut()}else{path.as_mut_ptr()},capacity,
                    self.read32(stack + 12)) };
                // The successful length excludes the NUL terminator. A failure
                // or insufficient buffer must not clear unrelated guest memory.
                if destination!=0&&result!=0&&result<capacity {
                    for (index,character) in path.into_iter().take(result as usize+1).enumerate(){
                        self.write16(destination + index as u32 * 2,u32::from(character));
                    }
                }
                Ok(result)
            }
            0xf18390 => self.guest_memset(stack),
            0xf18440 | 0xf17d50 => self.guest_copy(stack, true),
            0xf2209f => {
                let (pointer, size) = (self.read32(stack), self.read32(stack + 4));
                self.production_reallocate(pointer, size)
            }
            0x10a7088 => {
                let index = unsafe { TlsAlloc() };
                if index != u32::MAX {
                    self.production_tls_indices.push(index);
                }
                Ok(index)
            }
            0x10a72ec => u32::try_from(unsafe { TlsGetValue(self.read32(stack)) } as usize)
                .map_err(|_| "TlsGetValue returned a value outside the PE32 guest address space".into()),
            0x10a72f0 => Ok(unsafe {
                TlsSetValue(self.read32(stack), self.read32(stack + 4) as usize as *mut _)
            } as u32),
            0x10a72f4 => {
                let index = self.read32(stack);
                let result = unsafe { TlsFree(index) } as u32;
                if result != 0 {
                    self.production_tls_indices.retain(|candidate| *candidate != index);
                }
                Ok(result)
            }
            0x10a7284 => {
                let pointer = self.read32(stack);
                if let Some((_, encoded)) = self.production_encoded_pointers
                    .iter().find(|(plain, _)| *plain == pointer)
                {
                    return Ok(*encoded);
                }
                let encoded = 0xe0000000u32
                    .checked_add(self.production_encoded_pointers.len() as u32)
                    .ok_or("encoded pointer token space exhausted")?;
                self.production_encoded_pointers.push((pointer, encoded));
                Ok(encoded)
            }
            0x10a7288 => {
                let encoded = self.read32(stack);
                self.production_encoded_pointers.iter()
                    .find(|(_, token)| *token == encoded)
                    .map(|(plain, _)| *plain)
                    .ok_or_else(|| format!("unknown encoded guest pointer {encoded:#x}"))
            }
            0x10a71a4 | 0x10a7110 => {
                let guest = self.read32(stack);
                self.guest_range(guest, 24, true);
                if guest==0{return Err("null guest critical section".into());}
                if self.production_critical_sections.iter().any(|(address, _)| *address == guest) {
                    return Err(format!("critical section {guest:#x} initialized twice"));
                }
                let mut storage = Box::new(NativeCriticalSection::default());
                let pointer = &mut *storage as *mut NativeCriticalSection;
                let result = if slot == 0x10a71a4 {
                    unsafe { InitializeCriticalSectionAndSpinCount(pointer, self.read32(stack + 4)) }
                } else {
                    unsafe { InitializeCriticalSection(pointer) };
                    1
                };
                if result != 0 {
                    self.production_critical_sections.push((guest, storage));
                }
                // InitializeCriticalSection is void; use the same modeled
                // return as the fixture, not the spin-count API's BOOL.
                Ok(if slot==0x10a7110{0}else{result as u32})
            }
            0x10a70c8 | 0x10a70c4 | 0x10a71a8 => {
                let guest = self.read32(stack);
                let storage = self.production_critical_sections.iter_mut()
                    .find(|(address, _)| *address == guest)
                    .ok_or_else(|| format!("unknown critical section {guest:#x}"))?;
                let pointer = &mut *storage.1 as *mut NativeCriticalSection;
                match slot {
                    0x10a70c8 => unsafe { EnterCriticalSection(pointer) },
                    0x10a70c4 => unsafe { LeaveCriticalSection(pointer) },
                    _ => return Ok(unsafe { TryEnterCriticalSection(pointer) } as u32),
                }
                Ok(0)
            }
            0x10a710c => {
                let guest = self.read32(stack);
                let index = self.production_critical_sections.iter()
                    .position(|(address, _)| *address == guest)
                    .ok_or_else(|| format!("unknown critical section {guest:#x}"))?;
                let mut storage = self.production_critical_sections.swap_remove(index).1;
                unsafe { DeleteCriticalSection(&mut *storage) };
                Ok(0)
            }
            0x10a72f8 | 0x10a72fc => {
                let address = self.read32(stack);
                let previous = self.read32(address);
                let value = if slot == 0x10a72f8 {
                    previous.wrapping_add(1)
                } else {
                    previous.wrapping_sub(1)
                };
                self.write32(address, value);
                Ok(value)
            }
            0x10a7098 => {
                let address = self.read32(stack);
                let previous = self.read32(address);
                self.write32(address, self.read32(stack + 4));
                Ok(previous)
            }
            0x10a7094 => {
                let address = self.read32(stack);
                let previous = self.read32(address);
                if previous == self.read32(stack + 8) {
                    self.write32(address, self.read32(stack + 4));
                }
                Ok(previous)
            }
            0x10a7300 => {
                let options = self.read32(stack);
                let initial = self.read32(stack + 4) as usize;
                let maximum = self.read32(stack + 8) as usize;
                let handle = unsafe { HeapCreate(options, initial, maximum) };
                if handle == 0 {
                    return Ok(0);
                }
                self.production_heap = handle;
                Ok(self.heap_result)
            }
            0x10a7328 => {
                if self.read32(stack) != self.heap_result || self.production_heap == 0 {
                    return Err("HeapAlloc received an unknown guest heap handle".into());
                }
                let flags = self.read32(stack + 4);
                let size = self.read32(stack + 8);
                self.production_allocate(size, flags & 8 != 0)
            }
            0x10a730c => {
                if self.read32(stack) != self.heap_result || self.production_heap == 0 {
                    return Err("HeapSize received an unknown guest heap handle".into());
                }
                let pointer = self.read32(stack + 8);
                self.production_allocations.get(&pointer).copied()
                    .ok_or_else(|| format!("HeapSize received an unknown guest allocation {pointer:#x}"))
            }
            0x10a7314 => Ok(unsafe { GetACP() }),
            0x10a7318 => Ok(unsafe { GetOEMCP() }),
            0x10a731c => Ok(unsafe { IsValidCodePage(self.read32(stack)) } as u32),
            0x10a7310 => {
                let destination = self.read32(stack + 4);
                let mut info = CpInfo {
                    max_character_size: 0,
                    default_character: [0; 2],
                    lead_byte: [0; 12],
                };
                let result = unsafe { GetCPInfo(self.read32(stack), &mut info) };
                if result != 0 {
                    self.write32(destination, info.max_character_size);
                    for (offset, value) in info.default_character.into_iter()
                        .chain(info.lead_byte).enumerate() {
                        self.write8(destination + 4 + offset as u32, u32::from(value));
                    }
                }
                Ok(result as u32)
            }
            0x10a70d0 => {
                let destination = self.read32(stack);
                let mut info: SystemInfo = unsafe { std::mem::zeroed() };
                unsafe { GetSystemInfo(&mut info) };
                let end = (destination as usize).checked_add(36).ok_or("guest SYSTEM_INFO range overflow")?;
                self.bytes.get_mut(destination as usize..end).ok_or("guest SYSTEM_INFO outside mapped memory")?.fill(0);
                // Report the x86 guest processor/address view, not AMD64
                // architecture or a truncated 64-bit native address range.
                self.write16(destination, 0); // PROCESSOR_ARCHITECTURE_INTEL
                self.write32(destination + 4, info.page_size);
                let minimum = u32::try_from(info.minimum_address as usize)
                    .map_err(|_| "native minimum application address exceeds PE32")?;
                let maximum = u32::try_from(info.maximum_address as usize).unwrap_or(u32::MAX)
                    .min(pe32_maximum_application_address(translated::PE_HEADERS));
                self.write32(destination + 8, minimum);
                self.write32(destination + 12, maximum);
                // The original x86 structure has only a 32-bit affinity mask.
                let mask = (info.active_processor_mask & u32::MAX as usize) as u32;
                self.write32(destination + 16, mask);
                self.write32(destination + 20, info.processor_count.min(mask.count_ones()));
                self.write32(destination + 24, if info.architecture[0] == 0 { info.processor_type } else { 586 });
                self.write32(destination + 28, info.allocation_granularity);
                self.write16(destination + 32, u32::from(info.processor_level));
                self.write16(destination + 34, u32::from(info.processor_revision));
                Ok(0)
            }
            0x10a7168 => {
                let requested = self.read32(stack);
                let size = self.read32(stack + 4);
                let allocation_type = self.read32(stack + 8);
                let protection = self.read32(stack + 12);
                if requested != 0 || !matches!(allocation_type, 0x3000 | 0x103000) || protection != 4 {
                    return Err(format!("unsupported VirtualAlloc contract address={requested:#x} type={allocation_type:#x} protection={protection:#x}"));
                }
                let size = size.max(1).checked_add(0xfff).ok_or("guest virtual allocation overflow")? & !0xfff;
                let top_down = allocation_type & 0x100000 != 0;
                let pointer = if top_down {
                    self.production_virtual_top.checked_sub(size).ok_or("production guest virtual arena exhausted")?
                } else {
                    self.heap_next.checked_add(0xfff).ok_or("guest virtual allocation overflow")? & !0xfff
                };
                let end = pointer.checked_add(size).ok_or("guest virtual allocation overflow")?;
                if pointer < self.heap_next || end > self.production_virtual_top {
                    return Err("production guest virtual arena exhausted".into());
                }
                self.bytes[pointer as usize..end as usize].fill(0);
                if top_down {
                    self.production_virtual_top = pointer;
                } else {
                    self.heap_next = end;
                }
                self.production_virtual_allocations.push((pointer, size));
                Ok(pointer)
            }
            _ => {
                let pc = self.production_pc.get();
                // Bounded raw stack evidence, not an assumed ABI or argument count.
                if let Some(bytes) = self.bytes.get(stack as usize..) {
                    let words = bytes.chunks_exact(4).take(8).map(|word|
                        format!("{:#010x}", u32::from_le_bytes(word.try_into().unwrap())))
                        .collect::<Vec<_>>().join(" ");
                    eprintln!("Production import stack: slot {slot:#x}; dispatch {pc:#x}; ecx {ecx:#010x}; {words}");
                }
                Err(format!("unimplemented production import slot {slot:#x}: dispatch {pc:#x}"))
            },
        }
    }

    #[cfg(not(windows))]
    fn production_import(&mut self, slot: u32, _stack: u32, _ecx: u32) -> Result<u32, String> {
        Err(format!("production Windows import {slot:#x} is unavailable on this host"))
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.production {
            #[link(name = "kernel32")]
            extern "system" {
                fn DeleteCriticalSection(section: *mut NativeCriticalSection);
                fn HeapDestroy(heap: isize) -> i32;
                fn CloseHandle(handle: isize) -> i32;
                fn FreeLibrary(module: isize) -> i32;
                fn FlsFree(index: u32) -> i32;
                fn TlsFree(index: u32) -> i32;
                fn DeactivateActCtx(flags: u32, cookie: usize) -> i32;
                fn ReleaseActCtx(context: isize);
            }
            #[link(name = "winmm")]
            extern "system" {
                fn timeEndPeriod(period: u32) -> u32;
            }
            #[link(name = "ole32")]
            extern "system" {
                fn OleUninitialize();
            }
            // The NO_ADDREF query yields borrowed context handles. Only
            // successfully activated cookies require cleanup, in LIFO order.
            while let Some((_, cookie)) = self.production_actctx_cookies.pop() {
                unsafe { DeactivateActCtx(0, cookie) };
            }
            for handle in self.production_owned_actctx.drain(..) {
                unsafe { ReleaseActCtx(handle) };
            }
            // Production startup and its Memory are owned by the calling
            // thread. Release only this runtime's successful OLE references.
            for _ in 0..std::mem::take(&mut self.production_ole_initializations) {
                unsafe { OleUninitialize() };
            }
            for period in self.production_timer_periods.drain(..) {
                unsafe { timeEndPeriod(period) };
            }
            for (_, mut storage) in self.production_critical_sections.drain(..) {
                unsafe { DeleteCriticalSection(&mut *storage) };
            }
            if self.production_heap != 0 {
                unsafe { HeapDestroy(self.production_heap) };
                self.production_heap = 0;
            }
            for index in self.production_fls_indices.drain(..) {
                unsafe { FlsFree(index) };
            }
            for index in self.production_tls_indices.drain(..) {
                unsafe { TlsFree(index) };
            }
            for handle in self.production_owned_handles.drain(..) {
                unsafe { CloseHandle(handle) };
            }
            for module in self.production_modules.drain(..) {
                unsafe { FreeLibrary(module) };
            }
        }
    }
}

// All checkpoint hex fields use the same lowercase, two-digit encoding.
fn append_checkpoint_hex(out:&mut Vec<u8>,bytes:&[u8]){
    const HEX:&[u8;16]=b"0123456789abcdef";
    for &byte in bytes{
        out.push(HEX[(byte>>4) as usize]);
        out.push(HEX[(byte&15) as usize]);
    }
}

fn checkpoint_hex(bytes:&[u8])->String{
    let mut out=Vec::with_capacity(bytes.len()*2);
    append_checkpoint_hex(&mut out,bytes);
    String::from_utf8(out).unwrap()
}

fn checkpoint_calls(calls:&[u32])->String{
    let mut out=Vec::with_capacity(calls.len()*9);
    for &slot in calls{
        if !out.is_empty(){out.push(b',');}
        append_checkpoint_hex(&mut out,&slot.to_be_bytes());
    }
    String::from_utf8(out).unwrap()
}

/// Run the actual PE entry through its first call and stop before CRT startup.
/// Inputs are reproducible fixtures, not a production security-cookie source.
pub fn checkpoint(initial: u32, entropy: u32) -> Result<(u32, u32, u32, Vec<u32>), String> {
    let mut m = Memory::new(false);
    m.entropy = entropy;
    for &slot in translated::IMPORT_SLOTS {
        m.write32(slot, slot);
    }
    m.write32(COOKIE, initial);
    m.write32(COOKIE + 4, 0xdeadbeef);
    m.run(0xf17bd9)?;
    if m.stack != INITIAL_STACK {
        return Err(format!("startup stack imbalance: {:#x}", m.stack));
    }
    let calls = std::mem::take(&mut m.calls);
    Ok((m.read32(COOKIE), m.read32(COOKIE + 4), m.stack, calls))
}

// A runtime-only diagnostic override avoids rebuilding the generated game
// whenever a legitimate startup needs a larger execution budget.
fn production_startup_budget(default: usize) -> Result<usize, String> {
    match std::env::var("OLDFRAME_PRODUCTION_STARTUP_BUDGET") {
        Ok(value) => parse_production_startup_budget(&value),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(error) => Err(format!("invalid OLDFRAME_PRODUCTION_STARTUP_BUDGET: {error}")),
    }
}

fn parse_production_startup_budget(value: &str) -> Result<usize, String> {
    let count = if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16)
    } else {
        value.parse()
    }.map_err(|error| format!("invalid OLDFRAME_PRODUCTION_STARTUP_BUDGET: {error}"))?;
    if !(524288..=16777216).contains(&count) {
        return Err("OLDFRAME_PRODUCTION_STARTUP_BUDGET must be between 524288 and 16777216".into());
    }
    Ok(count)
}

/// Execute translated startup from the original PE entry with production host imports.
pub fn run_production() -> Result<(), String> {
    let mut memory = Memory::new(true);
    memory.load_image();
    memory.write32(COOKIE, 0xbb40e64e);
    memory.write32(COOKIE + 4, 0xdeadbeef);
    memory.write32(memory.fs_base, 0xffffffff);
    let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| translated::run(&mut memory, 0)));
    #[cfg(oldframe_native_remill)]
    eprintln!("AMD64 Remill production comparisons: {}",memory.production_native_blocks);
    match result {
        Ok(result) => result.map_err(|error|memory.production_dispatch_error(error))?,
        Err(payload) => match payload.downcast::<GuestMemoryFault>() {
            Ok(fault) => return Err(fault.to_string()),
            Err(other) => std::panic::resume_unwind(other),
        },
    }
    Err("translated production startup returned without a process exit".into())
}

pub fn run_checkpoints() -> Result<(), String> {
    let tracing=std::env::var_os("OLDFRAME_VERIFY_NATIVE_TRACE").is_some();
    if tracing{
        let detail=std::env::var("OLDFRAME_VERIFY_TRACE_DETAIL").ok().as_deref()==Some("1");
        DISPATCH_TRACE.with(|trace|*trace.borrow_mut()=Some(DispatchTrace{
            all:vec![0;0x1400000/64],checkpoint:detail.then(||vec![0;0x1400000/64])
        }));
    }
    let result=run_checkpoint_groups();
    if tracing{
        let words=DISPATCH_TRACE.with(|trace|trace.borrow_mut().take()).ok_or("missing dispatch observations")?;
        if result.is_ok(){
            let line=trace_text(&words.all);
            println!("OLDFRAME_DISPATCH_TRACE {line}");
        }
    }
    result
}

fn run_checkpoint_groups() -> Result<(), String> {
    if let Some(label) = std::env::var("OLDFRAME_VERIFY_ONLY_CHECKPOINT").ok().filter(|v|!v.is_empty()) {
        let (dirty_selector, stop) = selected_checkpoint_spec(&label)
            .ok_or_else(|| format!("unsupported targeted startup checkpoint: {label}"))?;
        return run_batch_state_checkpoint(&label, dirty_selector, stop);
    }
    let setting=|name:&str,default:usize|->Result<usize,String>{
        std::env::var(name).map_or(Ok(default),|v|v.parse().map_err(|_|format!("invalid {name}")))
    };
    let shards=setting("OLDFRAME_VERIFY_NATIVE_SHARDS",1)?;
    let shard=setting("OLDFRAME_VERIFY_NATIVE_SHARD",0)?;
    if shards==0||shard>=shards{return Err("invalid native checkpoint shard".into());}
    let assignment=std::env::var("OLDFRAME_VERIFY_NATIVE_ASSIGNMENT").ok().filter(|v|!v.is_empty())
        .map(|value|value.split(',').map(str::parse::<usize>).collect::<Result<Vec<_>,_>>())
        .transpose().map_err(|_|"invalid native checkpoint assignment")?.unwrap_or_default();
    if assignment.iter().any(|&worker|worker>=shards){return Err("native checkpoint assignment out of range".into());}
    let timing=std::env::var_os("OLDFRAME_VERIFY_NATIVE_TIMING").is_some();
    let mut assigned=0usize;
    let mut next=0usize;
    macro_rules! checkpoint_group{
        ($body:expr)=>{
            {
                let index=next;
                next+=1;
                if assignment.get(index).copied().unwrap_or(index%shards)==shard{
                    assigned+=1;
                    if shards>1{println!("OLDFRAME_CHECKPOINT_GROUP {index}");}
                    let started=timing.then(std::time::Instant::now);
                    $body?;
                    if let Some(started)=started{
                        println!("OLDFRAME_CHECKPOINT_TIMING {index} {}",started.elapsed().as_micros());
                    }
                }
            }
        };
    }
    checkpoint_group!((||->Result<(),String>{
        for (initial, entropy) in [
            (0xbb40e64e, 0x12345678),
            (0x87654321, 0x12345678),
            (0xbb40e64e, 0xbb40e64e),
            (0xbb40e64e, 0x1234),
            (0x1234, 0),
            (0xbb40e64e, 0xffff0000),
        ] {
            let (cookie, complement, stack, calls) = checkpoint(initial, entropy)?;
            if cookie == 0xbb40e64e || cookie & 0xffff0000 == 0 || complement != !cookie {
                return Err("invalid cookie state at checkpoint".into());
            }
            checkpoint_println!("STARTUP_COOKIE_READY initial={initial:08x} entropy={entropy:08x} cookie={cookie:08x} complement={complement:08x} stack={stack:08x} calls={}",
                checkpoint_calls(&calls));
        }
        Ok(())
    })());
    checkpoint_group!(run_seh_checkpoints());
    checkpoint_group!(run_runtime_checkpoints());
    checkpoint_group!(run_environment_checkpoints());
    checkpoint_group!(run_argv_checkpoints());
    checkpoint_group!(run_envp_checkpoints());
    checkpoint_group!(run_cinit_checkpoints());
    checkpoint_group!(run_preinitializer_checkpoints());
    checkpoint_group!(run_atexit_checkpoints());
    checkpoint_group!(run_constructor_checkpoints());
    checkpoint_group!(run_constructor_two_checkpoints());
    checkpoint_group!(run_constructor_three_checkpoints());
    checkpoint_group!(run_constructor_four_checkpoints());
    checkpoint_group!(run_constructor_eight_checkpoints());
    checkpoint_group!(run_constructor_nine_checkpoints());
    checkpoint_group!(run_constructor_twelve_checkpoints());
    checkpoint_group!(run_constructor_twenty_two_checkpoints());
    checkpoint_group!(run_constructor_twenty_four_checkpoints());
    checkpoint_group!(run_constructor_twenty_five_checkpoints());
    checkpoint_group!(run_constructor_thirty_two_checkpoints());
    checkpoint_group!(run_constructor_thirty_three_checkpoints());
    checkpoint_group!(run_constructor_thirty_seven_checkpoints());
    checkpoint_group!(run_constructor_forty_one_checkpoints());
    checkpoint_group!(run_constructor_forty_three_checkpoints());
    checkpoint_group!(run_constructor_forty_four_checkpoints());
    checkpoint_group!(run_constructor_forty_five_checkpoints());
    checkpoint_group!(run_constructor_forty_six_checkpoints());
    checkpoint_group!(run_constructor_forty_seven_checkpoints());
    checkpoint_group!(run_constructor_forty_eight_checkpoints());
    checkpoint_group!(run_constructor_forty_nine_checkpoints());
    checkpoint_group!(run_constructor_fifty_checkpoints());
    checkpoint_group!(run_constructor_fifty_one_checkpoints());
    checkpoint_group!(run_constructor_fifty_two_checkpoints());
    checkpoint_group!(run_constructor_fifty_three_checkpoints());
    checkpoint_group!(run_constructor_fifty_five_checkpoints());
    checkpoint_group!(run_constructor_fifty_six_checkpoints());
    checkpoint_group!(run_constructor_fifty_seven_checkpoints());
    checkpoint_group!(run_constructor_fifty_eight_checkpoints());
    checkpoint_group!(run_constructor_fifty_nine_checkpoints());
    checkpoint_group!(run_constructor_sixty_checkpoints());
    checkpoint_group!(run_constructor_sixty_one_checkpoints());
    checkpoint_group!(run_constructor_sixty_two_checkpoints());
    checkpoint_group!(run_constructor_sixty_five_checkpoints());
    checkpoint_group!(run_constructor_seventy_three_checkpoints());
    checkpoint_group!(run_constructor_seventy_four_checkpoints());
    checkpoint_group!(run_constructor_eighty_seven_checkpoints());
    checkpoint_group!(run_constructor_ninety_one_checkpoints());
    checkpoint_group!(run_constructor_ninety_two_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_two_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_ten_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_eleven_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_sixteen_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_seventeen_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_twenty_eight_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_twenty_nine_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_thirty_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_thirty_one_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_thirty_seven_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_forty_three_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_forty_four_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_forty_five_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_forty_six_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_forty_seven_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_forty_eight_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_fifty_checkpoints());
    checkpoint_group!(run_constructor_one_hundred_fifty_four_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_fifty_six_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_sixty_four_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_sixty_eight_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_seventy_eight_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_eighty_five_checkpoint());
    checkpoint_group!(run_constructor_one_hundred_eighty_seven_checkpoint());
    checkpoint_group!(run_constructor_two_hundred_twenty_nine_checkpoint());
    checkpoint_group!(run_constructor_two_hundred_thirty_three_checkpoint());
    checkpoint_group!(run_constructor_two_hundred_sixty_seven_checkpoint());
    checkpoint_group!(run_constructor_two_hundred_sixty_eight_checkpoint());
    checkpoint_group!(run_constructor_two_hundred_eighty_four_checkpoint());
    checkpoint_group!(run_constructor_three_hundred_five_checkpoint());
    checkpoint_group!(run_constructor_three_hundred_twenty_one_checkpoint());
    checkpoint_group!(run_constructor_three_hundred_twenty_six_checkpoint());
    checkpoint_group!(run_constructor_three_hundred_thirty_six_checkpoint());
    checkpoint_group!(run_constructor_three_hundred_forty_checkpoint());
    checkpoint_group!(run_constructor_three_hundred_forty_five_checkpoint());
    checkpoint_group!(run_constructor_three_hundred_fifty_four_checkpoint());
    checkpoint_group!(run_constructor_three_hundred_eighty_eight_checkpoint());
    checkpoint_group!(run_constructor_four_hundred_checkpoint());
    checkpoint_group!(run_constructor_four_hundred_one_checkpoint());
    checkpoint_group!(run_constructor_four_hundred_sixteen_checkpoint());
    checkpoint_group!(run_constructor_four_hundred_fifty_four_checkpoint());
    checkpoint_group!(run_constructor_four_hundred_fifty_five_checkpoint());
    checkpoint_group!(run_constructor_batch_checkpoint(456, 0x106da00));
    checkpoint_group!(run_constructor_batch_checkpoint(457, 0x106dad0));
    checkpoint_group!(run_constructor_batch_checkpoint(458, 0x106daf0));
    checkpoint_group!(run_constructor_batch_checkpoint(459, 0x106db40));
    checkpoint_group!(run_constructor_batch_checkpoint(460, 0x106db60));
    checkpoint_group!(run_constructor_batch_checkpoint(465, 0x106dcc0));
    checkpoint_group!(run_constructor_batch_checkpoint(466, 0x106dd60));
    checkpoint_group!(run_constructor_batch_checkpoint(471, 0x106de70));
    checkpoint_group!(run_constructor_batch_checkpoint(473, 0x106df20));
    checkpoint_group!(run_constructor_batch_checkpoint(476, 0x106e010));
    checkpoint_group!(run_constructor_batch_checkpoint(478, 0x106e150));
    checkpoint_group!(run_constructor_batch_checkpoint(479, 0x106e220));
    checkpoint_group!(run_constructor_batch_checkpoint(480, 0x106e2f0));
    checkpoint_group!(run_constructor_batch_checkpoint(483, 0x106e3e0));
    checkpoint_group!(run_constructor_batch_checkpoint(487, 0x106e720));
    checkpoint_group!(run_constructor_batch_checkpoint(491, 0x106ea00));
    checkpoint_group!(run_constructor_batch_checkpoint(494, 0x106ea60));
    checkpoint_group!(run_constructor_batch_checkpoint(500, 0x106ee20));
    checkpoint_group!(run_constructor_batch_checkpoint(506, 0x106f300));
    checkpoint_group!(run_constructor_batch_checkpoint(512, 0x106f7e0));
    checkpoint_group!(run_constructor_batch_checkpoint(526, 0x106fe20));
    checkpoint_group!(run_constructor_batch_checkpoint(555, 0x10703f0));
    checkpoint_group!(run_constructor_batch_checkpoint(585, 0x1070d70));
    checkpoint_group!(run_constructor_batch_checkpoint(625, 0x1071d00));
    checkpoint_group!(run_constructor_batch_checkpoint(675, 0x1072a70));
    checkpoint_group!(run_constructor_batch_checkpoint(688, 0x1073160));
    checkpoint_group!(run_constructor_batch_checkpoint(690, 0x1073210));
    checkpoint_group!(run_constructor_batch_checkpoint(724, 0x1073ad0));
    checkpoint_group!(run_constructor_batch_checkpoint(725, 0x1073ba0));
    checkpoint_group!(run_constructor_batch_checkpoint(736, 0x10742d0));
    checkpoint_group!(run_constructor_batch_checkpoint(754, 0x10749e0));
    checkpoint_group!(run_constructor_batch_checkpoint(778, 0x10752f0));
    checkpoint_group!(run_constructor_batch_checkpoint(798, 0x1075ff0));
    checkpoint_group!(run_constructor_batch_checkpoint(807, 0x1076220));
    checkpoint_group!(run_constructor_batch_checkpoint(808, 0x1076240));
    checkpoint_group!(run_constructor_batch_checkpoint(847, 0x1076680));
    checkpoint_group!(run_constructor_batch_checkpoint(852, 0x10769d0));
    checkpoint_group!(run_constructor_batch_checkpoint(854, 0x1076a70));
    checkpoint_group!(run_constructor_batch_checkpoint(855, 0x1076b10));
    checkpoint_group!(run_constructor_batch_checkpoint(864, 0x1076e40));
    checkpoint_group!(run_constructor_batch_checkpoint(870, 0x10770a0));
    checkpoint_group!(run_constructor_batch_checkpoint(880, 0x1077330));
    checkpoint_group!(run_constructor_batch_checkpoint(897, 0x1077730));
    checkpoint_group!(run_constructor_batch_checkpoint(916, 0x1077b10));
    checkpoint_group!(run_constructor_batch_checkpoint(919, 0x1077d00));
    checkpoint_group!(run_constructor_batch_checkpoint(928, 0x1078000));
    checkpoint_group!(run_constructor_batch_checkpoint(933, 0x10783b0));
    checkpoint_group!(run_constructor_batch_checkpoint(940, 0x1078720));
    checkpoint_group!(run_constructor_batch_checkpoint(947, 0x10789f0));
    checkpoint_group!(run_constructor_batch_checkpoint(952, 0x1078bd0));
    checkpoint_group!(run_constructor_batch_checkpoint(959, 0x1079010));
    checkpoint_group!(run_constructor_batch_checkpoint(968, 0x10791c0));
    checkpoint_group!(run_constructor_batch_checkpoint(978, 0x1079450));
    checkpoint_group!(run_constructor_batch_checkpoint(999, 0x1079ae0));
    checkpoint_group!(run_constructor_batch_checkpoint(1009, 0x1079ce0));
    checkpoint_group!(run_constructor_batch_checkpoint(1021, 0x1079ee0));
    checkpoint_group!(run_constructor_batch_checkpoint(1072, 0x107a9a0));
    checkpoint_group!(run_constructor_batch_checkpoint(1125, 0x107afa0));
    checkpoint_group!(run_constructor_batch_checkpoint(1126, 0x107b010));
    checkpoint_group!(run_constructor_batch_checkpoint(1130, 0x107b0c0));
    checkpoint_group!(run_constructor_batch_checkpoint(1154, 0x107b540));
    checkpoint_group!(run_constructor_batch_checkpoint(1155, 0x107b610));
    checkpoint_group!(run_constructor_batch_checkpoint(1159, 0x107b950));
    checkpoint_group!(run_constructor_batch_checkpoint(1195, 0x107c2c0));
    checkpoint_group!(run_constructor_batch_checkpoint(1196, 0x107c2e0));
    checkpoint_group!(run_constructor_batch_checkpoint(1197, 0x107c2f0));
    checkpoint_group!(run_constructor_batch_checkpoint(1199, 0x107c310));
    checkpoint_group!(run_constructor_batch_checkpoint(1200, 0x107c680));
    checkpoint_group!(run_constructor_batch_checkpoint(1202, 0x107ce90));
    checkpoint_group!(run_constructor_batch_checkpoint(1210, 0x107cf90));
    checkpoint_group!(run_constructor_batch_checkpoint(1213, 0x107cfc0));
    checkpoint_group!(run_constructor_batch_checkpoint(1214, 0x107d660));
    checkpoint_group!(run_constructor_batch_checkpoint(1234, 0x107dab0));
    checkpoint_group!(run_constructor_batch_checkpoint(1256, 0x107e0f0));
    checkpoint_group!(run_constructor_batch_checkpoint(1265, 0x107e4d0));
    checkpoint_group!(run_constructor_batch_checkpoint(1268, 0x107e740));
    checkpoint_group!(run_constructor_batch_checkpoint(1278, 0x107eb20));
    checkpoint_group!(run_constructor_batch_checkpoint(1301, 0x107f1f0));
    checkpoint_group!(run_constructor_batch_checkpoint(1373, 0x10811e0));
    checkpoint_group!(run_constructor_batch_checkpoint(1395, 0x10818e0));
    checkpoint_group!(run_constructor_batch_checkpoint(1526, 0x1084c90));
    checkpoint_group!(run_constructor_batch_checkpoint(1600, 0x10861a0));
    checkpoint_group!(run_constructor_batch_checkpoint(1650, 0x1087b00));
    checkpoint_group!(run_constructor_batch_checkpoint(1886, 0x108b7a0));
    checkpoint_group!(run_constructor_batch_checkpoint(1887, 0x108b800));
    checkpoint_group!(run_constructor_batch_checkpoint(1891, 0x108b890));
    checkpoint_group!(run_constructor_batch_checkpoint(1892, 0x108b8b0));
    checkpoint_group!(run_constructor_batch_checkpoint(1986, 0x108d1c0));
    checkpoint_group!(run_constructor_batch_checkpoint(1987, 0x108d210));
    checkpoint_group!(run_constructor_batch_checkpoint(2037, 0x108d7b0));
    checkpoint_group!(run_constructor_batch_checkpoint(2144, 0x108ec70));
    checkpoint_group!(run_constructor_batch_checkpoint(2213, 0x108fff0));
    checkpoint_group!(run_constructor_batch_checkpoint(2290, 0xf207f4));
    checkpoint_group!(run_post_cinit_checkpoint());
    checkpoint_group!(run_wincmdln_checkpoint());
    checkpoint_group!(run_winmain_entry_checkpoint());
    checkpoint_group!(run_winmain_module_checkpoint());
    checkpoint_group!(run_winmain_handlers_checkpoint());
    checkpoint_group!(run_winmain_timer_checkpoint());
    checkpoint_group!(run_winmain_clock_checkpoint());
    checkpoint_group!(run_winmain_command_line_checkpoint());
    checkpoint_group!(run_winmain_subsystem_table_checkpoint());
    checkpoint_group!(run_winmain_first_subsystem_checkpoint());
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIRST_REGISTRATION_GROUP_ENTERED", "winmain-first-registration-group", 0x6c5a20));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIRST_REGISTRATION_CHILD_ENTERED", "winmain-first-registration-child", 0x5b4520));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_REGISTRY_HELPER_ENTERED", "winmain-registry-helper", 0x420ac0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_REGISTRY_LIST_ENTERED", "winmain-registry-list", 0x4209a0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIRST_DESCRIPTOR_ENTERED", "winmain-first-descriptor", 0x478590));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIRST_DESCRIPTOR_REGISTERED", "winmain-first-descriptor-register", 0x420d40));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_REGISTRY_GROWTH_ENTERED", "winmain-registry-growth", 0x57bec0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SECOND_DESCRIPTOR_ENTERED", "winmain-second-descriptor", 0x477620));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIRST_DESCRIPTOR_BATCH_READY", "winmain-first-descriptor-batch", 0x5b44a0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SECOND_DESCRIPTOR_BATCH_READY", "winmain-second-descriptor-batch", 0x4b8360));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_THIRD_DESCRIPTOR_BATCH_READY", "winmain-third-descriptor-batch", 0x401560));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FOURTH_DESCRIPTOR_BATCH_READY", "winmain-fourth-descriptor-batch", 0x654c00));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_PAIRED_VECTOR_GROWTH_ENTERED", "winmain-paired-vector-growth", 0x420bc0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIFTH_REGISTRATION_BATCH_READY", "winmain-fifth-registration-batch", 0x5ee220));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SIXTH_REGISTRATION_BATCH_READY", "winmain-sixth-registration-batch", 0x512c00));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_JOB_VECTOR_GROWTH_ENTERED", "winmain-job-vector-growth", 0x512a30));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_JOB_VECTORS_READY", "winmain-job-vectors", 0x512cf4));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_LINKED_VECTOR_GROWTH_ENTERED", "winmain-linked-vector-growth", 0x420cb3));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_LINKED_VECTOR_GROWTH_READY", "winmain-linked-vector-growth-ready", 0x512d0a));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SEVENTH_REGISTRATION_BATCH_READY", "winmain-seventh-registration-batch", 0x512db5));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_EIGHTH_REGISTRATION_GROUP_ENTERED", "winmain-eighth-registration-group", 0x69a800));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_EIGHTH_DESCRIPTOR_BATCH_READY", "winmain-eighth-descriptor-batch", 0x69a897));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_EIGHTH_REGISTRATION_BATCH_READY", "winmain-eighth-registration-batch", 0x69a92d));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_NINTH_REGISTRATION_GROUP_ENTERED", "winmain-ninth-registration-group", 0x5d2c90));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_NINTH_REGISTRATION_BATCH_READY", "winmain-ninth-registration-batch", 0x5d2d2c));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_TENTH_REGISTRATION_GROUP_ENTERED", "winmain-tenth-registration-group", 0x6c4960));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_TENTH_REGISTRATION_BATCH_READY", "winmain-tenth-registration-batch", 0x6c5a10));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_NAMED_REGISTRATION_BATCH_READY", "winmain-named-registration-batch", 0x6c5f03));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIRST_REGISTRATION_GROUP_READY", "winmain-first-registration-group-ready", 0x6c5f6c));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SECOND_REGISTRATION_GROUP_ENTERED", "winmain-second-registration-group", 0x4bf010));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SECOND_REGISTRATION_GROUP_READY", "winmain-second-registration-group-ready", 0x4bf0e2));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_THIRD_REGISTRATION_GROUP_ENTERED", "winmain-third-registration-group", 0xb4c1f0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_THIRD_REGISTRATION_GROUP_READY", "winmain-third-registration-group-ready", 0xc3ce9d));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FOURTH_REGISTRATION_GROUP_ENTERED", "winmain-fourth-registration-group", 0x9ff2d0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FOURTH_REGISTRATION_GROUP_READY", "winmain-fourth-registration-group-ready", 0xc3cea3));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIRST_SUBSYSTEM_READY", "winmain-first-subsystem-ready", 0xc3ceef));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SECOND_SUBSYSTEM_ENTERED", "winmain-second-subsystem", 0xd7f4c0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SECOND_SUBSYSTEM_READY", "winmain-second-subsystem-ready", 0x4014c5));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_THIRD_SUBSYSTEM_ENTERED", "winmain-third-subsystem", 0xc3d340));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_THIRD_SUBSYSTEM_READY", "winmain-third-subsystem-ready", 0x4014cb));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FOURTH_SUBSYSTEM_ENTERED", "winmain-fourth-subsystem", 0xc6bcd0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FOURTH_SUBSYSTEM_READY", "winmain-fourth-subsystem-ready", 0x4014d1));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIFTH_SUBSYSTEM_ENTERED", "winmain-fifth-subsystem", 0xf132e0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FIFTH_SUBSYSTEM_READY", "winmain-fifth-subsystem-ready", 0x4014d7));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SIXTH_SUBSYSTEM_ENTERED", "winmain-sixth-subsystem", 0xcb0a70));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SIXTH_SUBSYSTEM_READY", "winmain-sixth-subsystem-ready", 0x4014e3));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SEVENTH_SUBSYSTEM_ENTERED", "winmain-seventh-subsystem", 0xd5de90));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SEVENTH_SUBSYSTEM_READY", "winmain-seventh-subsystem-ready", 0x401501));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_EIGHTH_SUBSYSTEM_ENTERED", "winmain-eighth-subsystem", 0xdd8c00));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_EIGHTH_SUBSYSTEM_READY", "winmain-eighth-subsystem-ready", 0x401513));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_NINTH_SUBSYSTEM_ENTERED", "winmain-ninth-subsystem", 0xdcf660));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_NINTH_SUBSYSTEM_READY", "winmain-ninth-subsystem-ready", 0x401534));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SUBSYSTEM_TABLE_READY", "winmain-subsystem-table-ready", 0x4011c7));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_CA9110_ENTERED", "winmain-ca9110", 0xca9110));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_CA9110_READY", "winmain-ca9110-ready", 0x401320));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_VIRTUAL_SETUP_ENTERED", "winmain-virtual-setup", 0x6c4820));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_VIRTUAL_SETUP_CALL_ENTERED", "winmain-virtual-setup-call", 0xcb8bc0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_SEMAPHORE_READY", "winmain-semaphore-ready", 0xcb8c0b));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_OLE_READY", "winmain-ole-ready", 0xcb8c2c));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMON_CONTROLS_ENTERED", "winmain-common-controls", 0xcb2820));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTIVATION_CONTEXT_ENTERED", "winmain-activation-context", 0x418d60));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTIVATION_CREATE_ENTERED", "winmain-activation-create", 0x418b60));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTIVATION_RESOLVE_ENTERED", "winmain-activation-resolve", 0x417fc0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_KERNEL32_READY", "winmain-kernel32-ready", 0x418043));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_QUERY_ACTCTX_RESOLVED", "winmain-query-actctx-resolved", 0x418bdc));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_QUERY_ACTCTX_READY", "winmain-query-actctx-ready", 0x418bff));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_ADDREF_ENTERED", "winmain-actctx-addref", 0x418ad0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_ACTIVATE_ENTERED", "winmain-actctx-activate", 0x418af9));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_ACTIVATED", "winmain-actctx-activated", 0x418cee));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_DLL_PATH_ENTERED", "winmain-actctx-dll-path", 0x418b30));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_FIND_ENTERED", "winmain-actctx-find", 0x418b59));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_FIND_READY", "winmain-actctx-find-ready", 0x418d0e));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_CLEANUP_ENTERED", "winmain-actctx-cleanup", 0x418d53));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_DEACTIVATE_ENTERED", "winmain-actctx-deactivate", 0x418b00));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_DEACTIVATE_CALL_ENTERED", "winmain-actctx-deactivate-call", 0x418b29));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_DEACTIVATED", "winmain-actctx-deactivated", 0x418d5e));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_INITIALIZED", "winmain-actctx-initialized", 0x418d99));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ACTCTX_WRAPPER_READY", "winmain-actctx-wrapper-ready", 0xcb2887));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMON_CONTROLS_RESOLVE_ENTERED", "winmain-common-controls-resolve", 0xca6060));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMON_CONTROLS_RESOLVED", "winmain-common-controls-resolved", 0xca60cd));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMON_CONTROLS_INITIALIZED", "winmain-common-controls-initialized", 0xcb28aa));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMON_CONTROLS_READY", "winmain-common-controls-ready", 0xcb8c5b));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_RICHEDIT_READY", "winmain-richedit-ready", 0xcb8cb4));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_SETUP_ENTERED", "winmain-engine-setup", 0xd473e0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_CORE_ENTERED", "winmain-engine-core", 0xcad420));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_PATH_ENTERED", "winmain-engine-path", 0x41b3f0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_PATH_BOOTSTRAP_ENTERED", "winmain-engine-path-bootstrap", 0x41b200));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_CONCRT_PATH_ENTERED", "winmain-concrt-path", 0x418160));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_MODULE_FILENAME_READY", "winmain-module-filename", 0x4181bd));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_FULL_PATH_READY", "winmain-full-path", 0x41820b));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_LONG_PATH_READY", "winmain-long-path", 0x418261));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_EXECUTABLE_DIRECTORY_READY", "winmain-executable-directory", 0x41828b));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_PATH_STRING_ENTERED", "winmain-path-string", 0x415be0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_PATH_STRING_READY", "winmain-path-string-ready", 0x41829d));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_PATH_GLOBAL_READY", "winmain-path-global-ready", 0x443bb0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_PATH_NORMALIZED", "winmain-path-normalized", 0x4183a8));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_PATH_TOOLS_REMOVED", "winmain-path-tools-removed", 0x41849a));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_PATH_INITIALIZED", "winmain-path-initialized", 0x41853e));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_PATH_SOURCE_READY", "winmain-engine-path-source-ready", 0x41b222));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_PATH_COPY_READY", "winmain-engine-path-copy-ready", 0x41b2b8));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_PATH_ASSEMBLED", "winmain-engine-path-assembled", 0x41b3e1));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_PATH_READY", "winmain-engine-path-ready", 0x41b3fe));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_PATH_COMPLETE", "winmain-engine-path-complete", 0xcad492));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_MUTEX_CREATED", "winmain-engine-mutex-created", 0xcad4d5));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_MUTEX_READY", "winmain-engine-mutex-ready", 0xcad54c));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_TLS_READY", "winmain-engine-tls-ready", 0xcad565));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_THREAD_NAMED", "winmain-engine-thread-named", 0xcad56f));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_ENGINE_COMMAND_SETUP_ENTERED", "winmain-engine-command-setup-entered", 0xcad0a0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_PARSER_ENTERED", "winmain-command-parser-entered", 0x41a2b0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_ISSPACE_ENTERED", "winmain-command-isspace-entered", 0xf19a0c));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_ISSPACE_READY", "winmain-command-isspace-ready", 0x41a3d5));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_TOKEN_TRIM_ENTERED", "winmain-command-token-trim-entered", 0x415de0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_PATH_PROBE_ENTERED", "winmain-command-path-probe-entered", 0x419fa0));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_STRSTR_ONE_BYTE", "winmain-command-strstr-one-byte", 0xf177ed));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_STRCHR_OPTIMIZED_ENTERED", "winmain-command-strchr-optimized-entered", 0xf18ad6));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_STRSTR_READY", "winmain-command-strstr-ready", 0x41adaf));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_INSERT_RETURNED", "winmain-command-insert-returned", 0x41a6a5));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_INSERT_ENTERED", "winmain-command-insert-entered", 0x41a180));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_STRICMP_ENTERED", "winmain-command-stricmp-entered", 0xf1922a));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_ASCII_COMPARE_ENTERED", "winmain-command-ascii-compare-entered", 0xf19131));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_ASCII_COMPARE_READY", "winmain-command-ascii-compare-ready", 0x41a1b2));
    checkpoint_group!(run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_PATH_PROBE_RETURNED", "winmain-command-path-probe-returned", 0x41ae5f));
    checkpoint_group!(run_allocator_checkpoints());
    checkpoint_group!(run_locale_checkpoints());
    if assigned==0{return Err(format!("native checkpoint shard has no groups (total groups: {next})"));}
    Ok(())
}

fn selected_checkpoint_spec(label: &str) -> Option<(&'static str, u32)> {
    Some(match label {
        "STARTUP_CINIT_RETURNED" => ("post-cinit", 0xf22689),
        "STARTUP_WINCMDLN_RETURNED" => ("wincmdln", 0xf17cd7),
        "STARTUP_WINMAIN_ENTERED" => ("winmain", 0x401140),
        "STARTUP_WINMAIN_MODULE_READY" => ("winmain-module", 0x401174),
        "STARTUP_WINMAIN_HANDLERS_READY" => ("winmain-handlers", 0x401179),
        "STARTUP_WINMAIN_TIMER_READY" => ("winmain-timer", 0x40117e),
        "STARTUP_WINMAIN_CLOCK_READY" => ("winmain-clock", 0x401183),
        "STARTUP_WINMAIN_COMMAND_LINE_READY" => ("winmain-command-line", 0x40118d),
        "STARTUP_WINMAIN_SUBSYSTEM_TABLE_ENTERED" => ("winmain-subsystem-table", 0x4014a0),
        "STARTUP_WINMAIN_FIRST_SUBSYSTEM_ENTERED" => ("winmain-first-subsystem", 0xc3ce70),
        "STARTUP_WINMAIN_FIRST_REGISTRATION_GROUP_ENTERED" => ("winmain-first-registration-group", 0x6c5a20),
        "STARTUP_WINMAIN_FIRST_REGISTRATION_CHILD_ENTERED" => ("winmain-first-registration-child", 0x5b4520),
        "STARTUP_WINMAIN_REGISTRY_HELPER_ENTERED" => ("winmain-registry-helper", 0x420ac0),
        "STARTUP_WINMAIN_REGISTRY_LIST_ENTERED" => ("winmain-registry-list", 0x4209a0),
        "STARTUP_WINMAIN_FIRST_DESCRIPTOR_ENTERED" => ("winmain-first-descriptor", 0x478590),
        "STARTUP_WINMAIN_FIRST_DESCRIPTOR_REGISTERED" => ("winmain-first-descriptor-register", 0x420d40),
        "STARTUP_WINMAIN_REGISTRY_GROWTH_ENTERED" => ("winmain-registry-growth", 0x57bec0),
        "STARTUP_WINMAIN_SECOND_DESCRIPTOR_ENTERED" => ("winmain-second-descriptor", 0x477620),
        "STARTUP_WINMAIN_FIRST_DESCRIPTOR_BATCH_READY" => ("winmain-first-descriptor-batch", 0x5b44a0),
        "STARTUP_WINMAIN_SECOND_DESCRIPTOR_BATCH_READY" => ("winmain-second-descriptor-batch", 0x4b8360),
        "STARTUP_WINMAIN_THIRD_DESCRIPTOR_BATCH_READY" => ("winmain-third-descriptor-batch", 0x401560),
        "STARTUP_WINMAIN_FOURTH_DESCRIPTOR_BATCH_READY" => ("winmain-fourth-descriptor-batch", 0x654c00),
        "STARTUP_WINMAIN_PAIRED_VECTOR_GROWTH_ENTERED" => ("winmain-paired-vector-growth", 0x420bc0),
        "STARTUP_WINMAIN_FIFTH_REGISTRATION_BATCH_READY" => ("winmain-fifth-registration-batch", 0x5ee220),
        "STARTUP_WINMAIN_SIXTH_REGISTRATION_BATCH_READY" => ("winmain-sixth-registration-batch", 0x512c00),
        "STARTUP_WINMAIN_JOB_VECTOR_GROWTH_ENTERED" => ("winmain-job-vector-growth", 0x512a30),
        "STARTUP_WINMAIN_JOB_VECTORS_READY" => ("winmain-job-vectors", 0x512cf4),
        "STARTUP_WINMAIN_LINKED_VECTOR_GROWTH_ENTERED" => ("winmain-linked-vector-growth", 0x420cb3),
        "STARTUP_WINMAIN_LINKED_VECTOR_GROWTH_READY" => ("winmain-linked-vector-growth-ready", 0x512d0a),
        "STARTUP_WINMAIN_SEVENTH_REGISTRATION_BATCH_READY" => ("winmain-seventh-registration-batch", 0x512db5),
        "STARTUP_WINMAIN_EIGHTH_REGISTRATION_GROUP_ENTERED" => ("winmain-eighth-registration-group", 0x69a800),
        "STARTUP_WINMAIN_EIGHTH_DESCRIPTOR_BATCH_READY" => ("winmain-eighth-descriptor-batch", 0x69a897),
        "STARTUP_WINMAIN_EIGHTH_REGISTRATION_BATCH_READY" => ("winmain-eighth-registration-batch", 0x69a92d),
        "STARTUP_WINMAIN_NINTH_REGISTRATION_GROUP_ENTERED" => ("winmain-ninth-registration-group", 0x5d2c90),
        "STARTUP_WINMAIN_NINTH_REGISTRATION_BATCH_READY" => ("winmain-ninth-registration-batch", 0x5d2d2c),
        "STARTUP_WINMAIN_TENTH_REGISTRATION_GROUP_ENTERED" => ("winmain-tenth-registration-group", 0x6c4960),
        "STARTUP_WINMAIN_TENTH_REGISTRATION_BATCH_READY" => ("winmain-tenth-registration-batch", 0x6c5a10),
        "STARTUP_WINMAIN_NAMED_REGISTRATION_BATCH_READY" => ("winmain-named-registration-batch", 0x6c5f03),
        "STARTUP_WINMAIN_FIRST_REGISTRATION_GROUP_READY" => ("winmain-first-registration-group-ready", 0x6c5f6c),
        "STARTUP_WINMAIN_SECOND_REGISTRATION_GROUP_ENTERED" => ("winmain-second-registration-group", 0x4bf010),
        "STARTUP_WINMAIN_SECOND_REGISTRATION_GROUP_READY" => ("winmain-second-registration-group-ready", 0x4bf0e2),
        "STARTUP_WINMAIN_THIRD_REGISTRATION_GROUP_ENTERED" => ("winmain-third-registration-group", 0xb4c1f0),
        "STARTUP_WINMAIN_THIRD_REGISTRATION_GROUP_READY" => ("winmain-third-registration-group-ready", 0xc3ce9d),
        "STARTUP_WINMAIN_FOURTH_REGISTRATION_GROUP_ENTERED" => ("winmain-fourth-registration-group", 0x9ff2d0),
        "STARTUP_WINMAIN_FOURTH_REGISTRATION_GROUP_READY" => ("winmain-fourth-registration-group-ready", 0xc3cea3),
        "STARTUP_WINMAIN_FIRST_SUBSYSTEM_READY" => ("winmain-first-subsystem-ready", 0xc3ceef),
        "STARTUP_WINMAIN_SECOND_SUBSYSTEM_ENTERED" => ("winmain-second-subsystem", 0xd7f4c0),
        "STARTUP_WINMAIN_SECOND_SUBSYSTEM_READY" => ("winmain-second-subsystem-ready", 0x4014c5),
        "STARTUP_WINMAIN_THIRD_SUBSYSTEM_ENTERED" => ("winmain-third-subsystem", 0xc3d340),
        "STARTUP_WINMAIN_THIRD_SUBSYSTEM_READY" => ("winmain-third-subsystem-ready", 0x4014cb),
        "STARTUP_WINMAIN_FOURTH_SUBSYSTEM_ENTERED" => ("winmain-fourth-subsystem", 0xc6bcd0),
        "STARTUP_WINMAIN_FOURTH_SUBSYSTEM_READY" => ("winmain-fourth-subsystem-ready", 0x4014d1),
        "STARTUP_WINMAIN_FIFTH_SUBSYSTEM_ENTERED" => ("winmain-fifth-subsystem", 0xf132e0),
        "STARTUP_WINMAIN_FIFTH_SUBSYSTEM_READY" => ("winmain-fifth-subsystem-ready", 0x4014d7),
        "STARTUP_WINMAIN_SIXTH_SUBSYSTEM_ENTERED" => ("winmain-sixth-subsystem", 0xcb0a70),
        "STARTUP_WINMAIN_SIXTH_SUBSYSTEM_READY" => ("winmain-sixth-subsystem-ready", 0x4014e3),
        "STARTUP_WINMAIN_SEVENTH_SUBSYSTEM_ENTERED" => ("winmain-seventh-subsystem", 0xd5de90),
        "STARTUP_WINMAIN_SEVENTH_SUBSYSTEM_READY" => ("winmain-seventh-subsystem-ready", 0x401501),
        "STARTUP_WINMAIN_EIGHTH_SUBSYSTEM_ENTERED" => ("winmain-eighth-subsystem", 0xdd8c00),
        "STARTUP_WINMAIN_EIGHTH_SUBSYSTEM_READY" => ("winmain-eighth-subsystem-ready", 0x401513),
        "STARTUP_WINMAIN_NINTH_SUBSYSTEM_ENTERED" => ("winmain-ninth-subsystem", 0xdcf660),
        "STARTUP_WINMAIN_NINTH_SUBSYSTEM_READY" => ("winmain-ninth-subsystem-ready", 0x401534),
        "STARTUP_WINMAIN_SUBSYSTEM_TABLE_READY" => ("winmain-subsystem-table-ready", 0x4011c7),
        "STARTUP_WINMAIN_CA9110_ENTERED" => ("winmain-ca9110", 0xca9110),
        "STARTUP_WINMAIN_CA9110_READY" => ("winmain-ca9110-ready", 0x401320),
        "STARTUP_WINMAIN_VIRTUAL_SETUP_ENTERED" => ("winmain-virtual-setup", 0x6c4820),
        "STARTUP_WINMAIN_VIRTUAL_SETUP_CALL_ENTERED" => ("winmain-virtual-setup-call", 0xcb8bc0),
        "STARTUP_WINMAIN_SEMAPHORE_READY" => ("winmain-semaphore-ready", 0xcb8c0b),
        "STARTUP_WINMAIN_OLE_READY" => ("winmain-ole-ready", 0xcb8c2c),
        "STARTUP_WINMAIN_COMMON_CONTROLS_ENTERED" => ("winmain-common-controls", 0xcb2820),
        "STARTUP_WINMAIN_ACTIVATION_CONTEXT_ENTERED" => ("winmain-activation-context", 0x418d60),
        "STARTUP_WINMAIN_ACTIVATION_CREATE_ENTERED" => ("winmain-activation-create", 0x418b60),
        "STARTUP_WINMAIN_ACTIVATION_RESOLVE_ENTERED" => ("winmain-activation-resolve", 0x417fc0),
        "STARTUP_WINMAIN_KERNEL32_READY" => ("winmain-kernel32-ready", 0x418043),
        "STARTUP_WINMAIN_QUERY_ACTCTX_RESOLVED" => ("winmain-query-actctx-resolved", 0x418bdc),
        "STARTUP_WINMAIN_QUERY_ACTCTX_READY" => ("winmain-query-actctx-ready", 0x418bff),
        "STARTUP_WINMAIN_ACTCTX_ADDREF_ENTERED" => ("winmain-actctx-addref", 0x418ad0),
        "STARTUP_WINMAIN_ACTCTX_ACTIVATE_ENTERED" => ("winmain-actctx-activate", 0x418af9),
        "STARTUP_WINMAIN_ACTCTX_ACTIVATED" => ("winmain-actctx-activated", 0x418cee),
        "STARTUP_WINMAIN_ACTCTX_DLL_PATH_ENTERED" => ("winmain-actctx-dll-path", 0x418b30),
        "STARTUP_WINMAIN_ACTCTX_FIND_ENTERED" => ("winmain-actctx-find", 0x418b59),
        "STARTUP_WINMAIN_ACTCTX_FIND_READY" => ("winmain-actctx-find-ready", 0x418d0e),
        "STARTUP_WINMAIN_ACTCTX_CLEANUP_ENTERED" => ("winmain-actctx-cleanup", 0x418d53),
        "STARTUP_WINMAIN_ACTCTX_DEACTIVATE_ENTERED" => ("winmain-actctx-deactivate", 0x418b00),
        "STARTUP_WINMAIN_ACTCTX_DEACTIVATE_CALL_ENTERED" => ("winmain-actctx-deactivate-call", 0x418b29),
        "STARTUP_WINMAIN_ACTCTX_DEACTIVATED" => ("winmain-actctx-deactivated", 0x418d5e),
        "STARTUP_WINMAIN_ACTCTX_INITIALIZED" => ("winmain-actctx-initialized", 0x418d99),
        "STARTUP_WINMAIN_ACTCTX_WRAPPER_READY" => ("winmain-actctx-wrapper-ready", 0xcb2887),
        "STARTUP_WINMAIN_COMMON_CONTROLS_RESOLVE_ENTERED" => ("winmain-common-controls-resolve", 0xca6060),
        "STARTUP_WINMAIN_COMMON_CONTROLS_RESOLVED" => ("winmain-common-controls-resolved", 0xca60cd),
        "STARTUP_WINMAIN_COMMON_CONTROLS_INITIALIZED" => ("winmain-common-controls-initialized", 0xcb28aa),
        "STARTUP_WINMAIN_COMMON_CONTROLS_READY" => ("winmain-common-controls-ready", 0xcb8c5b),
        "STARTUP_WINMAIN_RICHEDIT_READY" => ("winmain-richedit-ready", 0xcb8cb4),
        "STARTUP_WINMAIN_ENGINE_SETUP_ENTERED" => ("winmain-engine-setup", 0xd473e0),
        "STARTUP_WINMAIN_ENGINE_CORE_ENTERED" => ("winmain-engine-core", 0xcad420),
        "STARTUP_WINMAIN_ENGINE_PATH_ENTERED" => ("winmain-engine-path", 0x41b3f0),
        "STARTUP_WINMAIN_ENGINE_PATH_BOOTSTRAP_ENTERED" => ("winmain-engine-path-bootstrap", 0x41b200),
        "STARTUP_WINMAIN_CONCRT_PATH_ENTERED" => ("winmain-concrt-path", 0x418160),
        "STARTUP_WINMAIN_MODULE_FILENAME_READY" => ("winmain-module-filename", 0x4181bd),
        "STARTUP_WINMAIN_FULL_PATH_READY" => ("winmain-full-path", 0x41820b),
        "STARTUP_WINMAIN_LONG_PATH_READY" => ("winmain-long-path", 0x418261),
        "STARTUP_WINMAIN_EXECUTABLE_DIRECTORY_READY" => ("winmain-executable-directory", 0x41828b),
        "STARTUP_WINMAIN_PATH_STRING_ENTERED" => ("winmain-path-string", 0x415be0),
        "STARTUP_WINMAIN_PATH_STRING_READY" => ("winmain-path-string-ready", 0x41829d),
        "STARTUP_WINMAIN_PATH_GLOBAL_READY" => ("winmain-path-global-ready", 0x443bb0),
        "STARTUP_WINMAIN_PATH_NORMALIZED" => ("winmain-path-normalized", 0x4183a8),
        "STARTUP_WINMAIN_PATH_TOOLS_REMOVED" => ("winmain-path-tools-removed", 0x41849a),
        "STARTUP_WINMAIN_PATH_INITIALIZED" => ("winmain-path-initialized", 0x41853e),
        "STARTUP_WINMAIN_ENGINE_PATH_SOURCE_READY" => ("winmain-engine-path-source-ready", 0x41b222),
        "STARTUP_WINMAIN_ENGINE_PATH_COPY_READY" => ("winmain-engine-path-copy-ready", 0x41b2b8),
        "STARTUP_WINMAIN_ENGINE_PATH_ASSEMBLED" => ("winmain-engine-path-assembled", 0x41b3e1),
        "STARTUP_WINMAIN_ENGINE_PATH_READY" => ("winmain-engine-path-ready", 0x41b3fe),
        "STARTUP_WINMAIN_ENGINE_PATH_COMPLETE" => ("winmain-engine-path-complete", 0xcad492),
        "STARTUP_WINMAIN_ENGINE_MUTEX_CREATED" => ("winmain-engine-mutex-created", 0xcad4d5),
        "STARTUP_WINMAIN_ENGINE_MUTEX_READY" => ("winmain-engine-mutex-ready", 0xcad54c),
        "STARTUP_WINMAIN_ENGINE_TLS_READY" => ("winmain-engine-tls-ready", 0xcad565),
        "STARTUP_WINMAIN_ENGINE_THREAD_NAMED" => ("winmain-engine-thread-named", 0xcad56f),
        "STARTUP_WINMAIN_ENGINE_COMMAND_SETUP_ENTERED" => ("winmain-engine-command-setup-entered", 0xcad0a0),
        "STARTUP_WINMAIN_COMMAND_PARSER_ENTERED" => ("winmain-command-parser-entered", 0x41a2b0),
        "STARTUP_WINMAIN_COMMAND_ISSPACE_ENTERED" => ("winmain-command-isspace-entered", 0xf19a0c),
        "STARTUP_WINMAIN_COMMAND_ISSPACE_READY" => ("winmain-command-isspace-ready", 0x41a3d5),
        "STARTUP_WINMAIN_COMMAND_TOKEN_TRIM_ENTERED" => ("winmain-command-token-trim-entered", 0x415de0),
        "STARTUP_WINMAIN_COMMAND_PATH_PROBE_ENTERED" => ("winmain-command-path-probe-entered", 0x419fa0),
        "STARTUP_WINMAIN_COMMAND_PATH_PROBE_RETURNED" => ("winmain-command-path-probe-returned", 0x41ae5f),
        "STARTUP_WINMAIN_COMMAND_STRSTR_ONE_BYTE" => ("winmain-command-strstr-one-byte", 0xf177ed),
        "STARTUP_WINMAIN_COMMAND_STRCHR_OPTIMIZED_ENTERED" => ("winmain-command-strchr-optimized-entered", 0xf18ad6),
        "STARTUP_WINMAIN_COMMAND_STRSTR_READY" => ("winmain-command-strstr-ready", 0x41adaf),
        "STARTUP_WINMAIN_COMMAND_INSERT_RETURNED" => ("winmain-command-insert-returned", 0x41a6a5),
        "STARTUP_WINMAIN_COMMAND_INSERT_ENTERED" => ("winmain-command-insert-entered", 0x41a180),
        "STARTUP_WINMAIN_COMMAND_STRICMP_ENTERED" => ("winmain-command-stricmp-entered", 0xf1922a),
        "STARTUP_WINMAIN_COMMAND_ASCII_COMPARE_ENTERED" => ("winmain-command-ascii-compare-entered", 0xf19131),
        "STARTUP_WINMAIN_COMMAND_ASCII_COMPARE_READY" => ("winmain-command-ascii-compare-ready", 0x41a1b2),
        _ => return None,
    })
}

fn seh_memory(variant: u32, previous: u32) -> Memory {
    let mut m = Memory::new(false);
    m.load_image();
    m.write32(COOKIE, 0xbb40e64e);
    m.write32(COOKIE + 4, 0xdeadbeef);
    m.write32(m.fs_base, previous);
    m.write32(0x1359dbc, variant & 1);
    for &slot in translated::IMPORT_SLOTS {
        if slot != 0x41d560 {
            m.write32(slot, slot);
        }
    }
    m.write32(0x10a72f4, 0x10a72f4);
    m.write32(0x10a72f8, 0x10a72f8);
    let pe = 0x400000 + m.read32(0x40003c);
    match variant {
        1 => m.write32(0x400000, 0),
        2 => m.write32(pe, 0),
        3 => m.write32(pe + 24, 0x20b),
        4 => m.write32(pe + 0x74, 14),
        5 => m.write32(pe + 0xe8, 0x1000),
        _ => (),
    }
    let command = b"Warframe.exe -language:ru -fullscreen:0\0";
    m.bytes[0x18000..0x18000 + command.len()].copy_from_slice(command);
    for (index, word) in "A=B\0LANG=ru\0\0".encode_utf16().enumerate() {
        m.write16(0x18100 + index as u32 * 2, word as u32);
    }
    m
}

fn run_environment_checkpoints() -> Result<(), String> {
    for variant in 0..2 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        m.environment_variant = variant;
        m.run(0xf17c9d)?;
        let environment = m.read32(0x1358030);
        let data = if environment == 0 {
            String::new()
        } else {
            checkpoint_hex(&m.bytes[environment as usize..environment as usize + 13])
        };
        checkpoint_println!("STARTUP_ENVIRONMENT_READY variant={variant:08x} stop=00f17c9d stack={:08x} frame={:08x} eax={:08x} command={:08x} environment={environment:08x} next={:08x} data={data} calls={}",
            m.stack, m.frame, m.eax, m.read32(0x1359db8), m.heap_next,
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_argv_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0xf17cae)?;
    let argc = m.read32(0x135806c);
    let argv = m.read32(0x1358070);
    let pointers = (0..argc + 1)
        .map(|index| m.read32(argv + index * 4))
        .map(|value| format!("{value:08x}"))
        .collect::<Vec<_>>().join(",");
    let data = checkpoint_hex(&m.bytes[argv as usize..m.heap_next as usize]);
    checkpoint_println!("STARTUP_ARGV_READY stop=00f17cae stack={:08x} frame={:08x} eax={:08x} argc={argc:08x} argv={argv:08x} next={:08x} pointers={pointers} data={data} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_envp_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0xf17cbf)?;
    let envp = m.read32(0x1358078);
    let pointers = (0..3).map(|index| m.read32(envp + index * 4))
        .map(|value| format!("{value:08x}"))
        .collect::<Vec<_>>().join(",");
    let data = checkpoint_hex(&m.bytes[envp as usize..m.heap_next as usize]);
    checkpoint_println!("STARTUP_ENVP_READY stop=00f17cbf stack={:08x} frame={:08x} eax={:08x} envp={envp:08x} initialized={:08x} next={:08x} pointers={pointers} data={data} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x1359da0), m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_cinit_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0xf207b3)?;
    let pointers = (0..10)
        .map(|index| m.read32(0x1310ef8 + index * 4))
        .map(|value| format!("{value:08x}"))
        .collect::<Vec<_>>().join(",");
    checkpoint_println!("STARTUP_CINIT_POINTERS_READY stop=00f207b3 stack={:08x} frame={:08x} eax={:08x} pointers={pointers} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_preinitializer_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0xf207c4)?;
    let fields = [0x135ade0, 0x1359dc0, 0x1359da8, 0x1359da4,
        0x1358040, 0x1358044, 0x1359c84, 0x1359c7c, 0x1359dac]
        .iter().map(|addr| m.read32(*addr))
        .map(|value| format!("{value:08x}"))
        .collect::<Vec<_>>().join(",");
    let table = m.read32(0x1359dc0);
    let count = m.read32(0x135ade0);
    let data = checkpoint_hex(&m.bytes[table as usize..table as usize + count as usize * 4]);
    checkpoint_println!("STARTUP_PREINITIALIZERS_READY stop=00f207c4 stack={:08x} frame={:08x} eax={:08x} next={:08x} fields={fields} data={data} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_atexit_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0xf207d4)?;
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let data = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_ATEXIT_READY stop=00f207d4 stack={:08x} frame={:08x} eax={:08x} begin={begin:08x} end={end:08x} encoded_begin={:08x} encoded_end={:08x} data={data} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x1359da8), m.read32(0x1359da4),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10670f0)?;
    checkpoint_println!("STARTUP_CONSTRUCTOR_001_READY stop=010670f0 stack={:08x} frame={:08x} eax={:08x} lhs={:08x} rhs={:08x} result={:08x} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x128b0fc), m.read32(0x10a9cc8),
        m.read32(0x1316330),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_two_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067120)?;
    let object = checkpoint_hex(&m.bytes[0x1316334..0x1316341]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_002_READY stop=01067120 stack={:08x} frame={:08x} eax={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_three_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067150)?;
    let object = checkpoint_hex(&m.bytes[0x1316344..0x1316351]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_003_READY stop=01067150 stack={:08x} frame={:08x} eax={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_four_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067180)?;
    let object = checkpoint_hex(&m.bytes[0x1316358..0x13163dc]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_004_READY stop=01067180 stack={:08x} frame={:08x} eax={:08x} pool={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x131a9e0),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_eight_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067260)?;
    let objects = checkpoint_hex(&m.bytes[0x13163e0..0x13165d0]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_008_READY stop=01067260 stack={:08x} frame={:08x} eax={:08x} objects={objects} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_nine_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067270)?;
    let object = checkpoint_hex(&m.bytes[0x13165d0..0x1316610]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_009_READY stop=01067270 stack={:08x} frame={:08x} eax={:08x} object={object} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_twelve_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10672e0)?;
    let objects = checkpoint_hex(&m.bytes[0x1316618..0x1316924]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_012_READY stop=010672e0 stack={:08x} frame={:08x} eax={:08x} objects={objects} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_twenty_two_checkpoints() -> Result<(), String> {
    for variant in 0..3 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        if variant != 0 {
            // Force the pairwise string comparison to continue past one pair.
            m.write32(0x1316920, 0x70000);
            m.write32(0x70004, 0x70100);
            m.write32(0x70038, 0);
            let name = if variant == 1 { b"SysX\0".as_slice() } else { b"Sys\0".as_slice() };
            m.bytes[0x70100..0x70100 + name.len()].copy_from_slice(name);
        }
        m.run(0x1067420)?;
        let objects = checkpoint_hex(&m.bytes[0x1316924..0x1316b8c]);
        let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
        let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
        let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
        checkpoint_println!("STARTUP_CONSTRUCTOR_022_READY variant={variant} stop=01067420 stack={:08x} frame={:08x} eax={:08x} head={:08x} objects={objects} callbacks={callbacks} calls={}",
            m.stack, m.frame, m.eax, m.read32(0x1316920),
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_constructor_twenty_four_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067440)?;
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_024_READY stop=01067440 stack={:08x} frame={:08x} eax={:08x} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_twenty_five_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067460)?;
    let object = checkpoint_hex(&m.bytes[0x1316bc0..0x1316d65]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_025_READY stop=01067460 stack={:08x} frame={:08x} eax={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_thirty_two_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10674d0)?;
    let globals = checkpoint_hex(&m.bytes[0x1316d7c..0x1316d8c]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_032_READY stop=010674d0 stack={:08x} frame={:08x} eax={:08x} globals={globals} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_thirty_three_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10674f0)?;
    checkpoint_println!("STARTUP_CONSTRUCTOR_033_READY stop=010674f0 stack={:08x} frame={:08x} eax={:08x} timer={:08x}{:08x} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x1317f3c), m.read32(0x1317f38),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_thirty_seven_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067560)?;
    let digest = checkpoint_hex(&m.bytes[0x131a024..0x131a07c]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_037_READY stop=01067560 stack={:08x} frame={:08x} eax={:08x} digest={digest} scalar={:08x} pool={:08x} interned={:08x} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x131a950), m.read32(0x131a9e0),
        m.read32(0x131a954),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_forty_one_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067630)?;
    let objects = checkpoint_hex(&m.bytes[0x131a958..0x131ab28]);
    let scalars = checkpoint_hex(&m.bytes[0x128d594..0x128d59c]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_041_READY stop=01067630 stack={:08x} frame={:08x} eax={:08x} objects={objects} scalars={scalars} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_forty_three_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067650)?;
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_043_READY stop=01067650 stack={:08x} frame={:08x} eax={:08x} counter={:08x} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x128d96c),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_forty_four_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067670)?;
    let object = checkpoint_hex(&m.bytes[0x131ac80..0x131ac94]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_044_READY stop=01067670 stack={:08x} frame={:08x} eax={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_forty_five_checkpoints() -> Result<(), String> {
    for variant in 0..2 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        if variant == 1 {
            m.write32(0x131c364, 1);
            m.write32(0x131c360, 0x10ba030);
        }
        m.run(0x10676a0)?;
        let object = checkpoint_hex(&m.bytes[0x131ac9c..0x131acb0]);
        checkpoint_println!("STARTUP_CONSTRUCTOR_045_READY variant={variant} stop=010676a0 stack={:08x} frame={:08x} eax={:08x} source={:08x} object={object} calls={}",
            m.stack, m.frame, m.eax, m.read32(0x131c360),
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_constructor_forty_six_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067710)?;
    let object = checkpoint_hex(&m.bytes[0x80000..0x8001c]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_046_READY stop=01067710 stack={:08x} frame={:08x} eax={:08x} pointer={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x131acb0),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_forty_seven_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067780)?;
    let object = checkpoint_hex(&m.bytes[0x131ad98..0x131ae20]);
    let shared = m.read32(0x131ad88);
    let manager = checkpoint_hex(&m.bytes[shared as usize..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_047_READY stop=01067780 stack={:08x} frame={:08x} eax={:08x} shared={:08x} next={:08x} object={object} manager={manager} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, shared, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_forty_eight_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067810)?;
    let object = checkpoint_hex(&m.bytes[0x131ae20..0x131aec0]);
    let shared = m.read32(0x131ad88);
    let manager = checkpoint_hex(&m.bytes[shared as usize..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_048_READY stop=01067810 stack={:08x} frame={:08x} eax={:08x} shared={shared:08x} next={:08x} object={object} manager={manager} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_forty_nine_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067880)?;
    let object = checkpoint_hex(&m.bytes[0x131aec0..0x131af48]);
    let shared = m.read32(0x131ad88);
    let manager = checkpoint_hex(&m.bytes[shared as usize..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_049_READY stop=01067880 stack={:08x} frame={:08x} eax={:08x} shared={shared:08x} next={:08x} object={object} manager={manager} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_fifty_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067910)?;
    let object = checkpoint_hex(&m.bytes[0x131af48..0x131afe0]);
    let shared = m.read32(0x131ad88);
    let manager = checkpoint_hex(&m.bytes[shared as usize..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_050_READY stop=01067910 stack={:08x} frame={:08x} eax={:08x} shared={shared:08x} next={:08x} object={object} manager={manager} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_fifty_one_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067930)?;
    let vector = checkpoint_hex(&m.bytes[0x128eb94..0x128eba0]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_051_READY stop=01067930 stack={:08x} frame={:08x} eax={:08x} next={:08x} vector={vector} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_fifty_two_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067950)?;
    let object = checkpoint_hex(&m.bytes[0x131aff8..0x131b194]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_052_READY stop=01067950 stack={:08x} frame={:08x} eax={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_fifty_three_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067980)?;
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_053_READY stop=01067980 stack={:08x} frame={:08x} eax={:08x} module={:08x} function={:08x} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x131b1b8), m.read32(0x131b1bc),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_fifty_five_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10679a0)?;
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_055_READY stop=010679a0 stack={:08x} frame={:08x} eax={:08x} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_fifty_six_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10679c0)?;
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_056_READY stop=010679c0 stack={:08x} frame={:08x} eax={:08x} object={:08x} counter={:08x} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x131b1c8), m.read32(0x128d970),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_fifty_seven_checkpoints() -> Result<(), String> {
    for variant in 0..2 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        if variant == 1 {
            m.write8(0x131b234, 1);
            m.write32(0x131b1f0, 0x80000);
            m.write32(0x131b1f4, 0x80000);
            m.write32(0x131b1f8, 0x80004);
        }
        m.run(0x1067a10)?;
        let singleton = checkpoint_hex(&m.bytes[0x131b1e0..0x131b230]);
        let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
        let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
        let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
        checkpoint_println!("STARTUP_CONSTRUCTOR_057_READY variant={variant} stop=01067a10 stack={:08x} frame={:08x} eax={:08x} next={:08x} item={:08x} singleton={singleton} callbacks={callbacks} calls={}",
            m.stack, m.frame, m.eax, m.heap_next, m.read32(0x80000),
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_constructor_fifty_eight_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067a20)?;
    checkpoint_println!("STARTUP_CONSTRUCTOR_058_READY stop=01067a20 stack={:08x} frame={:08x} eax={:08x} value={:08x} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x131b238),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_fifty_nine_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067a50)?;
    let object = checkpoint_hex(&m.bytes[0x131b23c..0x131b24c]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_059_READY stop=01067a50 stack={:08x} frame={:08x} eax={:08x} object={object} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_sixty_checkpoints() -> Result<(), String> {
    for variant in 0..2 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        if variant == 1 {
            m.write8(0x131b234, 1);
            m.write32(0x131b1f0, 0x80000);
            m.write32(0x131b1f4, 0x80000);
            m.write32(0x131b1f8, 0x80008);
        }
        m.run(0x1067aa0)?;
        let singleton = checkpoint_hex(&m.bytes[0x131b1e0..0x131b230]);
        let vector = m.read32(0x131b1f0);
        let items = checkpoint_hex(&m.bytes[vector as usize..m.read32(0x131b1f4) as usize]);
        checkpoint_println!("STARTUP_CONSTRUCTOR_060_READY variant={variant} stop=01067aa0 stack={:08x} frame={:08x} eax={:08x} next={:08x} object={:08x} singleton={singleton} items={items} calls={}",
            m.stack, m.frame, m.eax, m.heap_next, m.read32(0x128fbb0),
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_constructor_sixty_one_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067ad0)?;
    let object = checkpoint_hex(&m.bytes[0x131b24c..0x131b25c]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_061_READY stop=01067ad0 stack={:08x} frame={:08x} eax={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_sixty_two_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067b00)?;
    let object = checkpoint_hex(&m.bytes[0x131b25c..0x131b26c]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_062_READY stop=01067b00 stack={:08x} frame={:08x} eax={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_sixty_five_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067ba0)?;
    let objects = checkpoint_hex(&m.bytes[0x131b26c..0x131b350]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_065_READY stop=01067ba0 stack={:08x} frame={:08x} eax={:08x} objects={objects} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_seventy_three_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067e00)?;
    let objects = checkpoint_hex(&m.bytes[0x131b358..0x131b808]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_073_READY stop=01067e00 stack={:08x} frame={:08x} eax={:08x} objects={objects} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_seventy_four_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1067e20)?;
    let object = checkpoint_hex(&m.bytes[0x131b808..0x131b878]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_074_READY stop=01067e20 stack={:08x} frame={:08x} eax={:08x} count_a={:08x} count_b={:08x} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x128d96c), m.read32(0x128d970),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_eighty_seven_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1068060)?;
    let state = checkpoint_hex(&m.bytes[0x131b878..0x131be38]);
    let string_ptr = m.read32(0x131ba9c);
    let string = checkpoint_hex(&m.bytes[string_ptr as usize..string_ptr as usize + 24]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_087_READY stop=01068060 stack={:08x} frame={:08x} eax={:08x} next={:08x} counter={:08x} state={state} string={string} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next, m.read32(0x128d970),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_ninety_one_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10681a0)?;
    let state = checkpoint_hex(&m.bytes[0x131be38..0x131c198]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_091_READY stop=010681a0 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_ninety_two_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10681c0)?;
    let object = checkpoint_hex(&m.bytes[0x131c198..0x131c2e4]);
    let first = m.read32(0x131c2ac);
    let second = m.read32(0x131c2c4);
    let items = format!("{:02x}{:02x}", m.read8(first), m.read8(second));
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_092_READY stop=010681c0 stack={:08x} frame={:08x} eax={:08x} next={:08x} counter={:08x} object={object} items={items} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next, m.read32(0x128d970),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_two_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10682c0)?;
    let state = checkpoint_hex(&m.bytes[0x131c2e4..0x131c4d4]);
    let string_ptr = m.read32(0x131c4a8);
    let string_len = m.read32(0x131c4ac);
    let string = checkpoint_hex(&m.bytes[string_ptr as usize..string_ptr as usize + string_len as usize + 1]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_102_READY stop=010682c0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} string={string} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_ten_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1068420)?;
    let state = checkpoint_hex(&m.bytes[0x131c4d4..0x131c560]);
    let globals = checkpoint_hex(&m.bytes[0x1293e24..0x1293e34]);
    let object_ptr = m.read32(0x131c524);
    let object = checkpoint_hex(&m.bytes[object_ptr as usize..object_ptr as usize + 24]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_110_READY stop=01068420 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} globals={globals} object={object} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_eleven_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10684d0)?;
    let state = checkpoint_hex(&m.bytes[0x131c55c..0x131c574]);
    let string_ptr = m.read32(0x131c564);
    let string_len = m.read32(0x131c568);
    let string = checkpoint_hex(&m.bytes[string_ptr as usize..string_ptr as usize + string_len as usize + 1]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_111_READY stop=010684d0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} string={string} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_sixteen_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1068620)?;
    let state = checkpoint_hex(&m.bytes[0x131c7c8..0x131ca94]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_116_READY stop=01068620 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_seventeen_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1068640)?;
    let object = checkpoint_hex(&m.bytes[0x131ca94..0x131cad0]);
    let tail_start = m.heap_next.saturating_sub(128).max(0x80000);
    let heap_tail = checkpoint_hex(&m.bytes[tail_start as usize..m.heap_next as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_117_READY stop=01068640 stack={:08x} frame={:08x} eax={:08x} next={:08x} tail_start={tail_start:08x} object={object} heap_tail={heap_tail} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_twenty_eight_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1068900)?;
    let state = checkpoint_hex(&m.bytes[0x131cad0..0x131cfd8]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_128_READY stop=01068900 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_twenty_nine_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x10689a0)?;
    let object = checkpoint_hex(&m.bytes[0x131cfd8..0x131cff0]);
    let string_ptr = m.read32(0x131cfe0);
    let string_len = m.read32(0x131cfe4);
    let string = checkpoint_hex(&m.bytes[string_ptr as usize..string_ptr as usize + string_len as usize + 1]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_129_READY stop=010689a0 stack={:08x} frame={:08x} eax={:08x} next={:08x} object={object} string={string} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_thirty_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.heap_result = 0x60000;
    m.run(0x1068a40)?;
    let object = checkpoint_hex(&m.bytes[0x131cffc..0x131d014]);
    let string_ptr = m.read32(0x131d004);
    let string_len = m.read32(0x131d008);
    let string = checkpoint_hex(&m.bytes[string_ptr as usize..string_ptr as usize + string_len as usize + 1]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_130_READY stop=01068a40 stack={:08x} frame={:08x} eax={:08x} next={:08x} object={object} string={string} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_thirty_one_checkpoints() -> Result<(), String> {
    for variant in 0..2 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        if variant == 1 { m.allocation_fail_at = 0; }
        m.run(0x1068b10)?;
        let object = checkpoint_hex(&m.bytes[0x131d020..0x131d048]);
        let callback_ptr = m.read32(0x131d044);
        let callback = checkpoint_hex(&m.bytes[callback_ptr as usize..callback_ptr as usize + 8]);
        let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
        let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
        let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
        checkpoint_println!("STARTUP_CONSTRUCTOR_131_READY variant={variant} stop=01068b10 stack={:08x} frame={:08x} eax={:08x} next={:08x} object={object} callback={callback} callbacks={callbacks} calls={}",
            m.stack, m.frame, m.eax, m.heap_next,
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_constructor_one_hundred_thirty_seven_checkpoints() -> Result<(), String> {
    for variant in 0..2 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        if variant == 1 { m.allocation_fail_at = 0; }
        m.run(0x1068ef0)?;
        let state = checkpoint_hex(&m.bytes[0x131d048..0x131d230]);
        let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
        let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
        let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
        checkpoint_println!("STARTUP_CONSTRUCTOR_137_READY variant={variant} stop=01068ef0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} callbacks={callbacks} calls={}",
            m.stack, m.frame, m.eax, m.heap_next,
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_constructor_one_hundred_forty_three_checkpoints() -> Result<(), String> {
    for variant in 0..2 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        if variant == 1 { m.allocation_fail_at = 0; }
        m.run(0x10691b0)?;
        let state = checkpoint_hex(&m.bytes[0x131d17c..0x131d5c8]);
        let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
        let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
        let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
        checkpoint_println!("STARTUP_CONSTRUCTOR_143_READY variant={variant} stop=010691b0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} callbacks={callbacks} calls={}",
            m.stack, m.frame, m.eax, m.heap_next,
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_constructor_one_hundred_forty_four_checkpoints() -> Result<(), String> {
    for variant in 0..2 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        if variant == 1 { m.allocation_fail_at = 0; }
        m.run(0x1069280)?;
        let state = checkpoint_hex(&m.bytes[0x131d17c..0x131d5f0]);
        let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
        let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
        let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
        checkpoint_println!("STARTUP_CONSTRUCTOR_144_READY variant={variant} stop=01069280 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} callbacks={callbacks} calls={}",
            m.stack, m.frame, m.eax, m.heap_next,
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_constructor_one_hundred_forty_five_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x10692a0)?;
    let state = checkpoint_hex(&m.bytes[0x131d5f0..0x131d5f9]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_145_READY stop=010692a0 stack={:08x} frame={:08x} eax={:08x} state={state} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_forty_six_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x10692c0)?;
    let state = checkpoint_hex(&m.bytes[0x131d5f0..0x131d614]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_146_READY stop=010692c0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_forty_seven_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x10692e0)?;
    let state = checkpoint_hex(&m.bytes[0x131d5f0..0x131d618]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_147_READY stop=010692e0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_forty_eight_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x1069300)?;
    checkpoint_println!("STARTUP_CONSTRUCTOR_148_READY stop=01069300 stack={:08x} frame={:08x} eax={:08x} value={:08x} calls={}",
        m.stack, m.frame, m.eax, m.read32(0x131d6e0),
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_fifty_checkpoints() -> Result<(), String> {
    for variant in 0..2 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = 0x60000;
        if variant == 1 { m.allocation_fail_at = 0; }
        m.write32(0x1317f10, 1);
        m.write32(0x1317f18, 42);
        m.run(0x10694a0)?;
        let state = checkpoint_hex(&m.bytes[0x131d5f0..0x131d734]);
        let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
        let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
        let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
        checkpoint_println!("STARTUP_CONSTRUCTOR_150_READY variant={variant} stop=010694a0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} callbacks={callbacks} calls={}",
            m.stack, m.frame, m.eax, m.heap_next,
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_constructor_one_hundred_fifty_four_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x10695e0)?;
    let state = checkpoint_hex(&m.bytes[0x131d738..0x131d998]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_154_READY stop=010695e0 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_fifty_six_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x1069720)?;
    let state = checkpoint_hex(&m.bytes[0x131d99c..0x131d9e4]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_156_READY stop=01069720 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_sixty_four_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x10699a0)?;
    let state = checkpoint_hex(&m.bytes[0x131d9e8..0x131ded8]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_164_READY stop=010699a0 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_sixty_eight_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x1069b30)?;
    let state = checkpoint_hex(&m.bytes[0x131def8..0x131e0d8]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_168_READY stop=01069b30 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_seventy_eight_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x1069dc0)?;
    let state = checkpoint_hex(&m.bytes[0x131e400..0x131e978]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_178_READY stop=01069dc0 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_eighty_five_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x1069e80)?;
    let state = checkpoint_hex(&m.bytes[0x131e978..0x131ed28]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_185_READY stop=01069e80 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_one_hundred_eighty_seven_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x1069f20)?;
    let state = checkpoint_hex(&m.bytes[0x131ed28..0x131ee50]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_187_READY stop=01069f20 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_two_hundred_twenty_nine_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106a1c0)?;
    let state = checkpoint_hex(&m.bytes[0x131ed24..0x131eef4]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_229_READY stop=0106a1c0 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_two_hundred_thirty_three_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106a210)?;
    let state = checkpoint_hex(&m.bytes[0x131ed24..0x131f09c]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_233_READY stop=0106a210 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_two_hundred_sixty_seven_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106abb0)?;
    let state = checkpoint_hex(&m.bytes[0x131f0a0..0x13220b8]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_267_READY stop=0106abb0 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_two_hundred_sixty_eight_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106abf0)?;
    let state = checkpoint_hex(&m.bytes[0x13220c8..0x13220f4]);
    let registry = (0..3).map(|index| m.read32(0x131c580 + index * 4))
        .map(|value| format!("{value:08x}")).collect::<Vec<_>>().join(",");
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_268_READY stop=0106abf0 stack={:08x} frame={:08x} eax={:08x} next={:08x} registry={registry} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_two_hundred_eighty_four_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106aff0)?;
    let state = checkpoint_hex(&m.bytes[0x13220c8..0x13223d4]);
    let registry_object = m.read32(0x131c580);
    let registry = (0..3).map(|index| m.read32(registry_object + index * 4))
        .map(|value| format!("{value:08x}")).collect::<Vec<_>>().join(",");
    let registry_data = checkpoint_hex(&m.bytes[m.read32(registry_object) as usize..m.read32(registry_object + 4) as usize]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_284_READY stop=0106aff0 stack={:08x} frame={:08x} eax={:08x} next={:08x} registry_object={registry_object:08x} registry={registry} registry_data={registry_data} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_three_hundred_five_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106b550)?;
    let state = checkpoint_hex(&m.bytes[0x13223d8..0x1322e58]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_305_READY stop=0106b550 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_three_hundred_twenty_one_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106b900)?;
    let state = checkpoint_hex(&m.bytes[0x1322e5c..0x132371c]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_321_READY stop=0106b900 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_three_hundred_twenty_six_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106b9f0)?;
    let state = checkpoint_hex(&m.bytes[0x129ff7c..0x12a0020]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_326_READY stop=0106b9f0 stack={:08x} frame={:08x} eax={:08x} state={state} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_three_hundred_thirty_six_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106bcf0)?;
    let state = checkpoint_hex(&m.bytes[0x1323720..0x1323db0]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_336_READY stop=0106bcf0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_three_hundred_forty_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106bdb0)?;
    let state = checkpoint_hex(&m.bytes[0x1324028..0x13240c0]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_340_READY stop=0106bdb0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_three_hundred_forty_five_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106bee0)?;
    let state = checkpoint_hex(&m.bytes[0x13240c0..0x13242a0]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_345_READY stop=0106bee0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_three_hundred_fifty_four_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106c1b0)?;
    let state = checkpoint_hex(&m.bytes[0x13242b0..0x1324a00]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_354_READY stop=0106c1b0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_three_hundred_eighty_eight_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106c9a0)?;
    let state = checkpoint_hex(&m.bytes[0x1324ac0..0x1326000]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_388_READY stop=0106c9a0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_four_hundred_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106cce0)?;
    let state = checkpoint_hex(&m.bytes[0x1326000..0x1327000]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_400_READY stop=0106cce0 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_four_hundred_one_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106cd50)?;
    let state = checkpoint_hex(&m.bytes[0x12a7794..0x12a77a4]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_401_READY stop=0106cd50 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_four_hundred_sixteen_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106cf50)?;
    let mut state=checkpoint_hex(&m.bytes[0x128d970..0x128da00]);
    state.push_str(&checkpoint_hex(&m.bytes[0x1327000..0x1328000]));
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_416_READY stop=0106cf50 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_four_hundred_fifty_four_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106d860)?;
    let state = checkpoint_hex(&m.bytes[0x1326080..0x1328000]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_454_READY stop=0106d860 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_four_hundred_fifty_five_checkpoint() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    m.run(0x106d930)?;
    let state = checkpoint_hex(&m.bytes[0x1328000..0x1329000]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    checkpoint_println!("STARTUP_CONSTRUCTOR_455_READY stop=0106d930 stack={:08x} frame={:08x} eax={:08x} next={:08x} state={state} heap={heap} callbacks={callbacks} calls={}",
        m.stack, m.frame, m.eax, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn run_constructor_batch_checkpoint(number: u32, stop: u32) -> Result<(), String> {
    run_batch_state_checkpoint(
        &format!("STARTUP_CONSTRUCTOR_{number:03}_READY"),
        &number.to_string(),
        stop,
    )
}

fn run_post_cinit_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_CINIT_RETURNED", "post-cinit", 0xf22689)
}

fn run_wincmdln_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_WINCMDLN_RETURNED", "wincmdln", 0xf17cd7)
}

fn run_winmain_entry_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_WINMAIN_ENTERED", "winmain", 0x401140)
}

fn run_winmain_module_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_WINMAIN_MODULE_READY", "winmain-module", 0x401174)
}

fn run_winmain_handlers_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_WINMAIN_HANDLERS_READY", "winmain-handlers", 0x401179)
}

fn run_winmain_timer_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_WINMAIN_TIMER_READY", "winmain-timer", 0x40117e)
}

fn run_winmain_clock_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_WINMAIN_CLOCK_READY", "winmain-clock", 0x401183)
}

fn run_winmain_command_line_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_WINMAIN_COMMAND_LINE_READY", "winmain-command-line", 0x40118d)
}

fn run_winmain_subsystem_table_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_WINMAIN_SUBSYSTEM_TABLE_ENTERED", "winmain-subsystem-table", 0x4014a0)
}

fn run_winmain_first_subsystem_checkpoint() -> Result<(), String> {
    run_batch_state_checkpoint("STARTUP_WINMAIN_FIRST_SUBSYSTEM_ENTERED", "winmain-first-subsystem", 0xc3ce70)
}

fn run_batch_state_checkpoint(label: &str, dirty_selector: &str, stop: u32) -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    m.write32(0x1317f10, 1);
    m.write32(0x1317f18, 42);
    let track_dirty = std::env::var("OLDFRAME_VERIFY_DIRTY_CHECKPOINT")
        .ok()
        .is_some_and(|value| value == dirty_selector);
    let before = track_dirty.then(|| m.bytes.clone());
    m.dirty_baseline = track_dirty.then(Vec::new);
    m.run(stop).map_err(|error| format!("{label}: {error}"))?;
    let state = checkpoint_hex(&m.bytes[0x1327000..0x1328000]);
    let heap = checkpoint_hex(&m.bytes[0x80000..m.heap_next as usize]);
    let begin = m.read32(0x1359da8) ^ STARTUP_FIXTURE_POINTER_XOR;
    let end = m.read32(0x1359da4) ^ STARTUP_FIXTURE_POINTER_XOR;
    let callbacks = checkpoint_hex(&m.bytes[begin as usize..end as usize]);
    let before = m.dirty_baseline.as_ref().filter(|snapshot| !snapshot.is_empty()).or(before.as_ref());
    let dirty = before.map_or_else(|| "-".into(), |before| dirty_page_hashes(before, &m.bytes, m.stack as usize));
    let winmain = [0x134e354, 0x1319a2c, 0x13591c4, 0x1358c7c, 0x1358048,
        0x128d438, 0x1317f08, 0x1316960, 0x1316964, 0x1316968, 0x128cb34,
        0x131632c, 0x134da88, 0x13273a4, 0x132371c, 0x131a908, 0x131c7c4,
        0x13260e0, 0x132470c, 0x131e324, 0x131c7b0, 0x131c7b4, 0x131c7b8,
        0x1326929, 0x132409c, 0x131c98c, 0x1346494, 0x133a704,
        0x133daf4, 0x133b350, 0x1351cf1, 0x134dbbc, 0x134dfc2,
        0x1357f80, 0x134eb68, 0x134e358, 0x1351920, 0x13524ec,
        0x13524ce]
        .iter().map(|address| format!("{:08x}", m.read32(*address))).collect::<Vec<_>>().join(",");
    let local54 = checkpoint_hex(&m.bytes[m.stack as usize + 0x54..m.stack as usize + 0x74]);
    let args = checkpoint_hex(&m.bytes[m.stack as usize..m.stack as usize + 0x10]);
    let (arg0, arg0bytes) = if matches!(stop, 0x4014a0 | 0xc3ce70 | 0x6c5a20 | 0x5b4520 | 0x420ac0 | 0x4b8360 | 0x401560 | 0x654c00 | 0x5ee220 | 0x512c00 | 0x512db5 | 0x69a800 | 0x69a92d | 0x5d2c90 | 0x5d2d2c | 0x4bf010 | 0xb4c1f0 | 0x9ff2d0 | 0xd7f4c0 | 0xc3d340 | 0xc6bcd0 | 0xf132e0 | 0xcb0a70 | 0xd5de90 | 0xdd8c00 | 0xdcf660) {
        let pointer = m.read32(m.stack + 4);
        let bytes = checkpoint_hex(&m.bytes[pointer as usize..pointer as usize + 0x40]);
        (pointer, bytes)
    } else {
        (0, "-".into())
    };
    let eaxbytes = if stop == 0x401320 {
        checkpoint_hex(&m.bytes[m.eax as usize..m.eax as usize + 0x130])
    } else { "-".into() };
    checkpoint_println!("{label} stop={stop:08x} stack={:08x} frame={:08x} eax={:08x} ecx={:08x} esi={:08x} next={:08x} winmain={winmain} local54={local54} args={args} arg0={arg0:08x} arg0bytes={arg0bytes} eaxbytes={eaxbytes} state={state} heap={heap} callbacks={callbacks} dirty={dirty} calls={}",
        m.stack, m.frame, m.eax, m.ecx, m.esi, m.heap_next,
        checkpoint_calls(&m.calls));
    Ok(())
}

fn dirty_page_hashes(before: &[u8], after: &[u8], live_stack: usize) -> String {
    let detailed_page = std::env::var("OLDFRAME_VERIFY_DIRTY_PAGE")
        .ok().and_then(|value| usize::from_str_radix(value.trim_start_matches("0x"), 16).ok());
    crate::dirty_pages::dirty_page_hashes(before, after, live_stack, 0x1000, detailed_page)
}

fn run_seh_checkpoints() -> Result<(), String> {
    for stop in [0xf17be5, 0xf17c4d] {
        for variant in 0..6 {
            let previous = if variant & 1 == 0 {
                0xffffffff
            } else {
                0x18000
            };
            let mut m = seh_memory(variant, previous);
            m.run(stop)?;
            let head = m.read32(m.fs_base);
            if head != m.frame - 0x10
                || m.read32(head) != previous
                || m.read32(head + 4) != 0xf19540
            {
                return Err("SEH registration chain mismatch".into());
            }
            let snapshot = checkpoint_hex(&m.bytes[0x1ff70..0x20000]);
            checkpoint_println!("STARTUP_FRAME_READY stop={stop:08x} variant={variant:08x} previous={previous:08x} stack={:08x} frame={:08x} head={head:08x} snapshot={snapshot} calls={}", m.stack, m.frame,
                checkpoint_calls(&m.calls));
        }
    }
    Ok(())
}

fn run_runtime_checkpoints() -> Result<(), String> {
    for variant in 0..34 {
        let mut m = seh_memory(0, 0xffffffff);
        m.heap_result = if variant == 0 { 0 } else { 0x60000 };
        m.module_present = variant != 1;
        m.fls_mask = if variant >= 8 {
            if [9, 16, 18, 22, 27].contains(&variant) {
                0
            } else {
                15
            }
        } else if variant < 3 {
            15
        } else if variant == 3 {
            0
        } else {
            15 ^ (1 << (variant - 4))
        };
        m.tls_index = if variant == 10 { 0xffffffff } else { 7 };
        m.tls_success = variant != 11;
        m.thread_slot_failure = variant == 17 || variant == 18;
        m.allocation_failures = if variant == 20 { 1 } else { 0 };
        m.thread_set_success = variant != 23;
        m.allocation_fail_at = if variant == 25 { 2 } else { usize::MAX };
        m.stdio_variant = variant;
        m.lock_failure = if variant == 13 {
            1
        } else if variant == 14 {
            7
        } else if variant == 32 {
            15
        } else {
            usize::MAX
        };
        let stop = if variant == 33 {
            0xf21e59
        } else if variant >= 26 {
            0xf17c7c
        } else if variant == 25 {
            0xf17c7c
        } else if variant == 24 {
            0xf21e42
        } else if variant == 23 {
            0xf23011
        } else if variant >= 21 {
            0xf17c63
        } else if variant == 20 {
            0xf23011
        } else if variant == 19 {
            0xf22fe1
        } else if variant >= 17 {
            0xf23011
        } else if variant >= 15 {
            0xf22fcd
        } else if variant >= 12 {
            0xf22faa
        } else if variant >= 10 {
            0xf23016
        } else if variant >= 8 {
            0xf22fa5
        } else if variant == 0 {
            0xf17c56
        } else if variant == 1 {
            0xf22eb4
        } else {
            0xf22f41
        };
        m.run(stop)?;
        let state = [
            m.eax,
            m.read32(0x1358c78),
            m.read32(0x1358c68),
            m.read32(0x1358c6c),
            m.read32(0x1358c70),
            m.read32(0x1358c74),
            m.read32(0x1310ef4),
            m.tls_value,
            m.read32(0x1358d7c),
            m.read32(0x1358048),
            m.read32(0x1358c7c),
            m.read32(0x1358d90),
            m.read32(0x1358d68),
            m.read32(0x1358d6c),
            m.read32(0x1358d70),
            m.read32(0x1358d74),
            m.read32(0x1358d8c),
            m.read32(0x1310ef0),
            m.heap_next,
            m.allocation_calls as u32,
            m.tls_thread_value.unwrap_or(m.thread_value),
            m.read32(m.fs_base),
            m.read32(0x1359ca0),
            m.read32(0x1359c88),
        ]
        .iter()
        .map(|n| format!("{n:08x}"))
        .collect::<Vec<_>>()
        .join(",");
        let mut locks=checkpoint_hex(&m.bytes[0x1310d90..0x1310eb0]);
        locks.push_str(&checkpoint_hex(&m.bytes[0x13580b8..0x13580b8+36*24]));
        let mut thread=checkpoint_hex(&m.bytes[0x80000..0x80214]);
        thread.push_str(&checkpoint_hex(&m.bytes[0x1310f30..0x13116a0]));
        let files = checkpoint_hex(&m.bytes[0x80220..0x80a20]);
        checkpoint_println!("STARTUP_RUNTIME_READY variant={variant:08x} stop={stop:08x} stack={:08x} frame={:08x} state={state} locks={locks} thread={thread} files={files} calls={}", m.stack, m.frame,
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_allocator_checkpoints() -> Result<(), String> {
    // start, count, size, failures, retry timeout, new-handler flag, stop
    for (variant, (start, count, size, failures, retry, handler, stop)) in [
        (0xf3038d, 0, 123, 0, 0, 0, 0),
        (0xf3038d, 1, 32, 1, 0, 0, 0),
        (0xf3038d, 0xffffffff, 2, 0, 0, 0, 0xf303a5),
        (0xf3038d, 1, 32, 1, 0, 1, 0xf303e3),
        (0xf22053, 2, 16, 1, 2000, 0, 0),
        (0xf22053, 2, 16, 2, 1, 0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let mut m = seh_memory(0, 0xffffffff);
        m.allocation_failures = failures;
        m.write32(0x1358c78, m.heap_result);
        m.write32(0x1358208, retry);
        m.write32(0x1358d80, handler);
        m.bytes[0x80000..0x80400].fill(0xa5);
        for (n, value) in [0, count, size, 0x18000].into_iter().enumerate() {
            m.write32(INITIAL_STACK + n as u32 * 4, value);
        }
        m.run_from(start, stop)?;
        let heap = checkpoint_hex(&m.bytes[0x80000..0x80400]);
        checkpoint_println!("STARTUP_ALLOCATOR_READY variant={variant} eax={:08x} stack={:08x} error={:08x} next={:08x} attempts={} heap={heap} calls={}",
            m.eax, m.stack, m.read32(0x18000), m.heap_next, m.allocation_calls,
            checkpoint_calls(&m.calls));
    }
    Ok(())
}

fn run_locale_checkpoints() -> Result<(), String> {
    let mut m = seh_memory(0, 0xffffffff);
    let object = 0x70000;
    m.write32(object, 3);
    for (n, offset) in [0xb0, 0xb8, 0xb4, 0xc0].into_iter().enumerate() {
        let ptr = 0x70800 + n as u32 * 4;
        m.write32(object + offset, ptr);
        m.write32(ptr, 42);
    }
    for n in 0..6 {
        let field = object + 0x50 + n * 16;
        m.write32(field - 8, if n == 0 { 0x1311454 } else { 0 });
        m.write32(field - 4, if n == 2 { 0 } else { 1 });
        m.write32(field, if n == 1 { 0 } else { 0x70820 + n * 8 });
        m.write32(field + 4, if n == 3 { 0 } else { 0x70824 + n * 8 });
    }
    m.write32(object + 0xd4, 0x70a00);
    m.write32(INITIAL_STACK, 0);
    m.write32(INITIAL_STACK + 4, object);
    m.run_from(0xf25870, 0)?;
    let data = checkpoint_hex(&m.bytes[0x70000..0x71000]);
    checkpoint_println!(
        "STARTUP_LOCALE_READY eax={:08x} stack={:08x} data={data} calls={}",
        m.eax,
        m.stack,
        m.calls
            .iter()
            .map(|slot| format!("{slot:08x}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_dispatch_error_preserves_address_and_stack_context(){
        let mut m=Memory::new(true);
        let mut r=crate::guest::CpuState{esp:INITIAL_STACK,..Default::default()};
        for i in 0..9{m.write32(r.esp+4*i,0x1000+i);}
        m.observe_dispatch_state(0x401000,&r);
        let error=m.production_dispatch_error("unresolved startup address 0x401000".into());
        assert_eq!(error,format!("unresolved startup address 0x401000: esp={:#010x}; stack=0x00001000 0x00001001 0x00001002 0x00001003 0x00001004 0x00001005 0x00001006 0x00001007",r.esp));
        r.esp=u32::MAX;
        m.observe_dispatch_state(0x401004,&r);
        assert_eq!(m.production_dispatch_error("unresolved startup address 0x401004".into()),
            "unresolved startup address 0x401004: esp=0xffffffff; stack=unavailable; previous=0x00401000");
        assert_eq!(m.production_dispatch_error("other error".into()),"other error");
    }

    #[test]
    fn cookie_initialization_branches() {
        for (initial, entropy, expected, count) in [
            (0xbb40e64e, 0x12345678, 0x12345678, 5),
            (0x87654321, 0, 0x87654321, 0),
            (0xbb40e64e, 0xbb40e64e, 0xbb40e64f, 5),
            (0xbb40e64e, 0x1234, 0x57351234, 5),
            (0x1234, 0, 0x47110000, 5),
        ] {
            let (cookie, complement, stack, calls) = checkpoint(initial, entropy).unwrap();
            assert_eq!(
                (cookie, complement, stack, calls.len()),
                (expected, !expected, INITIAL_STACK, count)
            );
        }
    }

    #[test]
    fn fixture_thread_slots_and_last_error() {
        let mut m = Memory::new(false);
        let stack = INITIAL_STACK;
        let invoke = |m: &mut Memory, slot, args: &[u32]| {
            for (i, &value) in args.iter().enumerate() {
                m.write32(stack + i as u32 * 4, value);
            }
            m.import(slot, stack, 0).unwrap()
        };
        assert_eq!(invoke(&mut m, 0x10a70e0, &[123]), 0);
        assert_eq!(invoke(&mut m, 0x10a70dc, &[]), 123);
        assert_eq!(invoke(&mut m, 0x50010, &[9]), 0);
        assert_eq!(invoke(&mut m, 0x10a70dc, &[]), 0);
        assert_eq!(invoke(&mut m, 0x50020, &[9, 0x81000]), 1);
        assert_eq!(invoke(&mut m, 0x50010, &[9]), 0x81000);
        m.thread_set_success = false;
        assert_eq!(invoke(&mut m, 0x50020, &[9, 0x82000]), 0);
        assert_eq!(invoke(&mut m, 0x50010, &[9]), 0x81000);
        assert_eq!(invoke(&mut m, 0x10a72f0, &[7, 0x83000]), 1);
        assert_eq!(invoke(&mut m, 0x10a72ec, &[7]), 0x83000);
        assert_eq!(invoke(&mut m, 0x10a72ec, &[8]), 0);
        m.thread_set_success = true;
        assert_eq!(invoke(&mut m, 0x10a72f0, &[8, 0x84000]), 1);
        assert_eq!(invoke(&mut m, 0x10a72ec, &[8]), 0x84000);
        assert_eq!(invoke(&mut m, 0x50010, &[9]), 0x81000);
        assert_eq!(invoke(&mut m, 0x10a72ec, &[7]), 0x83000);
        m.write32(stack, 0xffffffff);
        assert!(m.import(0x10a72ec, stack, 0).is_err());
    }

    #[test]
    fn production_budget_override_is_bounded_and_accepts_hex() {
        assert_eq!(parse_production_startup_budget("4194304").unwrap(), 4194304);
        assert_eq!(parse_production_startup_budget("0x400000").unwrap(), 4194304);
        for value in ["0","524287","16777217","invalid"] {
            assert!(parse_production_startup_budget(value).is_err());
        }
    }

    #[test]
    fn repeat_dword_fill_matches_scalar_loop_and_preserves_budget() {
        let mut m = Memory::new(false);
        for count in [1, 2, 15, 257] {
            for start in [0x21000u32, 0x21001] {
                let mut r = crate::guest::CpuState { eax: start, ecx: start + count * 4,
                    edx: 0x20000, esi: 9, direction: true, carry: true, overflow: true,
                    sign: true, ..Default::default() };
                m.write32(r.edx, 0x1234abcd);
                assert_eq!(m.repeat_dword_fill(&mut r, count as usize * 5 - 1), None);
                assert_eq!(r.eax, start);
                assert_eq!(m.repeat_dword_fill(&mut r, count as usize * 5), Some(count as usize * 5));
                for address in (start..r.ecx).step_by(4) { assert_eq!(m.read32(address), 0x1234abcd); }
                assert_eq!(r.eax, r.ecx);
                assert_eq!(r.esi, 0x1234abcd);
                assert!(r.zero && r.parity && r.direction);
                assert!(!r.carry && !r.overflow && !r.sign);
            }
        }
        let mut r = crate::guest::CpuState { eax: 0x21000, ecx: 0x21008, edx: 0x21002,
            ..Default::default() };
        assert_eq!(m.repeat_dword_fill(&mut r, 100), None);
        r.edx = 0x20000;
        r.ecx = r.eax + 3;
        assert_eq!(m.repeat_dword_fill(&mut r, 100), None);
        r.ecx = u32::MAX;
        assert_eq!(m.repeat_dword_fill(&mut r, usize::MAX), None);
    }

    #[test]
    fn guest_memset_preserves_return_and_range() {
        let mut m = Memory::new(false);
        let stack = INITIAL_STACK;
        let destination = 0x21000;
        m.write32(stack, destination);
        m.write32(stack + 4, 0x1234);
        m.write32(stack + 8, 3);
        assert_eq!(m.guest_memset(stack).unwrap(), destination);
        assert_eq!(m.read32(destination), 0x00343434);
        m.write32(stack, u32::MAX);
        m.write32(stack + 8, 0);
        assert_eq!(m.guest_memset(stack).unwrap(), u32::MAX);
        m.write32(stack + 8, 1);
        assert!(m.guest_memset(stack).is_err());
    }

    #[test]
    fn guest_copy_bounds_and_preserves_observed_overlap() {
        let mut m = Memory::new(false);
        let stack = INITIAL_STACK;
        m.bytes[0x300..0x308].copy_from_slice(b"abcdefgh");
        for (index, value) in [0x302, 0x300, 6].into_iter().enumerate() {
            m.write32(stack + index as u32 * 4, value);
        }
        assert!(m.guest_copy(stack, false).is_err());
        assert_eq!(&m.bytes[0x300..0x308], b"abcdefgh");
        assert_eq!(m.guest_copy(stack, true).unwrap(), 0x302);
        assert_eq!(&m.bytes[0x300..0x308], b"ababcdef");
        m.write32(stack + 4, u32::MAX - 1);
        assert!(m.guest_copy(stack, true).is_err());
        m.write32(stack + 8, 0);
        assert_eq!(m.guest_copy(stack, false).unwrap(), 0x302);
        for (index, value) in [0x310, 0x300, 8].into_iter().enumerate() {
            m.write32(stack + index as u32 * 4, value);
        }
        assert_eq!(m.guest_copy(stack, false).unwrap(), 0x310);
        assert_eq!(&m.bytes[0x310..0x318], b"ababcdef");
    }

    #[test]
    fn checkpoint_hex_matches_original_formatting() {
        let bytes: Vec<u8> = (0..=255).collect();
        let expected = bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        assert_eq!(checkpoint_hex(&bytes), expected);
        assert!(checkpoint_hex(&[]).is_empty());
        let slots=[0,1,0x1234abcd,u32::MAX];
        assert_eq!(checkpoint_calls(&slots),slots.iter().map(|slot|format!("{slot:08x}")).collect::<Vec<_>>().join(","));
        assert!(checkpoint_calls(&[]).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn production_copy_matches_fixture_overlap_behavior() {
        let stack = INITIAL_STACK;
        let mut m = Memory::new(true);
        for slot in [0xf17d50, 0xf18440] {
            for (destination, source, expected) in [
                (0x302, 0x300, b"ababcdef"),
                (0x300, 0x302, b"cdefghgh"),
                (0x300, 0x300, b"abcdefgh"),
            ] {
                m.bytes[0x300..0x308].copy_from_slice(b"abcdefgh");
                m.write32(stack, destination);
                m.write32(stack + 4, source);
                m.write32(stack + 8, 6);
                assert_eq!(m.import(slot, stack, 0).unwrap(), destination);
                assert_eq!(&m.bytes[0x300..0x308], expected);
            }
            m.write32(stack + 4, u32::MAX - 1);
            assert!(m.import(slot, stack, 0).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn production_strchr_preserves_guest_pointer_and_low_byte_contract() {
        let mut m = Memory::new(true);
        let input = 0x300u32;
        m.bytes[input as usize..input as usize + 8].copy_from_slice(b"a/b/\xff\0/z");
        m.write32(INITIAL_STACK, input);
        for (needle, expected) in [(0x2f, input + 1), (0x12f, input + 1),
            (u32::MAX, input + 4), (0, input + 5), (0x100, input + 5), (b'z' as u32, 0)] {
            m.write32(INITIAL_STACK + 4, needle);
            assert_eq!(m.import(0xf18ad0, INITIAL_STACK, 0).unwrap(), expected);
        }
        assert_eq!(&m.bytes[input as usize..input as usize + 8], b"a/b/\xff\0/z");
    }

    #[cfg(windows)]
    #[test]
    fn production_toupper_is_bounded_to_the_observed_c_locale_contract() {
        let mut m = Memory::new(true);
        for (value, expected) in [(b'D' as u32, b'D' as u32), (b'z' as u32, b'Z' as u32),
            (0xff, 0xff), (u32::MAX, u32::MAX)] {
            m.write32(INITIAL_STACK, value);
            assert_eq!(m.import(0xf18dd7, INITIAL_STACK, 0).unwrap(), expected);
        }
        m.write32(INITIAL_STACK, 0x100);
        assert!(m.import(0xf18dd7, INITIAL_STACK, 0).is_err());
        m.write32(INITIAL_STACK, b'a' as u32);
        m.write32(0x1358ca4, 1);
        assert!(m.import(0xf18dd7, INITIAL_STACK, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_tolower_is_bounded_to_the_observed_c_locale_contract() {
        let mut m = Memory::new(true);
        for (value, expected) in [(b'D' as u32, b'd' as u32), (b'z' as u32, b'z' as u32),
            (0xff, 0xff), (u32::MAX, u32::MAX)] {
            m.write32(INITIAL_STACK, value);
            assert_eq!(m.import(0xf18f18, INITIAL_STACK, 0).unwrap(), expected);
        }
        m.write32(INITIAL_STACK, 0x100);
        assert!(m.import(0xf18f18, INITIAL_STACK, 0).is_err());
        m.write32(INITIAL_STACK, b'A' as u32);
        m.write32(0x1358ca4, 1);
        assert!(m.import(0xf18f18, INITIAL_STACK, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_thread_name_marshals_guest_text() {
        let mut m = Memory::new(true);
        let name = b"Oldframe test worker\0";
        m.bytes[0x300..0x300 + name.len()].copy_from_slice(name);
        m.write32(INITIAL_STACK, 0x300);
        assert_eq!(m.import(0x4482b0, INITIAL_STACK, 0).unwrap(), 0);
        m.bytes[0x300..0x300 + 1024].fill(b'x');
        assert!(m.import(0x4482b0, INITIAL_STACK, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_shell_folder_path_uses_guest_utf16_storage() {
        let mut m = Memory::new(true);
        let destination = 0x300u32;
        for (offset, value) in [(0, 0), (4, 0x1c), (8, 0), (12, 0), (16, destination)] {
            m.write32(INITIAL_STACK + offset, value);
        }
        assert_eq!(m.import(0x10a7378, INITIAL_STACK, 0).unwrap(), 0);
        let path = m.production_wide_string(destination).unwrap();
        assert!(path.len() > 1);
        assert_eq!(path.last(), Some(&0));
        m.write32(INITIAL_STACK + 8, 1);
        assert!(m.import(0x10a7378, INITIAL_STACK, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_file_path_imports_marshal_guest_utf16() {
        use std::os::windows::ffi::OsStrExt;
        let mut m=Memory::new(true);
        let path:Vec<u16>=std::env::current_exe().unwrap().as_os_str().encode_wide().chain([0]).collect();
        for (index,word) in path.iter().enumerate(){m.write16(0x300+index as u32*2,u32::from(*word));}
        m.write32(INITIAL_STACK,0x300);
        assert_ne!(m.import(0x10a70ac,INITIAL_STACK,0).unwrap(),u32::MAX);
        m.write32(INITIAL_STACK+4,1);
        assert!(m.import(0x10a70c0,INITIAL_STACK,0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn fixture_concat_two_strings_matches_layout(){
        let mut m=Memory::new(false);
        let stack=INITIAL_STACK;
        let (left,right,dest)=(0x300u32,0x340u32,0x380u32);
        for (a,b) in [(&b""[..],&b""[..]),(&b"abc"[..],&b"def"[..]),
            (&b"12345678"[..],&b"1234567"[..]),(&b"12345678"[..],&b"12345678"[..]),
            (&b"a\0b"[..],&b"c\0d"[..])]{
            for (object,bytes) in [(left,a),(right,b)]{
                m.write32(object,object+12);
                m.write32(object+4,bytes.len() as u32);
                m.write32(object+8,15);
                let start=(object+12) as usize;
                m.bytes[start..start+bytes.len()].copy_from_slice(bytes);
                m.bytes[start+bytes.len()]=0;
            }
            for (i,value) in [dest,left,right].into_iter().enumerate(){m.write32(stack+4*i as u32,value);}
            assert_eq!(m.import(0x415e10,stack,0).unwrap(),dest);
            let pointer=m.read32(dest);
            let length=(a.len()+b.len()) as u32;
            assert_eq!(m.read32(dest+4),length);
            assert_eq!(m.read32(dest+8),length.max(15));
            assert_eq!(pointer==dest+12,length<=15);
            assert_eq!(&m.bytes[pointer as usize..(pointer+length) as usize], [a,b].concat().as_slice());
            assert_eq!(m.read8(pointer+length),0);
        }
    }

    #[cfg(windows)]
    #[test]
    fn production_registry_lower_bound_preserves_fixture_ordering() {
        for production in [false,true] {
            let mut m = Memory::new(production);
            let stack = INITIAL_STACK;
            let begin = 0x300u32;
            let output = 0x350u32;
            let key_ref = 0x360u32;
            let key = 0x400u32;
            m.write32(key_ref,key);
            for (i,(a,b)) in [(b'a',b'a'),(b'a',b'c'),(b'c',b'a'),(b'c',b'a')].into_iter().enumerate() {
                let entry=0x500+i as u32*16;
                let text=0x600+i as u32*4;
                m.write32(begin+i as u32*4,entry);
                m.write32(entry+4,text);
                m.write32(entry+8,text+2);
                m.write8(text,u32::from(a)); m.write8(text+1,0);
                m.write8(text+2,u32::from(b)); m.write8(text+3,0);
            }
            m.write32(key+4,0x700); m.write32(key+8,0x702);
            m.write32(stack,output); m.write32(stack+4,begin);
            m.write32(stack+12,key_ref);
            m.write32(output+4,0x12345678);
            for (count,a,b,expected) in [(0,b'z',b'z',0),(4,b'a',b'a',0),
                (4,b'a',b'b',1),(4,b'a',b'c',1),(4,b'b',b'a',2),
                (4,b'c',b'a',2),(4,b'z',b'z',4)] {
                m.write32(stack+8,begin+count*4);
                m.write8(0x700,u32::from(a)); m.write8(0x701,0);
                m.write8(0x702,u32::from(b)); m.write8(0x703,0);
                assert_eq!(m.import(0x4a4ec0,stack,0).unwrap(),output);
                assert_eq!(m.read32(output),begin+expected*4);
                assert_eq!(m.read32(output+4),0x12345678);
            }
            m.write32(stack+8,begin-4);
            assert!(m.import(0x4a4ec0,stack,0).is_err());
            m.write32(stack+8,begin+1);
            assert!(m.import(0x4a4ec0,stack,0).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn production_bounded_copy_matches_fixture_contract() {
        let stack = INITIAL_STACK;
        let mut fixture = Memory::new(false);
        let mut production = Memory::new(true);
        for (destination, capacity, source, expected) in [
            (0x310, 0, 0x300, 0), (0x310, 1, 0x300, 0),
            (0x310, 4, 0x300, 3), (0x310, 12, 0x300, 6),
            (0x302, 5, 0x300, 4), (0x300, 7, 0x300, 6),
        ] {
            for m in [&mut fixture, &mut production] {
                m.bytes[0x300..0x320].fill(0xcc);
                m.bytes[0x300..0x307].copy_from_slice(b"abcdef\0");
                m.write32(stack, destination);
                m.write32(stack+4, capacity);
                m.write32(stack+8, source);
                assert_eq!(m.import(0x43fd40,stack,0).unwrap(), expected);
            }
            assert_eq!(fixture.bytes[0x300..0x320], production.bytes[0x300..0x320]);
            if capacity != 0 { assert_eq!(production.read8(destination+expected),0); }
        }
        production.write32(stack, u32::MAX);
        production.write32(stack+4, 8);
        production.write32(stack+8, 0x300);
        assert!(production.import(0x43fd40,stack,0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_timer_caps_match_winmm_and_preserve_guest_neighbors() {
        #[link(name = "winmm")]
        extern "system" {
            fn timeGetDevCaps(caps: *mut u32, size: u32) -> u32;
        }
        let mut expected = [0u32; 2];
        let result = unsafe { timeGetDevCaps(expected.as_mut_ptr(), 8) };
        let mut m = Memory::new(true);
        let destination = 0x22000u32;
        m.write32(INITIAL_STACK, destination);
        m.write32(INITIAL_STACK + 4, 8);
        m.write32(destination - 4, 0x11223344);
        m.write64(destination, u64::MAX);
        m.write32(destination + 8, 0x55667788);
        assert_eq!(m.import(0x10a7558, INITIAL_STACK, 0).unwrap(), result);
        if result == 0 {
            assert_eq!(m.read32(destination), expected[0]);
            assert_eq!(m.read32(destination + 4), expected[1]);
            m.write32(INITIAL_STACK, expected[0]);
            let begin = m.import(0x10a756c, INITIAL_STACK, 0).unwrap();
            assert_eq!(m.production_timer_periods.len(), usize::from(begin == 0));
        } else {
            assert_eq!(m.read64(destination), u64::MAX);
        }
        assert_eq!(m.read32(destination - 4), 0x11223344);
        assert_eq!(m.read32(destination + 8), 0x55667788);
        m.write32(INITIAL_STACK, destination);
        m.write32(INITIAL_STACK + 4, 4);
        assert!(m.import(0x10a7558, INITIAL_STACK, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_timer_frequency_matches_host_api_and_preserves_neighbors() {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn QueryPerformanceFrequency(value: *mut i64) -> i32;
        }
        let mut expected = 0i64;
        let result = unsafe { QueryPerformanceFrequency(&mut expected) };
        let mut m = Memory::new(true);
        let destination = 0x22000u32;
        m.write32(INITIAL_STACK, destination);
        m.write32(destination - 4, 0x11223344);
        m.write64(destination, u64::MAX);
        m.write32(destination + 8, 0x55667788);
        assert_eq!(m.import(0x10a7128, INITIAL_STACK, 0).unwrap(), result as u32);
        assert_eq!(m.read64(destination), expected as u64);
        assert_eq!(m.read32(destination - 4), 0x11223344);
        assert_eq!(m.read32(destination + 8), 0x55667788);
    }

    #[cfg(windows)]
    #[test]
    fn production_thread_slots_and_last_error() {
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        let invoke = |m: &mut Memory, slot, args: &[u32]| {
            for (i, &value) in args.iter().enumerate() {
                m.write32(stack + i as u32 * 4, value);
            }
            m.import(slot, stack, 0).unwrap()
        };
        let tls = invoke(&mut m, 0x10a7088, &[]);
        let fls = invoke(&mut m, 0x50000, &[0]);
        assert_ne!(tls, u32::MAX);
        assert_ne!(fls, u32::MAX);
        assert_eq!(invoke(&mut m, 0x10a70e0, &[123]), 0);
        assert_eq!(invoke(&mut m, 0x10a70dc, &[]), 123);
        assert_eq!(invoke(&mut m, 0x10a72ec, &[tls]), 0);
        assert_eq!(invoke(&mut m, 0x10a70dc, &[]), 0);
        assert_ne!(invoke(&mut m, 0x10a72f0, &[tls, 0x81000]), 0);
        assert_ne!(invoke(&mut m, 0x50020, &[fls, 0x82000]), 0);
        assert_eq!(invoke(&mut m, 0x10a72ec, &[tls]), 0x81000);
        assert_eq!(invoke(&mut m, 0x50010, &[fls]), 0x82000);
        assert_ne!(invoke(&mut m, 0x10a72f4, &[tls]), 0);
        assert_ne!(invoke(&mut m, 0x50030, &[fls]), 0);
        assert!(m.production_tls_indices.is_empty());
        assert!(m.production_fls_indices.is_empty());
    }

    #[test]
    fn create_thread_contract_preserves_pe32_arguments_and_thread_id() {
        let stack=INITIAL_STACK;
        let thread_id=0x22000;
        let args=[0,0x10000,0xf1cb73,0x81000,4,thread_id];
        let mut fixture=Memory::new(false);
        for (index,value) in args.into_iter().enumerate(){fixture.write32(stack+index as u32*4,value);}
        assert_eq!(fixture.import(0x10a70f4,stack,0).unwrap(),0x70006);
        assert_eq!(fixture.read32(thread_id),0x1234);
        fixture.write32(stack,0x70006);fixture.write32(stack+4,1);
        assert_eq!(fixture.import(0x10a71b0,stack,0).unwrap(),1);
        assert_eq!(fixture.import(0x10a71ac,stack,0).unwrap(),1);
        let name_data=0x22100;
        for (index,value) in [0x1000,0x22200,0x1234,0].into_iter().enumerate(){fixture.write32(name_data+index as u32*4,value);}
        for (index,byte) in b"ServerFramework\0".iter().copied().enumerate(){fixture.write8(0x22200+index as u32,byte.into());}
        for (index,value) in [0x406d1388,0,4,name_data].into_iter().enumerate(){fixture.write32(stack+index as u32*4,value);}
        assert_eq!(fixture.import(0x10a71b4,stack,0).unwrap(),0);
        let mut production=Memory::new(true);
        for (index,value) in args.into_iter().enumerate(){production.write32(stack+index as u32*4,value);}
        let token=production.import(0x10a70f4,stack,0).unwrap();
        let thread=&production.production_guest_threads[0];
        assert_eq!((thread.token,thread.id,thread.start,thread.parameter),(token,0x10000,0xf1cb73,0x81000));
        assert_eq!((thread.stack_base,thread.stack_size,thread.state.esp),(0x3f0000,0x10000,0x3ffff8));
        assert_eq!((production.read32(thread.state.esp),production.read32(thread.state.esp+4)),(0,0x81000));
        production.write32(stack,token);production.write32(stack+4,u32::MAX);
        assert_eq!(production.import(0x10a71b0,stack,0).unwrap(),1);
        assert_eq!(production.import(0x10a71ac,stack,0).unwrap(),1);
        assert_eq!(production.import(0x10a71ac,stack,0).unwrap(),0);
        production.write32(stack+4,0);
        assert_eq!(production.import(0x10a7134,stack,0).unwrap(),258);
        production.write32(stack+4,u32::MAX);
        assert!(production.import(0x10a7134,stack,0).unwrap_err().contains("unresolved guest-thread wait"));
        for (index,value) in [0x1000,0x22200,0x10000,0].into_iter().enumerate(){production.write32(name_data+index as u32*4,value);}
        for (index,byte) in b"ServerFramework\0".iter().copied().enumerate(){production.write8(0x22200+index as u32,byte.into());}
        for (index,value) in [0x406d1388,0,4,name_data].into_iter().enumerate(){production.write32(stack+index as u32*4,value);}
        assert_eq!(production.import(0x10a71b4,stack,0).unwrap(),0);
        let thread=&production.production_guest_threads[0];
        assert_eq!((thread.priority,thread.suspend_count,thread.handle_open,thread.name.as_deref()),(-1,0,true,Some("ServerFramework")));
        production.write32(stack,token);
        assert_eq!(production.import(0x10a70d4,stack,0).unwrap(),1);
        assert!(!production.production_guest_threads[0].handle_open);
        assert_eq!(production.import(0x10a7134,stack,0).unwrap(),u32::MAX);
        assert_eq!(production.import(0x10a70dc,stack,0).unwrap(),6);
    }

    #[test]
    fn translated_state_entry_preserves_caller_owned_pe32_registers() {
        let mut memory=Memory::new(false);
        memory.load_image();
        let mut state=crate::guest::CpuState{eax:0x11223344,ecx:0x55667788,esp:0x33000,..Default::default()};
        translated::run_state(&mut memory,0xf1cb73,0xf1cb75,&mut state).unwrap();
        assert_eq!(state.eax,0x11223344);
        assert_eq!(state.ecx,0x55667788);
        assert_eq!(state.esp,0x33000);
        assert_eq!(memory.stack,0x33000);
    }

    #[test]
    fn translated_step_preserves_independent_guest_pcs_and_registers(){
        let mut memory=Memory::new(false);
        memory.load_image();
        let mut first=crate::guest::CpuState{eax:0x11223344,edi:0x12345678,esp:0x33000,..Default::default()};
        let mut second=crate::guest::CpuState{eax:0x87654321,edi:0x55667788,esp:0x35000,..Default::default()};
        let (mut first_pc,mut second_pc)=(0xf1cb73,0xf1cb73);
        assert!(!translated::step_state(&mut memory,&mut first_pc,0xf1cb75,&mut first).unwrap());
        assert_eq!((first_pc,second_pc),(0xf1cb75,0xf1cb73));
        assert!(!translated::step_state(&mut memory,&mut second_pc,0xf1cb75,&mut second).unwrap());
        assert_eq!((first_pc,second_pc),(0xf1cb75,0xf1cb75));
        assert!(translated::step_state(&mut memory,&mut first_pc,0xf1cb75,&mut first).unwrap());
        assert_eq!((first.eax,first.edi,first.esp),(0x11223344,0x12345678,0x33000));
        assert!(translated::step_state(&mut memory,&mut second_pc,0xf1cb75,&mut second).unwrap());
        assert_eq!((second.eax,second.edi,second.esp),(0x87654321,0x55667788,0x35000));
    }

    #[test]
    fn production_u32_vector_insert_covers_spare_and_growth_paths(){
        let stack=INITIAL_STACK;
        let object=0x300;
        let source=0x380;
        let mut m=Memory::new(true);
        let begin=m.production_allocate(12,false).unwrap();
        for (index,value) in [1,3].into_iter().enumerate(){m.write32(begin + index as u32 * 4,value);}
        for (offset,value) in [begin,begin + 8,begin + 12].into_iter().enumerate(){m.write32(object + offset as u32 * 4,value);}
        m.write32(source,2);
        for (offset,value) in [begin + 4,1,source].into_iter().enumerate(){m.write32(stack + offset as u32 * 4,value);}
        m.production_vector_insert_u32(stack,object).unwrap();
        assert_eq!((0..3).map(|index|m.read32(begin + index * 4)).collect::<Vec<_>>(),[1,2,3]);
        m.write32(source,4);
        for (offset,value) in [begin + 12,1,source].into_iter().enumerate(){m.write32(stack + offset as u32 * 4,value);}
        m.production_vector_insert_u32(stack,object).unwrap();
        assert_ne!(m.read32(object),begin);
        let grown=m.read32(object);
        assert_eq!((0..4).map(|index|m.read32(grown + index * 4)).collect::<Vec<_>>(),[1,2,3,4]);
        assert!(!m.production_allocations.contains_key(&begin));
    }

    #[test]
    fn production_byte_vector_insert_covers_spare_and_growth_paths(){
        let(stack,object,source)=(INITIAL_STACK,0x300,0x380);
        let mut m=Memory::new(true);
        let begin=m.production_allocate(3,false).unwrap();
        m.write8(begin,1);m.write8(begin + 1,3);
        for (offset,value) in [begin,begin + 2,begin + 3].into_iter().enumerate(){m.write32(object + offset as u32 * 4,value);}
        m.write8(source,2);
        for (offset,value) in [begin + 1,1,source].into_iter().enumerate(){m.write32(stack + offset as u32 * 4,value);}
        m.production_vector_insert_u8(stack,object).unwrap();
        assert_eq!(&m.bytes[begin as usize..begin as usize + 3],[1,2,3]);
        m.write8(source,4);
        for (offset,value) in [begin + 3,1,source].into_iter().enumerate(){m.write32(stack + offset as u32 * 4,value);}
        m.production_vector_insert_u8(stack,object).unwrap();
        let grown=m.read32(object);
        assert_ne!(grown,begin);
        assert_eq!(&m.bytes[grown as usize..grown as usize + 4],[1,2,3,4]);
        assert!(!m.production_allocations.contains_key(&begin));
    }

    #[test]
    fn production_vector_insert_preserves_aliased_source(){
        let(stack,object)=(INITIAL_STACK,0x300);
        let mut m=Memory::new(true);
        let begin=m.production_allocate(24,false).unwrap();
        for (index,value) in [1,2,3,4].into_iter().enumerate(){m.write32(begin + index as u32*4,value);}
        for (offset,value) in [begin,begin+16,begin+24].into_iter().enumerate(){m.write32(object+offset as u32*4,value);}
        for (offset,value) in [begin+4,2,begin+8].into_iter().enumerate(){m.write32(stack+offset as u32*4,value);}
        m.production_vector_insert_u32(stack,object).unwrap();
        assert_eq!((0..6).map(|i|m.read32(begin+i*4)).collect::<Vec<_>>(),[1,3,4,2,3,4]);
        for (offset,value) in [begin,2,begin+16].into_iter().enumerate(){m.write32(stack+offset as u32*4,value);}
        m.production_vector_insert_u32(stack,object).unwrap();
        let grown=m.read32(object);
        assert_ne!(grown,begin);
        assert_eq!((0..8).map(|i|m.read32(grown+i*4)).collect::<Vec<_>>(),[3,4,1,3,4,2,3,4]);
        assert!(!m.production_allocations.contains_key(&begin));
    }

    #[test]
    fn production_handle_tokens_do_not_alias_after_release(){
        let mut m=Memory::new(true);
        let first=m.production_handle_token(123);
        let second=m.production_handle_token(456);
        m.production_handles.retain(|(token,_)|*token!=first);
        let third=m.production_handle_token(789);
        assert_ne!(third,first);
        assert_ne!(third,second);
        assert!(m.production_host_handle(first).is_err());
        assert_eq!(m.production_host_handle(second).unwrap(),456);
        assert_eq!(m.production_host_handle(third).unwrap(),789);
    }

    #[cfg(windows)]
    #[test]
    fn production_inherited_descriptors_preserve_flags_and_guest_handle_width() {
        let mut m = Memory::new(true);
        assert!(m.production_inherited_file_block(&u32::MAX.to_le_bytes()).is_err());
        for width in [4, 8] {
            let mut data = vec![3, 0, 0, 0, 0x81, 0, 0];
            for handle in [0x1234i64, -1, -2] {
                data.extend_from_slice(&handle.to_le_bytes()[..width]);
            }
            let (pointer, size) = m.production_inherited_file_block(&data).unwrap();
            assert_eq!(size, 19);
            assert_eq!(&m.bytes[pointer as usize..pointer as usize + 7], &data[..7]);
            assert_eq!(m.production_host_handle(m.read32(pointer + 7)).unwrap(), 0x1234);
            assert_eq!(m.read32(pointer + 11), u32::MAX);
            assert_eq!(m.read32(pointer + 15), u32::MAX - 1);
            data.pop();
            assert!(m.production_inherited_file_block(&data).is_err());
        }
        #[cfg(target_pointer_width = "64")]
        {
            let mut data = vec![1, 0, 0, 0, 1];
            let handle = 0x1_0000_1234i64;
            data.extend_from_slice(&handle.to_le_bytes());
            let (pointer, size) = m.production_inherited_file_block(&data).unwrap();
            assert_eq!(size, 9);
            assert_eq!(m.production_host_handle(m.read32(pointer + 5)).unwrap(), handle as isize);
        }
    }

    #[cfg(windows)]
    #[test]
    fn production_system_info_uses_pe32_layout_and_address_range() {
        let mut headers = translated::PE_HEADERS.to_vec();
        let pe = u32::from_le_bytes(headers[0x3c..0x40].try_into().unwrap()) as usize;
        headers[pe + 22] &= !0x20;
        assert_eq!(pe32_maximum_application_address(&headers), 0x7ffeffff);
        headers[pe + 22] |= 0x20;
        assert_eq!(pe32_maximum_application_address(&headers), 0xfffeffff);

        let mut m = Memory::new(true);
        let output = 0x300u32;
        m.write32(INITIAL_STACK, output);
        m.bytes[output as usize - 4..output as usize + 40].fill(0xa5);
        assert_eq!(m.import(0x10a70d0, INITIAL_STACK, 0).unwrap(), 0);
        assert_eq!(m.read32(output - 4), 0xa5a5a5a5);
        assert_eq!(m.read32(output), 0);
        assert_eq!(m.read32(output + 4), 4096);
        assert!(m.read32(output + 8) <= m.read32(output + 12));
        assert!(m.read32(output + 12) <= pe32_maximum_application_address(translated::PE_HEADERS));
        assert!(m.read32(output + 20) <= 32);
        assert_eq!(m.read32(output + 36), 0xa5a5a5a5);
    }

    #[cfg(windows)]
    #[test]
    fn production_long_path_matches_native_success_short_buffer_and_failure() {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLongPathNameW(input: *const u16, output: *mut u16, capacity: u32) -> u32;
            fn GetLastError() -> u32;
            fn SetLastError(error: u32);
        }
        let mut m = Memory::new(true);
        let input = 0x300u32;
        let output = 0x3000u32;
        let executable = std::env::current_exe().unwrap();
        // A child of an existing regular executable file cannot exist.
        let missing = executable.join("oldframe-missing-child");
        for (path, capacity) in [(&executable, 4096u32), (&executable, 2), (&missing, 4096)] {
            let source: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
            for (i, unit) in source.iter().enumerate() {
                m.write16(input + i as u32 * 2, u32::from(*unit));
            }
            let mut native = vec![0xa5a5u16; capacity as usize];
            let end = output + capacity * 2;
            m.bytes[output as usize - 4..end as usize + 4].fill(0xa5);
            for (i, value) in [input, output, capacity].into_iter().enumerate() {
                m.write32(INITIAL_STACK + i as u32 * 4, value);
            }
            unsafe { SetLastError(0) };
            let expected = unsafe { GetLongPathNameW(source.as_ptr(), native.as_mut_ptr(), capacity) };
            let expected_error = unsafe { GetLastError() };
            unsafe { SetLastError(0) };
            let actual = m.import(0x10a70b4, INITIAL_STACK, 0).unwrap();
            let actual_error = unsafe { GetLastError() };
            assert_eq!(actual, expected);
            if expected == 0 {
                assert_eq!(actual_error, expected_error);
            }
            if path == &missing {
                assert_eq!(actual, 0);
            } else if capacity == 2 {
                assert!(actual > capacity);
            } else {
                assert!(actual > 0 && actual < capacity);
            }
            for (i, unit) in native.iter().enumerate() {
                assert_eq!(m.read16(output + i as u32 * 2), u32::from(*unit));
            }
            assert_eq!(m.read32(output - 4), 0xa5a5a5a5);
            assert_eq!(m.read32(end), 0xa5a5a5a5);
        }
    }

    #[cfg(windows)]
    #[test]
    fn production_full_path_preserves_utf16_width_and_required_capacity() {
        let mut m = Memory::new(true);
        let input = 0x300u32;
        let output = 0x500u32;
        let capacity = 260u32;
        let source = "C:\\oldframe\\..\\test-\u{00e4}.txt";
        for (i, unit) in source.encode_utf16().chain(std::iter::once(0)).enumerate() {
            m.write16(input + i as u32 * 2, u32::from(unit));
        }
        m.bytes[output as usize - 4..(output + capacity * 2 + 4) as usize].fill(0xa5);
        for (i, value) in [input, capacity, output, 0].into_iter().enumerate() {
            m.write32(INITIAL_STACK + i as u32 * 4, value);
        }
        let count = m.import(0x10a70b8, INITIAL_STACK, 0).unwrap();
        let expected: Vec<u16> = "C:\\test-\u{00e4}.txt".encode_utf16().collect();
        assert_eq!(count as usize, expected.len());
        assert_eq!(m.production_wide_string(output).unwrap(), expected.into_iter().chain([0]).collect::<Vec<_>>());
        assert_eq!(m.read32(output - 4), 0xa5a5a5a5);
        assert_eq!(m.read32(output + capacity * 2), 0xa5a5a5a5);
        // Windows may report a larger required capacity before normalizing
        // dot segments when the supplied buffer is too small. Compare the
        // actual native API result rather than assuming count + 1.
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFullPathNameW(input: *const u16, capacity: u32, output: *mut u16,
                file_part: *mut *mut u16) -> u32;
        }
        let source_wide: Vec<u16> = source.encode_utf16().chain([0]).collect();
        let mut native = [m.read16(output) as u16, m.read16(output + 2) as u16];
        let required = unsafe { GetFullPathNameW(source_wide.as_ptr(), 2, native.as_mut_ptr(), std::ptr::null_mut()) };
        assert!(required > 2);
        m.write32(INITIAL_STACK + 4, 2);
        m.write32(output + 4, 0x12345678);
        assert_eq!(m.import(0x10a70b8, INITIAL_STACK, 0).unwrap(), required);
        assert_eq!(m.read32(output + 4), 0x12345678);
        assert_eq!(m.read32(output - 4), 0xa5a5a5a5);
        // Retry using the capacity reported by the host. It must suffice for
        // the complete normalized path, even if it exceeds the final length.
        assert!(required <= capacity);
        m.write32(INITIAL_STACK + 4, required);
        assert_eq!(m.import(0x10a70b8, INITIAL_STACK, 0).unwrap(), count);
        assert_eq!(m.production_wide_string(output).unwrap(), "C:\\test-\u{00e4}.txt".encode_utf16().chain([0]).collect::<Vec<_>>());
        assert_eq!(m.read32(output + capacity * 2), 0xa5a5a5a5);
        m.write32(INITIAL_STACK + 12, 0x800);
        assert!(m.import(0x10a70b8, INITIAL_STACK, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_common_controls_resolves_native_function_and_preserves_guest_structure() {
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        let name = 0x300u32;
        let procedure = 0x18000u32;
        let input = 0x400u32;
        for (i, unit) in "comctl32.dll\0".encode_utf16().enumerate() {
            m.write16(name + i as u32 * 2, u32::from(unit));
        }
        m.write32(stack, name);
        let module = m.import(0x10a70d8, stack, 0).unwrap();
        assert_ne!(module, 0);
        let api = b"InitCommonControlsEx\0";
        m.bytes[procedure as usize..procedure as usize + api.len()].copy_from_slice(api);
        m.write32(stack, module);
        m.write32(stack + 4, procedure);
        assert_eq!(m.import(0x10a70a8, stack, 0).unwrap(), 0x50090);
        m.write32(input - 4, 0xa5a5a5a5);
        m.write32(input, 8);
        m.write32(input + 4, 0x6ff);
        m.write32(input + 8, 0xa5a5a5a5);
        m.write32(stack, input);
        assert_ne!(m.import(0x50090, stack, 0).unwrap(), 0);
        assert_eq!([m.read32(input - 4),m.read32(input),m.read32(input + 4),m.read32(input + 8)],
            [0xa5a5a5a5,8,0x6ff,0xa5a5a5a5]);
        m.write32(input, 16);
        assert!(m.import(0x50090, stack, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_find_actctx_only_uses_evidenced_boolean_and_preserves_guest_buffer() {
        let mut m = Memory::new(true);
        let output = 0x300u32;
        m.production_pc.set(0x418b59);
        m.bytes[output as usize - 4..output as usize + 68].fill(0xa5);
        m.write32(output, 64);
        // Guaranteed absent key, independent of the test executable manifest.
        let key: Vec<u16> = "oldframe-nonexistent-activation-context-key.dll\0".encode_utf16().collect();
        for (i, unit) in key.into_iter().enumerate() {
            m.write16(0x10abcc4 + i as u32 * 2, u32::from(unit));
        }
        for (i, value) in [0, 0, 2, 0x10abcc4, output].into_iter().enumerate() {
            m.write32(INITIAL_STACK + i as u32 * 4, value);
        }
        assert_eq!(m.import(0x50070, INITIAL_STACK, 0).unwrap(), 0);
        assert_eq!(m.read32(output), 64);
        assert!(m.bytes[output as usize + 4..output as usize + 68].iter().all(|&b| b == 0xa5));
        assert_eq!(m.read32(output - 4), 0xa5a5a5a5);
        m.write32(output, 128);
        assert!(m.import(0x50070, INITIAL_STACK, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_create_actctx_checks_pe32_structure_and_preserves_native_failure() {
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        let input = 0x300u32;
        let source = 0x400u32;
        let output = 0x280u32;
        for (i, value) in [6, 0x128b000, output].into_iter().enumerate() {
            m.write32(stack + i as u32 * 4, value);
        }
        assert_ne!(m.import(0x500a0, stack, 0).unwrap(), 0);
        let module = m.read32(output);
        for (i, value) in [module, source, 512].into_iter().enumerate() {
            m.write32(stack + i as u32 * 4, value);
        }
        assert_ne!(m.import(0x10a70bc, stack, 0).unwrap(), 0);
        // Unflagged fields deliberately contain invalid guest values.
        for (i, value) in [32, 0x88, source, u32::MAX, u32::MAX, 3, u32::MAX, module].into_iter().enumerate() {
            m.write32(input + i as u32 * 4, value);
        }
        m.write32(stack, input);
        let result = m.import(0x500b0, stack, 0).unwrap();
        if result == u32::MAX {
            assert!(m.production_owned_actctx.is_empty());
            assert_ne!(m.import(0x10a70dc, stack, 0).unwrap(), 0);
        } else {
            assert_eq!(m.production_owned_actctx.len(), 1);
            assert_eq!(m.production_actctx_handle(result).unwrap(), m.production_owned_actctx[0]);
        }
        m.write32(input, 56);
        assert!(m.import(0x500b0, stack, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_activation_fallback_uses_native_module_without_widening_guest_output() {
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        let output = 0x300u32;
        m.bytes[output as usize - 4..output as usize + 8].fill(0xa5);
        for (i, value) in [6, 0x128b000, output].into_iter().enumerate() {
            m.write32(stack + i as u32 * 4, value);
        }
        assert_ne!(m.import(0x500a0, stack, 0).unwrap(), 0);
        let token = m.read32(output);
        assert_ne!(token, 0);
        assert!(m.production_host_module(token).is_ok());
        assert!(m.production_modules.is_empty());
        assert_eq!(m.read32(output - 4), 0xa5a5a5a5);
        assert_eq!(m.read32(output + 4), 0xa5a5a5a5);
        let path = 0x400u32;
        let capacity = 261u32;
        m.bytes[path as usize - 2..(path + capacity * 2 + 2) as usize].fill(0xa5);
        for (i, value) in [token, path, capacity].into_iter().enumerate() {
            m.write32(stack + i as u32 * 4, value);
        }
        let count = m.import(0x10a70bc, stack, 0).unwrap();
        assert!(count > 0 && count < capacity);
        assert_eq!(m.read16(path + count * 2), 0);
        assert_eq!(m.read16(path - 2), 0xa5a5);
        assert_eq!(m.read16(path + capacity * 2), 0xa5a5);
    }

    #[cfg(windows)]
    #[test]
    fn production_actctx_query_marshals_exactly_two_guest_dwords() {
        #[repr(C)]
        struct Info { handle: isize, flags: u32 }
        #[link(name = "kernel32")]
        extern "system" {
            fn QueryActCtxW(flags: u32, context: isize, sub: *const std::ffi::c_void,
                class: u32, buffer: *mut Info, size: usize, written: *mut usize) -> i32;
            fn GetModuleHandleW(name: *const u16) -> isize;
        }
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        let output = 0x300u32;
        let mut info = Info { handle: 0, flags: 0 };
        let module = unsafe { GetModuleHandleW(std::ptr::null()) };
        assert_ne!(module, 0);
        let expected = unsafe { QueryActCtxW(0x8000_0010, module,
            std::ptr::null(), 1, &mut info, std::mem::size_of::<Info>(), std::ptr::null_mut()) };
        for (i, value) in [0x8000_0010, 0x128b000, 0, 1, output, 8, 0].into_iter().enumerate() {
            m.write32(stack + i as u32 * 4, value);
        }
        m.bytes[output as usize - 4..output as usize + 12].fill(0xa5);
        assert_eq!(m.import(0x50050, stack, 0).unwrap(), expected as u32);
        assert_eq!(m.read32(output - 4), 0xa5a5a5a5);
        assert_eq!(m.read32(output + 8), 0xa5a5a5a5);
        if expected != 0 {
            let token = m.read32(output);
            assert_eq!(m.production_actctx_handle(token).unwrap(), info.handle);
            assert_eq!(m.read32(output + 4), info.flags);
            if token != 0 && token != u32::MAX {
                assert!(m.production_host_handle(token).is_err());
            }
        } else {
            assert_eq!(m.read32(output), 0xa5a5a5a5);
            assert_eq!(m.read32(output + 4), 0xa5a5a5a5);
        }
    }

    #[cfg(windows)]
    #[test]
    fn production_activation_cookies_never_truncate_host_values() {
        let mut m = Memory::new(true);
        let native = if usize::BITS > 32 { (u32::MAX as usize).saturating_add(123) } else { 123 };
        let token = m.production_new_token();
        m.production_actctx_cookies.push((token, native));
        assert_eq!(m.production_actctx_cookies.pop(), Some((token, native)));
        let handle = native as isize;
        let token = m.production_actctx_token(handle);
        assert_eq!(m.production_actctx_handle(token).unwrap(), handle);
        assert!(m.production_host_handle(token).is_err());
        assert_eq!(m.production_actctx_token(handle), token);
    }

    #[cfg(windows)]
    #[test]
    fn production_ole_initialization_balances_successful_calls() {
        #[link(name = "ole32")]
        extern "system" {
            fn CoInitializeEx(reserved: *mut std::ffi::c_void, flags: u32) -> i32;
            fn CoUninitialize();
        }
        // Fresh thread: no test harness COM apartment state.
        std::thread::spawn(|| {
            let mut m = Memory::new(true);
            let stack = INITIAL_STACK;
            m.write32(stack, 1);
            assert!(m.import(0x10a75f8, stack, 0).is_err());
            m.write32(stack, 0);
            assert_eq!(m.import(0x10a75f8, stack, 0).unwrap(), 0);
            assert_eq!(m.import(0x10a75f8, stack, 0).unwrap(), 1);
            assert_eq!(m.production_ole_initializations, 2);
            drop(m);
            // MTA initialization succeeds only after the STA is uninitialized.
            assert_eq!(unsafe { CoInitializeEx(std::ptr::null_mut(), 0) }, 0);
            let mut m = Memory::new(true);
            m.write32(stack, 0);
            assert_eq!(m.import(0x10a75f8, stack, 0).unwrap(), 0x80010106);
            assert_eq!(m.production_ole_initializations, 0);
            drop(m);
            unsafe { CoUninitialize() };
        }).join().unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn production_completion_port_is_a_real_kernel_object_and_closes_once() {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetQueuedCompletionStatus(port: isize, bytes: *mut u32, key: *mut usize,
                overlapped: *mut *mut std::ffi::c_void, timeout: u32) -> i32;
        }
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        for (i, value) in [u32::MAX, 0, 0, 4].into_iter().enumerate() {
            m.write32(stack + i as u32 * 4, value);
        }
        let token = m.import(0x10a711c, stack, 0).unwrap();
        assert_ne!(token, 0);
        let port = m.production_host_handle(token).unwrap();
        assert_eq!(m.production_owned_handles, [port]);
        let (mut bytes, mut key, mut overlapped) = (0, 0, std::ptr::null_mut());
        for (i,value) in [token,37,0xfedcba98,0].into_iter().enumerate(){m.write32(stack+i as u32*4,value);}
        assert_ne!(m.import(0x10a7120,stack,0).unwrap(),0);
        assert_ne!(unsafe { GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut overlapped, 0) }, 0);
        assert_eq!((bytes, key), (37, 0xfedcba98));
        assert!(overlapped.is_null());
        m.write32(stack, token);
        assert_ne!(m.import(0x10a70d4, stack, 0).unwrap(), 0);
        assert!(m.production_owned_handles.is_empty());
        assert!(m.production_host_handle(token).is_err());
        assert_eq!(m.import(0x10a70d4, stack, 0).unwrap(), 0);
        assert_eq!(m.import(0x10a70dc, stack, 0).unwrap(), 6);
    }

    #[test]
    fn critical_section_host_layout_tracks_native_pointer_width(){
        use std::mem::{align_of,offset_of,size_of};
        let pointer=size_of::<usize>();
        assert_eq!(size_of::<NativeCriticalSection>(),if pointer==8{40}else{24});
        assert_eq!(align_of::<NativeCriticalSection>(),pointer);
        assert_eq!(offset_of!(NativeCriticalSection,_lock_count),pointer);
        assert_eq!(offset_of!(NativeCriticalSection,_recursion_count),pointer+4);
        assert_eq!(offset_of!(NativeCriticalSection,_owning_thread),pointer+8);
        assert_eq!(offset_of!(NativeCriticalSection,_lock_semaphore),2*pointer+8);
        assert_eq!(offset_of!(NativeCriticalSection,_spin_count),3*pointer+8);
    }

    #[cfg(windows)]
    #[test]
    fn production_critical_section_lifecycle_keeps_native_storage_separate(){
        let mut m=Memory::new(true);
        let stack=INITIAL_STACK;
        let guest=0x300u32;
        m.bytes[guest as usize..guest as usize+24].fill(0xa5);
        m.write32(stack,guest);
        assert_eq!(m.import(0x10a7110,stack,0).unwrap(),0);
        assert_eq!(m.production_critical_sections.len(),1);
        assert_eq!(&m.bytes[guest as usize..guest as usize+24],&[0xa5;24]);
        assert!(m.import(0x10a7110,stack,0).is_err());
        assert_eq!(m.import(0x10a70c8,stack,0).unwrap(),0);
        assert_eq!(m.import(0x10a70c4,stack,0).unwrap(),0);
        assert_eq!(m.import(0x10a710c,stack,0).unwrap(),0);
        assert!(m.production_critical_sections.is_empty());
        assert!(m.import(0x10a710c,stack,0).is_err());
        assert_eq!(m.import(0x10a7110,stack,0).unwrap(),0);
        assert_eq!(m.import(0x10a710c,stack,0).unwrap(),0);
    }

    #[cfg(windows)]
    #[test]
    fn production_synchronization_handles_support_real_wait_and_release() {
        #[link(name = "kernel32")]
        extern "system" {
            fn WaitForSingleObject(handle: isize, timeout: u32) -> u32;
            fn ReleaseSemaphore(handle: isize, count: i32, previous: *mut i32) -> i32;
            fn ReleaseMutex(handle: isize) -> i32;
        }
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        for (i, value) in [0, 1, 1, 0].into_iter().enumerate() {
            m.write32(stack + i as u32 * 4, value);
        }
        let semaphore = m.import(0x10a71a0, stack, 0).unwrap();
        let host = m.production_host_handle(semaphore).unwrap();
        assert_ne!(host, 0);
        assert_eq!(unsafe { WaitForSingleObject(host, 0) }, 0);
        assert_eq!(unsafe { WaitForSingleObject(host, 0) }, 258);
        assert_ne!(unsafe { ReleaseSemaphore(host, 1, std::ptr::null_mut()) }, 0);
        m.write32(stack + 8, 0);
        let mutex = m.import(0x10a7248, stack, 0).unwrap();
        let host = m.production_host_handle(mutex).unwrap();
        assert_ne!(host, 0);
        assert_ne!(unsafe { ReleaseMutex(host) }, 0);
        for token in [semaphore, mutex] {
            m.write32(stack, token);
            assert_ne!(m.import(0x10a70d4, stack, 0).unwrap(), 0);
        }
        assert!(m.production_owned_handles.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn production_library_tokens_preserve_module_lifetime() {
        let mut m=Memory::new(true);
        let stack=INITIAL_STACK;
        let name=0x300;
        for (index,character) in "kernel32.dll\0".encode_utf16().enumerate(){
            m.write16(name + index as u32 * 2,u32::from(character));
        }
        m.write32(stack,name);
        let borrowed=m.import(0x10a70a4,stack,0).unwrap();
        assert_ne!(borrowed,0);
        assert!(m.production_host_handle(borrowed).is_err());
        let token=m.import(0x418e10,stack,0).unwrap();
        assert_eq!(token,borrowed);
        assert_eq!(m.production_modules.len(),1);
        assert_eq!(m.import(0x418e10,stack,0).unwrap(),token);
        assert_eq!(m.production_modules.len(),2);
        let procedure=0x18000;
        m.bytes[procedure as usize..procedure as usize + 8].copy_from_slice(b"FlsFree\0");
        m.write32(stack,token);
        m.write32(stack + 4,procedure);
        assert_eq!(m.import(0x10a70a8,stack,0).unwrap(),0x50030);
        m.write32(stack,token);
        assert_ne!(m.import(0x10a70e4,stack,0).unwrap(),0);
        assert_eq!(m.production_modules.len(),1);
        assert!(m.production_host_module(token).is_ok());
        assert_ne!(m.import(0x10a70e4,stack,0).unwrap(),0);
        assert!(m.production_modules.is_empty());
        // kernel32 is still loaded by the Rust process.
        assert!(m.production_host_module(token).is_ok());
        assert!(m.import(0x10a70e4,stack,0).is_err());
        assert_eq!(m.import(0x10a70d4,stack,0).unwrap(),0);
        m.write32(stack,0);
        let main=m.import(0x10a70a4,stack,0).unwrap();
        assert_ne!(main,token);
        m.write32(stack,name);
        assert_eq!(m.import(0x10a70a4,stack,0).unwrap(),token);
    }

    #[cfg(windows)]
    #[test]
    fn production_final_path_writes_only_the_returned_string(){
        use std::os::windows::io::AsRawHandle;
        let file=std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let mut m=Memory::new(true);
        let stack=INITIAL_STACK;
        let token=m.production_handle_token(file.as_raw_handle() as isize);
        let small=0x300;
        m.write16(small,0xaaaa);
        for (offset,value) in [token,small,1,0].into_iter().enumerate(){m.write32(stack+offset as u32*4,value);}
        let required=m.import(0x50040,stack,0).unwrap();
        assert!(required>1);
        assert_eq!(m.read16(small),0xaaaa);
        let capacity=required+8;
        let buffer=m.production_allocate(capacity*2,false).unwrap();
        for i in 0..capacity{m.write16(buffer+i*2,0xaaaa);}
        m.write32(stack+4,buffer);
        m.write32(stack+8,capacity);
        let written=m.import(0x50040,stack,0).unwrap();
        assert_eq!(written+1,required);
        assert_eq!(m.read16(buffer+written*2),0);
        for i in required..capacity{assert_eq!(m.read16(buffer+i*2),0xaaaa);}
    }

    #[cfg(windows)]
    #[test]
    fn production_module_filename_matches_host_api() {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetModuleFileNameA(module: isize, filename: *mut u8, size: u32) -> u32;
            fn GetLastError() -> u32;
        }
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        let destination = 0x22000u32;
        let invoke = |m: &mut Memory, module, address, size| {
            m.write32(stack, module);
            m.write32(stack + 4, address);
            m.write32(stack + 8, size);
            m.production_import(0x10a72dc, stack, 0)
        };
        for size in [1u32, 4, 260, 32768] {
            let mut reference = vec![0xcc; size as usize];
            let expected = unsafe { GetModuleFileNameA(0, reference.as_mut_ptr(), size) };
            let error = unsafe { GetLastError() };
            let start = destination as usize;
            m.bytes[start..start + size as usize + 1].fill(0xcc);
            assert_eq!(invoke(&mut m, 0, destination, size).unwrap(), expected);
            if expected == size {
                assert_eq!(unsafe { GetLastError() }, error);
            }
            assert_eq!(&m.bytes[start..start + size as usize], reference.as_slice());
            assert_eq!(m.read8(destination + size), 0xcc);
        }
        assert_eq!(invoke(&mut m, 0, 0, 0).unwrap(), 0);
        assert!(invoke(&mut m, 0, 0, 1).is_err());
        assert!(invoke(&mut m, 0, destination, u32::MAX).is_err());
        let last = m.bytes.len() as u32 - 1;
        assert!(invoke(&mut m, 0, last, 2).is_err());
        assert!(invoke(&mut m, 1, destination, 260).is_err());
    }

    #[test]
    fn dispatch_trace_moves_without_losing_checkpoint_observations() {
        let new_trace=||DispatchTrace{all:vec![0;4],checkpoint:Some(vec![0;4])};
        DISPATCH_TRACE.with(|trace|*trace.borrow_mut()=Some(new_trace()));
        let mut m=Memory::new(false);
        m.with_dispatch_trace(|m|{
            m.observe_dispatch(1);
            m.observe_dispatch(65);
            Ok(())
        }).unwrap();
        DISPATCH_TRACE.with(|trace|{
            let mut trace=trace.borrow_mut();
            let trace=trace.as_mut().unwrap();
            assert_eq!(trace_addresses(&trace.all),[1,65]);
            assert_eq!(trace_text(&trace.all),"1,41");
            assert_eq!(trace_addresses(trace.checkpoint.as_ref().unwrap()),[1,65]);
            trace.checkpoint.as_mut().unwrap().fill(0);
        });
        m.with_dispatch_trace(|m|{
            m.observe_dispatch(130);
            Err("stop".into())
        }).unwrap_err();
        let trace=DISPATCH_TRACE.with(|trace|trace.borrow_mut().take()).unwrap();
        assert_eq!(trace_addresses(&trace.all),[1,65,130]);
        assert_eq!(trace_addresses(trace.checkpoint.as_ref().unwrap()),[130]);
        assert!(m.dispatch_trace.is_none());
    }

    #[test]
    fn production_memory_fault_preserves_guest_access_details() {
        let mut m = Memory::new(true);
        m.observe_dispatch(0x401000);
        let last = m.bytes.len() as u32 - 1;
        m.write8(last, 0x5a);
        let fault = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.write32(last, 0))).unwrap_err();
        assert_eq!(*fault.downcast::<GuestMemoryFault>().unwrap(),
            GuestMemoryFault { pc: 0x401000, address: last, width: 4, write: true, registers:[0;8] });
        assert_eq!(m.read8(last), 0x5a);
        let fault = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.read128(u32::MAX))).unwrap_err();
        assert_eq!(*fault.downcast::<GuestMemoryFault>().unwrap(),
            GuestMemoryFault { pc: 0x401000, address: u32::MAX, width: 16, write: false, registers:[0;8] });
    }

    #[test]
    fn production_heap_reuses_and_coalesces_freed_ranges() {
        let mut m = Memory::new(true);
        let first = m.production_allocate(16, false).unwrap();
        let second = m.production_allocate(32, false).unwrap();
        let third = m.production_allocate(16, false).unwrap();
        m.bytes[first as usize..third as usize].fill(0x55);
        assert!(m.production_release(second));
        assert!(m.production_release(first));
        assert!(!m.production_release(first));
        assert_eq!(m.production_free_ranges, BTreeMap::from([(first, 48)]));
        m.production_virtual_top = m.heap_next;
        assert_eq!(m.production_allocate(17, true).unwrap(), first);
        assert!(m.bytes[first as usize..first as usize + 32].iter().all(|&b| b == 0));
        assert_eq!(m.production_allocate(16, false).unwrap(), first + 32);
        assert!(m.production_allocate(1, false).is_err());
        assert!(m.production_release(third));
        assert_eq!(m.production_allocate(1, false).unwrap(), third);
    }

    #[cfg(windows)]
    #[test]
    fn production_command_line_pointer_is_stable() {
        let mut m = Memory::new(true);
        let first = m.production_import(0x10a7278, INITIAL_STACK, 0).unwrap();
        assert_ne!(first, 0);
        assert_eq!(m.production_import(0x10a7278, INITIAL_STACK, 0).unwrap(), first);
        assert_eq!(m.production_allocations.len(), 1);
        assert!(!m.production_release(first));
    }

    #[cfg(windows)]
    #[test]
    fn production_reallocation_preserves_data_and_failed_allocation() {
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        let invoke = |m: &mut Memory, pointer, size| {
            m.write32(stack, pointer);
            m.write32(stack + 4, size);
            m.import(0xf2209f, stack, 0)
        };
        let old = invoke(&mut m, 0, 128).unwrap();
        m.bytes[old as usize..old as usize + 128].fill(0x55);
        let grown = invoke(&mut m, old, 256).unwrap();
        assert_ne!(grown, 0);
        assert!(m.bytes[grown as usize..grown as usize + 128].iter().all(|&b| b == 0x55));
        assert!(!m.production_allocations.contains_key(&old));
        assert_eq!(invoke(&mut m, grown, 64).unwrap(), grown);
        m.production_virtual_top = m.heap_next;
        assert_eq!(invoke(&mut m, grown, 512).unwrap(), 0);
        assert!(m.production_allocations.contains_key(&grown));
        assert!(m.bytes[grown as usize..grown as usize + 128].iter().all(|&b| b == 0x55));
        assert_eq!(invoke(&mut m, grown, 0).unwrap(), 0);
        assert!(invoke(&mut m, grown, 32).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_free_null_and_zero_size_allocations() {
        let mut m = Memory::new(true);
        let first = m.production_allocate(0, true).unwrap();
        let second = m.production_allocate(0, true).unwrap();
        assert_ne!(first, second);
        let stack = INITIAL_STACK;
        m.write32(stack, 0);
        assert_eq!(m.production_import(0xf1f0dc, stack, 0).unwrap(), 0);
        assert_eq!(m.production_allocations.len(), 2);
        m.write32(stack, first);
        assert_eq!(m.production_import(0xf1f0dc, stack, 0).unwrap(), 0);
        assert!(m.production_import(0xf1f0dc, stack, 0).is_err());
        assert_eq!(m.production_allocations, BTreeMap::from([(second, 16)]));
    }

    #[cfg(windows)]
    #[test]
    fn production_exception_filter_preserves_guest_registration() {
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        m.write32(stack, 0xf1f1f1);
        assert_eq!(m.production_import(0x10a7160, stack, 0).unwrap(), 0);
        m.write32(stack, 0xf2f2f2);
        assert_eq!(m.production_import(0x10a7160, stack, 0).unwrap(), 0xf1f1f1);
        m.write32(stack, 0);
        assert_eq!(m.production_import(0x10a7160, stack, 0).unwrap(), 0xf2f2f2);
    }

    #[cfg(windows)]
    #[test]
    fn production_virtual_allocations_use_guest_pages() {
        let mut m = Memory::new(true);
        let stack = INITIAL_STACK;
        for (index, value) in [0, 0x1001, 0x3000, 4].into_iter().enumerate() {
            m.write32(stack + index as u32 * 4, value);
        }
        let pointer = m.production_import(0x10a7168, stack, 0).unwrap();
        assert_eq!(pointer & 0xfff, 0);
        assert_eq!(m.production_virtual_allocations, vec![(pointer, 0x2000)]);
        assert!(m.bytes[pointer as usize..pointer as usize + 0x2000].iter().all(|value| *value == 0));
        m.write32(stack + 8, 0x103000);
        let top_down = m.production_import(0x10a7168, stack, 0).unwrap();
        assert_eq!(top_down, 0x3fe000);
        assert_eq!(m.production_virtual_top, top_down);
        m.heap_next = top_down - 16;
        assert!(m.production_allocate(32, true).is_err());
        assert_eq!(m.production_allocate(16, true).unwrap(), top_down - 16);
        m.write32(stack + 12, 0x20);
        assert!(m.production_import(0x10a7168, stack, 0).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn production_locale_marshalling() {
        let mut m = Memory::new(true);
        let stack = 0x20000;
        let source = 0x21000;
        let destination = 0x22000;
        fn invoke(m: &mut Memory, slot: u32, stack: u32, args: &[u32]) -> u32 {
            for (index, &value) in args.iter().enumerate() {
                m.write32(stack + index as u32 * 4, value);
            }
            m.production_import(slot, stack, 0).unwrap()
        }
        m.write16(source, u32::from(b'A'));
        m.write16(source + 2, 0);
        m.write32(destination, 0xcccccccc);
        m.write16(destination + 4, 0xcccc);
        assert_ne!(invoke(&mut m, 0x10a7334, stack, &[1, source, u32::MAX, destination]), 0);
        assert_eq!(m.read16(destination) & 0x101, 0x101);
        assert_eq!(m.read16(destination + 4), 0xcccc);

        m.write8(source, u32::from(b'A'));
        m.write8(source + 1, 0);
        m.write32(destination, 0xcccccccc);
        assert_eq!(invoke(&mut m, 0x10a7324, stack, &[65001, 0, source, u32::MAX, destination, 0]), 2);
        assert_eq!(m.read32(destination), 0xcccccccc);
        assert_eq!(invoke(&mut m, 0x10a7324, stack, &[65001, 0, source, u32::MAX, destination, 2]), 2);
        assert_eq!(m.read32(destination), 0x41);

        m.write16(source, u32::from(b'a'));
        m.write16(source + 2, 0);
        m.write32(destination, 0xcccccccc);
        assert_eq!(invoke(&mut m, 0x10a72c4, stack, &[65001, 0, source, u32::MAX, destination, 0, 0, 0]), 2);
        assert_eq!(m.read32(destination), 0xcccccccc);
        assert_eq!(invoke(&mut m, 0x10a7320, stack, &[0x7f, 0x200, source, u32::MAX, destination, 2]), 2);
        assert_eq!(m.read32(destination), 0x41);

        m.bytes[destination as usize..destination as usize + 128].fill(0xcc);
        let size = invoke(&mut m, 0x10a7320, stack, &[0x7f, 0x400, source, u32::MAX, destination, 0]);
        assert!((1..128).contains(&size));
        assert_eq!(m.read8(destination), 0xcc);
        assert_eq!(invoke(&mut m, 0x10a7320, stack, &[0x7f, 0x400, source, u32::MAX, destination, size]), size);
        assert_eq!(m.read8(destination + size - 1), 0);
        assert_eq!(m.read8(destination + size), 0xcc);
    }

    #[test]
    fn targeted_checkpoint_selection_is_exact() {
        assert_eq!(
            selected_checkpoint_spec("STARTUP_WINMAIN_FIFTH_REGISTRATION_BATCH_READY"),
            Some(("winmain-fifth-registration-batch", 0x5ee220)),
        );
        assert_eq!(selected_checkpoint_spec("STARTUP_WINMAIN_FIFTH"), None);
    }
}
