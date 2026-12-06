//! Minimal Unicorn 2.1 C ABI for bounded independent x86 reference execution.
use crate::probe_vectors::Input;
#[cfg(windows)]
use crate::{ir_probe::{MEMORY_BASE,MEMORY_SIZE,MODELED_FLAGS},probe_vectors};
use serde_json::Value;
use std::path::Path;

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

#[cfg(windows)]
mod native {
    use super::*;
    use std::{ffi::{c_void,CStr},os::windows::ffi::OsStrExt,ptr};

    type Handle=*mut c_void;
    type Status=i32;
    type Stop=unsafe extern "C" fn(Handle)->Status;
    // Register IDs and hook constants from Unicorn 2.1's public x86/C API.
    const GPRS:[i32;8]=[19,22,24,21,30,20,29,23];
    const EFLAGS:i32=25;
    const EIP:i32=26;
    const XMM0:i32=122;
    const HOOK_MEMORY:i32=1024|2048;

    #[link(name="kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(name:*const u16,file:Handle,flags:u32)->Handle;
        fn GetProcAddress(module:Handle,name:*const u8)->Handle;
        fn FreeLibrary(module:Handle)->i32;
    }

    struct Library(Handle);
    impl Drop for Library {
        fn drop(&mut self){unsafe{FreeLibrary(self.0);}}
    }

    pub struct Unicorn {
        version:unsafe extern "C" fn(*mut u32,*mut u32)->u32,
        open:unsafe extern "C" fn(i32,i32,*mut Handle)->Status,
        close:unsafe extern "C" fn(Handle)->Status,
        map:unsafe extern "C" fn(Handle,u64,usize,u32)->Status,
        mem_write:unsafe extern "C" fn(Handle,u64,*const c_void,usize)->Status,
        mem_read:unsafe extern "C" fn(Handle,u64,*mut c_void,usize)->Status,
        reg_write:unsafe extern "C" fn(Handle,i32,*const c_void)->Status,
        reg_read:unsafe extern "C" fn(Handle,i32,*mut c_void)->Status,
        start:unsafe extern "C" fn(Handle,u64,u64,u64,usize)->Status,
        stop:Stop,
        hook:unsafe extern "C" fn(Handle,*mut usize,i32,*mut c_void,*mut c_void,u64,u64,...)->Status,
        strerror:unsafe extern "C" fn(Status)->*const std::ffi::c_char,
        _library:Library,
    }

    impl Unicorn {
        pub fn load(path:&Path)->Result<Self> {
            let path=path.canonicalize()?;
            let wide:Vec<_>=path.as_os_str().encode_wide().chain([0]).collect();
            let module=unsafe{LoadLibraryExW(wide.as_ptr(),ptr::null_mut(),0x1100)};
            if module.is_null(){return Err(format!("cannot load {}: {}",path.display(),std::io::Error::last_os_error()).into());}
            let library=Library(module);
            macro_rules! function {
                ($name:literal,$ty:ty)=>{{
                    let symbol=unsafe{GetProcAddress(module,concat!($name,"\0").as_ptr())};
                    if symbol.is_null(){return Err(concat!("missing Unicorn API ",$name).into());}
                    unsafe{std::mem::transmute::<Handle,$ty>(symbol)}
                }};
            }
            let api=Self {
                version:function!("uc_version",unsafe extern "C" fn(*mut u32,*mut u32)->u32),
                open:function!("uc_open",unsafe extern "C" fn(i32,i32,*mut Handle)->Status),
                close:function!("uc_close",unsafe extern "C" fn(Handle)->Status),
                map:function!("uc_mem_map",unsafe extern "C" fn(Handle,u64,usize,u32)->Status),
                mem_write:function!("uc_mem_write",unsafe extern "C" fn(Handle,u64,*const c_void,usize)->Status),
                mem_read:function!("uc_mem_read",unsafe extern "C" fn(Handle,u64,*mut c_void,usize)->Status),
                reg_write:function!("uc_reg_write",unsafe extern "C" fn(Handle,i32,*const c_void)->Status),
                reg_read:function!("uc_reg_read",unsafe extern "C" fn(Handle,i32,*mut c_void)->Status),
                start:function!("uc_emu_start",unsafe extern "C" fn(Handle,u64,u64,u64,usize)->Status),
                stop:function!("uc_emu_stop",Stop),
                hook:function!("uc_hook_add",unsafe extern "C" fn(Handle,*mut usize,i32,*mut c_void,*mut c_void,u64,u64,...)->Status),
                strerror:function!("uc_strerror",unsafe extern "C" fn(Status)->*const std::ffi::c_char),
                _library:library,
            };
            let (mut major,mut minor)=(0,0);
            unsafe{(api.version)(&mut major,&mut minor);}
            if major!=2 || minor!=1 {return Err(format!("expected Unicorn 2.1, got {major}.{minor}").into());}
            Ok(api)
        }

        fn check(&self,status:Status)->Result<()> {
            if status==0 {return Ok(());}
            let message=unsafe{CStr::from_ptr((self.strerror)(status))}.to_string_lossy();
            Err(format!("Unicorn error {status}: {message}").into())
        }

        fn engine(&self)->Result<Engine<'_>> {
            let mut handle=ptr::null_mut();
            self.check(unsafe{(self.open)(4,4,&mut handle)})?;
            if handle.is_null(){return Err("Unicorn returned null engine".into());}
            Ok(Engine{api:self,handle})
        }

        pub fn results(&self,case:&Value,body:&[u8],inputs:&[Input],memory:bool)->Result<Vec<Vec<u128>>> {
            let address=case["address"].as_u64().ok_or("invalid probe address")?;
            let end=address+body.len() as u64;
            let simd=case["sse"]==true;
            let mut access=Access{outside:None,stop:self.stop};
            // Drop the engine before the callback data leaves scope.
            let uc=self.engine()?;
            uc.map(address&!0xfff,0x2000)?;
            uc.write(address,body)?;
            if memory {
                uc.map(u64::from(MEMORY_BASE)&!0xfff,0x1000)?;
                let mut hook=0;
                self.check(unsafe{(self.hook)(uc.handle,&mut hook,HOOK_MEMORY,
                    check_access as *const () as *mut c_void,(&mut access as *mut Access).cast(),1,0)})?;
            }
            let mut results=Vec::with_capacity(inputs.len());
            for (i,input) in inputs.iter().enumerate() {
                access.outside=None;
                if memory {uc.write(u64::from(MEMORY_BASE),&probe_vectors::memory_bytes(i))?;}
                for (reg,value) in GPRS.into_iter().zip(input.registers) {uc.set(reg,&value)?;}
                uc.set(EFLAGS,&(input.flags|2))?;
                if simd {
                    for (i,value) in probe_vectors::xmm_inputs(i).into_iter().enumerate() {uc.set(XMM0+i as i32,&value)?;}
                }
                let status=unsafe{(self.start)(uc.handle,address,end,0,1)};
                if let Some((addr,size))=access.outside {return Err(format!("reference memory access outside probe window: {addr:#x}+{size}").into());}
                self.check(status)?;
                if u64::from(uc.get32(EIP)?)!=end {return Err(format!("unexpected original next PC at {address:#x}").into());}
                let mut row=Vec::with_capacity(9+if simd {8}else{0}+if memory {MEMORY_SIZE}else{0});
                for reg in GPRS {row.push(u128::from(uc.get32(reg)?));}
                row.push(u128::from(uc.get32(EFLAGS)?&MODELED_FLAGS));
                if simd {for i in 0..8 {row.push(uc.get128(XMM0+i)?);}}
                if memory {
                    let mut bytes=[0u8;MEMORY_SIZE];
                    uc.read(u64::from(MEMORY_BASE),&mut bytes)?;
                    row.extend(bytes.into_iter().map(u128::from));
                }
                results.push(row);
            }
            Ok(results)
        }
    }

    struct Access {outside:Option<(u64,i32)>,stop:Stop}
    unsafe extern "C" fn check_access(uc:Handle,_kind:i32,address:u64,size:i32,_value:i64,data:*mut c_void) {
        let access=&mut *data.cast::<Access>();
        let base=u64::from(MEMORY_BASE);
        if address<base || size<=0 || address.checked_add(size as u64).is_none_or(|end|end>base+MEMORY_SIZE as u64) {
            access.outside=Some((address,size));
            (access.stop)(uc);
        }
    }

    struct Engine<'a> {api:&'a Unicorn,handle:Handle}
    impl Engine<'_> {
        fn map(&self,address:u64,size:usize)->Result<()> {self.api.check(unsafe{(self.api.map)(self.handle,address,size,7)})}
        fn write(&self,address:u64,bytes:&[u8])->Result<()> {
            self.api.check(unsafe{(self.api.mem_write)(self.handle,address,bytes.as_ptr().cast(),bytes.len())})
        }
        fn read(&self,address:u64,bytes:&mut[u8])->Result<()> {
            self.api.check(unsafe{(self.api.mem_read)(self.handle,address,bytes.as_mut_ptr().cast(),bytes.len())})
        }
        fn set<T>(&self,reg:i32,value:&T)->Result<()> {
            self.api.check(unsafe{(self.api.reg_write)(self.handle,reg,(value as *const T).cast())})
        }
        fn get32(&self,reg:i32)->Result<u32> {
            let mut value=0u32;
            self.api.check(unsafe{(self.api.reg_read)(self.handle,reg,(&mut value as *mut u32).cast())})?;
            Ok(value)
        }
        fn get128(&self,reg:i32)->Result<u128> {
            let mut value=0u128;
            self.api.check(unsafe{(self.api.reg_read)(self.handle,reg,(&mut value as *mut u128).cast())})?;
            Ok(value)
        }
    }
    impl Drop for Engine<'_> {
        fn drop(&mut self){unsafe{(self.api.close)(self.handle);}}
    }
}

#[cfg(windows)]
pub(crate) use native::Unicorn;

#[cfg(not(windows))]
pub(crate) struct Unicorn;
#[cfg(not(windows))]
impl Unicorn {
    pub fn load(_:&Path)->Result<Self> {Err("native Unicorn probe currently requires Windows".into())}
    pub fn results(&self,_:&Value,_:&[u8],_:&[Input],_:bool)->Result<Vec<Vec<u128>>> {
        Err("native Unicorn probe currently requires Windows".into())
    }
}
