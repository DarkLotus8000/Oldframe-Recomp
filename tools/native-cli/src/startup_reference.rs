// Independent original-x86 execution for the bounded early startup cases.
use std::collections::{BTreeMap,BTreeSet};
use serde_json::json;

const STARTUP_ENTRY:u32=0xf17d46;
const COOKIE_STOP:u32=0xf17bd9;
const COOKIE:u32=0x1310b30;
const ESP:i32=30;
const EBP:i32=20;
const EAX:i32=19;
const ECX:i32=22;

#[repr(C)]
struct MemoryRegister{
    selector:u16,
    base:u64,
    limit:u32,
    flags:u32,
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum EarlyCase{
    Cookie{initial:u32,entropy:u32},
    Frame{stop:u32,variant:u32,previous:u32},
    Allocator(usize),
    Locale,
}

impl EarlyCase{
    fn parse(arguments:&Value)->Result<Self>{
        let get=|key:&str|->Result<u32>{
            Ok(u32::try_from(arguments[key].as_u64().ok_or_else(||format!("missing {key}"))?)?)
        };
        if arguments["locale_case"]==true{return Ok(Self::Locale);}
        if arguments.get("allocator_variant").is_some(){
            return Ok(Self::Allocator(get("allocator_variant")? as usize));
        }
        if arguments.get("variant").is_some(){
            let (stop,variant,previous)=(get("stop")?,get("variant")?,get("previous")?);
            if !matches!(stop,0xf17be5|0xf17c4d)||variant>5{return Err("invalid frame case".into());}
            return Ok(Self::Frame{stop,variant,previous});
        }
        Ok(Self::Cookie{initial:get("initial")?,entropy:get("entropy")?})
    }
}

fn read_word(uc:&Engine<'_>,address:u32)->Result<u32>{
    let mut bytes=[0;4];
    uc.read(u64::from(address),&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn write_word(uc:&Engine<'_>,address:u32,value:u32)->Result<()>{
    uc.write(u64::from(address),&value.to_le_bytes())
}

fn read_bytes(uc:&Engine<'_>,address:u32,size:usize)->Result<Vec<u8>>{
    if u64::from(address)+size as u64>0x2000000{return Err("reference read outside guest mapping".into());}
    let mut bytes=vec![0;size];
    uc.read(u64::from(address),&mut bytes)?;
    Ok(bytes)
}

fn hex_bytes(uc:&Engine<'_>,address:u32,size:usize)->Result<String>{
    use std::fmt::Write;
    let mut out=String::with_capacity(size*2);
    for byte in read_bytes(uc,address,size)?{write!(&mut out,"{byte:02x}")?;}
    Ok(out)
}

fn initialize_reference(uc:&Engine<'_>,image:&[u8],layout:&Value,initial:u32,variant:u32,previous:u32)->Result<()>{
    let number=|key:&str|->Result<u32>{Ok(u32::try_from(layout[key].as_u64().ok_or("invalid PE layout")?)?)};
    let (base,pe,header)=(number("base")?,number("pe_offset")?,number("header_size")?);
    uc.map(0,0x2000000)?;
    uc.write(u64::from(base),image.get(..header as usize).ok_or("truncated PE header")?)?;
    for section in layout["sections"].as_array().ok_or("missing PE sections")?{
        let values:Vec<_>=section.as_array().ok_or("invalid PE section")?.iter()
            .map(|v|v.as_u64().ok_or("invalid PE section field")).collect::<std::result::Result<_,_>>()?;
        let [rva,size,offset]=values.as_slice() else{return Err("invalid PE section width".into());};
        let end=offset.checked_add(*size).ok_or("PE section overflow")?;
        uc.write(u64::from(base)+rva,image.get(*offset as usize..end as usize).ok_or("truncated PE section")?)?;
    }
    write_word(uc,COOKIE,initial)?;
    write_word(uc,COOKIE+4,0xdeadbeef)?;
    uc.write(0x40008,&0x00cf9b000000ffffu64.to_le_bytes())?;
    uc.write(0x40010,&[0xff,0x0f,0,0,1,0x93,0x40,0])?;
    uc.write(0x40018,&0x00cf93000000ffffu64.to_le_bytes())?;
    uc.set(243,&MemoryRegister{selector:0,base:0x40000,limit:0x1f,flags:0})?;
    uc.set(11,&8u32)?;
    for reg in [17,28,49]{uc.set(reg,&0x18u32)?;}
    uc.set(32,&0x10u32)?;
    write_word(uc,0x10000,previous)?;
    write_word(uc,0x1359dbc,variant&1)?;
    match variant{
        0=>{},
        1=>write_word(uc,base,0)?,
        2=>write_word(uc,base+pe,0)?,
        3=>write_word(uc,base+pe+24,0x20b)?,
        4=>write_word(uc,base+pe+0x74,14)?,
        5=>write_word(uc,base+pe+0xe8,0x1000)?,
        _=>return Err("invalid startup variant".into()),
    }
    for slot in [0x10a72ec,0x10a72f0,0x10a72f4]{write_word(uc,slot,slot)?;}
    for address in [0x1358c68,0x1358c6c,0x1358c70,0x1358c74,0x1358c78,
        0x1358d7c,0x1358048,0x1358c7c,0x1358d90,0x1358d68,0x1358d6c,0x1358d70,0x1358d74,0x1358d8c]{
        write_word(uc,address,0)?;
    }
    uc.write(0x18000,b"Warframe.exe -language:ru -fullscreen:0\0")?;
    let environment:Vec<_>="A=B\0LANG=ru\0\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    uc.write(0x18100,&environment)?;
    uc.set(ESP,&0x20000u32)?;
    Ok(())
}

struct EarlyHook<'a,'b>{
    uc:&'a Engine<'b>,
    stop:u32,
    entropy:u32,
    imports:BTreeMap<u32,(String,u32,bool)>,
    visited:BTreeSet<u64>,
    calls:Vec<u32>,
    failure:Option<String>,
    heap_next:u32,
    attempts:u32,
    allocation_failures:u32,
    last_error:u32,
}

impl EarlyHook<'_,'_>{
    fn event(&mut self,pc:u64)->Result<()>{
        self.visited.insert(pc);
        let pc=u32::try_from(pc)?;
        let uc=self.uc;
        if pc==self.stop{return uc.api.check(unsafe{(uc.api.stop)(uc.handle)});}
        if pc==0x41d560{self.calls.push(pc);return Ok(());}
        let Some((name,argc,cdecl))=self.imports.get(&pc)else{return Ok(());};
        self.calls.push(pc);
        let sp=uc.get32(ESP)?;
        let arg=|n:u32|read_word(uc,sp+4+n*4);
        let result=match name.as_str(){
            "GetSystemTimeAsFileTime"|"QueryPerformanceCounter"=>{
                let value=if name=="GetSystemTimeAsFileTime"{0x1122334455667788u64}else{0x0102030405060708};
                uc.write(u64::from(arg(0)?),&value.to_le_bytes())?;
                1
            }
            "GetCurrentProcessId"=>0x1234,
            "GetCurrentThreadId"=>0x5678,
            "GetVersion"=>0x00060001,
            "GetTickCount"=>self.entropy^0x11223344^0x55667788^0x1234^0x5678^0x01020304^0x05060708,
            "GetLastError"=>self.last_error,
            "SetLastError"=>{self.last_error=arg(0)?;0}
            "security_cookie_check"=>{
                let value=uc.get32(ECX)?;
                if value!=read_word(uc,COOKIE)?{return Err("original security cookie mismatch".into());}
                value
            }
            "EncodePointer"|"DecodePointer"=>arg(0)?^0xa5a55a5a,
            "HeapAlloc"=>{
                let (heap,flags,size)=(arg(0)?,arg(1)?,arg(2)?);
                if heap!=0x60000||!matches!(flags,0|8){return Err("unexpected original HeapAlloc arguments".into());}
                self.attempts+=1;
                if self.attempts<=self.allocation_failures{0}else{
                    let result=self.heap_next;
                    let end=result.checked_add(size).filter(|&v|v<=0x100000).ok_or("original heap arena exhausted")?;
                    if flags&8!=0{uc.write(u64::from(result),&vec![0;size as usize])?;}
                    self.heap_next=(end+15)&!15;
                    result
                }
            }
            "Sleep"|"free"=>0,
            "InterlockedIncrement"=>{
                let ptr=arg(0)?;
                let result=read_word(uc,ptr)?.wrapping_add(1);
                write_word(uc,ptr,result)?;
                result
            }
            "memset"=>{
                let (destination,value,count)=(arg(0)?,arg(1)? as u8,arg(2)?);
                if u64::from(destination)+u64::from(count)>0x2000000{return Err("original memset outside guest mapping".into());}
                uc.write(u64::from(destination),&vec![value;count as usize])?;
                destination
            }
            "memcpy"|"memmove"=>{
                let (destination,source,count)=(arg(0)?,arg(1)?,arg(2)?);
                uc.write(u64::from(destination),&read_bytes(uc,source,count as usize)?)?;
                destination
            }
            "initialize_ctype"=>{write_word(uc,0x1359dac,1)?;0}
            _=>return Err(format!("unimplemented native early fixture {name} at {pc:#x}").into()),
        };
        uc.set(EAX,&result)?;
        uc.set(EIP,&read_word(uc,sp)?)?;
        uc.set(ESP,&(sp+4+if *cdecl{0}else{argc*4}))?;
        Ok(())
    }
}

unsafe extern "C" fn early_callback(handle:Handle,pc:u64,_size:u32,data:*mut c_void){
    let state=&mut *data.cast::<EarlyHook<'_,'_>>();
    let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||state.event(pc)));
    let error=match result{
        Ok(Ok(()))=>return,
        Ok(Err(error))=>error.to_string(),
        Err(_)=>"native early fixture callback panicked".into(),
    };
    state.failure=Some(error);
    (state.uc.api.stop)(handle);
}

impl Unicorn{
    pub(crate) fn early_reference(&self,image:&[u8],layout:&Value,arguments:&Value,budget:usize)->Result<(Value,BTreeSet<u64>)>{
        let case=EarlyCase::parse(arguments)?;
        let (initial,entropy,variant,previous)=match case{
            EarlyCase::Cookie{initial,entropy}=>(initial,entropy,0,0xffffffff),
            EarlyCase::Frame{variant,previous,..}=>(0xbb40e64e,0x12345678,variant,previous),
            _=>(0xbb40e64e,0x12345678,0,0xffffffff),
        };
        let uc=self.engine()?;
        initialize_reference(&uc,image,layout,initial,variant,previous)?;
        let mut start=STARTUP_ENTRY;
        let mut stop=match case{EarlyCase::Frame{stop,..}=>stop,_=>COOKIE_STOP};
        let mut allocation_failures=0;
        if let EarlyCase::Allocator(index)=case{
            let &(entry,count,size,failures,retry,handler,end)=
                [(0xf3038d,0,123,0,0,0,0),(0xf3038d,1,32,1,0,0,0),
                 (0xf3038d,0xffffffff,2,0,0,0,0xf303a5),(0xf3038d,1,32,1,0,1,0xf303e3),
                 (0xf22053,2,16,1,2000,0,0),(0xf22053,2,16,2,1,0,0)]
                .get(index).ok_or("invalid allocator variant")?;
            start=entry;stop=end;allocation_failures=failures;
            write_word(&uc,0x1358c78,0x60000)?;
            write_word(&uc,0x1358208,retry)?;
            write_word(&uc,0x1358d80,handler)?;
            uc.write(0x80000,&[0xa5;0x400])?;
            for (n,value) in [0,count,size,0x18000].into_iter().enumerate(){write_word(&uc,0x20000+n as u32*4,value)?;}
        }
        if case==EarlyCase::Locale{
            start=0xf25870;stop=0;
            let obj=0x70000;
            write_word(&uc,obj,3)?;
            for (n,offset) in [0xb0,0xb8,0xb4,0xc0].into_iter().enumerate(){
                let ptr=0x70800+n as u32*4;
                write_word(&uc,obj+offset,ptr)?;
                write_word(&uc,ptr,42)?;
            }
            for n in 0..6{
                let field=obj+0x50+n*16;
                write_word(&uc,field-8,if n==0{0x1311454}else{0})?;
                write_word(&uc,field-4,if n==2{0}else{1})?;
                write_word(&uc,field,if n==1{0}else{0x70820+n*8})?;
                write_word(&uc,field+4,if n==3{0}else{0x70824+n*8})?;
            }
            write_word(&uc,obj+0xd4,0x70a00)?;
            write_word(&uc,0x20000,0)?;
            write_word(&uc,0x20004,obj)?;
        }
        let contracts:Vec<(u32,String,u32,bool)>=serde_json::from_str(include_str!("../../fixture_imports.json"))?;
        let mut imports=BTreeMap::new();
        for (slot,name,argc,cdecl) in contracts{
            if slot!=0x41d560{
                write_word(&uc,slot,slot)?;
                imports.insert(slot,(name,argc,cdecl));
            }
        }
        imports.insert(0xf25852,("initialize_ctype".into(),0,false));
        let mut state=EarlyHook{uc:&uc,stop,entropy,imports,visited:BTreeSet::new(),calls:vec![],failure:None,
            heap_next:0x80000,attempts:0,allocation_failures,last_error:0};
        let mut hook=0;
        self.check(unsafe{(self.hook)(uc.handle,&mut hook,4,early_callback as *const () as *mut c_void,
            (&mut state as *mut EarlyHook<'_,'_>).cast(),1,0)})?;
        let status=unsafe{(self.start)(uc.handle,u64::from(start),0x1ffffff,0,budget)};
        let removal=self.check(unsafe{(self.hook_del)(uc.handle,hook)});
        removal?;
        if let Some(error)=state.failure.take(){return Err(error.into());}
        self.check(status)?;
        if uc.get32(EIP)?!=stop{return Err(format!("native original x86 did not reach {stop:#x}").into());}
        let stack=uc.get32(ESP)?;
        let result=match case{
            EarlyCase::Cookie{..}=>json!([read_word(&uc,COOKIE)?,read_word(&uc,COOKIE+4)?,stack,state.calls]),
            EarlyCase::Frame{..}=>json!([stack,uc.get32(EBP)?,read_word(&uc,0x10000)?,hex_bytes(&uc,0x1ff70,0x90)?,state.calls]),
            EarlyCase::Allocator(_)=>json!([uc.get32(EAX)?,stack,read_word(&uc,0x18000)?,state.heap_next,state.attempts,hex_bytes(&uc,0x80000,0x400)?,state.calls]),
            EarlyCase::Locale=>json!([uc.get32(EAX)?,stack,hex_bytes(&uc,0x70000,0x1000)?,state.calls]),
        };
        // The callback has been removed before releasing its context.
        let visited=std::mem::take(&mut state.visited);
        drop(state);
        Ok((result,visited))
    }
}

#[cfg(test)]
mod early_tests{
    use super::*;
    #[test]
    fn native_callback_preserves_execution_and_errors(){
        let Some(path)=std::env::var_os("UNICORN_DLL")else{return;};
        let api=Unicorn::load(Path::new(&path)).unwrap();
        for fail in [false,true]{
            let uc=api.engine().unwrap();
            uc.map(0x1000,0x1000).unwrap();
            // The import fixture returns to the address on the guest stack.
            uc.write(0x1000,&[0xe8,0x0b,0,0,0,0x90,0x90]).unwrap();
            uc.write(0x1010,&[0xc3]).unwrap();
            uc.set(ESP,&0x1800u32).unwrap();
            let name=if fail{"unknown_fixture"}else{"GetCurrentProcessId"};
            let mut state=EarlyHook{uc:&uc,stop:0x1006,entropy:0,imports:BTreeMap::from([(0x1010,(name.into(),0,false))]),
                visited:BTreeSet::new(),calls:vec![],failure:None,heap_next:0x80000,attempts:0,allocation_failures:0,last_error:0};
            let mut hook=0;
            api.check(unsafe{(api.hook)(uc.handle,&mut hook,4,early_callback as *const () as *mut c_void,
                (&mut state as *mut EarlyHook<'_,'_>).cast(),1,0)}).unwrap();
            let status=unsafe{(api.start)(uc.handle,0x1000,0x1fff,0,100)};
            api.check(unsafe{(api.hook_del)(uc.handle,hook)}).unwrap();
            api.check(status).unwrap();
            assert_eq!(state.calls,[0x1010]);
            if fail{
                assert!(state.failure.as_deref().is_some_and(|s|s.contains("unknown_fixture")));
                assert_eq!(state.visited,BTreeSet::from([0x1000,0x1010]));
            }else{
                assert!(state.failure.is_none());
                assert_eq!(state.visited,BTreeSet::from([0x1000,0x1005,0x1006,0x1010]));
                assert_eq!(uc.get32(EAX).unwrap(),0x1234);
                assert_eq!(uc.get32(ESP).unwrap(),0x1800);
                assert_eq!(uc.get32(EIP).unwrap(),0x1006);
            }
        }
    }

    #[test]
    fn exact_case_arguments(){
        assert_eq!(EarlyCase::parse(&json!({"initial":1,"entropy":2})).unwrap(),EarlyCase::Cookie{initial:1,entropy:2});
        assert_eq!(EarlyCase::parse(&json!({"stop":0xf17be5,"variant":5,"previous":0xffffffffu32})).unwrap(),
            EarlyCase::Frame{stop:0xf17be5,variant:5,previous:0xffffffff});
        assert!(EarlyCase::parse(&json!({"stop":0xf17be5,"variant":6,"previous":0})).is_err());
        assert_eq!(EarlyCase::parse(&json!({"allocator_variant":4})).unwrap(),EarlyCase::Allocator(4));
        assert_eq!(EarlyCase::parse(&json!({"locale_case":true})).unwrap(),EarlyCase::Locale);
    }
}
