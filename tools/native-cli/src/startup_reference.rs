// Independent original-x86 execution for the bounded early startup cases.
use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;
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
    Runtime{stop:u32,variant:u32},
    Environment{stop:u32,variant:u32},
    Argv(u32),
    Envp(u32),
    Cinit(u32),
    Preinitializers(u32),
    Atexit(u32),
    Batch(u32),
    Specialized{stop:u32,number:u32},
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
        if arguments.get("environment_variant").is_some(){return Ok(Self::Environment{stop:get("stop")?,variant:get("environment_variant")?});}
        for (key,case) in [("argv_case",Self::Argv as fn(u32)->Self),("envp_case",Self::Envp),
            ("cinit_case",Self::Cinit),("preinitializer_case",Self::Preinitializers),("atexit_case",Self::Atexit)]{
            if arguments[key]==true{return Ok(case(get("stop")?));}
        }
        if arguments.get("native_constructor_number").is_some(){return Ok(Self::Specialized{stop:get("stop")?,number:get("native_constructor_number")?});}
        if arguments["constructor_batch_case"]==true{return Ok(Self::Batch(get("stop")?));}
        if arguments.get("runtime_variant").is_some(){return Ok(Self::Runtime{stop:get("stop")?,variant:get("runtime_variant")?});}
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

fn read_args<const N:usize>(uc:&Engine<'_>,sp:u32)->Result<[u32;N]>{
    // Fixture APIs use at most eight consecutive 32-bit stack arguments.
    let mut bytes=[0;32];
    let size=N.checked_mul(4).ok_or("argument count overflow")?;
    let data=bytes.get_mut(..size).ok_or("too many fixture arguments")?;
    let address=sp.checked_add(4).ok_or("argument address overflow")?;
    uc.read(u64::from(address),data)?;
    Ok(std::array::from_fn(|i|u32::from_le_bytes(data[i*4..i*4+4].try_into().unwrap())))
}

fn c_string(uc:&Engine<'_>,address:u32,size:u32)->Result<Vec<u8>>{
    let mut data=read_bytes(uc,address,size as usize)?;
    if let Some(end)=data.iter().position(|&b|b==0){data.truncate(end);}
    Ok(data)
}

fn read_wide_bytes(uc:&Engine<'_>,address:u32,count:u32)->Result<Vec<u8>>{
    // Most callers read short strings inside the fully mapped fixture image.
    // Fall back to the original terminated read if the full range is inaccessible.
    let size=u64::from(count)*2;
    if size!=0 && u64::from(address)+size<=0x2000000 && size<=4096{
        let mut data=vec![0;size as usize];
        if uc.read(u64::from(address),&mut data).is_ok(){
            if let Some(end)=data.chunks_exact(2).position(|unit|unit==[0,0]){
                data.truncate(end*2);
            }
            return Ok(data);
        }
    }
    let mut data=Vec::new();
    let mut unit=[0;2];
    for offset in 0..count{
        let at=u64::from(address)+u64::from(offset)*2;
        if at+2>0x2000000{return Err("reference read outside guest mapping".into());}
        uc.read(at,&mut unit)?;
        if unit==[0,0]{break;}
        data.extend(unit);
    }
    Ok(data)
}

fn decode_wide(bytes:&[u8])->Result<String>{
    Ok(String::from_utf16(&bytes.chunks_exact(2).map(|p|u16::from_le_bytes([p[0],p[1]])).collect::<Vec<_>>())?)
}

fn hex_bytes(uc:&Engine<'_>,address:u32,size:usize)->Result<String>{
    const HEX:&[u8;16]=b"0123456789abcdef";
    let mut out=String::with_capacity(size*2);
    for byte in read_bytes(uc,address,size)?{
        out.push(char::from(HEX[(byte>>4) as usize]));
        out.push(char::from(HEX[(byte&15) as usize]));
    }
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

// Most executed addresses are not on a page containing any fixture import.
struct FixtureImports{
    slots:BTreeMap<u32,(String,u32,bool)>,
    pages:[u64;128],
}

impl FixtureImports{
    fn new(slots:BTreeMap<u32,(String,u32,bool)>)->Self{
        let mut pages=[0;128];
        for &slot in slots.keys(){
            let page=(slot>>12) as usize;
            if let Some(word)=pages.get_mut(page>>6){*word|=1u64<<(page&63);}
        }
        Self{slots,pages}
    }

    fn get(&self,pc:u32)->Option<&(String,u32,bool)>{
        let page=(pc>>12) as usize;
        if self.pages.get(page>>6).is_some_and(|word|word&(1u64<<(page&63))==0){return None;}
        self.slots.get(&pc)
    }
}

fn fixture_imports()->&'static FixtureImports{
    static IMPORTS:std::sync::OnceLock<FixtureImports>=std::sync::OnceLock::new();
    IMPORTS.get_or_init(||{
        let contracts:Vec<(u32,String,u32,bool)>=serde_json::from_str(include_str!("../../fixture_imports.json"))
            .expect("invalid embedded fixture imports");
        let mut slots:BTreeMap<_,_>=contracts.into_iter().filter(|(slot,_,_,_)|*slot!=0x41d560)
            .map(|(slot,name,argc,cdecl)|(slot,(name,argc,cdecl))).collect();
        slots.insert(0xf25852,("initialize_ctype".into(),0,false));
        FixtureImports::new(slots)
    })
}

struct EarlyHook<'a,'b>{
    uc:&'a Engine<'b>,
    stop:u32,
    entropy:u32,
    imports:&'a FixtureImports,
    visited:ReferenceTrace,
    calls:Vec<u32>,
    failure:Option<String>,
    heap_next:u32,
    attempts:u32,
    allocation_failures:u32,
    last_error:u32,
    runtime_variant:Option<u32>,
    environment_variant:Option<u32>,
    tls:BTreeMap<u32,u32>,
    tls_allocations:Vec<u32>,
    locks:Vec<u32>,
    game_allocations:BTreeMap<u32,u32>,
    dirty_before:Option<Vec<u8>>,
    fail_game_allocate:bool,
}

impl EarlyHook<'_,'_>{
    fn event(&mut self,pc:u64)->Result<()>{
        self.visited.record(pc)?;
        let pc=u32::try_from(pc)?;
        let uc=self.uc;
        if pc==0x401140&&self.stop!=pc{
            if let Some(before)=self.dirty_before.as_mut(){uc.read(0,before)?;}
        }
        if pc==self.stop{return uc.api.check(unsafe{(uc.api.stop)(uc.handle)});}
        if pc==0x41d560{self.calls.push(pc);return Ok(());}
        let Some((name,argc,cdecl))=self.imports.get(pc)else{return Ok(());};
        self.calls.push(pc);
        // Execute the original four-instruction security-cookie routine so
        // EAX preservation and CMP flags remain independent x86 evidence.
        if name=="security_cookie_check"{
            if uc.get32(ECX)?!=read_word(uc,COOKIE)?{return Err("original security cookie mismatch".into());}
            let flags=uc.get32(EFLAGS)?;
            uc.set(EFLAGS,&((flags&!0x8c5)|0x44))?;
            uc.set(EIP,&read_word(uc,uc.get32(ESP)?)?)?;
            uc.set(ESP,&uc.get32(ESP)?.wrapping_add(4))?;
            return Ok(());
        }
        let sp=uc.get32(ESP)?;
        let arg=|n:u32|read_word(uc,sp+4+n*4);
        let require=|condition:bool|->Result<()>{
            if condition{Ok(())}else{Err(format!("unexpected original {name} arguments").into())}
        };
        let runtime=self.runtime_variant;
        let environment=self.environment_variant;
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
            "GetModuleFileNameW"=>{
                let values=read_args::<3>(uc,sp)?;
                require(values[0]==0x400000&&values[2]==260)?;
                let path="D:\\Warframe 2012\\Warframe.exe";
                let data:Vec<_>=path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
                uc.write(u64::from(values[1]),&data)?;
                (data.len()/2-1) as u32
            }
            "GetFullPathNameW"|"GetLongPathNameW"=>{
                let (source,capacity,output)=if name=="GetFullPathNameW"{
                    require(arg(3)?==0)?;(arg(0)?,arg(1)?,arg(2)?)
                }else{(arg(0)?,arg(2)?,arg(1)?)};
                require(capacity==260)?;
                let mut data=read_wide_bytes(uc,source,capacity)?;
                let length=(data.len()/2) as u32;
                data.extend([0,0]);uc.write(u64::from(output),&data)?;length
            }
            "QueryActCtxW"=>{
                let a=read_args::<7>(uc,sp)?;
                require(a[..4]==[0x80000010,0x128b000,0,1]&&a[5..]==[8,0])?;
                write_word(uc,a[4],0x70003)?;write_word(uc,a[4]+4,0)?;1
            }
            "ActivateActCtx"=>{require(arg(0)?==0x70003)?;write_word(uc,arg(1)?,0x70004)?;1}
            "FindActCtxSectionStringW"=>{require(read_args::<4>(uc,sp)?==[0,0,2,0x10abcc4])?;0}
            "DeactivateActCtx"=>{require(read_args::<2>(uc,sp)?==[0,0x70004])?;1}
            "InitCommonControlsEx"=>{
                let ptr=arg(0)?;require(read_word(uc,ptr)?==8&&read_word(uc,ptr+4)?==0x6ff)?;1
            }
            "GetSystemInfo"=>{let ptr=arg(0)?;uc.write(u64::from(ptr),&[0;36])?;write_word(uc,ptr+20,4)?;0}
            "WaitForSingleObject"=>{require(arg(0)?!=0)?;0}
            "PostQueuedCompletionStatus"=>{require(arg(0)?!=0)?;1}
            "GetFileVersionInfoSizeW"=>{require(arg(0)?!=0&&arg(1)?!=0)?;write_word(uc,arg(1)?,0)?;0}
            "CreateIoCompletionPort"=>{require(read_args::<4>(uc,sp)?==[u32::MAX,0,0,4])?;0x70001}
            "CreateSemaphoreW"=>{require(read_args::<4>(uc,sp)?==[0,1,1,0x11d4180])?;0x70002}
            "CreateThread"=>{
                let a=read_args::<6>(uc,sp)?;
                require(a[0]==0&&a[1]>=0x10000&&a[2]==0xf1cb73&&a[3]!=0&&a[4]==4&&a[5]!=0)?;
                write_word(uc,a[5],0x1234)?;0x70006
            }
            "SetThreadPriority"=>{
                let a=read_args::<2>(uc,sp)?;
                require(a[0]==0x70006&&matches!(a[1] as i32,-1|1))?;1
            }
            "ResumeThread"=>{require(arg(0)?==0x70006)?;1}
            "RaiseException"=>{
                let a=read_args::<4>(uc,sp)?;let data=a[3];
                require(a[..3]==[0x406d1388,0,4]&&read_word(uc,data)?==0x1000&&
                    read_word(uc,data+8)?==0x1234&&read_word(uc,data+12)?==0)?;0
            }
            "CreateMutexW"=>{
                let a=read_args::<3>(uc,sp)?;require(a[0]==0&&a[1]==1&&a[2]!=0)?;
                require(decode_wide(&read_wide_bytes(uc,a[2],0x105)?)?=="D:_Warframe 2012_")?;0x70005
            }
            "CreateFileW"=>{
                let a=read_args::<7>(uc,sp)?;
                require(a[0]!=0&&a[1..]==[0xc0000000,1,0,2,0x80,0])?;
                0x9000c
            }
            "name_thread"=>{require(c_string(uc,arg(0)?,64)?==b"ServerFramework")?;0}
            "OleInitialize"=>{require(arg(0)?==0)?;0}
            "load_library_w"=>{
                let library=decode_wide(&read_wide_bytes(uc,arg(0)?,260)?)?.to_ascii_lowercase();
                require(matches!(library.as_str(),"kernel32.dll"|"riched20.dll"))?;0x90000
            }
            "GetStartupInfoW"=>{
                let ptr=arg(0)?;
                let mut data=[0u8;68];
                data[..4].copy_from_slice(&68u32.to_le_bytes());
                if matches!(runtime,Some(28|33)){data[50]=1;}
                if runtime==Some(33){data[52..56].copy_from_slice(&0x18000u32.to_le_bytes());}
                uc.write(u64::from(ptr),&data)?;
                0
            }
            "HeapSetInformation"=>{require(read_args::<4>(uc,sp)?==[0,1,0,0])?;1}
            "HeapCreate"=>{require(read_args::<3>(uc,sp)?==[0,0x1000,0])?;if runtime==Some(0){0}else{0x60000}}
            "GetModuleHandleW"|"LoadLibraryW"=>{
                let bytes=read_bytes(uc,arg(0)?,26)?;
                let units:Vec<_>=bytes.chunks_exact(2).map(|p|u16::from_le_bytes([p[0],p[1]])).collect();
                let actual=String::from_utf16(&units)?.to_ascii_lowercase();
                if name=="GetModuleHandleW"{
                    require(actual=="kernel32.dll\0")?;
                    if runtime==Some(1){0}else{0x70000000}
                }else{require(actual=="comctl32.dll\0")?;0x70010000}
            }
            "GetProcAddress"=>{
                let data=read_bytes(uc,arg(1)?,32)?;
                let end=data.iter().position(|&b|b==0).unwrap_or(data.len());
                let index=["FlsAlloc","FlsGetValue","FlsSetValue","FlsFree","GetFinalPathNameByHandleW",
                    "QueryActCtxW","ActivateActCtx","FindActCtxSectionStringW","DeactivateActCtx","InitCommonControlsEx"]
                    .iter().position(|&n|n.as_bytes()==&data[..end]).ok_or("unexpected original procedure name")?;
                require(arg(0)?==if index==4{0x90000}else if index==9{0x70010000}else{0x70000000})?;
                let variant=runtime.ok_or("GetProcAddress requires a runtime variant")?;
                let mask=if variant>=8{if matches!(variant,9|16|18|22|27){0}else{15}}
                    else if variant<3{15}else if variant==3{0}else{15^(1<<(variant-4))};
                if index>=4||mask&(1<<index)!=0{0x50000+index as u32*16}else{0}
            }
            "TlsAlloc"=>{
                let value=if self.tls_allocations.is_empty(){if runtime==Some(10){u32::MAX}else{7}}
                    else if runtime==Some(18){u32::MAX}else{8};
                self.tls_allocations.push(value);value
            }
            "TlsGetValue"|"FlsGetValue"=>{
                let slot=arg(0)?;
                require(if name=="TlsGetValue"{matches!(slot,7|8)}else{slot==9})?;
                self.last_error=0;
                self.tls.get(&slot).copied().unwrap_or(0)
            }
            "TlsSetValue"|"FlsSetValue"=>{
                let slot=arg(0)?;
                require(if name=="TlsSetValue"{matches!(slot,7|8)}else{slot==9})?;
                let result=u32::from(runtime!=Some(if slot==7{11}else{23}));
                if result!=0{self.tls.insert(slot,arg(1)?);}
                result
            }
            "FlsAlloc"=>{require(arg(0)?==0xf22d03)?;if runtime==Some(17){u32::MAX}else{9}}
            "InitializeCriticalSectionAndSpinCount"=>{
                let ptr=arg(0)?;
                require(arg(1)?==4000)?;
                self.locks.push(ptr);
                let fail=match runtime{Some(13)=>1,Some(14)=>7,Some(32)=>15,_=>usize::MAX};
                if self.locks.len()==fail{0}else{
                    let data:Vec<_>=[0u32,u32::MAX,0,0,0,4000].into_iter().flat_map(u32::to_le_bytes).collect();
                    uc.write(u64::from(ptr),&data)?;1
                }
            }
            "InitializeCriticalSection"=>{
                let ptr=arg(0)?;
                require(!self.locks.contains(&ptr))?;
                self.locks.push(ptr);
                let data:Vec<_>=[0u32,u32::MAX,0,0,0,0].into_iter().flat_map(u32::to_le_bytes).collect();
                uc.write(u64::from(ptr),&data)?;
                0
            }
            "DeleteCriticalSection"=>{
                let ptr=arg(0)?;
                let index=self.locks.iter().position(|candidate|*candidate==ptr)
                    .ok_or("unknown original critical section")?;
                self.locks.swap_remove(index);
                0
            }
            "EnterCriticalSection"|"LeaveCriticalSection"=>{
                let ptr=arg(0)?;
                require(self.locks.contains(&ptr))?;
                let delta=if name=="EnterCriticalSection"{1}else{u32::MAX};
                require(delta==1||read_word(uc,ptr+8)?!=0)?;
                for offset in [4,8]{write_word(uc,ptr+offset,read_word(uc,ptr+offset)?.wrapping_add(delta))?;}
                write_word(uc,ptr+12,if read_word(uc,ptr+8)?!=0{0x5678}else{0})?;
                0
            }
            "GetStdHandle"=>{
                let selector=arg(0)?;
                let index=[0xfffffff6,0xfffffff5,0xfffffff4].iter().position(|&v|v==selector).ok_or("unexpected standard handle")?;
                match runtime{Some(29)=>0,Some(30)=>u32::MAX,_=>0x90000+index as u32*4}
            }
            "GetFileType"=>{
                let handle=arg(0)?;
                let index=[0x90000,0x90004,0x90008].iter().position(|&v|v==handle).ok_or("unexpected file handle")?;
                if runtime==Some(31){0}else{[2,3,1][index]}
            }
            "SetHandleCount"=>{require(arg(0)?==32)?;32}
            "GetCommandLineA"=>0x18000,
            "GetEnvironmentStringsW"=>if environment==Some(1){0}else{0x18100},
            "WideCharToMultiByte"=>{
                let values=read_args::<8>(uc,sp)?;
                require(values[..4]==[0,0,0x18100,13]&&values[6..]==[0,0])?;
                let converted=b"A=B\0LANG=ru\0\0";
                if environment==Some(2){0}else{
                    if values[4]!=0{uc.write(u64::from(values[4]),converted)?;}
                    converted.len() as u32
                }
            }
            "FreeEnvironmentStringsW"=>{require(arg(0)?==0x18100)?;1}
            "DeleteFileA"=>{
                let path=c_string(uc,arg(0)?,32768)?;
                require(path.ends_with(b"\\Warframe\\EE.log"))?;
                1
            }
            "GetModuleFileNameA"=>{
                require(read_args::<3>(uc,sp)?==[0,0x1358b60,0x104])?;
                uc.write(0x1358b60,b"Warframe.exe\0")?;12
            }
            "isleadbyte"=>0,
            "strlen"|"strchr"|"strrchr"=>{
                let ptr=arg(0)?;
                let data=read_bytes(uc,ptr,0x1000)?;
                let end=data.iter().position(|&b|b==0).ok_or("unterminated original string")?;
                if name=="strlen"{end as u32}else{
                    let needle=arg(1)? as u8;
                    let offset=if name=="strchr"{data[..=end].iter().position(|&b|b==needle)}
                        else{data[..end].iter().rposition(|&b|b==needle)};
                    offset.map_or(0,|n|ptr+n as u32)
                }
            }
            "toupper"=>u32::from((arg(0)? as u8).to_ascii_uppercase()),
            "tolower"=>u32::from((arg(0)? as u8).to_ascii_lowercase()),
            "copy_s"=>{
                let data=read_bytes(uc,arg(2)?,arg(1)? as usize)?;
                let end=data.iter().position(|&b|b==0).ok_or("unterminated original copy_s")?;
                uc.write(u64::from(arg(0)?),&data[..=end])?;0
            }
            "is_nonwritable_image_pointer"=>{require(arg(0)?==0x1210d58)?;1}
            "raw_dll_main"=>{require(arg(0)?==1)?;0}
            "IsProcessorFeaturePresent"=>{require(arg(0)?==10)?;1}
            "SetUnhandledExceptionFilter"=>{require(matches!(arg(0)?,0xf222e1|0x420870))?;0}
            "timeGetDevCaps"=>{require(arg(1)?==8)?;write_word(uc,arg(0)?,1)?;write_word(uc,arg(0)?+4,1)?;0}
            "timeBeginPeriod"=>{require(arg(0)?==1)?;0}
            "allocation_size"=>{require(arg(0)?!=0)?;128}
            "reallocate"=>{
                let (old,size)=(arg(0)?,arg(1)?);
                require(size==256)?;
                let result=self.heap_next;
                let mut bytes=read_bytes(uc,old,128)?;bytes.resize(size as usize,0);
                uc.write(u64::from(result),&bytes)?;
                self.heap_next=(result+size+15)&!15;result
            }
            "concat_small_string"|"concat_two_strings"|"copy_small_string"|"inline_small_string"=>{
                let (obj,mut data,terminator)=match name.as_str(){
                    "concat_small_string"=>{
                        let (obj,source,suffix)=(arg(0)?,arg(1)?,arg(2)?);
                        let mut data=read_bytes(uc,read_word(uc,source)?,read_word(uc,source+4)? as usize)?;
                        data.extend(c_string(uc,suffix,256)?);(obj,data,0)
                    }
                    "concat_two_strings"=>{
                        let (obj,left,right)=(arg(0)?,arg(1)?,arg(2)?);
                        let mut data=read_bytes(uc,read_word(uc,left)?,read_word(uc,left+4)? as usize)?;
                        data.extend(read_bytes(uc,read_word(uc,right)?,read_word(uc,right+4)? as usize)?);(obj,data,0)
                    }
                    "copy_small_string"=>{
                        let (obj,source)=(uc.get32(ECX)?,arg(0)?);
                        let length=read_word(uc,source+4)?;
                        let mut data=read_bytes(uc,read_word(uc,source)?,length as usize+1)?;
                        let last=data.pop().ok_or("missing small string terminator")?;
                        (obj,data,last)
                    }
                    _=>{
                        let data=c_string(uc,arg(0)?,256)?;
                        require(data.len()<256)?;
                        (uc.get32(ECX)?,data,0)
                    }
                };
                let length=data.len() as u32;
                let destination=if length>15{let ptr=self.heap_next;self.heap_next=(ptr+length+1+15)&!15;ptr}else{obj+12};
                write_word(uc,obj,destination)?;write_word(uc,obj+4,length)?;write_word(uc,obj+8,length.max(15))?;
                data.push(terminator);uc.write(u64::from(destination),&data)?;obj
            }
            "reserve_small_string"=>{
                let (obj,requested)=(uc.get32(ECX)?,arg(0)?);
                let (current,length,capacity)=(read_word(uc,obj)?,read_word(uc,obj+4)?,read_word(uc,obj+8)?);
                if requested>capacity{
                    let destination=self.heap_next;
                    uc.write(u64::from(destination),&read_bytes(uc,current,length as usize+1)?)?;
                    write_word(uc,obj,destination)?;write_word(uc,obj+8,requested)?;
                    self.heap_next=(destination+requested+1+15)&!15;
                    self.game_allocations.insert(destination,requested+1);
                }
                obj
            }
            "game_free"=>{require(matches!(arg(0)?,0|0x128cad0|0x128cd2c))?;0}
            "assertion_predicate"=>{require(arg(0)?==0x12940b4)?;0}
            "game_allocate"=>{
                let (descriptor,size,count)=(arg(0)?,arg(1)?,arg(2)?);
                require(count==1&&size!=0&&match descriptor{
                    0x128cad0=>size==28,0x128cd2c|0x128f238=>true,0x129a4c8=>size==8,
                    0x129ea6c=>matches!(size,4|8|12|16|24|36|52|76|112),
                    0x12a18a8|0x12a79f0=>size==0x30,0x1313c98=>size==0x38,
                    0x12cacec=>matches!(size,8|44),
                    0x12cdb7c|0x12e1930|0x12ea368|0x130f57c=>size==8,
                    0x12cde28=>matches!(size,8|20|24|36),0x12d0b1c=>size==32,
                    0x12f2278=>matches!(size,0x2c|0x30|0x48|0x130),_=>false,
                })?;
                if descriptor==0x129a4c8&&self.fail_game_allocate{0}else{
                    let result=self.heap_next;
                    uc.write(u64::from(result),&vec![0;size as usize])?;
                    self.heap_next=(result+size+15)&!15;
                    self.game_allocations.insert(result,size);result
                }
            }
            "game_reallocate"=>{
                let (descriptor,old,size,count)=(arg(0)?,arg(1)?,arg(2)?,arg(3)?);
                require(descriptor==0x128cad0&&count==1&&size!=0)?;
                let old_size=self.game_allocations.remove(&old).ok_or("unknown original allocation")?;
                let result=self.heap_next;
                let mut data=read_bytes(uc,old,old_size.min(size) as usize)?;
                data.resize(size as usize,0);uc.write(u64::from(result),&data)?;
                self.heap_next=(result+size+15)&!15;
                self.game_allocations.insert(result,size);result
            }
            "copy_bounded"=>{
                let (destination,capacity,source)=(arg(0)?,arg(1)?,arg(2)?);
                if capacity==0{0}else{
                    let mut data=c_string(uc,source,capacity)?;
                    data.truncate(capacity as usize-1);let length=data.len() as u32;
                    data.push(0);uc.write(u64::from(destination),&data)?;length
                }
            }
            "lower_bound_empty"=>{
                let (output,begin,end)=(arg(0)?,arg(1)?,arg(2)?);
                let object_key=|obj:u32|->Result<(Vec<u8>,Vec<u8>)>{
                    Ok((c_string(uc,read_word(uc,obj+4)?,256)?,c_string(uc,read_word(uc,obj+8)?,256)?))
                };
                let wanted=object_key(read_word(uc,arg(3)?)?)?;
                let (mut low,mut high)=(0,end.checked_sub(begin).ok_or("invalid lower-bound range")?/4);
                while low<high{
                    let mid=low+(high-low)/2;
                    if object_key(read_word(uc,begin+mid*4)?)?<wanted{low=mid+1;}else{high=mid;}
                }
                write_word(uc,output,begin+low*4)?;output
            }
            "vector_insert_ptr"|"vector_insert_u32"|"vector_insert_u8"=>{
                let vector=uc.get32(ECX)?;
                let (position,count,source)=(arg(0)?,arg(1)?,arg(2)?);
                let (begin,end,capacity)=(read_word(uc,vector)?,read_word(uc,vector+4)?,read_word(uc,vector+8)?);
                if name=="vector_insert_ptr"{
                    require(vector==read_word(uc,0x131c580)?&&position>=begin&&position<=end&&(position-begin)%4==0&&count==1&&end+4<=capacity&&begin!=0)?;
                    uc.write(u64::from(position+4),&read_bytes(uc,position,(end-position) as usize)?)?;
                    write_word(uc,position,read_word(uc,source)?)?;write_word(uc,vector+4,end+4)?;0
                }else if name=="vector_insert_u32"{
                    require(vector==0x131b1f0&&position==end&&count==1&&end==capacity)?;
                    let existing=if begin==0{0}else{(end-begin)/4};
                    let result=self.heap_next;
                    if existing!=0{uc.write(u64::from(result),&read_bytes(uc,begin,(existing*4) as usize)?)?;}
                    let length=existing+1;
                    let capacity=if existing>=2{length*2}else{length};
                    write_word(uc,result+existing*4,read_word(uc,source)?)?;
                    write_word(uc,vector,result)?;write_word(uc,vector+4,result+length*4)?;write_word(uc,vector+8,result+capacity*4)?;
                    self.heap_next=(result+capacity*4+15)&!15;result
                }else{
                    require(matches!(vector,0x131c2ac|0x131c2c4)&&position==begin&&count==1&&begin==end&&end==capacity)?;
                    let result=self.heap_next;
                    uc.write(u64::from(result),&read_bytes(uc,source,1)?)?;
                    write_word(uc,vector,result)?;write_word(uc,vector+4,result+1)?;write_word(uc,vector+8,result+1)?;
                    self.heap_next=(result+1+15)&!15;result
                }
            }
            "manager_register"=>{
                let manager=uc.get32(ECX)?;
                let (obj,name_ptr)=(arg(0)?,arg(1)?);
                require(manager==read_word(uc,0x131ad88)?&&matches!(obj,0x131ad98|0x131ae20|0x131aec0|0x131af48)&&matches!(name_ptr,0x10b0a38|0x10b07d4))?;
                let (mut item,cursor)=(read_word(uc,manager)?,read_word(uc,manager+4)?);
                let mut existing=0;
                while item<cursor{
                    let node=read_word(uc,item)?;
                    if read_word(uc,node+0x14)?==name_ptr{existing=node;break;}
                    item+=4;
                }
                if existing!=0{write_word(uc,obj+0x10,existing)?;}else{
                    let node=self.heap_next;
                    uc.write(u64::from(node),&[0;0x20])?;
                    write_word(uc,node+0x14,name_ptr)?;write_word(uc,node+0x1c,u32::MAX)?;
                    let cursor=read_word(uc,manager+4)?;
                    require(cursor!=0&&cursor+4<=read_word(uc,manager+8)?)?;
                    write_word(uc,cursor,node)?;write_word(uc,manager+4,cursor+4)?;write_word(uc,obj+0x10,node)?;
                    self.heap_next=(node+0x20+15)&!15;
                }
                0
            }
            "string_pool_init"=>0x131a960,
            "intern_string"=>arg(0)?,
            "CloseHandle"=>1,
            "GetLastError"=>self.last_error,
            "SetLastError"=>{self.last_error=arg(0)?;0}
            "EncodePointer"|"DecodePointer"=>arg(0)?^0xa5a55a5a,
            "HeapAlloc"=>{
                let (heap,flags,size)=(arg(0)?,arg(1)?,arg(2)?);
                if heap!=0x60000||!matches!(flags,0|8){return Err("unexpected original HeapAlloc arguments".into());}
                self.attempts+=1;
                if self.attempts<=self.allocation_failures||(runtime==Some(25)&&self.attempts==2){0}else{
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

include!("startup_constructor_evidence.rs");

impl Unicorn{
    pub(crate) fn early_reference(&self,image:&[u8],layout:&Value,arguments:&Value,budget:usize)->Result<(Value,ReferenceTrace)>{
        let case=EarlyCase::parse(arguments)?;
        let (initial,entropy,variant,previous)=match case{
            EarlyCase::Cookie{initial,entropy}=>(initial,entropy,0,0xffffffff),
            EarlyCase::Frame{variant,previous,..}=>(0xbb40e64e,0x12345678,variant,previous),
            _=>(0xbb40e64e,0x12345678,0,0xffffffff),
        };
        let uc=self.engine()?;
        initialize_reference(&uc,image,layout,initial,variant,previous)?;
        let mut start=STARTUP_ENTRY;
        let mut stop=match case{
            EarlyCase::Frame{stop,..}|EarlyCase::Runtime{stop,..}|EarlyCase::Environment{stop,..}|
            EarlyCase::Argv(stop)|EarlyCase::Envp(stop)|EarlyCase::Cinit(stop)|EarlyCase::Preinitializers(stop)|EarlyCase::Atexit(stop)|EarlyCase::Batch(stop)|EarlyCase::Specialized{stop,..}=>stop,
            _=>COOKIE_STOP,
        };
        let runtime_variant=match case{
            EarlyCase::Runtime{variant,..}=>Some(variant),
            EarlyCase::Environment{..}|EarlyCase::Argv(_)|EarlyCase::Envp(_)|EarlyCase::Cinit(_)|EarlyCase::Preinitializers(_)|EarlyCase::Atexit(_)|EarlyCase::Batch(_)|EarlyCase::Specialized{..}=>Some(34),
            _=>None,
        };
        let environment_variant=match case{EarlyCase::Environment{variant,..}=>Some(variant),_=>None};
        let mut allocation_failures=u32::from(runtime_variant==Some(20));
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
        let imports=fixture_imports();
        for &slot in imports.slots.keys(){
            // The synthesized ctype hook is not an original import slot.
            if slot!=0xf25852{write_word(&uc,slot,slot)?;}
        }
        if let EarlyCase::Specialized{..}=case{
            let seed=arguments["constructor_twenty_two_seed"].as_u64().unwrap_or(0);
            if seed!=0{
                write_word(&uc,0x1316920,0x70000)?;write_word(&uc,0x70004,0x70100)?;write_word(&uc,0x70038,0)?;
                uc.write(0x70100,if seed==1{b"SysX\0"}else{b"Sys\0"})?;
            }
            if arguments["constructor_forty_five_case"].as_u64()==Some(2){
                write_word(&uc,0x131c364,1)?;write_word(&uc,0x131c360,0x10ba030)?;
            }
            for (key,capacity) in [("constructor_fifty_seven_case",0x80004),("constructor_sixty_case",0x80008)]{
                if arguments[key].as_u64()==Some(2){
                    uc.write(0x131b234,&[1])?;
                    write_word(&uc,0x131b1f0,0x80000)?;write_word(&uc,0x131b1f4,0x80000)?;write_word(&uc,0x131b1f8,capacity)?;
                }
            }
        }
        let seeded=matches!(case,EarlyCase::Batch(_)|EarlyCase::Specialized{number:145|146|147|148|150|154|156|164|168|178|185|187|229|233|267|268|284|305|321|326|336|340|345|354|388|400|401|416|454|455,..});
        if seeded{
            write_word(&uc,0x1317f10,1)?;write_word(&uc,0x1317f18,42)?;
        }
        let dirty_before=if arguments["dirty_memory"]==true{Some(read_bytes(&uc,0,0x1400000)?)}else{None};
        let mut state=EarlyHook{uc:&uc,stop,entropy,imports,visited:ReferenceTrace::new(),calls:vec![],failure:None,
            heap_next:0x80000,attempts:0,allocation_failures,last_error:0,runtime_variant,environment_variant,tls:BTreeMap::new(),tls_allocations:vec![],locks:vec![],game_allocations:BTreeMap::new(),dirty_before,fail_game_allocate:["constructor_one_hundred_thirty_one_case","constructor_one_hundred_thirty_seven_case",
                "constructor_one_hundred_forty_three_case","constructor_one_hundred_forty_four_case","constructor_one_hundred_fifty_case"]
                .iter().any(|key|arguments[*key].as_u64()==Some(2))};
        let mut hook=0;
        self.check(unsafe{(self.hook)(uc.handle,&mut hook,4,early_callback as *const () as *mut c_void,
            (&mut state as *mut EarlyHook<'_,'_>).cast(),1,0)})?;
        let status=unsafe{(self.start)(uc.handle,u64::from(start),0x1ffffff,0,budget)};
        let removal=self.check(unsafe{(self.hook_del)(uc.handle,hook)});
        removal?;
        if let Some(error)=state.failure.take(){return Err(error.into());}
        if let Err(error)=self.check(status){
            return Err(format!("{error} at original EIP {:#x}",uc.get32(EIP)?).into());
        }
        if uc.get32(EIP)?!=stop{return Err(format!("native original x86 did not reach {stop:#x}").into());}
        let stack=uc.get32(ESP)?;
        let result=match case{
            EarlyCase::Cookie{..}=>json!([read_word(&uc,COOKIE)?,read_word(&uc,COOKIE+4)?,stack,state.calls]),
            EarlyCase::Frame{..}=>json!([stack,uc.get32(EBP)?,read_word(&uc,0x10000)?,hex_bytes(&uc,0x1ff70,0x90)?,state.calls]),
            EarlyCase::Allocator(_)=>json!([uc.get32(EAX)?,stack,read_word(&uc,0x18000)?,state.heap_next,state.attempts,hex_bytes(&uc,0x80000,0x400)?,state.calls]),
            EarlyCase::Locale=>json!([uc.get32(EAX)?,stack,hex_bytes(&uc,0x70000,0x1000)?,state.calls]),
            EarlyCase::Runtime{..}=>{
                let mut values=vec![uc.get32(EAX)?];
                for addr in [0x1358c78,0x1358c68,0x1358c6c,0x1358c70,0x1358c74,0x1310ef4]{values.push(read_word(&uc,addr)?);}
                values.push(state.tls.get(&7).copied().unwrap_or(0));
                for addr in [0x1358d7c,0x1358048,0x1358c7c,0x1358d90,0x1358d68,0x1358d6c,0x1358d70,0x1358d74,0x1358d8c]{values.push(read_word(&uc,addr)?);}
                values.extend([read_word(&uc,0x1310ef0)?,state.heap_next,state.attempts,
                    state.tls.get(&8).or_else(||state.tls.get(&9)).copied().unwrap_or(0),
                    read_word(&uc,0x10000)?,read_word(&uc,0x1359ca0)?,read_word(&uc,0x1359c88)?]);
                let locks=hex_bytes(&uc,0x1310d90,36*8)?+&hex_bytes(&uc,0x13580b8,36*24)?;
                let thread=hex_bytes(&uc,0x80000,0x214)?+&hex_bytes(&uc,0x1310f30,0x770)?;
                json!([stack,uc.get32(EBP)?,values,state.calls,locks,thread,hex_bytes(&uc,0x80220,0x800)?])
            }
            EarlyCase::Environment{..}=>{
                let environment=read_word(&uc,0x1358030)?;
                let data=if environment==0{String::new()}else{hex_bytes(&uc,environment,13)?};
                json!([stack,uc.get32(EBP)?,uc.get32(EAX)?,read_word(&uc,0x1359db8)?,environment,state.heap_next,data,state.calls])
            }
            EarlyCase::Argv(_)|EarlyCase::Envp(_)=>{
                let argv=matches!(case,EarlyCase::Argv(_));
                let ptr=read_word(&uc,if argv{0x1358070}else{0x1358078})?;
                let argc=read_word(&uc,0x135806c)?;
                let count=if argv{argc.checked_add(1).ok_or("argc overflow")?}else{3};
                if count>0x10000{return Err("invalid argument pointer count".into());}
                let pointers=(0..count).map(|i|read_word(&uc,ptr+i*4)).collect::<Result<Vec<_>>>()?;
                let data=hex_bytes(&uc,ptr,state.heap_next.checked_sub(ptr).ok_or("invalid argument memory range")? as usize)?;
                if argv{json!([stack,uc.get32(EBP)?,uc.get32(EAX)?,argc,ptr,state.heap_next,pointers,data,state.calls])}
                else{json!([stack,uc.get32(EBP)?,uc.get32(EAX)?,ptr,read_word(&uc,0x1359da0)?,state.heap_next,pointers,data,state.calls])}
            }
            EarlyCase::Cinit(_)=>{
                let pointers=(0..10).map(|i|read_word(&uc,0x1310ef8+i*4)).collect::<Result<Vec<_>>>()?;
                json!([stack,uc.get32(EBP)?,uc.get32(EAX)?,pointers,state.calls])
            }
            EarlyCase::Preinitializers(_)=>{
                let fields=[0x135ade0,0x1359dc0,0x1359da8,0x1359da4,0x1358040,0x1358044,0x1359c84,0x1359c7c,0x1359dac]
                    .into_iter().map(|addr|read_word(&uc,addr)).collect::<Result<Vec<_>>>()?;
                let data=hex_bytes(&uc,fields[1],fields[0].checked_mul(4).ok_or("preinitializer size overflow")? as usize)?;
                json!([stack,uc.get32(EBP)?,uc.get32(EAX)?,state.heap_next,fields,data,state.calls])
            }
            EarlyCase::Specialized{number,..}=>specialized_constructor_evidence(&uc,number,state.heap_next,&state.calls)?,
            EarlyCase::Batch(_)=>{
                let (begin,end)=(read_word(&uc,0x1359da8)?^0xa5a55a5a,read_word(&uc,0x1359da4)?^0xa5a55a5a);
                let callbacks=hex_bytes(&uc,begin,end.checked_sub(begin).ok_or("invalid callback range")? as usize)?;
                let dirty=if let Some(before)=&state.dirty_before{
                    let detailed=std::env::var("OLDFRAME_VERIFY_DIRTY_PAGE").ok().filter(|v|!v.is_empty())
                        .map(|v|usize::from_str_radix(v.trim_start_matches("0x").trim_start_matches("0X"),16)).transpose()?;
                    crate::dirty_pages::dirty_page_hashes(before,&read_bytes(&uc,0,0x1400000)?,stack as usize,0x1000,detailed)
                }else{"-".into()};
                let eax=uc.get32(EAX)?;
                let mut values=vec![json!(stack),json!(uc.get32(EBP)?),json!(eax),json!(state.heap_next),
                    json!(hex_bytes(&uc,0x1327000,0x1000)?),json!(hex_bytes(&uc,0x80000,(state.heap_next-0x80000) as usize)?),
                    json!(callbacks),json!(dirty),json!(state.calls)];
                if let Some(globals)=arguments["checkpoint_globals"].as_array().filter(|v|!v.is_empty()){
                    let words=globals.iter().map(|v|read_word(&uc,u32::try_from(v.as_u64().ok_or("invalid global address")?)?)).collect::<Result<Vec<_>>>()?;
                    values.push(json!(words));
                }
                if let Some(size)=arguments["checkpoint_eax_size"].as_u64().filter(|&v|v!=0){
                    values.push(json!(hex_bytes(&uc,eax,size as usize)?));
                }
                for key in ["checkpoint_stack_ranges","checkpoint_pointer_ranges"]{
                    if let Some(ranges)=arguments[key].as_array().filter(|v|!v.is_empty()){
                        let mut data=Vec::new();
                        for range in ranges{
                            let offset=u32::try_from(range[0].as_u64().ok_or("invalid stack offset")?)?;
                            let size=usize::try_from(range[1].as_u64().ok_or("invalid range size")?)?;
                            let address=stack.checked_add(offset).ok_or("stack offset overflow")?;
                            if key=="checkpoint_pointer_ranges"{
                                let pointer=read_word(&uc,address)?;
                                data.push(json!([pointer,hex_bytes(&uc,pointer,size)?]));
                            }else{data.push(json!(hex_bytes(&uc,address,size)?));}
                        }
                        values.push(json!(data));
                    }
                }
                if let Some(registers)=arguments["checkpoint_registers"].as_array().filter(|v|!v.is_empty()){
                    let mut data=Vec::new();
                    for reg in registers{
                        data.push(uc.get32(match reg.as_str(){Some("ecx")=>ECX,Some("esi")=>29,_=>return Err("unknown checkpoint register".into())})?);
                    }
                    values.push(json!(data));
                }
                json!(values)
            }
            EarlyCase::Atexit(_)=>{
                let encoded_begin=read_word(&uc,0x1359da8)?;
                let encoded_end=read_word(&uc,0x1359da4)?;
                let (begin,end)=(encoded_begin^0xa5a55a5a,encoded_end^0xa5a55a5a);
                let data=hex_bytes(&uc,begin,end.checked_sub(begin).ok_or("invalid callback range")? as usize)?;
                json!([stack,uc.get32(EBP)?,uc.get32(EAX)?,begin,end,encoded_begin,encoded_end,data,state.calls])
            }
        };
        // The callback has been removed before releasing its context.
        Ok((result,state.visited))
    }
}

#[cfg(test)]
mod early_tests{
    use super::*;
    #[test]
    fn original_security_cookie_success_preserves_eax_and_sets_cmp_flags(){
        let Ok(path)=crate::unicorn_location::resolve(None)else{return;};
        let api=Unicorn::load(&path).unwrap();
        let uc=api.engine().unwrap();
        uc.map(0,0x1400000).unwrap();
        uc.write(0xf17ba1,&[0x3b,0x0d,0x30,0x0b,0x31,0x01,0x75,0x02,0xf3,0xc3]).unwrap();
        write_word(&uc,COOKIE,0x12345678).unwrap();
        write_word(&uc,0x1800,0x1000).unwrap();
        uc.set(ESP,&0x1800u32).unwrap();
        uc.set(EAX,&0xa5a55a5au32).unwrap();
        uc.set(ECX,&0x12345678u32).unwrap();
        uc.set(EFLAGS,&0x8c7u32).unwrap();
        api.check(unsafe{(api.start)(uc.handle,0xf17ba1,0x1000,0,16)}).unwrap();
        assert_eq!(uc.get32(EAX).unwrap(),0xa5a55a5a);
        assert_eq!(uc.get32(EFLAGS).unwrap()&0x8c5,0x44);
        assert_eq!(uc.get32(ESP).unwrap(),0x1804);
    }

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
            let imports=FixtureImports::new(BTreeMap::from([(0x1010,(name.into(),0,false))]));
            let mut state=EarlyHook{uc:&uc,stop:0x1006,entropy:0,imports:&imports,
                visited:ReferenceTrace::new(),calls:vec![],failure:None,heap_next:0x80000,attempts:0,allocation_failures:0,last_error:0,runtime_variant:None,environment_variant:None,tls:BTreeMap::new(),tls_allocations:vec![],locks:vec![],game_allocations:BTreeMap::new(),dirty_before:None,fail_game_allocate:false};
            let mut hook=0;
            api.check(unsafe{(api.hook)(uc.handle,&mut hook,4,early_callback as *const () as *mut c_void,
                (&mut state as *mut EarlyHook<'_,'_>).cast(),1,0)}).unwrap();
            let status=unsafe{(api.start)(uc.handle,0x1000,0x1fff,0,100)};
            api.check(unsafe{(api.hook_del)(uc.handle,hook)}).unwrap();
            api.check(status).unwrap();
            assert_eq!(state.calls,[0x1010]);
            if fail{
                assert!(state.failure.as_deref().is_some_and(|s|s.contains("unknown_fixture")));
                assert_eq!(state.visited.addresses(),BTreeSet::from([0x1000,0x1010]));
            }else{
                assert!(state.failure.is_none());
                assert_eq!(state.visited.addresses(),BTreeSet::from([0x1000,0x1005,0x1006,0x1010]));
                assert_eq!(uc.get32(EAX).unwrap(),0x1234);
                assert_eq!(uc.get32(ESP).unwrap(),0x1800);
                assert_eq!(uc.get32(EIP).unwrap(),0x1006);
            }
        }
    }

    #[test]
    fn native_reference_preserves_repeated_calls_and_unique_addresses(){
        let Some(path)=std::env::var_os("UNICORN_DLL")else{return;};
        let api=Unicorn::load(Path::new(&path)).unwrap();
        let uc=api.engine().unwrap();
        uc.map(0x1000,0x1000).unwrap();
        uc.write(0x1000,&[0xb9,3,0,0,0,0xe8,6,0,0,0,0xe2,0xf9,0x90]).unwrap();
        uc.write(0x1010,&[0xc3]).unwrap();
        uc.set(ESP,&0x1800u32).unwrap();
        let imports=FixtureImports::new(BTreeMap::from([(0x1010,("GetCurrentProcessId".into(),0,false))]));
        let mut state=EarlyHook{uc:&uc,stop:0x100c,entropy:0,imports:&imports,
            visited:ReferenceTrace::new(),calls:vec![],failure:None,heap_next:0x80000,attempts:0,allocation_failures:0,last_error:0,
            runtime_variant:None,environment_variant:None,tls:BTreeMap::new(),tls_allocations:vec![],locks:vec![],
            game_allocations:BTreeMap::new(),dirty_before:None,fail_game_allocate:false};
        let mut hook=0;
        api.check(unsafe{(api.hook)(uc.handle,&mut hook,4,early_callback as *const () as *mut c_void,
            (&mut state as *mut EarlyHook<'_,'_>).cast(),1,0)}).unwrap();
        let status=unsafe{(api.start)(uc.handle,0x1000,0x1fff,0,100)};
        api.check(unsafe{(api.hook_del)(uc.handle,hook)}).unwrap();
        api.check(status).unwrap();
        assert!(state.failure.is_none());
        assert_eq!(state.calls,[0x1010;3]);
        assert_eq!(state.visited.addresses(),BTreeSet::from([0x1000,0x1005,0x100a,0x100c,0x1010]));
        assert_eq!(uc.get32(EAX).unwrap(),0x1234);
        assert_eq!(uc.get32(ESP).unwrap(),0x1800);
        assert_eq!(uc.get32(ECX).unwrap(),0);
    }

    #[test]
    fn batched_arguments_and_terminated_wide_reads_match_guest_bytes(){
        let Ok(path)=crate::unicorn_location::resolve(None)else{return;};
        let api=Unicorn::load(&path).unwrap();
        let uc=api.engine().unwrap();
        uc.map(0x1000,0x1000).unwrap();
        for (i,value) in [0x11223344,0,0x89abcdef,u32::MAX].into_iter().enumerate(){
            write_word(&uc,0x1104+i as u32*4,value).unwrap();
        }
        assert_eq!(read_args::<4>(&uc,0x1100).unwrap(),[0x11223344,0,0x89abcdef,u32::MAX]);
        uc.write(0x1200,&[65,0,66,0,0,0,67,0]).unwrap();
        assert_eq!(read_wide_bytes(&uc,0x1200,4).unwrap(),[65,0,66,0]);
        uc.write(0x1ffc,&[65,0,0,0]).unwrap();
        assert_eq!(read_wide_bytes(&uc,0x1ffc,4).unwrap(),[65,0]);
    }

    #[test]
    fn import_page_filter_preserves_exact_lookup(){
        let imports=fixture_imports();
        for (&slot,entry) in &imports.slots{assert_eq!(imports.get(slot),Some(entry));}
        assert!(imports.get(0x41d560).is_none());
        assert!(imports.get(0x1000).is_none());
        assert!(imports.get(0xf25852).is_some());
        assert!(imports.get(u32::MAX).is_none());
    }

    #[test]
    fn sparse_reference_trace_preserves_exact_unique_addresses(){
        let mut trace=ReferenceTrace::new();
        for pc in [0x1000,0x1001,0x103f,0x1040,0x1fff,0x2000,0x1000,0x1ffffff]{
            trace.record(pc).unwrap();
        }
        assert_eq!(trace.addresses(),BTreeSet::from([0x1000,0x1001,0x103f,0x1040,0x1fff,0x2000,0x1ffffff]));
        assert!(trace.record(0x2000000).is_err());
    }

    #[test]
    fn exact_case_arguments(){
        assert_eq!(EarlyCase::parse(&json!({"initial":1,"entropy":2})).unwrap(),EarlyCase::Cookie{initial:1,entropy:2});
        assert_eq!(EarlyCase::parse(&json!({"stop":0xf17be5,"variant":5,"previous":0xffffffffu32})).unwrap(),
            EarlyCase::Frame{stop:0xf17be5,variant:5,previous:0xffffffff});
        assert!(EarlyCase::parse(&json!({"stop":0xf17be5,"variant":6,"previous":0})).is_err());
        assert_eq!(EarlyCase::parse(&json!({"allocator_variant":4})).unwrap(),EarlyCase::Allocator(4));
        assert_eq!(EarlyCase::parse(&json!({"locale_case":true})).unwrap(),EarlyCase::Locale);
        assert_eq!(EarlyCase::parse(&json!({"stop":0x401140,"runtime_variant":34,"constructor_batch_case":true})).unwrap(),EarlyCase::Batch(0x401140));
        assert_eq!(EarlyCase::parse(&json!({"stop":0x401140,"runtime_variant":34,"native_constructor_number":22})).unwrap(),EarlyCase::Specialized{stop:0x401140,number:22});
    }
}
