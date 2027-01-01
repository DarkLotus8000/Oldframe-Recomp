//! Experimental native x64 execution of the bounded, already audited x86 bridge.
//! A host retarget is not a guest ISA change or a general lifting proof.
use crate::{remill_bridge_abi::module_evidence_for,remill_bridge_build::run,
    remill_compile::{external_symbols,object_format},winapi_abi::library_name};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path,process::Command};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const TARGET:&str="x86_64-pc-windows-msvc";

fn sha(path:&Path)->Result<String>{Ok(crate::report_cache::digest_hex(&crate::report_cache::file_digest(path)?))}

fn artifact_matches(path:&Path,expected:&Value)->bool{
    expected.as_str().is_some_and(|hash|crate::report_cache::file_digest_matches(path,hash))
}

// Machine bytes alone cannot identify a complete relocatable AMD64 object.
// Check ordinary and bigobj section/symbol layouts before accepting receipts.
fn native_object(bytes:&[u8])->bool{
    if object_format(bytes)!="COFF-x64"{return false;}
    let u16_at=|offset:usize|u16::from_le_bytes(bytes[offset..offset+2].try_into().unwrap()) as usize;
    let u32_at=|offset:usize|u32::from_le_bytes(bytes[offset..offset+4].try_into().unwrap()) as usize;
    let big=bytes.starts_with(b"\0\0\xff\xff");
    let (header,sections,symbol_offset,symbol_count,symbol_width)=if big{
        if bytes.len()<56||u16_at(4)<2{return false;}
        (56usize,u32_at(44),u32_at(48),u32_at(52),20usize)
    }else{
        if u16_at(16)!=0{return false;}
        (20usize,u16_at(2),u32_at(8),u32_at(12),18usize)
    };
    let Some(table_end)=sections.checked_mul(40).and_then(|n|header.checked_add(n))else{return false;};
    if sections==0||table_end>bytes.len(){return false;}
    let in_file=|offset:usize,length:usize|offset>=table_end&&offset.checked_add(length).is_some_and(|end|end<=bytes.len());
    if symbol_count!=0&&symbol_offset==0{return false;}
    if symbol_offset!=0{
        // COFF symbol records are immediately followed by the string table.
        // Its size includes the four-byte size field, even when empty.
        let Some(symbol_bytes)=symbol_count.checked_mul(symbol_width)else{return false;};
        if !in_file(symbol_offset,symbol_bytes){return false;}
        let Some(strings)=symbol_offset.checked_add(symbol_bytes)else{return false;};
        if !in_file(strings,4){return false;}
        let string_bytes=u32_at(strings);
        if string_bytes<4||!in_file(strings,string_bytes){return false;}
    }
    for offset in (header..table_end).step_by(40){
        let size=u32_at(offset+16);
        let raw=u32_at(offset+20);
        let reloc=u32_at(offset+24);
        let count=u16_at(offset+32);
        let characteristics=u32_at(offset+36);
        // Only uninitialized sections may have a nonzero size without raw data.
        if raw==0&&size!=0&&characteristics&0x80==0{return false;}
        if raw!=0&&!in_file(raw,size){return false;}
        let (relocations,skip)=if characteristics&0x0100_0000!=0{
            // The extended count occupies a dummy first relocation record.
            if count!=0xffff||!in_file(reloc,10){return false;}
            let stored=u32_at(reloc);
            if stored<=0xffff||u32_at(reloc+4)!=0||u16_at(reloc+8)!=0{return false;}
            (stored,1usize)
        }else{(count,0usize)};
        if relocations!=0{
            let Some(length)=relocations.checked_mul(10)else{return false;};
            if !in_file(reloc,length){return false;}
            for entry in (reloc+skip*10..reloc+length).step_by(10){
                let kind=u16_at(entry+8);
                // Ordinary AMD64 relocations name existing COFF symbols.
                // Absolute and special span-dependent records are distinct.
                if (1..=0x0d).contains(&kind)&&u32_at(entry+4)>=symbol_count{return false;}
            }
        }
    }
    true
}

fn cached_conversion(receipt:&Path,key:&str,promoted:&Path,native:&Path,object:&Path)->Option<Value>{
    let cached=crate::remill_frontier::read_receipt(receipt,key)?;
    let row=&cached["evidence"];
    if !row.is_object()||!artifact_matches(promoted,&row["promoted_x86_ir_sha256"])||
        !artifact_matches(native,&row["native_ir_sha256"]){return None;}
    let bytes=fs::read(object).ok()?;
    if !native_object(&bytes)||
        !row["native_object_sha256"].as_str().is_some_and(|hash|crate::report_cache::digest_matches(&bytes,hash)){
        return None;
    }
    Some(row.clone())
}

fn native_executable(bytes:&[u8])->bool{
    crate::pe::validate_amd64_executable(&mut std::io::Cursor::new(bytes)).is_ok()
}

fn cached_binary_digest(bytes:&[u8],receipt:&Value,key:&str)->Option<String>{
    if receipt["key"]!=key||!native_executable(bytes){return None;}
    let hash=receipt["binary_sha256"].as_str()?;
    crate::report_cache::digest_matches(bytes,hash).then(||hash.to_owned())
}

fn clear_output(path:&Path)->Result<()>{
    match fs::remove_file(path){
        Ok(())=>Ok(()),
        Err(error) if error.kind()==std::io::ErrorKind::NotFound=>Ok(()),
        Err(error)=>Err(error.into()),
    }
}

fn field<'a>(ir:&'a str,key:&str)->Result<&'a str>{
    ir.lines().find_map(|line|line.strip_prefix(key)?.strip_prefix('"')?.split_once('"').map(|(value,_)|value))
        .ok_or_else(||format!("missing LLVM field {key}").into())
}

// Named LLVM aggregates can hide a target-sized pointer behind multiple
// layers of type aliases. Resolve those dependencies before retargeting.
// Quoted LLVM identifiers may contain spaces and punctuation. Ignore
// delimiters inside them so a named pointer-bearing aggregate cannot evade
// the storage check simply because its name contains a separator.
fn type_tokens(text:&str)->impl Iterator<Item=&str>{
    let mut quoted=false;
    text.split(move |c:char|{
        if c=='"'{quoted=!quoted;return false;}
        !quoted&&(c.is_ascii_whitespace()||matches!(c,'['|']'|'{'|'}'|'<'|'>'|'('|')'|','))
    }).filter(|token|!token.is_empty())
}

fn ir_without_comment(line:&str)->&str{
    let mut quoted=false;
    line.split(|c|{
        if c=='"'{quoted=!quoted;}
        !quoted&&c==';'
    }).next().unwrap_or("")
}

fn ir_split_unquoted<'a>(line:&'a str,separator:&str)->Option<(&'a str,&'a str)>{
    if !line.contains('"'){return line.split_once(separator);}
    let mut quoted=false;
    for (i,c) in line.char_indices(){
        if c=='"'{quoted=!quoted;continue;}
        if !quoted&&line[i..].starts_with(separator){
            return Some((&line[..i],&line[i+separator.len()..]));
        }
    }
    None
}

fn pointer_types(ir:&str)->BTreeSet<&str>{
    let types:Vec<_>=ir.lines().filter_map(|line|{
        let (name,body)=ir_split_unquoted(line.trim()," = type ")?;
        name.starts_with('%').then_some((name,ir_without_comment(body)))
    }).collect();
    let mut pointers=BTreeSet::new();
    loop{
        let previous=pointers.len();
        for &(name,body) in &types{
            if type_tokens(body).any(|token|token=="ptr"||pointers.contains(token)){
                pointers.insert(name);
            }
        }
        if pointers.len()==previous{return pointers;}
    }
}

// LLVM opaque pointers still have a target-sized representation when stored
// or used as GEP element types. Catch these even inside literal aggregates.
fn pointer_storage_operation(line:&str,pointers:&BTreeSet<&str>)->Option<&'static str>{
    let instruction=ir_split_unquoted(line," = ").map_or(line,|(_,body)|body);
    for opcode in ["getelementptr","alloca","load","store","atomicrmw","cmpxchg"]{
        let Some(body)=instruction.strip_prefix(opcode).and_then(|body|body.strip_prefix(' '))else{continue;};
        let mut depth=0usize;
        let mut quoted=false;
        let end=body.char_indices().find_map(|(i,c)|{
            if c=='"'{quoted=!quoted;return None;}
            if quoted{return None;}
            match c{
                '['|'{'|'<'|'('=>{depth+=1;None},
                ']'|'}'|'>'|')'=>{depth=depth.saturating_sub(1);None},
                ',' if depth==0=>Some(i),
                _=>None,
            }
        }).unwrap_or(body.len());
        // Atomic instructions take an address first, then the stored value.
        // The address is allowed; storing/comparing a host-sized pointer is not.
        let stored=if matches!(opcode,"atomicrmw"|"cmpxchg"){
            if end==body.len(){continue;}
            &body[end+1..]
        }else{&body[..end]};
        // A bare ptr token is a type, not a local variable such as %ptr.
        if type_tokens(stored).any(|token|token=="ptr"||pointers.contains(token)){
            return Some(opcode);
        }
    }
    None
}

// This intentionally accepts only bounded bridge modules without operations
// that encode the original native pointer representation or special call ABI.
// Even accepted modules MUST be executed against the independent x86 oracle.
fn retarget(ir:&str,name:&str,layout:&str)->Result<String>{
    module_evidence_for(ir,name,false)?;
    let pointers=pointer_types(ir);
    for line in ir.lines(){
        let line=ir_without_comment(line).trim();
        if line.starts_with('!'){continue;}
        if let Some(opcode)=pointer_storage_operation(line,&pointers){
            return Err(format!("bounded x64 retarget rejected {name}: host pointer storage in {opcode}; IR: {}",line.chars().take(240).collect::<String>()).into());
        }
        for marker in ["ptrtoint","inttoptr","addrspacecast","addrspace("," asm ","x86_fp80",
            "x86_mmx","x86_stdcallcc","x86_fastcallcc","x86_thiscallcc","inalloca",
            "load ptr","store ptr","alloca ptr","llvm.x86.","llvm.frameaddress","llvm.returnaddress",
            "llvm.stacksave","llvm.stackrestore","llvm.va_","musttail"]{
            if line.contains(marker){return Err(format!("bounded x64 retarget rejected {name}: {marker}; IR: {}",line.chars().take(240).collect::<String>()).into());}
        }
    }
    let mut output=String::with_capacity(ir.len());
    for line in ir.lines(){
        if line.starts_with("target triple = "){
            output.push_str(&format!("target triple = \"{TARGET}\"\n"));
        }else if line.starts_with("target datalayout = "){
            output.push_str(&format!("target datalayout = \"{layout}\"\n"));
        }else{
            let mut line=line.to_owned();
            // The original guest decoding/semantics have already been fixed in
            // the IR. Do not retain a 32-bit compiler subtarget on native code.
            if line.starts_with("attributes #"){
                for key in ["target-cpu","target-features","tune-cpu"]{
                    let marker=format!("\"{key}\"=\"");
                    while let Some(start)=line.find(&marker){
                        let end=line[start+marker.len()..].find('"').ok_or("malformed LLVM target attribute")?;
                        line.replace_range(start..start+marker.len()+end+1,"");
                    }
                }
            }
            output.push_str(&line);
            output.push('\n');
        }
    }
    module_evidence_for(&output,name,true)?;
    Ok(output)
}

fn layout_witness(ir:&str)->Result<Vec<u64>>{
    let line=ir.lines().find(|line|line.starts_with("@oldframe_layout = ")).ok_or("missing native state layout witness")?;
    let (_,values)=line.split_once("[i64 ").ok_or("missing state layout values")?;
    let (values,_)=values.split_once(']').ok_or("unterminated state layout values")?;
    let values=values.split(", i64 ").map(str::parse).collect::<std::result::Result<Vec<u64>,_>>()?;
    if values.len()!=31{return Err("incomplete state layout witness".into());}
    Ok(values)
}

// The host pointer size is witnessed independently, not compared as part of
// the guest state layout. State fields used by the shim must remain identical.
fn matching_layouts(reference:&[u64],native:&[u64])->Result<()>{
    if reference.len()!=31||native.len()!=31{return Err("incomplete host layout witness".into());}
    let (Some((&reference_pointer,reference_state)),Some((&native_pointer,native_state)))=
        (reference.split_last(),native.split_last())else{return Err("missing host layout witness".into());};
    if reference_pointer!=4||native_pointer!=8{return Err("bridge host pointer widths are not i686 and AMD64".into());}
    if reference_state!=native_state{return Err(format!("native state layout differs from x86 bridge: {reference_state:?}; {native_state:?}").into());}
    Ok(())
}

pub struct Inputs<'a>{
    pub reference:&'a Value,pub remill_root:&'a Path,pub output:&'a Path,
    pub clang:&'a Path,pub llc:&'a Path,pub dis:&'a Path,pub nm:&'a Path,
}

pub fn build(input:Inputs<'_>)->Result<Value>{
    let Inputs{reference,remill_root,output,clang,llc,dis,nm}=input;
    if reference["target"]!=crate::remill_bridge_build::TARGET{return Err("expected independently audited x86 bridge build".into());}
    let reference_binary=Path::new(reference["binary"].as_str().ok_or("missing x86 bridge executable")?);
    let source_dir=reference_binary.parent().ok_or("missing bridge source directory")?;
    fs::create_dir_all(output)?;
    let output=std::env::current_dir()?.join(output);
    let root=Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source_dir=std::env::current_dir()?.join(source_dir);
    let remill_root=std::env::current_dir()?.join(remill_root);
    let clang_command=|target:&str|->Result<Command>{
        let mut command=Command::new(clang);
        command.arg(format!("--target={target}")).args(["-std=c++17","-DADDRESS_SIZE_BITS=32","-DREMILL_DISABLE_INT128"])
            .arg("-I").arg(crate::tool_paths::external(&remill_root.join("install/include"))?).arg("-I").arg(crate::tool_paths::external(&remill_root.join("include"))?)
            .arg("-I").arg(crate::tool_paths::external(&source_dir)?);
        Ok(command)
    };
    // Compile the actual installed State declaration on both hosts. These are
    // the fields the bounded bridge reads/writes; the full state ABI is still
    // not certified for general production use.
    let witness=output.join("layout.cpp");
    fs::write(&witness,r#"#include <cstddef>
#include "remill/Arch/X86/Runtime/State.h"
#include "remill/Arch/Runtime/Intrinsics.h"
static_assert(sizeof(addr_t)==4, "PE32 guest address width changed");
extern "C" const unsigned long long oldframe_layout[] = {
 sizeof(State), alignof(State), sizeof(addr_t),
 offsetof(State,gpr.rax.dword), offsetof(State,gpr.rcx.dword),
 offsetof(State,gpr.rdx.dword), offsetof(State,gpr.rbx.dword),
 offsetof(State,gpr.rsp.dword), offsetof(State,gpr.rbp.dword),
 offsetof(State,gpr.rsi.dword), offsetof(State,gpr.rdi.dword),
 offsetof(State,gpr.rip.dword), offsetof(State,rflag),
 offsetof(State,aflag), sizeof(((State*)0)->aflag),
 offsetof(State,vec[0].xmm), offsetof(State,vec[1].xmm),
 sizeof(((State*)0)->vec[0].xmm), sizeof(((State*)0)->vec[0]),
 offsetof(State,aflag.cf), offsetof(State,aflag.pf), offsetof(State,aflag.af),
 offsetof(State,aflag.zf), offsetof(State,aflag.sf), offsetof(State,aflag.df),
 offsetof(State,aflag.of), offsetof(State,rflag.flat), sizeof(((State*)0)->rflag.flat),
 sizeof(((State*)0)->gpr.rax.dword), offsetof(State,vec[7].xmm),
 sizeof(void*)
};
"#)?;
    let mut layouts=Vec::new();
    for (target,name) in [(crate::remill_bridge_build::TARGET,"layout-x86.ll"),(TARGET,"layout-x64.ll")]{
        let path=output.join(name);
        clear_output(&path)?;
        run(clang_command(target)?.args(["-S","-emit-llvm"]).arg(crate::tool_paths::external(&witness)?).arg("-o").arg(crate::tool_paths::external(&path)?))?;
        layouts.push(fs::read_to_string(path)?);
    }
    let x86=layout_witness(&layouts[0])?;
    let x64=layout_witness(&layouts[1])?;
    matching_layouts(&x86,&x64)?;
    let native_layout=field(&layouts[1],"target datalayout = ")?;
    // LLVM x64's implicit address space zero is 64-bit. Make that explicit
    // for the common ABI inspector; retain the compiler's other layout rules.
    let layout=if native_layout.split('-').any(|part|part.starts_with("p:")||part.starts_with("p0:")){
        native_layout.to_owned()
    }else{format!("{native_layout}-p:64:64")};
    let blocks=reference["blocks"].as_array().ok_or("missing x86 bridge blocks")?.clone();
    let evidence=reference["evidence"].as_array().ok_or("missing x86 ABI evidence")?.clone();
    if blocks.len()!=evidence.len()||blocks.is_empty(){return Err("incomplete x86 bridge inventory".into());}
    // Promote nonescaping stack slots under the original data layout.
    // Residual pointer-sensitive operations still fail closed.
    let opt=crate::remill_compile::find_tool("opt",Some(llc)).ok_or("LLVM opt not found next to llc or on PATH")?;
    let tools=crate::ir_generation_cache::parallel_map(&[llc,dis,nm,opt.as_path()],crate::available_workers(),|path|
        sha(path).map_err(|error|error.to_string()))?;
    let tool_key=crate::report_cache::digest_hex(&crate::report_cache::json_digest(&(
        tools,&layout,&x64,
        format!("{:x}",Sha256::digest(include_bytes!("remill_bridge_x64.rs"))),
        format!("{:x}",Sha256::digest(include_bytes!("remill_bridge_abi.rs"))),
        format!("{:x}",Sha256::digest(include_bytes!("remill_compile.rs"))),
        format!("{:x}",Sha256::digest(include_bytes!("tool_paths.rs"))),
        format!("{:x}",Sha256::digest(include_bytes!("../Cargo.lock")))
    ))?);
    let inputs:Vec<_>=blocks.into_iter().zip(evidence).enumerate().collect();
    let workers=crate::available_workers().min(inputs.len());
    let reused=std::sync::atomic::AtomicUsize::new(0);
    println!("Native x64 bridge: promoting original LLVM stack slots; {} blocks; {workers} workers",inputs.len());
    let converted=crate::ir_generation_cache::parallel_map(&inputs,workers,|(i,(block,row))|{
        let convert=||->Result<(Value,Value)>{
        let(mut block,mut row)=(block.clone(),row.clone());
        let name=block["name"].as_str().ok_or("missing bridge entry")?;
        let bitcode=Path::new(block["bitcode"].as_str().ok_or("missing x86 bitcode")?);
        let x86_object=Path::new(block["object"].as_str().ok_or("missing x86 object")?);
        let x86_bytes=fs::read(x86_object)?;
        if object_format(&x86_bytes)!="COFF-x86"{return Err("wrong input object architecture".into());}
        let bitcode_sha=sha(bitcode)?;
        let key=crate::report_cache::digest_hex(&crate::report_cache::json_digest(&(
            &tool_key,&block,&row,&bitcode_sha,format!("{:x}",Sha256::digest(&x86_bytes))
        ))?);
        let promoted_path=output.join(format!("{i}-{name}-promoted-x86.ll"));
        let ll=output.join(format!("{i}-{name}.ll"));
        let obj=output.join(format!("{i}-{name}.obj"));
        let receipt=output.join(format!("{i}-{name}.receipt.json"));
        if let Some(mut cached)=cached_conversion(&receipt,&key,&promoted_path,&ll,&obj){
            cached["object"]=json!(library_name(&obj));
            block["object"]=json!(library_name(&obj));
            reused.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
            return Ok((block,cached));
        }
        clear_output(&receipt)?;
        clear_output(&obj)?;
        let ir=run(Command::new(dis).arg(crate::tool_paths::external(bitcode)?).args(["-o","-"]))?;
        module_evidence_for(&ir,name,false)?;
        let promoted=run(Command::new(&opt).args(["-passes=mem2reg,verify","-S"]).arg(crate::tool_paths::external(bitcode)?).args(["-o","-"]))?;
        fs::write(&promoted_path,&promoted)?;
        let native=retarget(&promoted,name,&layout)?;
        fs::write(&ll,&native)?;
        run(Command::new(&opt).args(["-passes=verify","-disable-output"]).arg(crate::tool_paths::external(&ll)?))?;
        run(Command::new(llc).args(["-O2","-filetype=obj"]).arg(crate::tool_paths::external(&ll)?).arg("-o").arg(crate::tool_paths::external(&obj)?))?;
        let object_bytes=fs::read(&obj)?;
        if !native_object(&object_bytes){return Err("native bridge object is not AMD64 COFF".into());}
        let undefined=external_symbols(nm,&obj,"undefined")?;
        let expected:BTreeSet<_>=external_symbols(nm,x86_object,"undefined")?.into_iter()
            .map(|symbol|symbol.strip_prefix('_').unwrap_or(&symbol).to_owned()).collect();
        let actual:BTreeSet<_>=undefined.iter().cloned().collect();
        if actual!=expected{return Err(format!("native symbol dependencies differ for {name}: {expected:?}; {actual:?}").into());}
        if !external_symbols(nm,&obj,"defined")?.contains(&name.to_owned()){return Err(format!("native bridge entry missing: {name}").into());}
        let abi=module_evidence_for(&native,name,true)?;
        row.as_object_mut().ok_or("invalid evidence row")?.extend(abi.as_object().unwrap().clone());
        row["original_bitcode_sha256"]=json!(bitcode_sha);
        row["promoted_x86_ir_sha256"]=json!(format!("{:x}",Sha256::digest(promoted.as_bytes())));
        row["native_ir_sha256"]=json!(format!("{:x}",Sha256::digest(native.as_bytes())));
        row["native_object_sha256"]=json!(format!("{:x}",Sha256::digest(&object_bytes)));
        row["undefined_symbols"]=json!(undefined);
        row["object"]=json!(library_name(&obj));
        block["object"]=json!(library_name(&obj));
        crate::remill_frontier::write_receipt(&receipt,json!({"key":key,"evidence":row}))?;
        Ok((block,row))
        };
        convert().map_err(|error|format!("native x64 block {i}: {error}"))
    })?;
    let (blocks,evidence):(Vec<_>,Vec<_>)=converted.into_iter().unzip();
    let reused=reused.load(std::sync::atomic::Ordering::Relaxed);
    println!("Native x64 objects: {} compiled; {reused} content-checked reused",blocks.len()-reused);
    let size=reference["state_bytes"].as_u64().ok_or("missing state byte contract")?;
    let alignment=reference["state_alignment"].as_u64().ok_or("missing state alignment contract")?;
    let shim=output.join("bridge.obj");
    let binary=output.join("bridge.exe");
    let cpp=root.join("tools/remill-bridge-probe.cpp");
    let rust_source=root.join("tools/remill-bridge-probe.rs");
    let native_source=source_dir.join("native_steps.rs");
    let shim_command=||->Result<Command>{
        let mut command=clang_command(TARGET)?;
        command.args(["-O2","-DPROBE_HOST_POINTER_BYTES=8"])
            .arg(format!("-DPROBE_STATE_BYTES={size}")).arg(format!("-DPROBE_STATE_ALIGN={alignment}"));
        Ok(command)
    };
    // Match the reference bridge cache policy: fingerprint the actual headers,
    // toolchain, build configuration and ordered objects. Checks still execute.
    let compiler_inputs=crate::ir_generation_cache::parallel_map(&[0,1,2,3],crate::available_workers(),|kind|{
        let result=match kind{
            0=>shim_command().and_then(|mut command|run(command.args(["-E","-P"]).arg(crate::tool_paths::external(&cpp)?))),
            1=>run(Command::new("rustc").args(["--version","--verbose"])),
            2=>run(Command::new("rustc").args(["--print","target-libdir","--target",TARGET])),
            _=>sha(clang),
        };
        result.map_err(|error|error.to_string())
    })?;
    let [preprocessed,rust_version,target_libdir,clang_sha]=compiler_inputs.as_slice()
        else{return Err("incomplete native compiler query results".into());};
    let mut shim_hash=Sha256::new();
    for input in [preprocessed.as_bytes(),clang_sha.as_bytes(),TARGET.as_bytes(),
        include_bytes!("remill_bridge_x64.rs").as_slice(),include_bytes!("tool_paths.rs").as_slice()]{
        shim_hash.update(Sha256::digest(input));
    }
    for variable in ["PATH","LIB","INCLUDE","LIBPATH","RUSTUP_TOOLCHAIN","RUSTUP_HOME","VCToolsInstallDir",
        "WindowsSdkDir","WindowsSDKVersion","CL","_CL_","LINK","_LINK_"]{
        shim_hash.update(Sha256::digest(std::env::var_os(variable).unwrap_or_default().to_string_lossy().as_bytes()));
    }
    let shim_key=format!("{:x}",shim_hash.finalize());
    let mut link_hash=Sha256::new();
    for input in [shim_key.as_bytes(),rust_version.as_bytes(),target_libdir.as_bytes(),
        fs::read(&rust_source)?.as_slice(),fs::read(&native_source)?.as_slice()]{
        link_hash.update(Sha256::digest(input));
    }
    for (block,row) in blocks.iter().zip(&evidence){
        // Conversion above verified every object and its digest, including cache hits.
        let path=block["object"].as_str().ok_or("missing native object")?;
        let hash=row["native_object_sha256"].as_str().ok_or("missing native object digest")?;
        link_hash.update(Sha256::digest(path.as_bytes()));
        link_hash.update(Sha256::digest(hash.as_bytes()));
    }
    let key=format!("{:x}",link_hash.finalize());
    let stamp=output.join("link-cache.json");
    let previous:Value=fs::read(&stamp).ok().and_then(|bytes|serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    let cached=fs::read(&binary).ok().and_then(|bytes|cached_binary_digest(&bytes,&previous,&key));
    let binary_sha256=if let Some(digest)=cached{
        println!("Native x64 bridge executable: reused content-checked build");
        digest
    }else{
        let shim_reusable=previous["shim_key"]==shim_key&&fs::read(&shim).is_ok_and(|bytes|
            native_object(&bytes)&&previous["shim_sha256"].as_str().is_some_and(|hash|
                crate::report_cache::digest_matches(&bytes,hash)));
        if !shim_reusable{
            clear_output(&shim)?;
            run(shim_command()?.arg("-c").arg(crate::tool_paths::external(&cpp)?)
                .arg("-o").arg(crate::tool_paths::external(&shim)?))?;
            if !native_object(&fs::read(&shim)?){return Err("native bridge shim is not AMD64 COFF".into());}
        }
        clear_output(&binary)?;
        let mut rust=Command::new("rustc");
        rust.args(["--crate-name","remill_bridge_probe","--edition=2021","--target",TARGET,"--cfg","oldframe_x64_probe","-O"])
            .arg(crate::tool_paths::external(&rust_source)?).arg("-C")
            .arg(crate::tool_paths::argument("link-arg=",&shim)?);
        for block in &blocks{
            rust.arg(crate::tool_paths::argument("-Clink-arg=",Path::new(block["object"].as_str().ok_or("missing native object")?))?);
        }
        run(rust.arg("-o").arg(crate::tool_paths::external(&binary)?)
            .env("OLDFRAME_NATIVE_PROBE",crate::tool_paths::external(&native_source)?))?;
        let bytes=fs::read(&binary)?;
        if !native_executable(&bytes){return Err("native probe is not AMD64 PE32+".into());}
        let digest=format!("{:x}",Sha256::digest(&bytes));
        crate::write_report(&stamp,&json!({"key":key,"binary_sha256":digest,
            "shim_key":shim_key,"shim_sha256":sha(&shim)?}))?;
        println!("Native x64 bridge executable: compiled and linked");
        digest
    };
    Ok(json!({"target":TARGET,"guest_address_bits":32,"experimental":true,"production_admitted":false,
        "binary":library_name(&binary),"binary_sha256":binary_sha256,
        "state_layout":&x64[..x64.len()-1],"host_pointer_bytes":x64.last(),"state_bytes":size,"state_alignment":alignment,
        "blocks":blocks,"evidence":evidence}))
}

fn register_block_identity(block:&Value,proof:&Value,result:&Value)->Result<()>{
    let start=block["start"].as_u64().ok_or("missing block start")?;
    let end=block["end"].as_u64().ok_or("missing block end")?;
    for (field,expected) in [("start",json!(format!("{start:#x}"))),("end",json!(format!("{end:#x}"))),
        ("entry",block["name"].clone()),("body",block["body"].clone()),
        ("object",block["object"].clone()),("kind",block["kind"].clone()),
        ("instruction_addresses",block["instruction_addresses"].clone()),
        ("indexed_owner",block["indexed_owner"].clone()),("complete_indexed_block",json!(true)),
        ("memory_operand",Value::Null),("native_before",json!("")),("native_after",json!(""))]{
        if proof[field]!=expected||result[field]!=expected{
            return Err(format!("register block {start:#x} differential identity mismatch: {field}").into());
        }
    }
    if proof["native_object_sha256"]!=result["native_object_sha256"]{
        return Err(format!("register block {start:#x} comparison object hash differs").into());
    }
    Ok(())
}

fn render_register_rows(rows:&BTreeMap<u64,(u64,usize)>)->String{
    use std::fmt::Write;
    let mut result=String::new();
    for (&start,&(end,count)) in rows{
        writeln!(result,"    ({start:#x}, {end:#x}, {count}),").unwrap();
    }
    result
}

// Package only the independently compared, complete register-only blocks.
// Use the exact same native objects and State marshalling code as the probe.
pub fn prepare_production_register_blocks(input:Inputs<'_>,native:&Value,results:&[Value],image_sha:&str)->Result<usize>{
    let Inputs{reference:_,remill_root,output,clang,llc,dis:_,nm}=input;
    let directory=std::env::current_dir()?.join(output).join("production-register");
    fs::create_dir_all(&directory)?;
    let table=directory.join("blocks.rs");
    if table.exists(){fs::remove_file(&table)?;}
    let blocks=native["blocks"].as_array().ok_or("missing native block inventory")?;
    let evidence=native["evidence"].as_array().ok_or("missing native ABI inventory")?;
    if native["target"]!=TARGET||blocks.len()!=results.len()||blocks.len()!=evidence.len(){
        return Err("invalid AMD64 production preparation inventory".into());
    }
    let mut objects=Vec::new();
    let mut entries=BTreeSet::new();
    let mut declarations=String::new();
    let mut dispatch=String::new();
    let mut rows=BTreeMap::new();
    for ((block,proof),result) in blocks.iter().zip(evidence).zip(results){
        if block["kind"]!="original_prefix"||block["complete_indexed_block"]!=true||!block["memory_operand"].is_null(){continue;}
        register_block_identity(block,proof,result)?;
        if result["failed"]!=0||result["cases"].as_u64().unwrap_or(0)<256||result["passed"]!=result["cases"]||
            result["native_before"]!=""||result["native_after"]!=""{
            return Err("incomplete register block differential evidence".into());
        }
        let start=block["start"].as_u64().ok_or("missing block start")?;
        let end=block["end"].as_u64().ok_or("missing block end")?;
        let name=format!("sub_{start:x}");
        let pcs=block["instruction_addresses"].as_array().ok_or("missing block instructions")?;
        if end<=start||end>u64::from(u32::MAX)||pcs.len()<2||pcs.len()>32||
            pcs[0].as_u64()!=Some(start)||pcs.iter().any(|pc|!pc.as_u64().is_some_and(|pc|(start..end).contains(&pc)))||
            pcs.windows(2).any(|pair|pair[0].as_u64()>=pair[1].as_u64())||block["name"]!=name||!entries.insert(start){
            return Err("invalid complete register block bounds".into());
        }
        let object=Path::new(block["object"].as_str().ok_or("missing AMD64 object")?);
        let object_bytes=fs::read(object)?;
        if proof["native_object_sha256"]!=format!("{:x}",Sha256::digest(&object_bytes))||!native_object(&object_bytes){
            return Err("AMD64 production object identity mismatch".into());
        }
        let dependencies=external_symbols(nm,object,"undefined")?;
        if !dependencies.iter().any(|symbol|symbol=="__remill_missing_block")||!dependencies.iter().all(|symbol|matches!(symbol.as_str(),"__remill_missing_block"|
            "__remill_flag_computation_carry"|"__remill_flag_computation_overflow"|
            "__remill_flag_computation_sign"|"__remill_flag_computation_zero")){
            continue;
        }
        if !external_symbols(nm,object,"defined")?.contains(&name){return Err("missing native block symbol".into());}
        declarations.push_str(&format!("extern \"C\" Memory *{name}(State &, addr_t, Memory *);\n"));
        dispatch.push_str(&format!("    case {start:#x}: return {name}(state, pc, memory);\n"));
        rows.insert(start,(end,pcs.len()));
        objects.push(object.to_path_buf());
    }
    if objects.is_empty(){return Err("no verified register-only objects eligible for production comparison".into());}
    fs::write(directory.join("dispatch.inc"),format!("{declarations}\nstatic Memory *dispatch(State &state, addr_t pc, Memory *memory) {{\n    switch (pc) {{\n{dispatch}    default: return nullptr;\n    }}\n}}\n"))?;
    let root=Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let shim=directory.join("production.obj");
    clear_output(&shim)?;
    let size=native["state_bytes"].as_u64().ok_or("missing State size")?;
    let alignment=native["state_alignment"].as_u64().ok_or("missing State alignment")?;
    run(Command::new(clang).args(["--target=x86_64-pc-windows-msvc","-std=c++17","-O2",
        "-DADDRESS_SIZE_BITS=32","-DREMILL_DISABLE_INT128","-DPROBE_HOST_POINTER_BYTES=8","-DOLDFRAME_PRODUCTION_REGISTER_BLOCKS"])
        .arg(format!("-DPROBE_STATE_BYTES={size}")).arg(format!("-DPROBE_STATE_ALIGN={alignment}"))
        .arg("-I").arg(crate::tool_paths::external(&remill_root.join("install/include"))?).arg("-I").arg(crate::tool_paths::external(&remill_root.join("include"))?)
        .arg("-I").arg(crate::tool_paths::external(&directory)?).arg("-c").arg(crate::tool_paths::external(&root.join("tools/remill-bridge-probe.cpp"))?).arg("-o").arg(crate::tool_paths::external(&shim)?))?;
    if !native_object(&fs::read(&shim)?){return Err("wrong production shim architecture".into());}
    let librarian=crate::remill_compile::find_tool("llvm-lib",Some(llc)).ok_or("llvm-lib not found")?;
    let archive=directory.join("oldframe_remill_native.lib");
    if archive.exists(){fs::remove_file(&archive)?;}
    let object_paths=objects.iter().map(|path|crate::tool_paths::external(path)).collect::<std::io::Result<Vec<_>>>()?;
    run(Command::new(librarian).arg(crate::tool_paths::argument("/OUT:",&archive)?).arg(crate::tool_paths::external(&shim)?).args(&object_paths))?;
    if !archive.is_file(){return Err("missing production native archive".into());}
    // Publish the sorted table last. Runtime lookups use binary search.
    let rows=render_register_rows(&rows);
    fs::write(table,format!("const IMAGE_SHA256: &str = {image_sha:?};\nconst BLOCKS: &[(u32,u32,usize)] = &[\n{rows}];\n"))?;
    println!("Prepared {} AMD64 Remill blocks for opt-in production comparison: {}",objects.len(),directory.display());
    Ok(objects.len())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn production_register_rows_are_sorted_for_runtime_lookup(){
        let rows=BTreeMap::from([(0x402000,(0x402004,2)),(0x401000,(0x401006,3))]);
        assert_eq!(render_register_rows(&rows),"    (0x401000, 0x401006, 3),\n    (0x402000, 0x402004, 2),\n");
    }

    #[test]
    fn production_register_proof_binds_the_exact_compared_object(){
        let block=json!({"start":0x401000,"end":0x401002,"name":"sub_401000","body":"9090",
            "object":"native.obj","kind":"original_prefix","indexed_owner":0x401000,
            "instruction_addresses":[0x401000,0x401001],"complete_indexed_block":true});
        let proof=json!({"start":"0x401000","end":"0x401002","entry":"sub_401000","body":"9090",
            "object":"native.obj","kind":"original_prefix","indexed_owner":0x401000,
            "instruction_addresses":[0x401000,0x401001],"complete_indexed_block":true,
            "native_before":"","native_after":"","native_object_sha256":"a".repeat(64)});
        assert!(register_block_identity(&block,&proof,&proof).is_ok());
        for (field,value) in [("object",json!("other.obj")),("body",json!("9091")),
            ("entry",json!("sub_401001")),("native_object_sha256",json!("b".repeat(64))),
            ("instruction_addresses",json!([0x401000,0x401002]))]{
            let mut changed=proof.clone();
            changed[field]=value;
            assert!(register_block_identity(&block,&proof,&changed).is_err(),"{field}");
        }
    }

    fn fixture_coff()->Vec<u8>{
        let mut bytes=vec![0u8;64];
        bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
        bytes[36..40].copy_from_slice(&4u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
        bytes
    }

    #[test]
    fn native_objects_require_complete_amd64_section_tables(){
        let bytes=fixture_coff();
        assert!(native_object(&bytes));
        assert!(!native_object(&bytes[..20]));
        assert!(!native_object(&bytes[..63]));
        let mut changed=bytes.clone();
        changed[2..4].copy_from_slice(&2u16.to_le_bytes());
        assert!(!native_object(&changed));
        changed=bytes.clone();
        changed[16..18].copy_from_slice(&1u16.to_le_bytes());
        assert!(!native_object(&changed));
        changed=bytes.clone();
        changed[12..16].copy_from_slice(&1u32.to_le_bytes());
        assert!(!native_object(&changed));
        let mut big=vec![0u8;96];
        big[..8].copy_from_slice(&[0,0,255,255,2,0,0x64,0x86]);
        big[44..48].copy_from_slice(&1u32.to_le_bytes());
        assert!(native_object(&big));
        assert!(!native_object(&big[..95]));
        let mut missing=fixture_coff();
        missing[40..44].copy_from_slice(&0u32.to_le_bytes());
        assert!(!native_object(&missing));
        missing[56..60].copy_from_slice(&0x80u32.to_le_bytes());
        assert!(native_object(&missing));
    }

    #[test]
    fn native_objects_require_complete_symbol_and_string_tables(){
        let mut bytes=fixture_coff();
        bytes[8..12].copy_from_slice(&64u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend([0;18]);
        assert!(!native_object(&bytes));
        bytes.extend(4u32.to_le_bytes());
        assert!(native_object(&bytes));
        let end=bytes.len();
        bytes[end-4..].copy_from_slice(&3u32.to_le_bytes());
        assert!(!native_object(&bytes));
        bytes[end-4..].copy_from_slice(&5u32.to_le_bytes());
        assert!(!native_object(&bytes));
        bytes.push(0);
        assert!(native_object(&bytes));
        bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        assert!(!native_object(&bytes));
    }

    #[test]
    fn native_objects_reject_invalid_relocation_symbol_indices(){
        let mut bytes=fixture_coff();
        bytes[44..48].copy_from_slice(&64u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..12].copy_from_slice(&74u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend([0;10]);
        bytes[72..74].copy_from_slice(&4u16.to_le_bytes());
        bytes.extend([0;18]);
        bytes.extend(4u32.to_le_bytes());
        assert!(native_object(&bytes));
        bytes[68..72].copy_from_slice(&1u32.to_le_bytes());
        assert!(!native_object(&bytes));
        bytes[68..72].copy_from_slice(&0u32.to_le_bytes());
        bytes[56..60].copy_from_slice(&0x0100_0000u32.to_le_bytes());
        assert!(!native_object(&bytes));
    }

    #[test]
    fn cached_conversion_rejects_changed_artifacts_and_keys(){
        let root=crate::test_scratch("native-x64-conversion");
        let promoted=root.join("promoted.ll");
        let native=root.join("native.ll");
        let object=root.join("native.obj");
        let receipt=root.join("receipt.json");
        fs::write(&promoted,b"promoted").unwrap();
        fs::write(&native,b"native").unwrap();
        let coff=fixture_coff();
        fs::write(&object,coff).unwrap();
        let row=json!({"promoted_x86_ir_sha256":sha(&promoted).unwrap(),
            "native_ir_sha256":sha(&native).unwrap(),"native_object_sha256":sha(&object).unwrap()});
        crate::remill_frontier::write_receipt(&receipt,json!({"key":"original","evidence":row})).unwrap();
        assert_eq!(cached_conversion(&receipt,"original",&promoted,&native,&object),Some(row));
        assert!(cached_conversion(&receipt,"other",&promoted,&native,&object).is_none());
        fs::write(&native,b"changed").unwrap();
        assert!(cached_conversion(&receipt,"original",&promoted,&native,&object).is_none());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn native_link_cache_requires_current_amd64_pe_and_digest(){
        let mut bytes=vec![0u8;248];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..70].copy_from_slice(b"PE\0\0\x64\x86");
        bytes[70..72].copy_from_slice(&1u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&120u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&[0x0b,0x02]);
        let receipt=|bytes:&[u8]|json!({"key":"link","binary_sha256":format!("{:x}",Sha256::digest(bytes))});
        bytes[196..200].copy_from_slice(&1u32.to_le_bytes());
        let original=receipt(&bytes);
        assert!(cached_binary_digest(&bytes,&original,"link").is_some());
        assert!(!native_executable(&bytes[..100]));
        assert!(!native_executable(&bytes[..247]));
        bytes[196..200].copy_from_slice(&2u32.to_le_bytes());
        assert!(!native_executable(&bytes));
        bytes[196..200].copy_from_slice(&1u32.to_le_bytes());
        bytes[86..88].copy_from_slice(&0x2002u16.to_le_bytes());
        assert!(!native_executable(&bytes));
        bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
        assert!(cached_binary_digest(&bytes,&original,"different").is_none());
        bytes[99]=1;
        assert!(cached_binary_digest(&bytes,&original,"link").is_none());
        bytes[68..70].copy_from_slice(&[0x4c,0x01]);
        assert!(cached_binary_digest(&bytes,&receipt(&bytes),"link").is_none());
        bytes[68..70].copy_from_slice(&[0x64,0x86]);
        bytes[88..90].copy_from_slice(&[0x0b,0x01]);
        assert!(cached_binary_digest(&bytes,&receipt(&bytes),"link").is_none());
        assert!(!native_executable(&bytes[..80]));
    }

    #[test]
    fn state_layout_witness_checks_every_reported_field(){
        let values=(0..31).map(|i|format!("i64 {i}")).collect::<Vec<_>>().join(", ");
        let ir=format!("@oldframe_layout = dso_local constant [31 x i64] [{values}], align 8");
        assert_eq!(layout_witness(&ir).unwrap(),(0..31).collect::<Vec<u64>>());
        assert!(layout_witness("@oldframe_layout = constant [1 x i64] [i64 4]").is_err());
        let mut reference=(0..31).collect::<Vec<u64>>();
        reference[30]=4;
        let mut native=reference.clone();
        native[30]=8;
        assert!(matching_layouts(&reference,&native).is_ok());
        assert!(matching_layouts(&[4],&[8]).is_err());
        native[30]=4;
        assert!(matching_layouts(&reference,&native).is_err());
        native[30]=8;
        native[19]+=1;
        assert!(matching_layouts(&reference,&native).is_err());
    }
    #[test]
    fn retarget_preserves_i32_guest_abi_and_rejects_pointer_casts(){
        let ir="target triple = \"i686-pc-windows-msvc\"\ntarget datalayout = \"e-p:32:32\"\ndefine ptr @sub_401000(ptr %state, i32 %pc, ptr %memory) {\n ret ptr %memory\n}\ndeclare ptr @__remill_missing_block(ptr, i32, ptr)\n";
        let result=retarget(ir,"sub_401000","e-p:64:64").unwrap();
        assert!(result.contains("i32 %pc"));
        assert!(result.contains("p:64:64"));
        let slot=ir.replace(" ret ptr", " %slot = alloca ptr, align 4\n store ptr %memory, ptr %slot, align 4\n ret ptr");
        let error=retarget(&slot,"sub_401000","e-p:64:64").unwrap_err().to_string();
        assert!(error.contains("alloca ptr"));
        assert!(error.contains("%slot = alloca ptr"));
        assert!(retarget(&ir.replace(" ret ptr"," %bad = ptrtoint ptr %memory to i32\n ret ptr"),"sub_401000","e-p:64:64").is_err());
        for instruction in ["%slot = getelementptr inbounds ptr, ptr %memory, i32 1",
            "%slot = getelementptr [2 x ptr], ptr %memory, i32 0, i32 1",
            "%slot = load volatile ptr, ptr %memory","store [2 x ptr] zeroinitializer, ptr %memory"]{
            let bad=ir.replace(" ret ptr",&format!(" {instruction}\n ret ptr"));
            assert!(retarget(&bad,"sub_401000","e-p:64:64").is_err(),"{instruction}");
        }
        let named=ir.replace("define ptr", "%Nested = type { %Pointer }\n%Pointer = type { i32, ptr }\ndefine ptr")
            .replace(" ret ptr", " %slot = alloca %Nested, align 4\n ret ptr");
        assert!(retarget(&named,"sub_401000","e-p:64:64").is_err());
        let scalar=named.replace("%Pointer = type { i32, ptr }","%Pointer = type { i32, i32 }");
        assert!(scalar.contains("declare ptr @__remill_missing_block(ptr, i32, ptr)"));
        retarget(&scalar,"sub_401000","e-p:64:64").unwrap();
        let quoted=named.replace("%Nested","%\"Nested, type; name\"").replace("%Pointer","%\"Pointer type\"");
        let pointers=pointer_types(&quoted);
        assert!(pointers.contains("%\"Nested, type; name\""));
        assert_eq!(pointer_storage_operation("%slot = alloca %\"Nested, type; name\", align 4",&pointers),Some("alloca"));
        assert!(retarget(&quoted,"sub_401000","e-p:64:64").is_err());
        let unusual=named.replace("%Nested","%\"Nested = type name\"")
            .replace("%slot","%\"slot = name\"");
        let pointers=pointer_types(&unusual);
        assert!(pointers.contains("%\"Nested = type name\""));
        assert_eq!(pointer_storage_operation("%\"slot = name\" = alloca %\"Nested = type name\", align 4",&pointers),Some("alloca"));
        for (instruction,opcode) in [
            ("%old = atomicrmw xchg ptr %memory, ptr %value seq_cst","atomicrmw"),
            ("%old = cmpxchg ptr %memory, ptr %expected, ptr %desired seq_cst seq_cst","cmpxchg")
        ]{
            assert_eq!(pointer_storage_operation(instruction,&pointers),Some(opcode));
        }
        assert_eq!(pointer_storage_operation("%old = atomicrmw add ptr %memory, i32 1 seq_cst",&pointers),None);
        let safe=ir.replace(" ret ptr"," %ptr = getelementptr i8, ptr %memory, i32 1\n %v = load i32, ptr %ptr\n ret ptr");
        assert!(retarget(&safe,"sub_401000","e-p:64:64").is_ok());
    }
}
