//! Build the bounded x86 bridge with the independently checked native selection.
use crate::{remill_audit::execute,remill_bridge_abi::{self,inspect},remill_bridge_sources,
    remill_compile::{find_tool,object_format},winapi_abi::library_name};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet,env,fs,path::{Path,PathBuf},process::Command};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
pub const TARGET:&str="i686-pc-windows-msvc";

pub(crate) fn run(command:&mut Command)->Result<String>{
    let program=command.get_program().to_string_lossy().into_owned();
    let (ok,out,err)=execute(command)?;
    if !ok{
        let stderr=String::from_utf8_lossy(&err);
        let hint=if stderr.contains("STL1000"){"\nUse a newer standalone clang++ with the installed MSVC headers; keep Remill LLVM 17."}else{""};
        return Err(format!("{program} failed:\n{stderr}\n{}{hint}",String::from_utf8_lossy(&out)).into());
    }
    Ok(String::from_utf8_lossy(&out).replace("\r\n","\n"))
}

fn clang_version(text:&str)->(u32,u32,u32){
    let Some(rest)=text.split_once("clang version ").map(|(_,rest)|rest)else{return (0,0,0);};
    let mut parts=rest.split(|c:char|!c.is_ascii_digit()&&c!='.').next().unwrap_or("").split('.');
    let mut part=||parts.next().and_then(|v|v.parse().ok()).unwrap_or_default();
    (part(),part(),part())
}

fn directories(path:&Path)->Vec<PathBuf>{
    fs::read_dir(path).into_iter().flatten().filter_map(|row|row.ok()).filter_map(|row|row.file_type().ok().filter(|ty|ty.is_dir()).map(|_|row.path())).collect()
}

fn visual_studio_clang(root:&Path,candidates:&mut Vec<PathBuf>){
    for directory in directories(&root.join("VC/Tools/Llvm")){
        candidates.push(directory.join("bin/clang++.exe"));
    }
}

pub fn bridge_compiler(llc:&Path)->Option<(PathBuf,String)>{
    let mut candidates=Vec::new();
    if let Some(path)=env::var_os("PATH"){candidates.extend(env::split_paths(&path).map(|p|p.join("clang++.exe")));}
    for (variable,default) in [("ProgramFiles",r"C:\Program Files"),("ProgramFiles(x86)",r"C:\Program Files (x86)")]{
        let root=env::var_os(variable).map(PathBuf::from).unwrap_or_else(||PathBuf::from(default));
        candidates.push(root.join("LLVM/bin/clang++.exe"));
        for year in directories(&root.join("Microsoft Visual Studio")){
            for edition in directories(&year){visual_studio_clang(&edition,&mut candidates);}
        }
    }
    if let Some(root)=env::var_os("VSINSTALLDIR"){visual_studio_clang(Path::new(&root),&mut candidates);}
    visual_studio_clang(Path::new(r"D:\VS_Sucks"),&mut candidates);
    if let Some(path)=find_tool("clang++",Some(llc)){candidates.push(path);}
    let mut seen=BTreeSet::new();
    let candidates:Vec<_>=candidates.into_iter().filter(|p|p.is_file()).filter(|path|
        path.canonicalize().is_ok_and(|resolved|seen.insert(resolved))).collect();
    let versions=crate::ir_generation_cache::parallel_map(&candidates,crate::available_workers(),|path|
        Ok(run(Command::new(path).arg("--version")).ok())).ok()?;
    let mut best=None;
    for (path,version) in candidates.into_iter().zip(versions){
        let Some(version)=version else{continue;};
        let rank=clang_version(&version);
        if rank.0!=0&&best.as_ref().is_none_or(|(old,_,_)|rank>*old){
            best=Some((rank,path,version));
        }
    }
    best.map(|(_,path,version)|(path,version))
}

pub(crate) fn unhex(text:&str)->Result<Vec<u8>>{
    if !text.is_ascii()||text.len()%2!=0{return Err("invalid instruction bytes".into());}
    (0..text.len()).step_by(2).map(|i|Ok(u8::from_str_radix(&text[i..i+2],16)?)).collect()
}

fn fresh_output(path:&Path)->Result<()>{
    match fs::remove_file(path){
        Ok(())=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e.into()),
    }
}

fn validate_bitcode(path:&Path)->Result<()>{
    let data=fs::read(path)?;
    if !data.starts_with(b"BC\xc0\xde"){
        return Err(format!("invalid bitcode: {} ({} bytes)",crate::logging::path_text(&path),data.len()).into());
    }
    Ok(())
}

fn artifact_hash(path:&Path)->Result<String>{
    Ok(crate::report_cache::digest_hex(&crate::report_cache::file_digest(path)?))
}

fn bitwise_float_transfer(block:&Value)->bool{
    block["kind"]=="original_prefix"&&block["instruction_addresses"].as_array().is_some_and(|pcs|pcs.len()==1)&&
        block["memory_forms"].as_array().is_some_and(|forms|forms.len()==1&&forms[0].as_str().is_some_and(|form|
            ["movaps ","movups ","movapd ","movupd "].iter().any(|prefix|form.starts_with(*prefix))))
}

fn lift_synthetic(block:&Value,lifter:&Path,llc:&Path,dis:&Path,directory:&Path,tool_key:&str)->Result<Value>{
    fs::create_dir_all(directory)?;
    let (bitcode,object,temporary)=(directory.join("lifted.bc"),directory.join("lifted.obj"),directory.join("lifted.tmp"));
    let stamp=directory.join("lift-cache.json");
    let original=directory.join("lifted-original.bc");
    let normalization=bitwise_float_transfer(block);
    let pc=block["start"].as_u64().ok_or("missing synthetic address")?;
    let body=block["body"].as_str().ok_or("missing synthetic bytes")?;
    let bytes=unhex(body)?;
    let name=block["name"].as_str().ok_or("missing synthetic name")?;
    let key=format!("{:x}",Sha256::digest(serde_json::to_vec(&(tool_key,block))?));
    let previous:Value=fs::read(&stamp).ok().and_then(|bytes|serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    let reuse=previous["key"]==key &&
        previous["bitcode_sha256"].as_str().is_some_and(|hash|crate::report_cache::file_digest_matches(&bitcode,hash)) &&
        previous["object_sha256"].as_str().is_some_and(|hash|crate::report_cache::file_digest_matches(&object,hash)) &&
        (previous["original_bitcode_sha256"].is_null()||previous["original_bitcode_sha256"].as_str()
            .is_some_and(|hash|crate::report_cache::file_digest_matches(&original,hash)));
    if !reuse{
        for path in [&bitcode,&object,&temporary]{fresh_output(path)?;}
        let absolute=env::current_dir()?.join(&temporary);
        let output_path=crate::tool_paths::RemillOutput::new(&absolute)?;
        let mut argument=std::ffi::OsString::from("--bc_out=");
        argument.push(output_path.path());
        run(Command::new(lifter).args(["--arch=x86","--os=windows"])
            .arg(format!("--address={pc}")).arg(format!("--entry_address={pc}"))
            .arg(format!("--bytes={body}")).arg(argument).arg("--logtostderr"))?;
        output_path.finish(&temporary)?;
        validate_bitcode(&temporary)?;
        remill_bridge_abi::check_module(dis,&temporary,name)?;
        let mut original_digest=None;
        if normalization{
            let ir=run(Command::new(dis).arg(crate::tool_paths::external(&temporary)?).args(["-o","-"]))?;
            if let Some(adapted)=remill_bridge_abi::bitwise_float_memory_ir(&ir,name)?{
                let opt=find_tool("opt",Some(llc)).ok_or("LLVM opt required for exact bitwise float transfers")?;
                let adapted_path=directory.join("bitwise-memory.ll");
                fs::write(&adapted_path,adapted)?;
                fresh_output(&original)?;
                fs::rename(&temporary,&original)?;
                original_digest=Some(artifact_hash(&original)?);
                run(Command::new(&opt).args(["-passes=always-inline,function(mem2reg,instcombine),verify"])
                    .arg(crate::tool_paths::external(&adapted_path)?).arg("-o").arg(crate::tool_paths::external(&bitcode)?))?;
                let normalized=run(Command::new(dis).arg(crate::tool_paths::external(&bitcode)?).args(["-o","-"]))?;
                if ["@__remill_read_memory_f32","@__remill_write_memory_f32","@__remill_read_memory_f64","@__remill_write_memory_f64"]
                    .iter().any(|name|normalized.contains(*name)){
                    return Err(format!("bitwise memory normalization left a float ABI in {name}").into());
                }
                remill_bridge_abi::module_evidence_for(&normalized,name,false)?;
            }
        }
        if original_digest.is_none(){fs::rename(&temporary,&bitcode)?;}
        run(Command::new(llc).args(["-O2","-filetype=obj"]).arg(crate::tool_paths::external(&bitcode)?).arg("-o").arg(crate::tool_paths::external(&object)?))?;
        if object_format(&fs::read(&object)?)!="COFF-x86"{return Err("synthetic object is not x86 COFF".into());}
        crate::write_report(&stamp,&json!({"key":key,"bitcode_sha256":artifact_hash(&bitcode)?,"object_sha256":artifact_hash(&object)?,
            "original_bitcode_sha256":original_digest}))?;
    }else{
        validate_bitcode(&bitcode)?;
        // inspect_batch checks the cached module ABI or reuses its exact content evidence.
        if object_format(&fs::read(&object)?)!="COFF-x86"{return Err("cached synthetic object is not x86 COFF".into());}
    }
    let mut result=block.clone();
    result["end"]=json!(pc+bytes.len() as u64);
    result["bitcode"]=json!(library_name(&bitcode));
    result["object"]=json!(library_name(&object));
    let receipt:Value=serde_json::from_slice(&fs::read(&stamp)?)?;
    if let Some(digest)=receipt["original_bitcode_sha256"].as_str(){
        result["bitwise_memory_normalization"]=json!({"original_bitcode_sha256":digest,"original_bitcode":library_name(&original),
            "normalized_bitcode_sha256":receipt["bitcode_sha256"],"method":"inline_integer_memory_callbacks"});
    }
    Ok(result)
}

fn inspect_batch(blocks:&[Value],dis:&Path,nm:&Path,output:&Path,dis_sha:&str,nm_sha:&str)->Result<Vec<Value>>{
    let tool_key=format!("{:x}",Sha256::digest(serde_json::to_vec(&json!([
        dis_sha,nm_sha,
        format!("{:x}",Sha256::digest(include_bytes!("remill_bridge_abi.rs"))),
        format!("{:x}",Sha256::digest(include_bytes!("remill_bridge_build.rs"))),
        format!("{:x}",Sha256::digest(include_bytes!("remill_compile.rs")))
    ]))?));
    let path=output.join("abi-cache.json");
    let previous:Value=fs::read(&path).ok().and_then(|bytes|serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    let mut keys=Vec::with_capacity(blocks.len());
    let mut evidence=vec![Value::Null;blocks.len()];
    let mut pending=Vec::new();
    for (i,block) in blocks.iter().enumerate(){
        let object=Path::new(block["object"].as_str().ok_or("missing object")?);
        let bitcode=Path::new(block["bitcode"].as_str().ok_or("missing bitcode")?);
        let key=format!("{:x}",Sha256::digest(serde_json::to_vec(&json!([tool_key,block,artifact_hash(object)?,artifact_hash(bitcode)?]))?));
        let cached=&previous[&key];
        let row=&cached["evidence"];
        if row.is_object()&&cached["sha256"]==format!("{:x}",Sha256::digest(serde_json::to_vec(row)?)){
            evidence[i]=row.clone();
        }else{pending.push(i);}
        keys.push(key);
    }
    let workers=crate::available_workers().min(pending.len());
    let cursor=std::sync::atomic::AtomicUsize::new(0);
    let rows=std::thread::scope(|scope|->std::result::Result<Vec<(usize,Value)>,String>{
        let handles:Vec<_>=(0..workers).map(|_|{
            let (pending,cursor)=(&pending,&cursor);
            scope.spawn(move||->std::result::Result<Vec<(usize,Value)>,String>{
                let mut rows=Vec::new();
                while let Some(&i)=pending.get(cursor.fetch_add(1,std::sync::atomic::Ordering::Relaxed)){
                    rows.push((i,inspect(&blocks[i],dis,nm).map_err(|e|format!("bridge ABI block {} ({}); bytes {}: {e}",blocks[i]["name"],blocks[i]["kind"],blocks[i]["body"]))?));
                }
                Ok(rows)
            })
        }).collect();
        let mut rows=Vec::new();
        for handle in handles{rows.extend(handle.join().map_err(|_|"ABI inspection worker panicked")??);}
        Ok(rows)
    })?;
    if rows.len()!=pending.len(){return Err("incomplete ABI inspection inventory".into());}
    for (i,row) in rows{evidence[i]=row;}
    if !pending.is_empty()||previous.as_object().is_none_or(|rows|rows.len()!=keys.len()){
        let mut cache=serde_json::Map::new();
        for (key,row) in keys.into_iter().zip(&evidence){
            cache.insert(key,json!({"sha256":format!("{:x}",Sha256::digest(serde_json::to_vec(row)?)),"evidence":row}));
        }
        crate::write_report(&path,&Value::Object(cache))?;
    }
    println!("Bridge ABI inspections: {} reused, {} fresh",blocks.len()-pending.len(),pending.len());
    Ok(evidence)
}

fn state_contract(evidence:&[Value])->Result<(u64,u64)>{
    let first=evidence.first().ok_or("empty bridge evidence")?;
    let(mut size,mut alignment)=(1,1);
    for row in evidence{
        if row["target_triple"]!=first["target_triple"]||row["data_layout"]!=first["data_layout"]{
            return Err("incompatible bitcode targets in batch".into());
        }
        let parameter=row["entry_signature"].as_str().and_then(|s|s.split_once('@')).and_then(|(_,s)|s.split(',').next()).ok_or("missing state parameter")?;
        for part in parameter.split("dereferenceable(").skip(1){
            size=size.max(part.split(')').next().ok_or("invalid state size")?.parse()?);
        }
        for part in parameter.split("align ").skip(1){
            alignment=alignment.max(part.split_whitespace().next().ok_or("invalid state alignment")?.parse()?);
        }
    }
    Ok((size,alignment))
}

fn x86_executable(data:&[u8])->bool{
    if !data.starts_with(b"MZ"){return false;}
    let Some(offset)=data.get(60..64).and_then(|b|b.try_into().ok()).map(u32::from_le_bytes)else{return false;};
    let offset=offset as usize;
    let Some(header)=data.get(offset..offset.saturating_add(26))else{return false;};
    &header[..6]==b"PE\0\0\x4c\x01" &&
        u16::from_le_bytes(header[20..22].try_into().unwrap())>=2 &&
        header[24..26]==[0x0b,0x01]
}

pub struct Inputs<'a>{
    pub selection:&'a Value,pub remill_root:&'a Path,pub output:&'a Path,
    pub clang:&'a Path,pub llc:&'a Path,pub dis:&'a Path,pub nm:&'a Path,
}

pub fn build(input:Inputs<'_>)->Result<Value>{
    let Inputs{selection,remill_root,output,clang,llc,dis,nm}=input;
    if !run(Command::new("rustup").args(["target","list","--installed"]))?.lines().any(|line|line==TARGET){
        return Err(format!("install x86 Rust standard library: rustup target add {TARGET}").into());
    }
    let sources=remill_bridge_sources::plan(selection)?;
    let lifter=remill_root.join("install/bin/remill-lift-17.exe");
    let mut hash=Sha256::new();
    hash.update(crate::remill_frontier::toolchain_digest(&lifter,crate::available_workers())?);
    let tools=crate::ir_generation_cache::parallel_map(&[llc,dis,nm,clang],crate::available_workers(),|path|{
        use std::fmt::Write;
        let digest=crate::report_cache::file_digest(path).map_err(|error|error.to_string())?;
        let mut text=String::with_capacity(64);
        for byte in digest{write!(text,"{byte:02x}").unwrap();}
        Ok(text)
    })?;
    let [llc_sha,dis_sha,nm_sha,clang_sha]=tools.as_slice() else{return Err("incomplete compiler identity inventory".into());};
    for digest in [llc_sha,dis_sha]{hash.update(digest.as_bytes());}
    for source in [include_bytes!("remill_bridge_build.rs").as_slice(),include_bytes!("remill_bridge_abi.rs").as_slice(),include_bytes!("tool_paths.rs").as_slice(),include_bytes!("../Cargo.lock").as_slice()]{hash.update(Sha256::digest(source));}
    let lifts=sources["synthetic_artifacts"].as_array().ok_or("missing bridge lift plan")?;
    if lifts.iter().any(bitwise_float_transfer){
        let opt=find_tool("opt",Some(llc)).ok_or("LLVM opt required for exact bitwise float transfers")?;
        hash.update(crate::report_cache::file_digest(&opt)?);
    }
    let tool_key=format!("{:x}",hash.finalize());
    // Each Remill subprocess loads LLVM and architecture semantics. Limit the
    // new independent lift batch rather than multiply those resident images by
    // all logical CPUs on an actively used 16 GiB desktop.
    let workers=if selection["original_prefixes"].as_array().is_some_and(|rows|!rows.is_empty()){
        crate::available_workers().min(4)
    }else{1};
    let mut blocks=crate::ir_generation_cache::parallel_map(lifts,workers,|row|{
        let lift=||->Result<Value>{
        let directory=match row["kind"].as_str(){
            Some("synthetic")=>output.join("synthetic"),
            Some("synthetic_call")=>output.join("synthetic-call"),
            Some("native_leaf_call")=>output.join(format!("native-leaf-{:x}",row["leaf"]["start"].as_u64().ok_or("missing leaf address")?)),
            Some("original_prefix")=>output.join(format!("original-prefix-{:x}",row["start"].as_u64().ok_or("missing prefix address")?)),
            _=>return Err("invalid synthetic kind".into()),
        };
        lift_synthetic(row,&lifter,llc,dis,&directory,&tool_key)
        };
        lift().map_err(|error|format!("bridge lift {}: {error}",row["name"]))
    })?;
    for field in ["existing","original_callers"]{
        blocks.extend(selection[field].as_array().ok_or("missing selected blocks")?.iter().cloned());
    }
    let evidence=inspect_batch(&blocks,dis,nm,output,dis_sha,nm_sha)?;
    let (size,alignment)=state_contract(&evidence)?;
    let directory=output.join("batch");
    fs::create_dir_all(&directory)?;
    let (shim,binary,native)=(directory.join("bridge.obj"),directory.join("bridge.exe"),directory.join("native_steps.rs"));
    let dispatch=sources["dispatch"].as_str().ok_or("missing dispatch source")?.as_bytes();
    let native_source=sources["native_steps"].as_str().ok_or("missing native source")?.as_bytes();
    for (path,bytes) in [(directory.join("dispatch.inc"),dispatch),(native.clone(),native_source)]{
        if fs::read(&path).ok().as_deref()!=Some(bytes){fs::write(path,bytes)?;}
    }
    let root=Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let absolute=|path:&Path|->Result<PathBuf>{Ok(env::current_dir()?.join(path))};
    let cpp=root.join("tools/remill-bridge-probe.cpp");
    let rust=root.join("tools/remill-bridge-probe.rs");
    let clang_command=||->Result<Command>{
        let mut command=Command::new(clang);
        command.arg(format!("--target={TARGET}")).args(["-std=c++17","-O2","-DADDRESS_SIZE_BITS=32","-DREMILL_DISABLE_INT128"])
            .arg(format!("-DPROBE_STATE_BYTES={size}")).arg(format!("-DPROBE_STATE_ALIGN={alignment}"))
            .arg("-I").arg(crate::tool_paths::external(&absolute(&directory)?)?).arg("-I").arg(crate::tool_paths::external(&remill_root.join("install/include"))?)
            .arg("-I").arg(crate::tool_paths::external(&remill_root.join("include"))?);
        Ok(command)
    };
    // Preprocessor output fingerprints the actual transitive C++ headers and configuration.
    // Independent compiler queries and preprocessing need not wait for one another.
    let compiler_inputs=crate::ir_generation_cache::parallel_map(&[0,1,2],crate::available_workers(),|kind|{
        let result=match kind{
            0=>clang_command().and_then(|mut command|run(command.args(["-E","-P"]).arg(crate::tool_paths::external(&cpp)?))),
            1=>run(Command::new("rustc").args(["--version","--verbose"])),
            _=>run(Command::new("rustc").args(["--print","target-libdir","--target",TARGET])),
        };
        result.map_err(|error|error.to_string())
    })?;
    let [preprocessed,rust_version,target_libdir]=compiler_inputs.as_slice() else{return Err("incomplete compiler query results".into());};
    let mut shim_hash=Sha256::new();
    for input in [preprocessed.as_bytes(),include_bytes!("remill_bridge_build.rs").as_slice(),include_bytes!("tool_paths.rs").as_slice(),TARGET.as_bytes()]{
        shim_hash.update(Sha256::digest(input));
    }
    shim_hash.update(clang_sha.as_bytes());
    for variable in ["PATH","LIB","INCLUDE","LIBPATH","RUSTUP_TOOLCHAIN","VCToolsInstallDir","WindowsSdkDir","WindowsSDKVersion"]{
        shim_hash.update(Sha256::digest(env::var_os(variable).unwrap_or_default().to_string_lossy().as_bytes()));
    }
    let shim_key=format!("{:x}",shim_hash.finalize());
    let mut hash=Sha256::new();
    for input in [shim_key.as_bytes(),rust_version.as_bytes(),target_libdir.as_bytes(),
        fs::read(&rust)?.as_slice(),native_source]{
        hash.update(Sha256::digest(input));
    }
    for block in &blocks{
        hash.update(artifact_hash(Path::new(block["object"].as_str().ok_or("missing object")?))?.as_bytes());
    }
    let link_key=format!("{:x}",hash.finalize());
    let stamp=directory.join("link-cache.json");
    let previous:Value=fs::read(&stamp).ok().and_then(|bytes|serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    let reusable=previous["key"]==link_key&&fs::read(&binary).is_ok_and(|bytes|
        x86_executable(&bytes)&&previous["binary_sha256"]==format!("{:x}",Sha256::digest(&bytes)));
    if !reusable{
        let shim_reusable=previous["shim_key"]==shim_key&&fs::read(&shim).is_ok_and(|bytes|
            object_format(&bytes)=="COFF-x86"&&previous["shim_sha256"]==format!("{:x}",Sha256::digest(&bytes)));
        if !shim_reusable{
            fresh_output(&shim)?;
            run(clang_command()?.arg("-c").arg(crate::tool_paths::external(&cpp)?).arg("-o").arg(crate::tool_paths::external(&shim)?))?;
            if object_format(&fs::read(&shim)?)!="COFF-x86"{return Err("bridge object is not x86 COFF".into());}
        }
        println!("Remill bridge C++ shim: {}",if shim_reusable{"reused content-checked object"}else{"compiled"});
        fresh_output(&binary)?;
        let mut command=Command::new("rustc");
        command.args(["--crate-name","remill_bridge_probe","--edition=2021","--target",TARGET,"-O"]).arg(crate::tool_paths::external(&rust)?)
            .arg("-C").arg(crate::tool_paths::argument("link-arg=",&absolute(&shim)?)?);
        for block in &blocks{
            command.arg(crate::tool_paths::argument("-Clink-arg=",&absolute(Path::new(block["object"].as_str().ok_or("missing object")?))?)?);
        }
        run(command.arg("-o").arg(crate::tool_paths::external(&binary)?).env("OLDFRAME_NATIVE_PROBE",crate::tool_paths::external(&absolute(&native)?)?))?;
        if !x86_executable(&fs::read(&binary)?){return Err("linked executable is not x86 PE".into());}
        crate::write_report(&stamp,&json!({"key":link_key,"binary_sha256":artifact_hash(&binary)?,
            "shim_key":shim_key,"shim_sha256":artifact_hash(&shim)?}))?;
    }
    println!("Remill bridge executable: {}",if reusable{"reused content-checked build"}else{"compiled and linked"});
    Ok(json!({"target":TARGET,"binary":library_name(&binary),"state_bytes":size,"state_alignment":alignment,
        "blocks":blocks,"evidence":evidence}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn compiler_versions_and_x86_header(){
        assert_eq!(clang_version("clang version 21.1.0 (build)"),(21,1,0));
        assert!(clang_version("clang version 20.0.0")>clang_version("clang version 17.0.6"));
        assert_eq!(clang_version("unknown compiler"),(0,0,0));
        let mut pe=vec![0;90];
        pe[..2].copy_from_slice(b"MZ");
        pe[60]=64;
        pe[64..70].copy_from_slice(b"PE\0\0\x4c\x01");
        pe[84..86].copy_from_slice(&0xe0u16.to_le_bytes());
        pe[88..90].copy_from_slice(&0x10bu16.to_le_bytes());
        assert!(x86_executable(&pe));
        pe[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        assert!(!x86_executable(&pe));
        pe[88..90].copy_from_slice(&0x10bu16.to_le_bytes());
        pe[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        assert!(!x86_executable(&pe));
        assert!(!x86_executable(&pe[..70]));
        assert!(!x86_executable(b"MZ"));
    }

    #[test]
    fn state_contract_uses_largest_verified_layout(){
        let a=json!({"target_triple":"i686-pc-windows-msvc","data_layout":"e","entry_signature":"define ptr @sub_1(ptr align 16 dereferenceable(3584) %state, i32 %pc, ptr %memory)"});
        let mut b=a.clone();
        b["entry_signature"]=json!("define ptr @sub_2(ptr align 32 dereferenceable(4096) %state, i32 %pc, ptr %memory)");
        assert_eq!(state_contract(&[a.clone(),b.clone()]).unwrap(),(4096,32));
        b["data_layout"]=json!("other");
        assert!(state_contract(&[a,b]).is_err());
    }

    #[test]
    fn fresh_output_removes_stale_artifacts(){
        let directory=crate::test_scratch("oldframe-bridge-fresh");
        fs::create_dir_all(&directory).unwrap();
        for name in ["lifted.bc","lifted.obj","lifted.tmp"]{
            let path=directory.join(name);
            fs::write(&path,b"stale").unwrap();
            fresh_output(&path).unwrap();
            assert!(!path.exists());
            fresh_output(&path).unwrap();
        }

        assert!(unhex("xx").is_err());
    }

    #[test]
    fn bitcode_validation_rejects_empty_and_stale_outputs(){
        let directory=crate::test_scratch("oldframe-bridge-bitcode");
        fs::create_dir_all(&directory).unwrap();
        let path=directory.join("lifted.tmp");
        for data in [&b""[..],&b"stale"[..]]{
            fs::write(&path,data).unwrap();
            assert!(validate_bitcode(&path).unwrap_err().to_string().contains("invalid bitcode"));
        }
        fs::write(&path,b"BC\xc0\xdevalid").unwrap();
        validate_bitcode(&path).unwrap();

    }
}
