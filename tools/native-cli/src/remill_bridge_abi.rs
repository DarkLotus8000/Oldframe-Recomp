//! Validate LLVM entry ABI and actual COFF symbols before a Remill bridge link.
use crate::{remill_audit::{execute,function_name},remill_bridge_select::helpers,
    remill_compile::{external_symbols,object_format}};
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path,process::Command};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn signature<'a>(ir:&'a str,name:&str,kind:&str,result:&str,types:&[&str])->Result<&'a str>{
    let line=ir.lines().find(|line|function_name(line)==Some((kind,name))&&line.starts_with(kind))
        .ok_or_else(||format!("missing LLVM {kind} for {name}"))?;
    let (prefix,tail)=line.split_once('@').ok_or("missing LLVM symbol")?;
    let prefix=prefix.strip_prefix(kind).ok_or("missing LLVM declaration kind")?;
    let mut tokens=prefix.split_whitespace();
    let mut valid=false;
    while let Some(token)=tokens.next(){
        if token==result{
            valid=tokens.next().is_none();
            break;
        }
        if !matches!(token,"dso_local"|"dso_preemptable"|"external"|"ccc"|"noundef"|"nonnull"|"noalias"|"zeroext"|"signext"){break;}
    }
    if !valid{return Err(format!("unsupported return type or calling convention: {prefix}").into());}
    let args=tail.strip_prefix(name).and_then(|v|v.strip_prefix('(')).ok_or("missing LLVM parameters")?;
    let mut depth=0;
    let end=args.char_indices().find_map(|(i,c)|match c{
        '('=>{depth+=1;None},')' if depth==0=>Some(i),')'=>{depth-=1;None},_=>None,
    }).ok_or("unterminated LLVM parameter list")?;
    let parameters=&args[..end];
    let actual:Vec<_>=parameters.split(',').collect();
    if actual.len()!=types.len()||actual.iter().zip(types).any(|(arg,ty)|arg.split_whitespace().next()!=Some(*ty)){
        return Err(format!("unsupported parameters for {name}: {parameters}").into());
    }
    if parameters.split(|c:char|!(c.is_ascii_alphanumeric()||c=='_')).any(|word|
        matches!(word,"sret"|"byval"|"byref"|"inalloca"|"preallocated"|"nest"|"swiftself"|"swifterror"|"inreg"|"addrspace")){
        return Err(format!("unsupported ABI attributes for {name}").into());
    }
    let open=line.find('@').unwrap()+1+name.len();
    Ok(&line[..open+1+end+1])
}

fn check_bitcode(path:&Path)->Result<Vec<u8>>{
    let body=fs::read(path)?;
    if body.len()<16||!(body.starts_with(b"BC\xc0\xde")||body.starts_with(b"\xde\xc0\x17\x0b")){
        return Err(format!("invalid bitcode: {} ({} bytes)",crate::logging::path_text(&path),body.len()).into());
    }
    Ok(body)
}

fn module_evidence(ir:&str,name:&str)->Result<Value>{
    module_evidence_for(ir,name,false)
}

pub(crate) fn module_evidence_for(ir:&str,name:&str,host_x64:bool)->Result<Value>{
    let field=|key:&str|ir.lines().find_map(|line|line.strip_prefix(key).and_then(|line|line.strip_prefix('"'))
        .and_then(|line|line.split_once('"')).map(|(value,_)|value));
    let triple=field("target triple = ").ok_or("missing target triple")?;
    let layout=field("target datalayout = ").ok_or("missing target data layout")?;
    let target_matches=if host_x64{
        // Native bridge conversion emits this exact MSVC target. Do not
        // accept a different Windows ABI just because its CPU is AMD64.
        triple==crate::production_admission::PRODUCTION_TARGET
    }else{
        ["i386-","i486-","i586-","i686-"].iter().any(|prefix|triple.starts_with(prefix))&&
            (triple.contains("windows")||triple.contains("win32"))
    };
    if !target_matches{return Err("unexpected Windows bitcode host target".into());}
    // A matching triple alone does not establish the default pointer ABI.
    let mut fields=layout.split('-');
    if fields.next()!=Some("e"){return Err("expected little-endian x86 data layout".into());}
    let width=if host_x64{"64"}else{"32"};
    let mut default_pointer=None;
    for field in fields{
        if let Some(pointer)=field.strip_prefix("p:").or_else(||field.strip_prefix("p0:")){
            let mut values=pointer.split(':');
            let size=values.next();
            let alignment=values.next();
            let preferred=values.next();
            let index=values.next();
            if size!=Some(width)||alignment!=Some(width)||index.is_some_and(|index_width|index_width!=width)||
                preferred.is_some_and(|value|value.parse::<u32>().map_or(true,|alignment|
                    !alignment.is_power_of_two()||alignment < (if host_x64{64}else{32})))||values.next().is_some()||
                default_pointer.replace(()).is_some(){
                return Err("bridge requires a single native-width default pointer layout".into());
            }
        }
    }
    if default_pointer.is_none(){return Err("bridge is missing its explicit default pointer layout".into());}
    let entry=signature(ir,name,"define","ptr",&["ptr","i32","ptr"])?;
    let boundary=signature(ir,"__remill_missing_block","declare","ptr",&["ptr","i32","ptr"])?;
    let declared:BTreeSet<_>=ir.lines().filter_map(function_name).filter_map(|(kind,name)|(kind=="declare").then_some(name)).collect();
    let mut memory=BTreeMap::new();
    for (width,ty) in [("8","i8"),("16","i16"),("32","i32"),("64","i64"),("f32","float"),("f64","double")]{
        let read=format!("__remill_read_memory_{width}");
        let write=format!("__remill_write_memory_{width}");
        if declared.contains(read.as_str()){let sig=signature(ir,&read,"declare",ty,&["ptr","i32"])?;memory.insert(read,sig);}
        if declared.contains(write.as_str()){let sig=signature(ir,&write,"declare","ptr",&["ptr","i32",ty])?;memory.insert(write,sig);}
    }
    let mut guests=BTreeMap::new();
    for name in declared{
        if name.strip_prefix("sub_").is_some_and(|s|!s.is_empty()&&s.bytes().all(|b|b.is_ascii_hexdigit())){
            guests.insert(name,signature(ir,name,"declare","ptr",&["ptr","i32","ptr"])?);
        }
    }
    Ok(json!({"target_triple":triple,"data_layout":layout,"entry_signature":entry,"boundary_signature":boundary,
        "memory_signatures":memory,"guest_signatures":guests}))
}

// Packed SSE floating-point moves are bitwise transfers. An i686 C
// float/double ABI can round-trip through x87 and quiet a signaling NaN.
// Inline integer memory adapters before codegen, not inside the native callback.
pub(crate) fn bitwise_float_memory_ir(ir:&str,name:&str)->Result<Option<String>>{
    let evidence=module_evidence(ir,name)?;
    let memory=&evidence["memory_signatures"];
    let mut adapters=Vec::new();
    let mut declarations=BTreeSet::new();
    for (width,ty,word,bits) in [("f32","float","32","i32"),("f64","double","64","i64")]{
        let read=format!("__remill_read_memory_{width}");
        let write=format!("__remill_write_memory_{width}");
        let read_word=format!("__remill_read_memory_{word}");
        let write_word=format!("__remill_write_memory_{word}");
        if memory.get(&read).is_some(){
            if memory.get(&read_word).is_none(){
                adapters.push(format!("\ndeclare {bits} @{read_word}(ptr, i32)\n"));
            }
            adapters.push(format!("\ndefine internal {ty} @{read}(ptr %memory, i32 %address) alwaysinline {{\n  %bits = call {bits} @{read_word}(ptr %memory, i32 %address)\n  %value = bitcast {bits} %bits to {ty}\n  ret {ty} %value\n}}\n"));
            declarations.insert(read);
        }
        if memory.get(&write).is_some(){
            if memory.get(&write_word).is_none(){
                adapters.push(format!("\ndeclare ptr @{write_word}(ptr, i32, {bits})\n"));
            }
            adapters.push(format!("\ndefine internal ptr @{write}(ptr %memory, i32 %address, {ty} %value) alwaysinline {{\n  %bits = bitcast {ty} %value to {bits}\n  %next = call ptr @{write_word}(ptr %memory, i32 %address, {bits} %bits)\n  ret ptr %next\n}}\n"));
            declarations.insert(write);
        }
    }
    if adapters.is_empty(){return Ok(None);}
    let mut output=String::with_capacity(ir.len()+1024);
    for line in ir.lines(){
        if function_name(line).is_some_and(|(kind,name)|kind=="declare"&&declarations.contains(name)){continue;}
        output.push_str(line);
        output.push('\n');
    }
    for adapter in adapters{output.push_str(&adapter);}
    Ok(Some(output))
}

pub fn check_module(dis:&Path,bitcode:&Path,name:&str)->Result<Value>{
    check_bitcode(bitcode)?;
    let(ok,out,err)=execute(Command::new(dis).arg(crate::tool_paths::external(bitcode)?).args(["-o","-"]))?;
    if !ok{return Err(format!("llvm-dis failed: {}",String::from_utf8_lossy(&err)).into());}
    module_evidence(&String::from_utf8(out)?,name)
}

pub(crate) fn inspect(block:&Value,dis:&Path,nm:&Path)->Result<Value>{
    let name=block["name"].as_str().ok_or("missing entry name")?;
    let object=Path::new(block["object"].as_str().ok_or("missing object")?);
    let bitcode=Path::new(block["bitcode"].as_str().ok_or("missing bitcode")?);
    let mut evidence=check_module(dis,bitcode,name)?;
    if object_format(&fs::read(object)?)!="COFF-x86"{return Err("object is not x86 COFF".into());}
    let undefined=external_symbols(nm,object,"undefined")?;
    let mut required=BTreeSet::from(["___remill_missing_block".to_owned()]);
    let leaf=block.get("leaf");
    let leaf_start=leaf.and_then(|leaf|leaf["start"].as_u64());
    if block["kind"]=="synthetic_call"{required.insert("_sub_403000".into());}
    else if let Some(start)=leaf_start{required.insert(format!("_sub_{start:x}"));}
    let actual:BTreeSet<_>=undefined.iter().map(String::as_str).collect();
    let missing:Vec<_>=required.iter().filter(|symbol|!actual.contains(symbol.as_str())).collect();
    let unsupported:Vec<_>=actual.iter().filter(|symbol|!helpers(symbol)&&!required.contains(**symbol)).collect();
    if !missing.is_empty()||!unsupported.is_empty(){
        return Err(format!("probe dependencies; missing {missing:?}; unsupported {unsupported:?}; all {undefined:?}").into());
    }
    for symbol in required.iter().filter(|s|s.as_str()!="___remill_missing_block"){
        if evidence["guest_signatures"].get(&symbol[1..]).is_none(){return Err(format!("missing guest call ABI for {symbol}").into());}
    }
    if !external_symbols(nm,object,"defined")?.contains(&format!("_{name}")){return Err(format!("missing entry symbol {name}").into());}
    for symbol in &undefined{
        if (symbol.starts_with("___remill_read_memory_")||symbol.starts_with("___remill_write_memory_"))&&
            evidence["memory_signatures"].get(&symbol[1..]).is_none(){return Err(format!("missing LLVM declaration for {symbol}").into());}
    }
    let start=block["start"].as_u64().ok_or("missing start")?;
    let end=block["end"].as_u64().ok_or("missing end")?;
    let metadata=json!({"kind":block["kind"],"start":format!("{start:#x}"),"end":format!("{end:#x}"),
        "native_leaf":leaf_start.map(|start|format!("{start:#x}")),"native_leaf_bytes":leaf.map(|leaf|&leaf["body"]),
        "object":block["object"],"entry":name,"undefined_symbols":undefined,
        "native_before":if block["complete_indexed_block"]==true{""}else{"f7d3"},
        "native_after":if block["complete_indexed_block"]==true{""}else{"89c6"},"body":block["body"]});
    evidence.as_object_mut().unwrap().extend(metadata.as_object().unwrap().clone());
    if block["kind"]=="original_prefix"{
        for field in ["indexed_owner","instruction_addresses","arithmetic_forms","memory_forms","memory_operand","memory_arithmetic","complete_indexed_block","bitwise_memory_normalization"]{
            evidence[field]=block[field].clone();
        }
    }
    Ok(evidence)
}

pub fn inspect_selection(selection:&Value,dis:&Path,nm:&Path)->Result<Value>{
    let mut evidence=Vec::new();
    for field in ["existing","original_callers"]{
        for block in selection[field].as_array().ok_or("missing selected blocks")?{
            evidence.push(inspect(block,dis,nm)?);
        }
    }
    Ok(json!(evidence))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn signatures_require_ordinary_c_abi_and_exact_parameters(){
        let ir="define dso_local ptr @sub_401000(ptr noalias align 16 dereferenceable(3584) %state, i32 %pc, ptr %memory) {";
        assert_eq!(signature(ir,"sub_401000","define","ptr",&["ptr","i32","ptr"]).unwrap(),ir.trim_end_matches(" {"));
        for bad in [ir.replace("dso_local","fastcc"),ir.replace("i32","i64"),ir.replace("ptr noalias","ptr inreg"),ir.replace("ptr %memory","ptr addrspace(272) %memory")]{
            assert!(signature(&bad,"sub_401000","define","ptr",&["ptr","i32","ptr"]).is_err());
        }
        assert_eq!(signature("declare i32 @read(ptr, i32)","read","declare","i32",&["ptr","i32"]).unwrap(),"declare i32 @read(ptr, i32)");
    }

    #[test]
    fn bitwise_float_memory_adapter_never_crosses_a_float_host_abi(){
        let ir="target triple = \"i686-pc-windows-msvc\"\ntarget datalayout = \"e-p:32:32\"\ndefine ptr @sub_401000(ptr %state, i32 %pc, ptr %memory) {\n}\ndeclare ptr @__remill_missing_block(ptr, i32, ptr)\ndeclare float @__remill_read_memory_f32(ptr, i32)\ndeclare ptr @__remill_write_memory_f32(ptr, i32, float)\ndeclare i32 @__remill_read_memory_32(ptr, i32)\n";
        let adapted=bitwise_float_memory_ir(ir,"sub_401000").unwrap().unwrap();
        assert_eq!(adapted.matches("declare i32 @__remill_read_memory_32(").count(),1);
        assert!(adapted.contains("bitcast float %value to i32"));
        assert!(adapted.contains("bitcast i32 %bits to float"));
        assert!(adapted.contains("call ptr @__remill_write_memory_32(ptr %memory, i32 %address, i32 %bits)"));
        assert!(!adapted.contains("declare ptr @__remill_write_memory_f32"));
        assert!(!adapted.contains("declare float @__remill_read_memory_f32"));
        assert!(bitwise_float_memory_ir(&ir.replace("i32, float","i64, float"),"sub_401000").is_err());
    }

    #[test]
    fn bitwise_double_memory_adapter_preserves_i64_payload_and_guest_address_width(){
        let ir="target triple = \"i686-pc-windows-msvc\"\ntarget datalayout = \"e-p:32:32\"\ndefine ptr @sub_401000(ptr %state, i32 %pc, ptr %memory) {\n}\ndeclare ptr @__remill_missing_block(ptr, i32, ptr)\ndeclare double @__remill_read_memory_f64(ptr, i32)\ndeclare ptr @__remill_write_memory_f64(ptr, i32, double)\ndeclare i64 @__remill_read_memory_64(ptr, i32)\n";
        let adapted=bitwise_float_memory_ir(ir,"sub_401000").unwrap().unwrap();
        assert_eq!(adapted.matches("declare i64 @__remill_read_memory_64(").count(),1);
        assert!(adapted.contains("bitcast i64 %bits to double"));
        assert!(adapted.contains("bitcast double %value to i64"));
        assert!(adapted.contains("call ptr @__remill_write_memory_64(ptr %memory, i32 %address, i64 %bits)"));
        assert!(!adapted.contains("declare double @__remill_read_memory_f64"));
        assert!(!adapted.contains("declare ptr @__remill_write_memory_f64"));
        let x64=ir.replace("i686","x86_64").replace("p:32:32","p:64:64");
        assert!(module_evidence_for(&x64,"sub_401000",true).is_ok());
        assert!(module_evidence_for(&x64.replace("ptr, i32, double","ptr, i32, i64"),"sub_401000",true).is_err());
        assert!(bitwise_float_memory_ir(&ir.replace("ptr, i32, double","ptr, i64, double"),"sub_401000").is_err());
        // Unnormalized f64 callbacks still cannot be linked by the probe.
        assert!(!helpers("___remill_read_memory_f64"));
    }

    #[test]
    fn floating_memory_abi_retains_float_values_and_i32_guest_addresses(){
        let ir="target triple = \"i686-pc-windows-msvc\"\ntarget datalayout = \"e-p:32:32\"\ndefine ptr @sub_401000(ptr %state, i32 %pc, ptr %memory) {\n}\ndeclare ptr @__remill_missing_block(ptr, i32, ptr)\ndeclare float @__remill_read_memory_f32(ptr, i32)\ndeclare ptr @__remill_write_memory_f32(ptr, i32, float)\n";
        for host_x64 in [false,true]{
            let ir=if host_x64{ir.replace("i686","x86_64").replace("p:32:32","p:64:64")}else{ir.to_owned()};
            let evidence=module_evidence_for(&ir,"sub_401000",host_x64).unwrap();
            assert_eq!(evidence["memory_signatures"]["__remill_write_memory_f32"],"declare ptr @__remill_write_memory_f32(ptr, i32, float)");
            assert_eq!(evidence["memory_signatures"]["__remill_read_memory_f32"],"declare float @__remill_read_memory_f32(ptr, i32)");
            for bad in [ir.replace("i32, float","i64, float"),ir.replace("i32, float","i32, double"),ir.replace("declare float","declare i32")]{
                assert!(module_evidence_for(&bad,"sub_401000",host_x64).is_err());
            }
        }
        assert!(helpers("___remill_write_memory_f32"));
        assert!(!helpers("___remill_write_memory_f80"));
    }

    #[test]
    fn module_evidence_checks_target_and_memory_contracts(){
        let ir="target triple = \"i686-pc-windows-msvc\"\ntarget datalayout = \"e-p:32:32\"\ndefine ptr @sub_401000(ptr %state, i32 %pc, ptr %memory) {\n}\ndeclare ptr @__remill_missing_block(ptr, i32, ptr)\ndeclare i32 @__remill_read_memory_32(ptr, i32)\ndeclare ptr @sub_402000(ptr, i32, ptr)\n";
        let evidence=module_evidence(ir,"sub_401000").unwrap();
        assert_eq!(evidence["memory_signatures"]["__remill_read_memory_32"],"declare i32 @__remill_read_memory_32(ptr, i32)");
        assert_eq!(evidence["guest_signatures"]["sub_402000"],"declare ptr @sub_402000(ptr, i32, ptr)");
        assert!(module_evidence(&ir.replace("i686","x86_64"),"sub_401000").is_err());
        let x64=ir.replace("i686","x86_64").replace("p:32:32","p:64:64");
        assert!(module_evidence_for(&x64,"sub_401000",true).is_ok());
        assert!(module_evidence_for(&x64.replace("windows-msvc","windows-gnu"),"sub_401000",true).is_err());
        assert!(module_evidence_for(&x64.replace("windows-msvc","notwindows-msvc"),"sub_401000",true).is_err());
        assert!(module_evidence_for(&x64.replace("i32 %pc","i64 %pc"),"sub_401000",true).is_err());
        assert!(module_evidence_for(&x64.replace("p:64:64","p:32:32"),"sub_401000",true).is_err());
        for malformed in ["p:64:64:0","p:64:64:32","p:64:64:96","p:64:64:64:32"]{
            assert!(module_evidence_for(&x64.replace("p:64:64",malformed),"sub_401000",true).is_err());
        }
        assert!(module_evidence_for(&x64.replace("p:64:64","p:64:64:128:64"),"sub_401000",true).is_ok());
        assert!(module_evidence(&ir.replace("p:32:32","p:64:64"),"sub_401000").is_err());
        assert!(module_evidence(&ir.replace("p:32:32","p:32:32:32:64"),"sub_401000").is_err());
        assert!(module_evidence(&ir.replace("e-p:32:32","E-p:32:32"),"sub_401000").is_err());
        assert!(module_evidence(&ir.replace("e-p:32:32","e"),"sub_401000").is_err());
        assert!(module_evidence(&ir.replace("p:32:32","p:32:32-p0:64:64"),"sub_401000").is_err());
        assert!(module_evidence(&ir.replace("p:32:32","p0:32:32-p270:32:32-p272:64:64"),"sub_401000").is_ok());
        assert!(module_evidence(&ir.replace("declare i32 @__remill_read","declare i64 @__remill_read"),"sub_401000").is_err());
    }
}
