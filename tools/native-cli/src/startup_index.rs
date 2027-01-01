//! Startup-specific metadata derived once from the executable-wide index.
use crate::{coverage::{decode,Index},executable_gaps::Decoder,pe::FileMappings};
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},sync::atomic::{AtomicUsize,Ordering}};

type Result<T>=std::result::Result<T,String>;

pub fn metadata(image:&[u8],index:&Index)->Result<Value>{
    metadata_with_workers(image,index,crate::available_workers())
}

fn metadata_with_workers(image:&[u8],index:&Index,workers:usize)->Result<Value>{
    use crate::semantic::OperandKind;
    let mapped=FileMappings::new(image).ok();
    let mut ends=Vec::with_capacity(index.functions.len());
    let mut indirect=Vec::new();
    let entries:BTreeSet<_>=index.function_starts().collect();
    for function in &index.functions{
        ends.push(json!([function.start,function.end]));
        for site in &function.indirect_sites{
            if !site.resolved_targets.is_empty(){indirect.push(json!([site.address,site.resolved_targets]));}
        }
    }
    let next=AtomicUsize::new(0);
    // Inspect CFG terminals as well as the legacy tail window. A near RET
    // proves a possible return; an external direct tail JMP inherits that
    // property only from an exact indexed destination with return evidence.
    type Evidence=(Vec<(u64,Option<u64>)>,Vec<(u64,Vec<u64>)>);
    let (evidence,mut fragments)=std::thread::scope(|scope|->Result<Evidence>{
        let workers=workers.max(1).min(index.functions.len().div_ceil(128).max(1));
        let handles:Vec<_>=(0..workers).map(|_|{
            let (mapped,next,entries)=(&mapped,&next,&entries);
            scope.spawn(move||->Result<Evidence>{
                let mut decoder=Decoder::with_details()?;
                let mut result=Vec::new();
                let mut fragments=Vec::new();
                let mut raw=Vec::new();
                let mut addresses=Vec::new();
                let mut terminals=Vec::new();
                loop{
                    let start=next.fetch_add(128,Ordering::Relaxed);
                    if start>=index.functions.len(){break;}
                    let end=(start+128).min(index.functions.len());
                    for function in &index.functions[start..end]{
                        let root=function.start;
                        crate::coverage::decode_into(&function.instruction_deltas,root,&mut raw,&mut addresses)?;
                        addresses.sort_unstable();
                        if function.end>root{
                            let lo=addresses.partition_point(|&pc|pc<root);
                            let hi=addresses.partition_point(|&pc|pc<function.end);
                            if lo!=0||hi!=addresses.len(){
                                let mut extra=addresses[..lo].to_vec();
                                extra.extend_from_slice(&addresses[hi..]);
                                extra.dedup();
                                fragments.push((root,extra));
                            }
                        }
                        let Some(mapped)=mapped else{continue;};
                        terminals.clear();
                        // A block end is exclusive. Never infer a terminal
                        // from a gap or an instruction crossing its bound.
                        for &(lo,hi,_) in &function.basic_blocks{
                            let (Ok(lo),Ok(hi))=(crate::coverage::address(root,lo),crate::coverage::address(root,hi))else{continue;};
                            let last=addresses.partition_point(|&pc|pc<hi);
                            if let Some(&pc)=last.checked_sub(1).and_then(|i|addresses.get(i)).filter(|&&pc|pc>=lo){
                                terminals.push((pc,Some(hi)));
                            }
                        }
                        // Preserve the tail-window fallback for incomplete CFGs.
                        terminals.extend(addresses.iter().rev().take(16).map(|&pc|(pc,None)));
                        terminals.sort_unstable();
                        terminals.dedup();
                        for &(pc,bound) in &terminals{
                            let bytes=mapped.address_bytes(pc);
                            // Skip decoding terminals that cannot be a near RET
                            // or a direct JMP, including prefixed x86 forms.
                            let opcode=bytes.iter().take(15).copied().find(|byte|!matches!(*byte,
                                0x26|0x2e|0x36|0x3e|0x64|0x65|0x66|0x67|0xf0|0xf2|0xf3));
                            if !matches!(opcode,Some(0xc2|0xc3|0xe9|0xeb)){continue;}
                            let Some(insn)=decoder.decode_detail(bytes,pc)?else{continue;};
                            if insn.prefix.contains(&0x66)||bound.is_some_and(|end|pc+insn.size as u64!=end){continue;}
                            if insn.mnemonic=="ret"{
                                result.push((root,None));
                                break;
                            }
                            // The unbounded tail window can identify a thunk
                            // only at the last indexed instruction.
                            if insn.mnemonic!="jmp"||(bound.is_none()&&addresses.last()!=Some(&pc)){continue;}
                            if let Some(OperandKind::Immediate(target))=insn.operands.first().map(|operand|&operand.kind){
                                let target=u64::from(*target as u32);
                                if target!=root&&entries.contains(&target)&&addresses.binary_search(&target).is_err(){
                                    result.push((root,Some(target)));
                                }
                            }
                        }
                    }
                }
                Ok((result,fragments))
            })
        }).collect();
        let mut result=Vec::new();
        let mut fragments=Vec::new();
        for handle in handles{
            let (rows,extra)=handle.join().map_err(|_|"startup index worker panicked")??;
            result.extend(rows);
            fragments.extend(extra);
        }
        Ok((result,fragments))
    })?;
    fragments.sort_unstable_by_key(|row|row.0);
    let mut returning=BTreeSet::new();
    let mut callers=BTreeMap::<u64,Vec<u64>>::new();
    for (root,target) in evidence{
        if let Some(target)=target{callers.entry(target).or_default().push(root);}
        else{returning.insert(root);}
    }
    let mut pending:Vec<_>=returning.iter().copied().collect();
    while let Some(target)=pending.pop(){
        if let Some(roots)=callers.remove(&target){
            for root in roots{if returning.insert(root){pending.push(root);}}
        }
    }
    Ok(json!({"function_ends":ends,"indexed_fragments":fragments,"indirect_sites":indirect,"returning_functions":
        index.function_starts().filter(|root|returning.contains(root)).collect::<Vec<_>>()}))
}

pub fn cached_metadata(image:&[u8],index:&Index,index_digest:&str,path:Option<&std::path::Path>)->std::result::Result<(Value,bool),Box<dyn std::error::Error>>{
    use sha2::{Digest,Sha256};
    let mut hash=Sha256::new();
    for input in [index.executable_sha256.as_bytes(),index_digest.as_bytes(),include_bytes!("startup_index.rs"),
        include_bytes!("coverage.rs"),include_bytes!("executable_gaps.rs"),include_bytes!("pe.rs"),include_bytes!("../Cargo.lock")]{
        hash.update(Sha256::digest(input));
    }
    let key=format!("{:x}",hash.finalize());
    if let Some(path)=path{
        if let Some(mut row)=std::fs::read(path).ok().and_then(|bytes|serde_json::from_slice::<Value>(&bytes).ok()){
            let data=&row["metadata"];
            if row["key"]==key && row["metadata_sha256"]==crate::report_cache::digest_hex(&crate::report_cache::json_digest(data)?) &&
                data["function_ends"].as_array().is_some_and(|v|v.len()==index.functions.len()) &&
                data["returning_functions"].is_array() && data["indirect_sites"].is_array() && data["indexed_fragments"].is_array(){
                return Ok((row["metadata"].take(),true));
            }
        }
        let data=metadata(image,index)?;
        let digest=crate::report_cache::digest_hex(&crate::report_cache::json_digest(&data)?);
        let mut receipt=json!({"key":key,"metadata_sha256":digest});
        receipt["metadata"]=data;
        crate::write_report(path,&receipt)?;
        Ok((receipt["metadata"].take(),false))
    }else{Ok((metadata(image,index)?,false))}
}

fn fixture_import_contract(digest:&str,slot:u64)->Result<Option<Value>>{
    if digest!="614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae"{return Ok(None);}
    let contracts:Vec<(u64,String,usize,bool)>=serde_json::from_str(include_str!("../../fixture_imports.json")).map_err(|error|error.to_string())?;
    Ok(contracts.iter().find(|row|row.0==slot).map(|row|
        json!({"name":row.1,"argument_count":row.2,"cdecl":row.3})))
}

/// Report an actual import slot or guest helper contract, never disassemble
/// an IAT entry as though it were an instruction address.
pub fn import_evidence(image:&[u8],index:&Index,slot:u64)->Result<Value>{
    import_evidence_with_dispatch(image,index,slot,None)
}

pub fn import_evidence_with_dispatch(image:&[u8],index:&Index,slot:u64,dispatch:Option<u64>)->Result<Value>{
    use sha2::{Digest,Sha256};
    let digest=format!("{:x}",Sha256::digest(image));
    if index.executable_sha256!=digest{return Err("analysis index belongs to a different executable".into());}
    let imports=crate::pe::imports(image)?;
    let contract=fixture_import_contract(&digest,slot)?;
    let mut callers=BTreeSet::new();
    let mut sites=BTreeSet::new();
    for function in &index.functions{
        if function.direct_callees.contains(&slot){callers.insert(function.start);}
        for site in &function.indirect_sites{
            if site.resolved_targets.contains(&slot){
                callers.insert(function.start);
                sites.insert(site.address);
            }
        }
    }
    let policy_sites=crate::startup_generate::Policy::builtin().import_sites(&digest,slot);
    let mut report=json!({"status":"import_evidence_not_execution_verified","start":format!("{slot:#010x}"),
        "policy_indirect_sites":policy_sites.iter().map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>(),
        "executable_sha256":digest,"pe_import":imports.get(&slot),"fixture_contract":contract,
        "indexed_caller_count":callers.len(),"indexed_callers":callers.iter().take(16).map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>(),
        "indexed_indirect_site_count":sites.len(),"indexed_indirect_sites":sites.iter().take(16).map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>() });
    if slot==crate::startup_generate::ACTCTX_MODULE_SLOT &&
        digest=="614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae"{
        report["production_contract"]=crate::startup_generate::activation_fallback_contract(&FileMappings::new(image)?,&imports).map_err(|error|error.to_string())?;
    }
    if slot==crate::startup_generate::CREATE_ACTCTX_SLOT &&
        digest=="614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae"{
        report["production_contract"]=crate::startup_generate::create_actctx_contract(&FileMappings::new(image)?).map_err(|error|error.to_string())?;
    }
    if let Some(pc)=dispatch{
        report["observed_dispatch"]=json!(format!("{pc:#010x}"));
        report["observed_dispatch_owner"]=json!(index.instruction_owner(pc)?.map(|root|format!("{root:#010x}")));
        let mapped=FileMappings::new(image)?;
        let mut decoder=Decoder::with_details()?;
        // Decode just the observed instruction, not a speculative function
        // or a second window of instructions. The executable is already hashed.
        if let Some((row,_,_))=exact_instruction(&mapped,&mut decoder,pc)?{
            report["observed_dispatch_instruction"]=row;
        }
    }
    Ok(report)
}

/// Inspect an unowned address without asserting that it begins a function.
pub fn exact_address_evidence(image: &[u8], root: u64) -> Result<Value> {
    Ok(exact_address_batch(image,&[root])?.pop().unwrap())
}

pub fn exact_address_batch(image:&[u8],roots:&[u64])->Result<Vec<Value>>{
    if roots.is_empty(){return Ok(Vec::new());}
    use sha2::{Digest,Sha256};
    let mapped=FileMappings::new(image)?;
    let mut decoder=Decoder::with_details()?;
    let digest=format!("{:x}",Sha256::digest(image));
    roots.iter().map(|&root|exact_evidence(&mapped,&mut decoder,&digest,root)).collect()
}

fn exact_instruction(mapped:&FileMappings<'_>,decoder:&mut Decoder,pc:u64)->Result<Option<(Value,usize,bool)>>{
    let bytes = mapped.address_bytes(pc);
    if bytes.is_empty() { return Ok(None); }
    let Some(insn) = decoder.decode_detail(bytes, pc)? else { return Ok(None); };
    let mut body=String::with_capacity(insn.size*2);
    const HEX:&[u8;16]=b"0123456789abcdef";
    for &byte in &bytes[..insn.size]{
        body.push(char::from(HEX[(byte>>4) as usize]));
        body.push(char::from(HEX[(byte&15) as usize]));
    }
    let status=if crate::semantic::control(&insn.mnemonic){"control_requires_cfg"}
        else if crate::semantic::translate(&insn,pc).is_some(){"rendered_unverified"}else{"unsupported"};
    let row=json!({"address":format!("{pc:#010x}"),"bytes":body,
        "mnemonic":insn.mnemonic,"operands":insn.operands_text,"translation_status":status});
    Ok(Some((row,insn.size,matches!(insn.mnemonic.as_str(),"ret"|"retf"|"jmp"|"int3"))))
}

fn exact_evidence(mapped:&FileMappings<'_>,decoder:&mut Decoder,digest:&str,root:u64)->Result<Value>{
    let mut instructions = Vec::with_capacity(16);
    let mut pc = root;
    for _ in 0..16 {
        let Some((row,size,terminal))=exact_instruction(mapped,decoder,pc)? else{break;};
        instructions.push(row);
        pc += size as u64;
        if terminal{break;}
    }
    Ok(json!({"start":format!("{root:#010x}"),"end":format!("{pc:#010x}"),
        "executable_sha256":digest,
        "status":"unowned_address_disassembly_not_execution_verified",
        "instructions":instructions}))
}

/// Report the actual indexed instructions of one function, without admitting any new code.
pub fn function_evidence(image:&[u8],index:&Index,root:u64)->Result<Value>{
    Ok(function_batch(image,index,&[root],false)?.pop().unwrap())
}

pub fn function_packet(image:&[u8],index:&Index,root:u64)->Result<Value>{
    Ok(function_batch(image,index,&[root],true)?.pop().unwrap())
}

/// Read multiple functions with one mapping, decoder and reverse-caller pass.
pub fn function_batch(image:&[u8],index:&Index,roots:&[u64],packet:bool)->Result<Vec<Value>>{
    function_batch_inner(image,index,roots,packet,false)
}

pub fn compact_function_batch(image:&[u8],index:&Index,roots:&[u64])->Result<Vec<Value>>{
    function_batch_inner(image,index,roots,true,true)
}

fn function_batch_inner(image:&[u8],index:&Index,roots:&[u64],packet:bool,compact:bool)->Result<Vec<Value>>{
    if roots.is_empty(){return Ok(Vec::new());}
    let wanted:BTreeSet<_>=roots.iter().copied().collect();
    let mut selected=BTreeMap::new();
    let mut callers:BTreeMap<u64,Vec<u64>>=BTreeMap::new();
    let mut seen_targets=Vec::new();
    for function in &index.functions{
        if wanted.contains(&function.start){selected.entry(function.start).or_insert(function);}
        if packet{
            seen_targets.clear();
            for &target in &function.direct_callees{
                if wanted.contains(&target)&&!seen_targets.contains(&target){
                    callers.entry(target).or_default().push(function.start);
                    seen_targets.push(target);
                }
            }
        }
    }
    let mapped=FileMappings::new(image)?;
    let mut decoder=Decoder::with_details()?;
    roots.iter().map(|&root|{
        let function=selected.get(&root).ok_or_else(||format!("no indexed function at {root:#x}"))?;
        evidence(&mapped,&mut decoder,index,function,packet,compact,callers.get(&root).map_or(&[],Vec::as_slice))
    }).collect()
}

fn evidence(mapped:&FileMappings<'_>,decoder:&mut Decoder,index:&Index,function:&crate::coverage::Function,
    packet:bool,compact:bool,callers:&[u64])->Result<Value>{
    let root=function.start;
    let mut instructions=Vec::with_capacity(function.instruction_count);
    let mut unsupported=BTreeMap::<String,usize>::new();
    let (mut lowered,mut cfg,mut decode_failures)=(0usize,0usize,0usize);
    for pc in decode(&function.instruction_deltas,root)?{
        let body=mapped.address_bytes(pc);
        let mut row=json!({"address":format!("{pc:#010x}")});
        if let Some(insn)=decoder.decode_detail(body,pc)?{
            let mut bytes=String::with_capacity(insn.size*2);
            const HEX:&[u8;16]=b"0123456789abcdef";
            for &byte in &body[..insn.size]{
                bytes.push(char::from(HEX[(byte>>4) as usize]));
                bytes.push(char::from(HEX[(byte&15) as usize]));
            }
            if packet{
                if crate::semantic::control(&insn.mnemonic){
                    row["translation_status"]=json!("control_requires_cfg");
                    cfg+=1;
                }
                else if let Some(lines)=crate::semantic::translate(&insn,pc){
                    row["translation_status"]=json!("rendered_unverified");
                    if !compact{row["rust"]=json!(lines);}
                    lowered+=1;
                }else{
                    row["translation_status"]=json!("unsupported");
                    *unsupported.entry(insn.form()).or_default()+=1;
                }
            }
            row["bytes"]=json!(bytes);
            row["mnemonic"]=json!(insn.mnemonic);
            row["operands"]=json!(insn.operands_text);
        }else{
            row["status"]=json!("decode_failure");
            decode_failures+=1;
        }
        instructions.push(row);
    }
    let indirect_sites:Vec<_>=function.indirect_sites.iter().map(|site|
        json!({"address":format!("{:#010x}",site.address),"resolved_targets":site.resolved_targets.iter().map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>()})).collect();
    let mut report=json!({"start":format!("{root:#010x}"),"end":format!("{:#010x}",function.end),
        "indexed_instruction_count":function.instruction_count,"direct_callees":function.direct_callees.iter().map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>(),
        "indirect_sites":indirect_sites,"instructions":instructions});
    if packet{
        if compact{report["direct_caller_count"]=json!(callers.len());}
        let callers:Vec<_>=callers.iter().take(if compact{16}else{callers.len()}).map(|pc|format!("{pc:#010x}")).collect();
        report["status"]=json!("function_evidence_not_execution_verified");
        report["executable_sha256"]=json!(index.executable_sha256);
        report["basic_blocks"]=json!(function.basic_blocks);
        report["direct_callers"]=json!(callers);
        report["native_lowered_instructions"]=json!(lowered);
        report["control_requires_cfg_instructions"]=json!(cfg);
        report["decode_failures"]=json!(decode_failures);
        report["unsupported_instructions"]=json!(unsupported.values().sum::<usize>());
        report["unsupported_forms"]=json!(unsupported);
    }
    Ok(report)
}

/// Retain disassembly and unresolved evidence while dropping repetitive generated source.
pub fn compact_packet(report:&mut Value){
    if let Some(callers)=report["direct_callers"].as_array_mut(){
        let count=callers.len();
        callers.truncate(16);
        report["direct_caller_count"]=json!(count);
    }
    if let Some(rows)=report["instructions"].as_array_mut(){
        for row in rows{
            if let Some(fields)=row.as_object_mut(){fields.remove("rust");}
        }
    }
}

pub(crate) fn normalized_form(text:&str)->String{
    for prefix in ["unsupported instruction ","unresolved "]{
        if let Some(position)=text.find(prefix){
            let value=&text[position+prefix.len()..];
            let end=value.bytes().take_while(|byte|byte.is_ascii_lowercase()||byte.is_ascii_digit()||*byte==b'_').count();
            if end!=0{return value[..end].to_owned();}
        }
    }
    text.to_owned()
}

fn address(value:&Value)->Result<u64>{
    if let Some(value)=value.as_u64(){return Ok(value);}
    let value=value.as_str().ok_or("invalid failure root")?;
    if let Some(value)=value.strip_prefix("0x"){u64::from_str_radix(value,16).map_err(|e|e.to_string())}
    else{value.parse().map_err(|e:std::num::ParseIntError|e.to_string())}
}

pub fn rank_unsupported(index:&Index,failures:&[Value])->Result<Value>{
    let sizes:BTreeMap<_,_>=index.functions.iter().map(|function|(function.start,function.instruction_count)).collect();
    let mut totals=BTreeMap::<String,(usize,usize)>::new();
    for failure in failures{
        let text=failure.get("form").and_then(Value::as_str).or_else(||failure.get("error").and_then(Value::as_str)).unwrap_or("unknown");
        let entry=totals.entry(normalized_form(text)).or_default();
        entry.0+=1;
        entry.1+=sizes.get(&address(&failure["root"])?).copied().unwrap_or_default();
    }
    let mut rows=totals.into_iter().map(|(form,(roots,instructions))|(form,roots,instructions)).collect::<Vec<_>>();
    rows.sort_by(|a,b|b.2.cmp(&a.2).then_with(||b.1.cmp(&a.1)).then_with(||a.0.cmp(&b.0)));
    Ok(Value::Array(rows.into_iter().map(|(form,roots,instructions)|json!({
        "form":form,"blocked_functions":roots,"potential_instructions":instructions})).collect()))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn import_evidence_distinguishes_contracts_from_pe_imports(){
        use sha2::{Digest,Sha256};
        let image=crate::pe::tests::fixture();
        let index:Index=serde_json::from_value(json!({"executable_sha256":format!("{:x}",Sha256::digest(&image)),
            "functions":[{"start":0x401000,"instruction_deltas":"","basic_blocks":[],
            "indirect_sites":[{"address":0x401004,"resolved_targets":[0x10a7558]}]}]})).unwrap();
        let row=import_evidence(&image,&index,0x10a7558).unwrap();
        assert!(row["fixture_contract"].is_null());
        let contract=fixture_import_contract("614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae",0x10a7558).unwrap().unwrap();
        assert_eq!(contract["name"],"timeGetDevCaps");
        assert_eq!(contract["argument_count"],2);
        assert!(row["pe_import"].is_null());
        assert_eq!(row["indexed_indirect_site_count"],1);
        assert_eq!(row["indexed_caller_count"],1);
        assert!(row["instructions"].is_null());
        assert_eq!(row["policy_indirect_sites"],json!([]));
        let policy=crate::startup_generate::Policy::builtin();
        assert_eq!(policy.import_sites("614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae",0x50050),vec![0x418bfd]);
        assert!(policy.import_sites("other",0x50050).is_empty());
        assert!(import_evidence(&[0],&index,0x10a7558).is_err());
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x202].copy_from_slice(&[0xff,0xd0]); // call eax
        let index:Index=serde_json::from_value(json!({"executable_sha256":format!("{:x}",Sha256::digest(&image)),
            "functions":[{"start":0x401000,"end":0x401002,"instruction_deltas":"AA==","basic_blocks":[]}]})).unwrap();
        let packet=import_evidence_with_dispatch(&image,&index,0x50050,Some(0x401000)).unwrap();
        assert_eq!(packet["observed_dispatch_owner"],"0x00401000");
        assert_eq!(packet["observed_dispatch_instruction"]["mnemonic"],"call");
        assert_eq!(packet["observed_dispatch_instruction"]["bytes"],"ffd0");
    }

    #[test]
    fn import_packet_reads_real_pe_import_name_and_ordinal(){
        use sha2::{Digest,Sha256};
        let mut image=crate::pe::tests::fixture();
        let put=|image:&mut [u8],offset:usize,value:u32|image[offset..offset+4].copy_from_slice(&value.to_le_bytes());
        put(&mut image,0x100,0x1000);
        put(&mut image,0x104,40);
        for (i,value) in [0x1040,0,0,0x1080,0x1060].into_iter().enumerate(){
            put(&mut image,0x200+i*4,value);
        }
        put(&mut image,0x240,0x10a0);
        put(&mut image,0x244,0x80000007);
        image[0x280..0x28a].copy_from_slice(b"WINMM.dll\0");
        image[0x2a2..0x2b1].copy_from_slice(b"timeGetDevCaps\0");
        let index:Index=serde_json::from_value(json!({"executable_sha256":format!("{:x}",Sha256::digest(&image)),"functions":[]})).unwrap();
        let named=import_evidence(&image,&index,0x401060).unwrap();
        assert_eq!(named["pe_import"]["dll"],"winmm.dll");
        assert_eq!(named["pe_import"]["name"],"timeGetDevCaps");
        assert_eq!(named["indexed_caller_count"],0);
        let ordinal=import_evidence(&image,&index,0x401064).unwrap();
        assert_eq!(ordinal["pe_import"]["ordinal"],7);
        assert!(ordinal["pe_import"]["name"].is_null());
    }

    #[test]
    fn exact_evidence_batch_preserves_order_and_binary_identity(){
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x203].copy_from_slice(&[0x31,0xc0,0xc3]);
        let roots=[0x401002,0x401000,0x401002];
        let rows=exact_address_batch(&image,&roots).unwrap();
        assert_eq!(rows[0],rows[2]);
        assert_eq!(rows[1],exact_address_evidence(&image,roots[1]).unwrap());
        assert_eq!(rows[0]["executable_sha256"],rows[1]["executable_sha256"]);
        assert_eq!(rows[1]["instructions"][0]["bytes"],"31c0");
        assert!(exact_address_batch(&[],&[]).unwrap().is_empty());
    }

    #[test]
    fn metadata_retains_exact_instructions_outside_primary_extent(){
        let image=crate::pe::tests::fixture();
        let root=0x401020;
        let pcs=[0x401000,root,root+2,0x401080,0x401081];
        let index:Index=serde_json::from_value(json!({"executable_sha256":"synthetic",
            "functions":[{"start":root,"end":root+4,"instruction_deltas":crate::ida_index_export::encode(&pcs,root).unwrap(),"basic_blocks":[]}]})).unwrap();
        let report=metadata_with_workers(&image,&index,1).unwrap();
        assert_eq!(report["indexed_fragments"],json!([[root,[0x401000,0x401080,0x401081]]]));
        assert_eq!(report["function_ends"],json!([[root,root+4]]));
    }

    #[test]
    fn returning_metadata_handles_direct_tail_thunks_and_early_cfg_returns(){
        let mut image=crate::pe::tests::fixture();
        // Direct tail jumps to a near return; a separate cycle has no return.
        image[0x200..0x202].copy_from_slice(&[0xeb,0x0e]);
        image[0x210..0x212].copy_from_slice(&[0xeb,0x0e]);
        image[0x220]=0xc3;
        image[0x230..0x232].copy_from_slice(&[0xeb,0x0e]);
        image[0x240..0x242].copy_from_slice(&[0xeb,0xee]);
        image[0x250]=0xcb;
        image[0x260..0x281].fill(0x90);
        image[0x260]=0xc3;
        // A caller whose target is bounded but known to possibly return.
        image[0x290..0x296].copy_from_slice(&[0xe8,0x6b,0xff,0xff,0xff,0xc3]);
        let mut functions:Vec<_>=[(0x401000,2),(0x401010,2),(0x401020,1),(0x401030,2),
            (0x401040,2),(0x401050,1)].into_iter().map(|(start,size)|json!({
                "start":start,"end":start+size,"instruction_deltas":"AA==","basic_blocks":[[0,size,[]]]
            })).collect();
        use base64::{engine::general_purpose::STANDARD,Engine};
        let deltas:Vec<_>=std::iter::once(0u8).chain(std::iter::repeat(2u8).take(32)).collect();
        functions.push(json!({"start":0x401060,"end":0x401081,"instruction_deltas":STANDARD.encode(deltas),
            "basic_blocks":[[0,1,[]],[1,33,[]]]}));
        let index:Index=serde_json::from_value(json!({"executable_sha256":"fixture","functions":functions})).unwrap();
        let report=metadata_with_workers(&image,&index,1).unwrap();
        assert_eq!(report["returning_functions"],json!([0x401000,0x401010,0x401020,0x401060]));
        assert_eq!(metadata_with_workers(&image,&index,4).unwrap(),report);
        use sha2::{Digest,Sha256};
        let mut config=json!({"executable_sha256":format!("{:x}",Sha256::digest(&image)),
            "entry":0x401090,"ranges":[[0x401090,0x401096]],"stops":[],"imports":[],"limit":100,
            "byte_limit":0x100,"indirect_targets":{},"indirect_imports":[],"auto_function_roots":[0x401090],
            "returning_targets":[],"function_ends":{"4198544":0x401096},"automatic_ends":{},
            "returning_call_sites":[],"special_boundaries":[]});
        let before=crate::startup_discovery::discover(&image,&serde_json::from_value(config.clone()).unwrap()).unwrap();
        assert_eq!(before["addresses"],json!([0x401090]));
        config["returning_targets"]=report["returning_functions"].clone();
        let after=crate::startup_discovery::discover(&image,&serde_json::from_value(config).unwrap()).unwrap();
        assert_eq!(after["addresses"],json!([0x401090,0x401095]));
        assert_eq!(after["report"]["unresolved_direct_targets"],json!(["0x00401000"]));
    }

    #[test]
    fn unmapped_tail_is_not_claimed_as_returning(){
        let index:Index=serde_json::from_value(json!({"executable_sha256":"x","functions":[{
            "start":1,"end":2,"instruction_deltas":"AA==","basic_blocks":[]
        }]})).unwrap();
        assert_eq!(metadata(&[],&index).unwrap()["returning_functions"],json!([]));
    }

    #[test]
    fn indexed_evidence_preserves_bytes_and_indirect_targets(){
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x203].copy_from_slice(&[0x31,0xc0,0xc3]);
        let index:Index=serde_json::from_value(json!({"executable_sha256":"x","functions":[{
            "start":0x401000,"end":0x401003,"instruction_count":2,"instruction_deltas":"AAQ=","basic_blocks":[],
            "direct_callees":[0x402000],"indirect_sites":[{"address":0x401000,"resolved_targets":[0x403000]}]
        }]})).unwrap();
        let report=function_evidence(&image,&index,0x401000).unwrap();
        assert_eq!(report["instructions"][0]["bytes"],"31c0");
        assert_eq!(report["instructions"][1]["mnemonic"],"ret");
        assert_eq!(report["indirect_sites"][0]["resolved_targets"][0],"0x00403000");
        assert_eq!(metadata(&image,&index).unwrap()["returning_functions"],json!([0x401000]));
        assert!(function_evidence(&image,&index,0x401001).is_err());
        let mut packet=function_packet(&image,&index,0x401000).unwrap();
        assert_eq!(packet["native_lowered_instructions"],1);
        assert_eq!(packet["control_requires_cfg_instructions"],1);
        assert_eq!(packet["unsupported_instructions"],0);
        assert_eq!(packet["decode_failures"],0);
        assert!(packet["instructions"][0]["rust"].is_array());
        compact_packet(&mut packet);
        assert!(packet["instructions"][0]["rust"].is_null());
        assert_eq!(packet["instructions"][0]["bytes"],"31c0");
        assert_eq!(packet["direct_caller_count"],0);
    }

    #[test]
    fn parallel_metadata_and_batched_packets_preserve_order(){
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x300].fill(0xc3);
        let functions:Vec<_>=(0..256).map(|i|json!({
            "start":0x401000+i,"end":0x401001+i,"instruction_count":1,
            "instruction_deltas":"AA==","basic_blocks":[],
            "direct_callees":[0x401000,0x401001,0x401000]
        })).collect();
        let index:Index=serde_json::from_value(json!({"executable_sha256":"x","functions":functions})).unwrap();
        assert_eq!(metadata_with_workers(&image,&index,1).unwrap(),metadata_with_workers(&image,&index,4).unwrap());
        let roots=[0x401001,0x401000,0x401001];
        let batch=function_batch(&image,&index,&roots,true).unwrap();
        assert_eq!(batch[0],function_packet(&image,&index,roots[0]).unwrap());
        assert_eq!(batch[1]["direct_callers"].as_array().unwrap().len(),256);
        assert_eq!(batch[0],batch[2]);
        let compact=compact_function_batch(&image,&index,&roots).unwrap();
        let mut expected=batch;
        for row in &mut expected{compact_packet(row);}
        assert_eq!(compact,expected);
    }

    #[test]
    fn metadata_cache_invalidates_changed_index_and_corrupt_payload(){
        let image=crate::pe::tests::fixture();
        let index:Index=serde_json::from_value(json!({"executable_sha256":"x","functions":[]})).unwrap();
        let path=crate::test_scratch("oldframe-startup-metadata").join("fixture.json");

        let (first,hit)=cached_metadata(&image,&index,"a",Some(&path)).unwrap();
        assert!(!hit);
        assert_eq!(cached_metadata(&image,&index,"a",Some(&path)).unwrap(),(first,true));
        assert!(!cached_metadata(&image,&index,"b",Some(&path)).unwrap().1);
        let mut row:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        row["metadata"]["returning_functions"]=json!([999]);
        crate::write_report(&path,&row).unwrap();
        assert!(!cached_metadata(&image,&index,"b",Some(&path)).unwrap().1);

    }

    #[test]
    fn unsupported_forms_rank_by_potential_coverage(){
        let index:Index=serde_json::from_value(json!({"executable_sha256":"x","functions":[
            {"start":1,"instruction_count":100,"instruction_deltas":"","basic_blocks":[]},
            {"start":2,"instruction_count":5,"instruction_deltas":"","basic_blocks":[]}
        ]})).unwrap();
        let rows=rank_unsupported(&index,&[json!({"root":"0x1","form":"unsupported instruction cpuid form"}),
            json!({"root":2,"error":"unresolved xsave operand"})]).unwrap();
        assert_eq!(rows[0],json!({"form":"cpuid","blocked_functions":1,"potential_instructions":100}));
        assert_eq!(rows[1],json!({"form":"xsave","blocked_functions":1,"potential_instructions":5}));
    }
}
