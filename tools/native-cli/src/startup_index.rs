//! Startup-specific metadata derived once from the executable-wide index.
use crate::{coverage::{decode,Index},executable_gaps::Decoder,pe::FileMappings};
use serde_json::{json,Value};
use std::collections::BTreeMap;

type Result<T>=std::result::Result<T,String>;

pub fn metadata(image:&[u8],index:&Index)->Result<Value>{
    let mut decoder=Decoder::with_details()?;
    let mapped=FileMappings::new(image).ok();
    let mut returning=Vec::new();
    let mut ends=Vec::with_capacity(index.functions.len());
    let mut indirect=Vec::new();
    for function in &index.functions{
        ends.push(json!([function.start,function.end]));
        for site in &function.indirect_sites{
            if !site.resolved_targets.is_empty(){indirect.push(json!([site.address,site.resolved_targets]));}
        }
        let addresses=decode(&function.instruction_deltas,function.start)?;
        for &pc in addresses.iter().rev().take(16){
            let Some(mapped)=&mapped else{continue;};
            let body=mapped.address_bytes(pc);
            let Some(instruction)=decoder.decode_detail(body,pc)?else{continue;};
            if matches!(instruction.mnemonic.as_str(),"ret"|"retf"){
                returning.push(function.start);
                break;
            }
        }
    }
    Ok(json!({"function_ends":ends,"indirect_sites":indirect,"returning_functions":returning}))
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
        if let Some(row)=std::fs::read(path).ok().and_then(|bytes|serde_json::from_slice::<Value>(&bytes).ok()){
            let data=&row["metadata"];
            if row["key"]==key && row["metadata_sha256"]==format!("{:x}",Sha256::digest(serde_json::to_vec(data)?)) &&
                data["function_ends"].as_array().is_some_and(|v|v.len()==index.functions.len()) &&
                data["returning_functions"].is_array() && data["indirect_sites"].is_array(){
                return Ok((data.clone(),true));
            }
        }
        let data=metadata(image,index)?;
        crate::write_report(path,&json!({"key":key,"metadata_sha256":format!("{:x}",Sha256::digest(serde_json::to_vec(&data)?)),"metadata":data}))?;
        Ok((data,false))
    }else{Ok((metadata(image,index)?,false))}
}

/// Report the actual indexed instructions of one function, without admitting any new code.
pub fn function_evidence(image:&[u8],index:&Index,root:u64)->Result<Value>{
    evidence(image,index,root,false)
}

pub fn function_packet(image:&[u8],index:&Index,root:u64)->Result<Value>{
    evidence(image,index,root,true)
}

fn evidence(image:&[u8],index:&Index,root:u64,packet:bool)->Result<Value>{
    let function=index.functions.iter().find(|f|f.start==root).ok_or_else(||format!("no indexed function at {root:#x}"))?;
    let mapped=FileMappings::new(image)?;
    let mut decoder=Decoder::with_details()?;
    let mut instructions=Vec::with_capacity(function.instruction_count);
    let mut unsupported=BTreeMap::<String,usize>::new();
    let mut lowered=0usize;
    for pc in decode(&function.instruction_deltas,root)?{
        let body=mapped.address_bytes(pc);
        let mut row=json!({"address":format!("{pc:#010x}")});
        if let Some(insn)=decoder.decode_detail(body,pc)?{
            let bytes=body[..insn.size].iter().map(|b|format!("{b:02x}")).collect::<String>();
            if packet{
                if crate::semantic::control(&insn.mnemonic){row["translation_status"]=json!("control_requires_cfg");}
                else if let Some(lines)=crate::semantic::translate(&insn,pc){
                    row["translation_status"]=json!("rendered_unverified");
                    row["rust"]=json!(lines);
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
        }
        instructions.push(row);
    }
    let indirect_sites:Vec<_>=function.indirect_sites.iter().map(|site|
        json!({"address":format!("{:#010x}",site.address),"resolved_targets":site.resolved_targets.iter().map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>()})).collect();
    let mut report=json!({"start":format!("{root:#010x}"),"end":format!("{:#010x}",function.end),
        "indexed_instruction_count":function.instruction_count,"direct_callees":function.direct_callees.iter().map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>(),
        "indirect_sites":indirect_sites,"instructions":instructions});
    if packet{
        let callers:Vec<_>=index.functions.iter().filter(|f|f.direct_callees.contains(&root))
            .map(|f|format!("{:#010x}",f.start)).collect();
        report["status"]=json!("function_evidence_not_execution_verified");
        report["executable_sha256"]=json!(index.executable_sha256);
        report["basic_blocks"]=json!(function.basic_blocks);
        report["direct_callers"]=json!(callers);
        report["native_lowered_instructions"]=json!(lowered);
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
        assert!(packet["instructions"][0]["rust"].is_array());
        compact_packet(&mut packet);
        assert!(packet["instructions"][0]["rust"].is_null());
        assert_eq!(packet["instructions"][0]["bytes"],"31c0");
        assert_eq!(packet["direct_caller_count"],0);
    }

    #[test]
    fn metadata_cache_invalidates_changed_index_and_corrupt_payload(){
        let image=crate::pe::tests::fixture();
        let index:Index=serde_json::from_value(json!({"executable_sha256":"x","functions":[]})).unwrap();
        let path=std::env::temp_dir().join(format!("oldframe-startup-metadata-{}.json",std::process::id()));
        let _=std::fs::remove_file(&path);
        let (first,hit)=cached_metadata(&image,&index,"a",Some(&path)).unwrap();
        assert!(!hit);
        assert_eq!(cached_metadata(&image,&index,"a",Some(&path)).unwrap(),(first,true));
        assert!(!cached_metadata(&image,&index,"b",Some(&path)).unwrap().1);
        let mut row:Value=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        row["metadata"]["returning_functions"]=json!([999]);
        crate::write_report(&path,&row).unwrap();
        assert!(!cached_metadata(&image,&index,"b",Some(&path)).unwrap().1);
        std::fs::remove_file(path).unwrap();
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
