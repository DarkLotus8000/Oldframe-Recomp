//! Startup-specific metadata derived once from the executable-wide index.
use crate::{coverage::{decode,Index},executable_gaps::Decoder,pe};
use serde_json::{json,Value};
use std::collections::BTreeMap;

type Result<T>=std::result::Result<T,String>;

pub fn metadata(image:&[u8],index:&Index)->Result<Value>{
    let mut decoder=Decoder::with_details()?;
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
            let Ok(body)=pe::mapped_bytes(image,pc)else{continue;};
            let Some(instruction)=decoder.decode_detail(body,pc)?else{continue;};
            if matches!(instruction.mnemonic.as_str(),"ret"|"retf"){
                returning.push(function.start);
                break;
            }
        }
    }
    Ok(json!({"function_ends":ends,"indirect_sites":indirect,"returning_functions":returning}))
}

fn normalized_form(text:&str)->String{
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
