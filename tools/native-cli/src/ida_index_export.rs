//! Compact IDA index serialization shared by the standalone exporter and regression tests.
use base64::{engine::general_purpose::STANDARD,Engine};
use serde_json::{json,Value};
use std::collections::BTreeSet;

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn delta(address:u64,base:u64)->Result<i64>{Ok(i64::try_from(i128::from(address)-i128::from(base))?)}

pub fn encode(addresses:&[u64],base:u64)->Result<String>{
    let mut previous=base;
    let mut output=Vec::new();
    for &address in addresses{
        let d=delta(address,previous)?;
        previous=address;
        let mut value=((d as u64)<<1)^((d>>63) as u64);
        while value>=0x80{
            output.push((value as u8&0x7f)|0x80);
            value>>=7;
        }
        output.push(value as u8);
    }
    Ok(STANDARD.encode(output))
}

pub struct Instruction{
    pub address:u64,
    pub targets:Vec<u64>,
    pub indirect:bool,
}

pub struct Function{
    pub start:u64,
    pub end:u64,
    pub name:String,
    pub instructions:Vec<Instruction>,
    pub blocks:Vec<(u64,u64,Vec<u64>)>,
}

pub fn function_row(mut function:Function)->Result<Value>{
    let mut addresses=Vec::with_capacity(function.instructions.len());
    let mut callees=BTreeSet::new();
    let mut indirect_sites=Vec::new();
    let mut call_sites=Vec::new();
    for instruction in &mut function.instructions{
        addresses.push(instruction.address);
        instruction.targets.sort_unstable();
        callees.extend(instruction.targets.iter().copied());
        if !instruction.targets.is_empty(){
            let targets=instruction.targets.iter().map(|&a|delta(a,function.start)).collect::<Result<Vec<_>>>()?;
            call_sites.push(json!([delta(instruction.address,function.start)?,targets]));
        }
        if instruction.indirect{
            indirect_sites.push(json!({"address":instruction.address,"resolved_targets":instruction.targets}));
        }
    }
    addresses.sort_unstable();
    let mut blocks=Vec::with_capacity(function.blocks.len());
    for (start,end,mut successors) in function.blocks{
        successors.sort_unstable();
        blocks.push(json!([delta(start,function.start)?,delta(end,function.start)?,
            successors.into_iter().map(|a|delta(a,function.start)).collect::<Result<Vec<_>>>()?]));
    }
    Ok(json!({"start":function.start,"end":function.end,"name":function.name,
        "instruction_count":addresses.len(),"direct_callees":callees,"indirect_transfers":indirect_sites.len(),
        "indirect_sites":indirect_sites,"instruction_deltas":encode(&addresses,function.start)?,
        "call_sites":call_sites,"basic_blocks":blocks}))
}

pub fn payload(identity:Value,digest:&str,functions:Vec<Value>)->Value{
    let mut targets=BTreeSet::new();
    let (mut instructions,mut indirect)=(0u64,0u64);
    for function in &functions{
        instructions+=function["instruction_count"].as_u64().unwrap();
        indirect+=function["indirect_transfers"].as_u64().unwrap();
        targets.extend(function["direct_callees"].as_array().unwrap().iter().map(|v|v.as_u64().unwrap()));
    }
    json!({"format_version":3,"database_identity":identity,"executable_sha256":digest,"recognized_functions":functions.len(),
        "recognized_function_instructions":instructions,"unique_direct_call_targets":targets.len(),
        "indirect_control_transfers":indirect,"functions":functions})
}

/// Compare every exported evidence field, excluding local database identity and elapsed export time.
pub fn compare(reference:&Value,actual:&Value)->Result<()>{
    let reference=reference.as_object().ok_or("invalid reference index")?;
    let actual=actual.as_object().ok_or("invalid exported index")?;
    let keys:BTreeSet<_>=reference.keys().chain(actual.keys()).collect();
    let mut mismatches=Vec::new();
    for key in keys{
        if matches!(key.as_str(),"database_identity"|"export_seconds"){continue;}
        if reference.get(key)==actual.get(key){continue;}
        if key=="functions"{
            let expected=reference.get(key).and_then(Value::as_array).ok_or("missing reference functions")?;
            let observed=actual.get(key).and_then(Value::as_array).ok_or("missing exported functions")?;
            if expected.len()!=observed.len(){mismatches.push(format!("function count: {} versus {}",expected.len(),observed.len()));}
            if let Some((index,(a,b)))=expected.iter().zip(observed).enumerate().find(|(_, (a,b))|a!=b){
                let a_fields=a.as_object().ok_or("invalid reference function")?;
                let b_fields=b.as_object().ok_or("invalid exported function")?;
                let fields:BTreeSet<_>=a_fields.keys().chain(b_fields.keys()).filter(|k|a_fields.get(*k)!=b_fields.get(*k)).collect();
                mismatches.push(format!("function {index} at {:#x}: {fields:?}",a["start"].as_u64().unwrap_or_default()));
            }
        }else{mismatches.push(format!("{key}: {:?} versus {:?}",reference.get(key),actual.get(key)));}
    }
    if mismatches.is_empty(){Ok(())}else{Err(format!("IDA index mismatch: {}",mismatches.join("; ")).into())}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn signed_address_encoding_and_function_evidence(){
        assert_eq!(encode(&[0x1000,0x1001,0x1000,0x1040],0x1000).unwrap(),"AAIBgAE=");
        let row=function_row(Function{start:0x1000,end:0x1010,name:"f".into(),
            instructions:vec![Instruction{address:0x1004,targets:vec![0x2000,0xff0],indirect:true},
                Instruction{address:0x0ff0,targets:vec![],indirect:false}],
            blocks:vec![(0x1000,0x1010,vec![0x2000,0xff0])]}).unwrap();
        assert_eq!(row["direct_callees"],json!([0xff0,0x2000]));
        assert_eq!(row["call_sites"],json!([[4,[-16,4096]]]));
        assert_eq!(row["basic_blocks"],json!([[0,16,[-16,4096]]]));
        assert_eq!(row["indirect_sites"],json!([{"address":0x1004,"resolved_targets":[0xff0,0x2000]}]));
        let expected=payload(json!(null),"hash",vec![row]);
        assert_eq!(expected["recognized_function_instructions"],2);
        let mut actual=expected.clone();
        actual["database_identity"]=json!("different");
        actual["export_seconds"]=json!(12.5);
        assert!(compare(&expected,&actual).is_ok());
        actual["format_version"]=json!(2);
        assert!(compare(&expected,&actual).unwrap_err().to_string().contains("format_version"));
        actual["format_version"]=json!(3);
        actual["functions"][0]["indirect_sites"]=json!([]);
        assert!(compare(&expected,&actual).unwrap_err().to_string().contains("indirect_sites"));
    }
}
