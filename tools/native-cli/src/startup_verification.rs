//! Exact case-count and executed-address validation, separate from the reference emulator.
use serde_json::{json,Value};
use std::collections::{BTreeMap,BTreeSet};
use crate::dirty_pages::dirty_page_hashes;

type Result<T>=std::result::Result<T,String>;
type Addresses=BTreeSet<u64>;

pub fn expected_counts()->Vec<(String,usize)>{
    serde_json::from_str(include_str!("../../startup_case_counts.json")).expect("invalid checkpoint contract")
}

pub fn validate_counts(counts:&BTreeMap<String,usize>)->Result<()>{
    let expected=expected_counts();
    if counts.keys().any(|name|!expected.iter().any(|(key,_)|key==name)){return Err("unexpected fixture checkpoint count category".into());}
    for (name,total) in expected{
        let actual=counts.get(&name).copied().unwrap_or_default();
        if actual!=total{return Err(format!("expected {total} {name}, got {actual}"));}
    }
    Ok(())
}

pub fn validate_coverage(code:&Addresses,visited:&Addresses,allowed:&Addresses,ranges:&[[u64;2]])->Result<Value>{
    let missing:Addresses=code.difference(visited).copied().collect();
    let unexpected:Vec<_>=missing.iter().copied().filter(|pc|!allowed.contains(pc)&&
        !ranges.iter().any(|&[start,end]|start<=*pc&&*pc<end)).collect();
    if !unexpected.is_empty(){return Err(format!("unexercised instructions outside translated-unverified set: {unexpected:?}"));}
    Ok(json!({"fixture_scope_translated":code.len(),"execution_verified":code.len()-missing.len(),"missing":missing}))
}

pub fn report(input:&Value)->Result<Value>{
    fn parse<T:serde::de::DeserializeOwned>(v:&Value)->Result<T>{
        serde_json::from_value(v.clone()).map_err(|e|e.to_string())
    }
    let counts:BTreeMap<String,usize>=parse(&input["counts"])?;
    validate_counts(&counts)?;
    let mut report=validate_coverage(&parse(&input["code"])?,&parse(&input["visited"])?,
        &parse(&input["allowed"])?,&parse::<Vec<[u64;2]>>(&input["ranges"])?)?;
    report["constructor_total"]=json!(counts.iter().filter(|(name,_)|name.starts_with("constructor_")||name.as_str()=="batched_constructor_cases")
        .map(|(_,value)|*value).sum::<usize>());
    Ok(report)
}

pub fn dirty_report(input:&Value)->Result<Value>{
    let cases=input.as_array().ok_or("missing dirty-page cases")?;
    let mut hashes=Vec::new();
    for row in cases{
        let decode=|field:&str|->Result<Vec<u8>>{
            use base64::{engine::general_purpose::STANDARD,Engine};
            STANDARD.decode(row[field].as_str().ok_or("missing snapshot")?).map_err(|e|e.to_string())
        };
        let before=decode("before")?;
        let after=decode("after")?;
        if before.len()!=after.len(){return Err("dirty snapshot length mismatch".into());}
        let size=row["page_size"].as_u64().ok_or("missing page size")? as usize;
        if size==0{return Err("zero page size".into());}
        let stack=row["live_stack"].as_u64().ok_or("missing live stack")? as usize;
        let detailed=row["detailed"].as_u64().map(|n|n as usize);
        hashes.push(dirty_page_hashes(&before,&after,stack,size,detailed));
    }
    Ok(json!(hashes))
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn missing_or_duplicate_checkpoints_fail_count_gate(){
        assert_eq!(validate_counts(&BTreeMap::new()).unwrap_err(),"expected 6 cases, got 0");
        let mut counts:BTreeMap<_,_>=expected_counts().into_iter().collect();
        assert!(validate_counts(&counts).is_ok());
        *counts.get_mut("cases").unwrap()+=1;
        assert!(validate_counts(&counts).is_err());
    }

    #[test]
    fn coverage_counts_unique_addresses_and_rejects_unexpected_gaps(){
        let code=Addresses::from([1,2,3,4,5]);
        let visited=Addresses::from([1,2,99]);
        let allowed=Addresses::from([3]);
        assert_eq!(validate_coverage(&code,&visited,&allowed,&[[4,6]]).unwrap(),
            json!({"fixture_scope_translated":5,"execution_verified":2,"missing":[3,4,5]}));
        assert!(validate_coverage(&code,&visited,&allowed,&[[4,5]]).unwrap_err().contains("[5]"));
    }
}
