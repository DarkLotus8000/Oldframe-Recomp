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
    for (name,total) in expected_counts(){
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
        let size=row["page_size"].as_u64().ok_or("missing page size")? as usize;
        if size==0{return Err("zero page size".into());}
        let stack=row["live_stack"].as_u64().ok_or("missing live stack")? as usize;
        let detailed=row["detailed"].as_u64().map(|n|n as usize);
        hashes.push(dirty_page_hashes(&before,&after,stack,size,detailed));
    }
    Ok(json!(hashes))
}

/// Build the same-process trace library for the Python host, not the x86 guest.
pub fn build_trace_library(root:&std::path::Path,pointer_width:usize)->std::result::Result<std::path::PathBuf,Box<dyn std::error::Error>>{
    use sha2::{Digest,Sha256};
    use std::{fs,process::Command};

    let compiler=Command::new("rustc").arg("-vV").output()?;
    if !compiler.status.success(){return Err("rustc -vV failed".into());}
    let info=std::str::from_utf8(&compiler.stdout)?;
    let host=info.lines().find_map(|line|line.strip_prefix("host: ")).ok_or("missing rustc host")?;
    let target=trace_target(host,pointer_width)?;
    let source=root.join("tools/startup_trace.rs");
    let mut hash=Sha256::new();
    hash.update(fs::read(&source)?);
    hash.update(fs::read(root.join("src/dirty_pages.rs"))?);
    hash.update(&compiler.stdout);
    hash.update(target.as_bytes());
    let suffix=if target.contains("windows"){".dll"}else if target.contains("darwin"){".dylib"}else{".so"};
    let directory=root.join("target/startup-trace").join(format!("{:x}",hash.finalize()));
    let output=directory.join(format!("startup_trace{suffix}"));
    if !output.is_file(){
        fs::create_dir_all(&directory)?;
        let status=Command::new("rustc").args(["--edition=2021","--crate-type=cdylib","--target",&target,"-O"])
            .arg(&source).arg("-o").arg(&output).status()?;
        if !status.success(){return Err(format!("trace library build failed: {status}").into());}
    }
    Ok(output.canonicalize()?)
}

fn trace_target(host:&str,pointer_width:usize)->Result<String>{
    if !matches!(pointer_width,32|64){return Err("unsupported host pointer width".into());}
    if host.ends_with("-windows-msvc"){
        let arch=if pointer_width==32{"i686"}else if host.starts_with("aarch64"){"aarch64"}else{"x86_64"};
        Ok(format!("{arch}-pc-windows-msvc"))
    }else{
        Ok(host.to_owned())
    }
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn trace_library_targets_the_host_process_width(){
        assert_eq!(trace_target("x86_64-pc-windows-msvc",32).unwrap(),"i686-pc-windows-msvc");
        assert_eq!(trace_target("i686-pc-windows-msvc",64).unwrap(),"x86_64-pc-windows-msvc");
        assert_eq!(trace_target("aarch64-pc-windows-msvc",64).unwrap(),"aarch64-pc-windows-msvc");
        assert_eq!(trace_target("x86_64-unknown-linux-gnu",64).unwrap(),"x86_64-unknown-linux-gnu");
        assert!(trace_target("x86_64-pc-windows-msvc",16).is_err());
    }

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
