//! Reuse startup generation only when every generated file and the report match.
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,fs,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn digest(path:&Path)->Result<String>{
    use std::fmt::Write;
    let mut text=String::with_capacity(64);
    for byte in crate::report_cache::file_digest(path)?{write!(text,"{byte:02x}").unwrap();}
    Ok(text)
}

fn inventory(output:&Path,report:&Path)->Result<BTreeMap<String,String>>{
    let mut files=BTreeMap::new();
    for name in ["lifted.rs","startup_lifted.rs","startup_data.bin"]{
        files.insert(name.to_owned(),digest(&output.join(name))?);
    }
    for entry in fs::read_dir(output.join("startup_lifted"))?{
        let entry=entry?;
        let name=entry.file_name();
        let name=name.to_str().ok_or("invalid generated filename")?;
        if name.starts_with("chunk_")&&name.ends_with(".rs"){
            files.insert(format!("startup_lifted/{name}"),digest(&entry.path())?);
        }
    }
    if files.len()==3{return Err("no generated startup chunks".into());}
    files.insert("discovery-report".into(),digest(report)?);
    Ok(files)
}

pub fn key(image:&[u8],policy:&impl serde::Serialize,index:Option<&Path>,expand:usize)->Result<String>{
    let options=serde_json::to_vec(&(policy,expand,index.is_some()))?;
    // A generation-cache hit should not require allocating the IDA index.
    let index=match index{
        Some(path)=>crate::report_cache::file_digest(path)?,
        None=>Sha256::digest([]).into(),
    };
    crate::report_cache::key_from_digests([Sha256::digest(image).into(),Sha256::digest(&options).into(),index])
}

pub fn valid(output:&Path,report:&Path,key:&str)->bool{
    let Some(receipt)=fs::read(report.with_extension("generation.json")).ok()
        .and_then(|bytes|serde_json::from_slice::<Value>(&bytes).ok())else{return false;};
    if receipt["key"]!=key{return false;}
    inventory(output,report).ok().is_some_and(|files|serde_json::to_value(files).ok().as_ref()==Some(&receipt["files"]))
}

pub fn save(output:&Path,report:&Path,key:&str)->Result<()>{
    let files=inventory(output,report)?;
    crate::write_report(&report.with_extension("generation.json"),&json!({"key":key,"files":files}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn generation_receipt_requires_complete_exact_inventory(){
        let root=crate::test_scratch("startup-generation-cache");
        let output=root.join("src");
        let report=root.join("discovery.json");
        fs::create_dir_all(output.join("startup_lifted")).unwrap();
        for name in ["lifted.rs","startup_lifted.rs","startup_data.bin","startup_lifted/chunk_000001.rs"]{
            fs::write(output.join(name),name).unwrap();
        }
        fs::write(&report,b"report").unwrap();
        save(&output,&report,"key").unwrap();
        assert!(valid(&output,&report,"key"));
        assert!(!valid(&output,&report,"changed input"));
        let extra=output.join("startup_lifted/chunk_000002.rs");
        fs::write(&extra,b"extra").unwrap();
        assert!(!valid(&output,&report,"key"));
        // Test the missing/stale output behavior explicitly, not routine teardown.
        fs::remove_file(extra).unwrap();
        fs::write(output.join("lifted.rs"),b"changed").unwrap();
        assert!(!valid(&output,&report,"key"));
        fs::write(output.join("lifted.rs"),b"lifted.rs").unwrap();
        fs::write(&report,b"damaged report").unwrap();
        assert!(!valid(&output,&report,"key"));
    }
}
