//! Reuse deterministic reports only when the exact inputs, tool and output bytes match.
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{fs,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}

pub fn key(inputs:&[&[u8]])->Result<String>{
    let mut hash=Sha256::new();
    // Stream the executable hash rather than allocating its entire contents.
    let mut executable=fs::File::open(std::env::current_exe()?)?;
    let mut binary=Sha256::new();
    std::io::copy(&mut executable,&mut binary)?;
    hash.update(binary.finalize());
    for input in inputs{hash.update(Sha256::digest(input));}
    Ok(format!("{:x}",hash.finalize()))
}

fn receipt_path(output:&Path)->std::path::PathBuf{
    let mut name=output.as_os_str().to_os_string();
    name.push(".receipt.json");
    name.into()
}

pub fn load(output:&Path,key:&str)->Option<Value>{
    let receipt:Value=serde_json::from_slice(&fs::read(receipt_path(output)).ok()?).ok()?;
    if receipt["key"]!=key{return None;}
    let data=fs::read(output).ok()?;
    if receipt["report_sha256"]!=digest(&data){return None;}
    serde_json::from_slice(&data).ok()
}

pub fn save(output:&Path,key:&str,report:&Value)->Result<()>{
    let bytes=crate::report_bytes(report)?;
    crate::write_report_bytes(output,&bytes)?;
    let hash=digest(&bytes);
    crate::write_report(&receipt_path(output),&json!({"key":key,"report_sha256":hash}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn report_cache_rejects_changed_inputs_or_output(){
        let directory=std::env::temp_dir().join(format!("oldframe-report-cache-{}",std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let output=directory.join("report.json");
        let value=json!({"status":"fixture","count":42});
        save(&output,"input",&value).unwrap();
        assert_eq!(load(&output,"input"),Some(value));
        assert!(load(&output,"different").is_none());
        fs::write(&output,b"{\"count\":43}").unwrap();
        assert!(load(&output,"input").is_none());
        fs::remove_dir_all(directory).unwrap();
    }
}
