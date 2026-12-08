//! Reuse deterministic reports only when the exact inputs, tool and output bytes match.
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{fs,io::Read,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}

pub(crate) fn file_digest(path:&Path)->Result<[u8;32]>{
    let mut file=fs::File::open(path)?;
    let mut hash=Sha256::new();
    let mut buffer=[0;65536];
    loop{
        let count=file.read(&mut buffer)?;
        if count==0{break;}
        hash.update(&buffer[..count]);
    }
    Ok(hash.finalize().into())
}

pub fn key(inputs:&[&[u8]])->Result<String>{
    key_from_digests(inputs.iter().map(|input|<[u8;32]>::from(Sha256::digest(input))))
}

pub(crate) fn key_from_digests(inputs:impl IntoIterator<Item=[u8;32]>)->Result<String>{
    let mut hash=Sha256::new();
    // Stream the executable hash rather than allocating its entire contents.
    hash.update(file_digest(&std::env::current_exe()?)?);
    for input in inputs{hash.update(input);}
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
    fn streaming_and_in_memory_input_keys_are_identical(){
        let directory=crate::test_scratch("streaming-report-key");
        let path=directory.join("index.json");
        let bytes=b"indexed functions";
        fs::write(&path,bytes).unwrap();
        let digest=file_digest(&path).unwrap();
        assert_eq!(key(&[b"image",bytes]).unwrap(),
            key_from_digests([Sha256::digest(b"image").into(),digest]).unwrap());
        assert_ne!(key(&[bytes,b"image"]).unwrap(),key(&[b"image",bytes]).unwrap());
    }

    #[test]
    fn report_cache_rejects_changed_inputs_or_output(){
        let directory=crate::test_scratch("oldframe-report-cache");
        fs::create_dir_all(&directory).unwrap();
        let output=directory.join("report.json");
        let value=json!({"status":"fixture","count":42});
        save(&output,"input",&value).unwrap();
        assert_eq!(file_digest(&output).unwrap().as_slice(),Sha256::digest(fs::read(&output).unwrap()).as_slice());
        assert_eq!(load(&output,"input"),Some(value));
        assert!(load(&output,"different").is_none());
        fs::write(&output,b"{\"count\":43}").unwrap();
        assert!(load(&output,"input").is_none());

    }
}
