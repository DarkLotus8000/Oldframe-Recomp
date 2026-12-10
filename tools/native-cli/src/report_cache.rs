//! Reuse deterministic reports only when the exact inputs, tool and output bytes match.
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{fs,io::Read,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn digest(bytes:&[u8])->String{digest_hex(&Sha256::digest(bytes).into())}

// Compare canonical hexadecimal SHA-256 without allocating a temporary string.
fn hash_matches(hash: &[u8;32], expected: &str) -> bool {
    const HEX: &[u8;16] = b"0123456789abcdef";
    expected.len() == 64 && hash.iter().zip(expected.as_bytes().chunks_exact(2))
        .all(|(&byte,pair)| pair[0] == HEX[(byte >> 4) as usize] && pair[1] == HEX[(byte & 15) as usize])
}

pub(crate) fn digest_hex(hash:&[u8;32])->String{
    const HEX:&[u8;16]=b"0123456789abcdef";
    let mut bytes=[0u8;64];
    for (i,&byte) in hash.iter().enumerate(){
        bytes[2*i]=HEX[(byte>>4) as usize];
        bytes[2*i+1]=HEX[(byte&15) as usize];
    }
    String::from_utf8(bytes.to_vec()).expect("hexadecimal digest is ASCII")
}

pub fn digest_matches(bytes: &[u8], expected: &str) -> bool {
    expected.len() == 64 && hash_matches(&Sha256::digest(bytes).into(), expected)
}

pub fn file_digest_matches(path: &Path, expected: &str) -> bool {
    expected.len() == 64 && file_digest(path).is_ok_and(|hash| hash_matches(&hash, expected))
}

pub(crate) fn file_digest_matches_buffered(path:&Path,expected:&str,buffer:&mut [u8;65536])->bool{
    expected.len()==64&&file_digest_buffered(path,buffer).is_ok_and(|hash|hash_matches(&hash,expected))
}

// Serialize directly into a buffered digest instead of allocating an entire
// duplicate JSON document for identity checks.
pub(crate) fn json_digest(value: &(impl serde::Serialize + ?Sized)) -> std::result::Result<[u8;32], serde_json::Error> {
    struct DigestWriter(Sha256);
    impl std::io::Write for DigestWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut writer = std::io::BufWriter::with_capacity(65536, DigestWriter(Sha256::new()));
    serde_json::to_writer(&mut writer, value)?;
    let writer = writer.into_inner().map_err(|error| serde_json::Error::io(error.into_error()))?;
    Ok(writer.0.finalize().into())
}

/// Small artifact reads do not need a separate file-length query. Read
/// until EOF, retaining the per-worker allocation for the next artifact.
pub fn read_artifact_bytes(path: &Path, buffer: &mut Vec<u8>) -> std::io::Result<()> {
    buffer.clear();
    let mut file = fs::File::open(path)?;
    let mut used = 0;
    loop {
        if used == buffer.len() {
            buffer.resize(used + 8192, 0);
        }
        match file.read(&mut buffer[used..]) {
            Ok(0) => { buffer.truncate(used); return Ok(()); }
            Ok(count) => used += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => { buffer.clear(); return Err(error); }
        }
    }
}

pub fn file_digest(path:&Path)->Result<[u8;32]>{
    file_digest_buffered(path,&mut [0;65536])
}

pub(crate) fn file_digest_buffered(path:&Path,buffer:&mut [u8;65536])->Result<[u8;32]>{
    let mut file=fs::File::open(path)?;
    let mut hash=Sha256::new();
    loop{
        let count=match file.read(buffer){
            Err(error) if error.kind()==std::io::ErrorKind::Interrupted=>continue,
            result=>result?,
        };
        if count==0{break;}
        hash.update(&buffer[..count]);
    }
    Ok(hash.finalize().into())
}

pub fn key(inputs:&[&[u8]])->Result<String>{
    key_from_digests(inputs.iter().map(|input|<[u8;32]>::from(Sha256::digest(input))))
}

pub fn key_from_digests(inputs:impl IntoIterator<Item=[u8;32]>)->Result<String>{
    let mut hash=Sha256::new();
    // The executing image is constant for this process. Multiple report
    // identities need not reopen and hash the same executable every time.
    static EXECUTABLE: std::sync::OnceLock<std::result::Result<[u8;32],String>> = std::sync::OnceLock::new();
    let executable = EXECUTABLE.get_or_init(|| {
        let path = std::env::current_exe().map_err(|error| error.to_string())?;
        file_digest(&path).map_err(|error| error.to_string())
    }).as_ref().map_err(|error| error.clone())?;
    hash.update(executable);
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
    if !receipt["report_sha256"].as_str().is_some_and(|hash|digest_matches(&data,hash)){return None;}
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
    fn digest_comparison_rejects_all_noncanonical_or_changed_hashes(){
        let bytes=b"fixture artifact";
        let hash=digest(bytes);
        assert_eq!(hash,format!("{:x}",Sha256::digest(bytes)));
        assert_eq!(digest_hex(&[0xff;32]),"ff".repeat(32));
        assert!(digest_matches(bytes,&hash));
        assert!(!digest_matches(bytes,&hash.to_uppercase()));
        assert!(!digest_matches(bytes,&hash[..63]));
        assert!(!digest_matches(bytes,&format!("{hash}0")));
        assert!(!digest_matches(b"changed",&hash));
        for index in 0..64{
            let mut changed=hash.as_bytes().to_vec();
            changed[index]=if changed[index]==b'0'{b'1'}else{b'0'};
            assert!(!digest_matches(bytes,std::str::from_utf8(&changed).unwrap()));
        }
    }

    #[test]
    fn streamed_json_digest_matches_serialized_bytes() {
        let value = json!({"large":"x".repeat(150000),"nested":[1,true,null,{"escaped":"a\nb\\c"}]});
        assert_eq!(json_digest(&value).unwrap(), <[u8;32]>::from(Sha256::digest(serde_json::to_vec(&value).unwrap())));
        assert_eq!(json_digest(&[&value, &Value::Null]).unwrap(),
            <[u8;32]>::from(Sha256::digest(serde_json::to_vec(&[&value, &Value::Null]).unwrap())));
    }

    #[test]
    fn reused_hash_scratch_matches_each_file_across_size_boundaries(){
        let directory=crate::test_scratch("reused-hash-scratch");
        let path=directory.join("artifact.bin");
        let mut buffer=[0xff;65536];
        for length in [0,1,65535,65536,65537,131091,7,0]{
            let bytes:Vec<_>=(0..length).map(|i|(i%251) as u8).collect();
            fs::write(&path,&bytes).unwrap();
            let expected=format!("{:x}",Sha256::digest(&bytes));
            assert!(file_digest_matches_buffered(&path,&expected,&mut buffer));
            assert_eq!(file_digest_buffered(&path,&mut buffer).unwrap(),file_digest(&path).unwrap());
            assert!(!file_digest_matches_buffered(&path,"invalid",&mut buffer));
        }
    }

    #[test]
    fn streaming_and_in_memory_input_keys_are_identical(){
        let directory=crate::test_scratch("streaming-report-key");
        let path=directory.join("index.json");
        let bytes=b"indexed functions";
        fs::write(&path,bytes).unwrap();
        let digest=file_digest(&path).unwrap();
        assert!(file_digest_matches(&path, &format!("{:x}", Sha256::digest(bytes))));
        assert!(!file_digest_matches(&path, &format!("{:x}", Sha256::digest(b"changed"))));
        assert!(!file_digest_matches(&directory.join("missing.json"), &format!("{:x}", Sha256::digest(bytes))));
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

#[cfg(test)]
#[test]
fn small_artifact_reader_matches_full_bytes_across_boundaries() {
    let root = crate::test_scratch("small-artifact-reader");
    let path = root.join("artifact.bin");
    let mut buffer = Vec::new();
    for length in [0,1,4095,8191,8192,8193,32768,17,0] {
        let bytes: Vec<_> = (0..length).map(|i| (i % 251) as u8).collect();
        fs::write(&path,&bytes).unwrap();
        read_artifact_bytes(&path,&mut buffer).unwrap();
        assert_eq!(buffer,bytes);
    }
    fs::write(&path,b"previous data").unwrap();
    read_artifact_bytes(&path,&mut buffer).unwrap();
    assert!(read_artifact_bytes(&root.join("missing"),&mut buffer).is_err());
    assert!(buffer.is_empty());
}
