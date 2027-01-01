//! Export independently supplied archives without interpreting asset formats.
#[path = "../../../src/cache.rs"]
mod cache;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{self,BufReader,BufWriter,Write},path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

struct DigestWriter<W>{
    writer:W,
    digest:Sha256,
}

impl<W:Write> Write for DigestWriter<W>{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        let count=self.writer.write(bytes)?;
        self.digest.update(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self)->io::Result<()>{self.writer.flush()}
}

/// Export every entry of one supported TOC/data pair. The source pair is never
/// modified. Ordinal filenames preserve duplicate and unsafe archive paths.
pub fn export(toc:&Path,data:&Path,output:&Path)->Result<Value>{
    let entries=cache::read_toc(toc)?;
    let toc_digest=crate::report_cache::digest_hex(&crate::report_cache::file_digest(toc)?);
    let mut archive=BufReader::new(File::open(data)?);
    let length=archive.get_ref().metadata()?.len();
    for entry in &entries{
        if entry.offset.checked_add(u64::from(entry.packed_size)).is_none_or(|end|end>length){
            return Err(format!("archive entry outside data file: {}",entry.path).into());
        }
    }

    // Work in a fresh directory; never overwrite another extraction or files
    // named by untrusted archive metadata.
    fs::create_dir(output)?;
    let directory=output.join("entries");
    fs::create_dir(&directory)?;
    let mut rows=vec![Value::Null;entries.len()];
    let mut order:Vec<_>=(0..entries.len()).collect();
    order.sort_unstable_by_key(|&ordinal|(entries[ordinal].offset,ordinal));
    for ordinal in order{
        let entry=&entries[ordinal];
        let name=format!("{ordinal:08}.bin");
        let file=OpenOptions::new().write(true).create_new(true).open(directory.join(&name))?;
        let mut writer=DigestWriter{writer:BufWriter::new(file),digest:Sha256::new()};
        cache::extract(&mut archive,entry,&mut writer)?;
        writer.flush()?;
        rows[ordinal]=json!({"ordinal":ordinal,"path":entry.path,"file":format!("entries/{name}"),
            "source_offset":entry.offset,"source_packed_size":entry.packed_size,
            "size":entry.size,"sha256":format!("{:x}",writer.digest.finalize())});
    }
    let report=json!({"version":1,"toc_sha256":toc_digest,"archive_length":length,
        "entry_count":rows.len(),"paths":"display_only","entries":rows});
    // A manifest exists only after the entire export completed successfully.
    crate::write_report(&output.join("manifest.json"),&report)?;
    Ok(report)
}

#[cfg(test)]
mod tests{
    use super::*;

    fn record(name:&str,offset:i64,packed:i32,size:i32)->[u8;96]{
        let mut bytes=[0u8;96];
        bytes[..8].copy_from_slice(&offset.to_le_bytes());
        bytes[16..20].copy_from_slice(&packed.to_le_bytes());
        bytes[20..24].copy_from_slice(&size.to_le_bytes());
        bytes[32..32+name.len()].copy_from_slice(name.as_bytes());
        bytes
    }

    #[test]
    fn export_preserves_entry_order_and_duplicate_names_without_trusting_paths(){
        let root=crate::test_scratch("archive-export");
        let toc=root.join("input.toc");
        let data=root.join("input.bin");
        let output=root.join("export");
        let mut header=vec![0x4e,0xc6,0x67,0x18,16,0,0,0];
        // TOC order is intentionally different from the data order.
        header.extend_from_slice(&record("../duplicate",3,8,6));
        header.extend_from_slice(&record("../duplicate",0,3,3));
        fs::write(&toc,&header).unwrap();
        fs::write(&data,[b'r',b'a',b'w',0,4,0,6,0,b'A',0x60,0]).unwrap();
        let report=export(&toc,&data,&output).unwrap();
        assert_eq!(report["entry_count"],2);
        assert_eq!(report["entries"][0]["path"],"../duplicate");
        assert_eq!(report["entries"][1]["path"],"../duplicate");
        assert_eq!(fs::read(output.join("entries/00000000.bin")).unwrap(),b"AAAAAA");
        assert_eq!(fs::read(output.join("entries/00000001.bin")).unwrap(),b"raw");
        assert_eq!(report["entries"][1]["sha256"],format!("{:x}",Sha256::digest(b"raw")));
        assert!(export(&toc,&data,&output).is_err());
        assert!(!root.join("duplicate").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_truncated_data_before_creating_output(){
        let root=crate::test_scratch("archive-export-truncated");
        let toc=root.join("input.toc");
        let data=root.join("input.bin");
        let output=root.join("export");
        let mut bytes=vec![0x4e,0xc6,0x67,0x18,20,0,0,0];
        bytes.extend_from_slice(&record("example",0,4,4));
        fs::write(&toc,bytes).unwrap();
        fs::write(&data,b"abc").unwrap();
        assert!(export(&toc,&data,&output).is_err());
        assert!(!output.exists());
        fs::remove_dir_all(root).unwrap();
    }
}
