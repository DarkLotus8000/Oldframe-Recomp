//! Decode explicitly supplied legacy metadata without inferring unknown fields.
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

struct Reader<'a>{bytes:&'a [u8],pos:usize}

impl<'a> Reader<'a>{
    fn new(bytes:&'a [u8])->Self{Self{bytes,pos:0}}
    fn take(&mut self,n:usize)->Result<&'a [u8]>{
        let end=self.pos.checked_add(n).ok_or("metadata offset overflow")?;
        let bytes=self.bytes.get(self.pos..end).ok_or_else(||format!("truncated metadata at offset {:#x}",self.pos))?;
        self.pos=end;
        Ok(bytes)
    }
    fn u8(&mut self)->Result<u8>{Ok(self.take(1)?[0])}
    fn u16(&mut self)->Result<u16>{Ok(u16::from_le_bytes(self.take(2)?.try_into()?))}
    fn u32(&mut self)->Result<u32>{Ok(u32::from_le_bytes(self.take(4)?.try_into()?))}
    fn count(&mut self,min_size:usize)->Result<usize>{
        let count=self.u32()? as usize;
        if count>(self.bytes.len()-self.pos)/min_size{return Err("metadata count exceeds remaining file".into());}
        Ok(count)
    }
    fn blob(&mut self)->Result<&'a [u8]>{
        let size=self.u32()? as usize;
        self.take(size)
    }
    fn text(&mut self)->Result<Value>{Ok(text(self.blob()?))}
    fn finish(&self)->Result<()>{
        if self.pos!=self.bytes.len(){return Err(format!("unexplained metadata bytes at offset {:#x}",self.pos).into());}
        Ok(())
    }
}

fn hex(bytes:&[u8])->String{
    use std::fmt::Write;
    let mut result=String::with_capacity(bytes.len()*2);
    for byte in bytes{write!(&mut result,"{byte:02x}").unwrap();}
    result
}

// Preserve the original bytes even for the occasional invalid UTF-8 field.
fn text(bytes:&[u8])->Value{
    match std::str::from_utf8(bytes){
        Ok(value)=>json!(value),
        Err(_)=>json!({"text_lossy":String::from_utf8_lossy(bytes),"raw_hex":hex(bytes)}),
    }
}

fn header(reader:&mut Reader<'_>,expected:u32)->Result<Value>{
    let prefix=reader.take(16)?;
    let size=reader.u32()?;
    let version=reader.u32()?;
    let flags=reader.u32()?;
    let marker=reader.u8()?;
    if size!=20||version!=expected||flags!=1||marker!=0{
        return Err(format!("unsupported metadata header: size {size}; version {version}; flags {flags}; marker {marker}").into());
    }
    Ok(json!({"prefix_hex":hex(prefix),"header_size":size,"version":version,"flags":flags,"marker":marker}))
}

fn strings(pool:&[u8])->Result<Vec<&[u8]>>{
    if pool.is_empty(){return Ok(Vec::new());}
    if pool.last()!=Some(&0){return Err("unterminated metadata text pool".into());}
    Ok(pool[..pool.len()-1].split(|&byte|byte==0).collect())
}

/// Version 24 layout: directory inventory, NUL-delimited text pool and
/// ordered records. Preserve the two variable fields without assigning ABI
/// or inheritance meaning to them based on their spelling.
pub fn packages(bytes:&[u8])->Result<Value>{
    let mut reader=Reader::new(bytes);
    let header=header(&mut reader,24)?;
    let directory_count=reader.count(8)?;
    let mut directories=Vec::with_capacity(directory_count);
    for _ in 0..directory_count{
        let path=reader.text()?;
        let value=reader.u32()?;
        directories.push(json!({"path":path,"value":value}));
    }
    let pool=reader.blob()?;
    let texts=strings(pool)?;
    let record_count=reader.count(21)?;
    if texts.len()!=record_count{return Err("package text pool and record counts differ".into());}
    let mut records=Vec::with_capacity(record_count);
    for ordinal in 0..record_count{
        let directory=reader.text()?;
        let name=reader.text()?;
        let flags=reader.u32()?;
        let kind=reader.u8()?;
        let field_a=reader.text()?;
        let field_b=reader.text()?;
        records.push(json!({"ordinal":ordinal,"directory":directory,"name":name,
            "flags":flags,"kind":kind,"field_a":field_a,"field_b":field_b}));
    }
    reader.finish()?;
    Ok(json!({"header":header,"directory_count":directory_count,"record_count":record_count,
        "directories":directories,"text_pool":texts.into_iter().map(text).collect::<Vec<_>>(),"records":records}))
}

/// Version 17 records contain exactly one text pool per group, not a separate
/// pool for every declared locale. Do not assign a language to that pool from
/// the locale list or reinterpret its auxiliary numeric fields.
pub fn languages(bytes:&[u8])->Result<Value>{
    let mut reader=Reader::new(bytes);
    let header=header(&mut reader,17)?;
    let locale_count=reader.count(4)?;
    let mut locale_codes=Vec::with_capacity(locale_count);
    for _ in 0..locale_count{locale_codes.push(reader.text()?);}
    let group_count=reader.count(16)?;
    let mut groups=Vec::with_capacity(group_count);
    let mut entry_count=0usize;
    for _ in 0..group_count{
        let path=reader.text()?;
        let hash=reader.u32()?;
        let count=reader.u32()? as usize;
        let texts=strings(reader.blob()?)?;
        if texts.len()!=count||count>(reader.bytes.len()-reader.pos)/15{
            return Err("language text pool and record counts differ".into());
        }
        let mut entries=Vec::with_capacity(count);
        for value in texts{
            let key=reader.text()?;
            let key_hash=reader.u32()?;
            let field=reader.u32()?;
            let flags=reader.u8()?;
            let length=reader.u16()? as usize;
            if length!=value.len(){return Err("language text length differs from pool entry".into());}
            entries.push(json!({"key":key,"hash":key_hash,"field":field,"flags":flags,"text":text(value)}));
        }
        entry_count+=count;
        groups.push(json!({"path":path,"hash":hash,"entries":entries}));
    }
    reader.finish()?;
    Ok(json!({"header":header,"declared_locale_codes":locale_codes,"group_count":group_count,
        "entry_count":entry_count,"text_sets":1,"locale_assignment":"not_encoded_per_entry","groups":groups}))
}

fn parse(name:&str,bytes:&[u8])->Result<Value>{
    match name{
        "Packages"=>packages(bytes),
        "Languages"=>languages(bytes),
        _=>Err("unsupported metadata kind".into()),
    }
}

/// Convert the primary two metadata files, then any distinct copies listed in
/// a merged export. Identical payloads share a JSON result in the report.
pub fn convert(source:&Path,output:&Path)->Result<Value>{
    crate::archive_export::check_source(source,true)?;
    let mut checked=BTreeSet::new();
    let mut primary=Vec::new();
    for name in ["Packages","Languages"]{
        let file=format!("{name}.bin");
        let path=crate::archive_export::legacy_file(source,&file,&mut checked)?;
        let bytes=fs::read(path)?;
        let digest=format!("{:x}",Sha256::digest(&bytes));
        let report=parse(name,&bytes)?;
        primary.push((name,file,digest,report));
    }
    let inspection=if source.join("manifest.json").is_file(){
        Some(crate::archive_export::inspect(source)?)
    }else{None};
    fs::create_dir(output)?;
    let mut seen=BTreeMap::<(String,String),String>::new();
    let mut rows=Vec::new();
    let mut package_records=0;
    let mut language_entries=0;
    for (name,file,digest,report) in primary{
        let json_name=format!("{name}.json");
        if name=="Packages"{package_records=report["record_count"].as_u64().unwrap_or(0);}
        else{language_entries=report["entry_count"].as_u64().unwrap_or(0);}
        crate::write_report(&output.join(&json_name),&report)?;
        seen.insert((name.to_owned(),digest.clone()),json_name.clone());
        rows.push(json!({"source":file,"sha256":digest,"output":json_name,"status":"converted"}));
    }
    let mut failed=0usize;
    if let Some(inspection)=inspection{
        for (i,row) in inspection["metadata"].as_array().into_iter().flatten().enumerate(){
            let Some(logical)=row["path"].as_str()else{continue;};
            let kind=match logical.trim_start_matches('/').to_ascii_lowercase().as_str(){
                "packages.bin"=>"Packages","languages.bin"=>"Languages",_=>continue,
            };
            let relative=row["file"].as_str().ok_or("missing metadata source path")?;
            if relative==format!("{kind}.bin"){continue;}
            let mut result=json!({"source":relative,"archive":row["archive"]});
            let conversion=(||->Result<()>{
                let path=crate::archive_export::legacy_file(source,relative,&mut checked)?;
                let bytes=fs::read(path)?;
                let digest=format!("{:x}",Sha256::digest(&bytes));
                result["sha256"]=json!(digest);
                let key=(kind.to_owned(),digest);
                if let Some(existing)=seen.get(&key){
                    result["output"]=json!(existing);
                    result["status"]=json!("identical");
                }else{
                    let report=parse(kind,&bytes)?;
                    let name=format!("{kind}-variant-{i:04}.json");
                    crate::write_report(&output.join(&name),&report)?;
                    seen.insert(key,name.clone());
                    result["output"]=json!(name);
                    result["status"]=json!("converted");
                }
                Ok(())
            })();
            if let Err(error)=conversion{
                failed+=1;
                crate::logging::warning(format!("{relative}: {error}"));
                result["status"]=json!("failed");
                result["error"]=json!(error.to_string());
            }
            rows.push(result);
        }
    }
    let report=json!({"package_records":package_records,"language_entries":language_entries,
        "failed_variants":failed,"files":rows});
    crate::write_report(&output.join("manifest.json"),&report)?;
    Ok(report)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn u32(bytes:&mut Vec<u8>,n:u32){bytes.extend(n.to_le_bytes());}
    fn blob(bytes:&mut Vec<u8>,value:&[u8]){u32(bytes,value.len() as u32);bytes.extend(value);}
    fn header(version:u32)->Vec<u8>{
        let mut bytes=vec![0;16];
        u32(&mut bytes,20);u32(&mut bytes,version);u32(&mut bytes,1);
        bytes.push(0);
        bytes
    }

    #[test]
    fn packages_preserve_empty_and_non_utf8_pool_entries_and_variable_fields(){
        let mut bytes=header(24);
        u32(&mut bytes,1);blob(&mut bytes,b"/Fixture/");u32(&mut bytes,3);
        blob(&mut bytes,b"\0a\xff\0");
        u32(&mut bytes,2);
        for name in [b"One",b"Two"]{
            blob(&mut bytes,b"/Fixture/");blob(&mut bytes,name);
            u32(&mut bytes,67);bytes.push(1);blob(&mut bytes,b"Field");blob(&mut bytes,b"");
        }
        let report=packages(&bytes).unwrap();
        assert_eq!(report["record_count"],2);
        assert_eq!(report["text_pool"][0],"");
        assert_eq!(report["text_pool"][1]["raw_hex"],"61ff");
        assert_eq!(report["records"][1]["field_a"],"Field");
        let mut trailing=bytes.clone();trailing.push(0);
        assert!(packages(&trailing).is_err());
        assert!(packages(&bytes[..bytes.len()-1]).is_err());
        assert!(languages(&bytes).is_err());
    }

    #[test]
    fn language_catalog_does_not_invent_translations_for_declared_locales(){
        let mut bytes=header(17);
        u32(&mut bytes,2);blob(&mut bytes,b"_en");blob(&mut bytes,b"_de");
        u32(&mut bytes,1);blob(&mut bytes,b"/Fixture/");u32(&mut bytes,1);u32(&mut bytes,2);
        blob(&mut bytes,b"First\0\0");
        for (key,length) in [(b"one",5u16),(b"two",0)]{
            blob(&mut bytes,key);u32(&mut bytes,2);u32(&mut bytes,0);bytes.push(0);
            bytes.extend(length.to_le_bytes());
        }
        let report=languages(&bytes).unwrap();
        assert_eq!(report["declared_locale_codes"],json!(["_en","_de"]));
        assert_eq!(report["text_sets"],1);
        assert_eq!(report["entry_count"],2);
        assert_eq!(report["groups"][0]["entries"][1]["text"],"");
        let end=bytes.len();bytes[end-2]=2;
        assert!(languages(&bytes).is_err());
    }
}
