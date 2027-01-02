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

// Represent multiline fields as visible lines, preserving their final LF
// and any internal empty lines. Invalid UTF-8 retains the original bytes.
fn readable(value:&str)->Value{
    if value.contains('\n'){
        json!({"lines":value.split_terminator('\n').collect::<Vec<_>>(),
            "trailing_newline":value.ends_with('\n')})
    }else{json!(value)}
}

fn text(bytes:&[u8])->Value{
    match std::str::from_utf8(bytes){
        Ok(value)=>readable(value),
        Err(_)=>json!({"text_lossy":readable(&String::from_utf8_lossy(bytes)),"raw_hex":hex(bytes)}),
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
        let mut row=json!({"path":path});
        if value!=3{row["value"]=json!(value);}
        directories.push(row);
    }
    let pool=reader.blob()?;
    let texts=strings(pool)?;
    let record_count=reader.count(21)?;
    if texts.len()!=record_count{return Err("package text pool and record counts differ".into());}
    let mut records=Vec::with_capacity(record_count);
    for pool_entry in texts{
        let directory=reader.text()?;
        let name=reader.text()?;
        let flags=reader.u32()?;
        let kind=reader.u8()?;
        let field_a=reader.text()?;
        let field_b=reader.text()?;
        let mut row=json!({"directory":directory,"name":name,"flags":flags,"kind":kind});
        if field_a!=""{row["field_a"]=field_a;}
        if field_b!=""{row["field_b"]=field_b;}
        if !pool_entry.is_empty(){row["text_pool_entry"]=text(pool_entry);}
        records.push(row);
    }
    reader.finish()?;
    // The pool and record arrays have identical cardinality. Keep each
    // entry at its original ordinal rather than dumping a second array.
    Ok(json!({"json_version":2,"header":header,"directory_count":directory_count,"record_count":record_count,
        "defaults":{"directory_value":3,"field_a":"","field_b":"","text_pool_entry":""},
        "directories":directories,"records":records}))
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
            let value=match std::str::from_utf8(value){
                Ok(value)=>json!(value),
                Err(_)=>json!({"text_lossy":String::from_utf8_lossy(value),"raw_hex":hex(value)}),
            };
            let mut row=json!({"key":key,"hash":key_hash,"text":value});
            if field!=0{row["field"]=json!(field);}
            if flags!=0{row["flags"]=json!(flags);}
            entries.push(row);
        }
        entry_count+=count;
        groups.push(json!({"path":path,"hash":hash,"entries":entries}));
    }
    reader.finish()?;
    Ok(json!({"json_version":2,"header":header,"declared_locale_codes":locale_codes,"group_count":group_count,
        "entry_count":entry_count,"text_sets":1,"locale_assignment":"not_encoded_per_entry",
        "defaults":{"field":0,"flags":0},"groups":groups}))
}

/// Version 74 stores a packed reference table followed by directory groups.
/// The low 14 bits select a directory, the next 15 select its entry, and
/// the high three bits are preserved without assigning them a meaning.
fn dependencies(bytes:&[u8])->Result<Value>{
    let mut reader=Reader::new(bytes);
    let header=header(&mut reader,74)?;
    let count=reader.count(4)?;
    let words=reader.take(count*4)?;
    let group_count=reader.count(8)?;
    if group_count>1<<14{return Err("too many dependency directories".into());}
    let mut groups=Vec::with_capacity(group_count);
    let mut paths=BTreeSet::new();
    let mut next=0;
    for _ in 0..group_count{
        let directory=std::str::from_utf8(reader.blob()?)?;
        if !directory.starts_with('/')||!directory.ends_with('/'){
            return Err("invalid dependency directory".into());
        }
        let entry_count=reader.count(12)?;
        if entry_count>1<<15{return Err("too many dependency directory entries".into());}
        let mut entries=Vec::with_capacity(entry_count);
        for _ in 0..entry_count{
            let name=std::str::from_utf8(reader.blob()?)?;
            let start=reader.u32()? as usize;
            let length=reader.u32()? as usize;
            if name.is_empty()||name.contains('/')||!paths.insert(format!("{directory}{name}")){
                return Err("invalid or duplicate dependency path".into());
            }
            if start>count||length>count-start||(length!=0&&start!=next){
                return Err("invalid dependency reference range".into());
            }
            if length!=0{next+=length;}
            entries.push((name,start,length));
        }
        groups.push((directory,entries));
    }
    reader.finish()?;
    if next!=count{return Err("unreferenced dependency table words".into());}
    let mut rows=Vec::with_capacity(groups.len());
    for (directory,entries) in &groups{
        let mut records=Vec::with_capacity(entries.len());
        for &(name,start,length) in entries{
            let mut row=json!({"name":name});
            if length!=0{
                let mut references=Vec::with_capacity(length);
                let mut flags=Vec::with_capacity(length);
                for word in words[start*4..(start+length)*4].chunks_exact(4){
                    let word=u32::from_le_bytes(word.try_into()?);
                    let (directory,entries)=groups.get((word&0x3fff) as usize).ok_or("invalid dependency directory index")?;
                    let (name,_,_)=entries.get(((word>>14)&0x7fff) as usize).ok_or("invalid dependency entry index")?;
                    references.push(format!("{directory}{name}"));
                    flags.push(word>>29);
                }
                row["references"]=json!(references);
                if flags.iter().any(|&value|value!=0){row["flags"]=json!(flags);}
            }else if start!=0{row["empty_offset"]=json!(start);}
            records.push(row);
        }
        rows.push(json!({"directory":directory,"entries":records}));
    }
    Ok(json!({"header":header,"groups":rows,"path_count":paths.len(),"reference_count":count}))
}

fn dependency_view(mut report:Value)->Result<(Value,Value)>{
    let mut references=serde_json::Map::new();
    for group in report["groups"].as_array_mut().ok_or("missing dependency groups")?{
        let directory=group["directory"].as_str().ok_or("missing dependency directory")?.to_owned();
        for row in group["entries"].as_array_mut().ok_or("missing dependency entries")?{
            let path=format!("{directory}{}",row["name"].as_str().ok_or("missing dependency name")?);
            if let Some(value)=row.as_object_mut().ok_or("invalid dependency entry")?.remove("references"){
                if references.insert(path,value).is_some(){return Err("duplicate dependency path".into());}
            }
        }
    }
    report["json_version"]=json!(1);
    Ok((Value::Object(references),report))
}

fn dependency_variant(base:&Value,variant:&Value)->Value{
    let mut result=json!({"groups":ordered_delta(base["groups"].as_array().unwrap(),
        variant["groups"].as_array().unwrap(),&["directory"])});
    if variant["header"]!=base["header"]{result["header"]=variant["header"].clone();}
    result
}

/// Only the observed version-2 single-record prefix and its trailing
/// length-prefixed strings are supported. The prefix semantics are unknown.
fn preprocess(bytes:&[u8])->Result<Value>{
    let mut reader=Reader::new(bytes);
    if reader.u32()?!=2{return Err("unsupported preprocess version".into());}
    reader.take(16)?;
    if reader.u32()?!=1||reader.take(5)?!=[0,1,1,0,0]{
        return Err("unsupported preprocess record layout".into());
    }
    let prefix=hex(&bytes[..reader.pos]);
    let count=reader.count(4)?;
    let mut strings=Vec::with_capacity(count);
    for _ in 0..count{strings.push(std::str::from_utf8(reader.blob()?)?);}
    reader.finish()?;
    Ok(json!({"prefix_hex":prefix,"strings":strings}))
}

fn parse(name:&str,bytes:&[u8])->Result<Value>{
    match name{
        "Packages"=>packages(bytes),
        "Languages"=>languages(bytes),
        "Dependencies"=>dependencies(bytes),
        "Preprocess"=>preprocess(bytes),
        _=>Err("unsupported metadata kind".into()),
    }
}

// The editable language document is a plain full-path-to-text dictionary.
// Keep the original grouping, key order, hashes and nondefault fields in
// a separate metadata document. Never overwrite a colliding translation.
fn language_view(mut report:Value)->Result<(Value,Value)>{
    let mut strings=serde_json::Map::new();
    for group in report["groups"].as_array_mut().ok_or("missing language groups")?{
        let path=group["path"].as_str().ok_or("non-UTF-8 language group path")?.to_owned();
        for row in group["entries"].as_array_mut().ok_or("missing language entries")?{
            let key=row["key"].as_str().ok_or("non-UTF-8 language key")?;
            let full=format!("{}/{}",path.trim_end_matches('/'),key.trim_start_matches('/'));
            let value=row.as_object_mut().and_then(|row|row.remove("text")).ok_or("missing language text")?;
            if strings.insert(full.clone(),value).is_some(){
                return Err(format!("duplicate language path: {full}").into());
            }
        }
    }
    if let Some(variants)=report.get_mut("variants").and_then(Value::as_array_mut){
        for variant in variants{
            let catalog=variant.as_object_mut().and_then(|row|row.remove("catalog")).ok_or("missing variant catalog")?;
            let (strings,metadata)=language_view(catalog)?;
            variant["strings"]=strings;
            variant["metadata"]=metadata;
        }
    }
    Ok((Value::Object(strings),report))
}

// Reuse exact record identities but preserve variant order with contiguous
// runs of base or added ordinals. If identities are not unique, keep a
// complete variant array instead of making an ambiguous match.
fn ordered_delta(base:&[Value],variant:&[Value],fields:&[&str])->Value{
    let key=|row:&Value|serde_json::to_string(&fields.iter().map(|name|&row[*name]).collect::<Vec<_>>()).unwrap();
    let mut index=BTreeMap::new();
    for (i,row) in base.iter().enumerate(){
        if index.insert(key(row),i).is_some(){return json!({"full":variant});}
    }
    let mut unique=BTreeSet::new();
    let mut added=Vec::new();
    let mut changed=Vec::new();
    let mut runs=Vec::<(&str,usize,usize)>::new();
    let mut reused=BTreeSet::new();
    for row in variant{
        let identity=key(row);
        if !unique.insert(identity.clone()){return json!({"full":variant});}
        let (source,ordinal)=if let Some(&i)=index.get(&identity){
            reused.insert(i);
            if &base[i]!=row{changed.push(json!({"base_ordinal":i,"record":row}));}
            ("base",i)
        }else{
            let i=added.len();
            added.push(row);
            ("added",i)
        };
        if let Some((kind,start,count))=runs.last_mut(){
            if *kind==source&&*start+*count==ordinal{*count+=1;continue;}
        }
        runs.push((source,ordinal,1));
    }
    let removed=(0..base.len()).filter(|i|!reused.contains(i)).collect::<Vec<_>>();
    json!({"changed":changed,"added":added,"removed_base_ordinals":removed,
        "order":runs.into_iter().map(|(source,start,count)|json!({"source":source,"start":start,"count":count})).collect::<Vec<_>>()})
}

fn package_variant(base:&Value,variant:&Value)->Value{
    let mut result=json!({"directory_count":variant["directory_count"],"record_count":variant["record_count"],
        "directories":ordered_delta(base["directories"].as_array().unwrap(),variant["directories"].as_array().unwrap(),&["path"]),
        "records":ordered_delta(base["records"].as_array().unwrap(),variant["records"].as_array().unwrap(),&["directory","name"])});
    if variant["header"]!=base["header"]{result["header"]=variant["header"].clone();}
    result
}

// A deliberately small, lossless-view-only subset of line-based assignments.
// Duplicate keys, mixed object/list blocks, unmatched braces and unknown
// syntax retain their original line display rather than guessing semantics.
fn assignment(line:&str)->Option<(&str,&str)>{
    let (key,value)=line.split_once('=')?;
    let key=key.trim();
    let mut chars=key.bytes();
    if !chars.next().is_some_and(|c|c.is_ascii_alphabetic()||c==b'_')||
        !chars.all(|c|c.is_ascii_alphanumeric()||matches!(c,b'_'|b'.')){return None;}
    Some((key,value.trim()))
}

fn config_object(lines:&[&str],cursor:&mut usize,nested:bool,depth:usize)->Option<Value>{
    if depth>32{return None;}
    let mut fields=serde_json::Map::new();
    while let Some(&line)=lines.get(*cursor){
        if line=="}"{
            if !nested||fields.is_empty(){return None;}
            *cursor+=1;
            return Some(Value::Object(fields));
        }
        let (key,raw)=assignment(line)?;
        *cursor+=1;
        let value=if raw=="{"{
            let next=*lines.get(*cursor)?;
            if assignment(next).is_some(){
                config_object(lines,cursor,true,depth+1)?
            }else{
                let mut values=Vec::new();
                loop{
                    let item=*lines.get(*cursor)?;
                    *cursor+=1;
                    if item=="}"{break;}
                    if item.contains(['{','}'])||assignment(item).is_some(){return None;}
                    values.push(json!(item));
                }
                // Empty braces may describe an empty object or array.
                if values.is_empty(){return None;}
                Value::Array(values)
            }
        }else{
            if raw.is_empty()||raw.contains(['{','}']){return None;}
            json!(raw)
        };
        if fields.insert(key.to_owned(),value).is_some(){return None;}
    }
    (!nested&&!fields.is_empty()).then_some(Value::Object(fields))
}

fn structured_config(value:&Value)->Option<Value>{
    if value.get("raw_hex").is_some(){return None;}
    let lines=if let Some(lines)=value.get("lines").and_then(Value::as_array){
        lines.iter().map(Value::as_str).collect::<Option<Vec<_>>>()?
    }else{
        vec![value.as_str()?]
    };
    let lines:Vec<_>=lines.into_iter().map(str::trim).filter(|line|!line.is_empty()).collect();
    let mut cursor=0;
    let result=config_object(&lines,&mut cursor,false,0)?;
    (cursor==lines.len()).then_some(result)
}

// The human-facing package inventory has only a full path and meaningful
// nonempty values. Preserve the format details separately, including the
// exact directory/name split, record order and original newline semantics.
fn package_display_value(value:&Value)->Value{
    if let Some(lossy)=value.get("text_lossy"){return package_display_value(lossy);}
    if let Some(lines)=value.get("lines"){return lines.clone();}
    value.clone()
}

fn package_display_field(record:&mut Value,field:&str,view:&mut Value,label:&str)->Result<()>{
    let Some(value)=record.as_object_mut().ok_or("invalid package record")?.remove(field)else{return Ok(());};
    if field=="text_pool_entry"{
        if let Some(structured)=structured_config(&value){
            view[label]=structured;
            record[field]=value;
            return Ok(());
        }
    }
    match value{
        Value::Object(parts) if parts.contains_key("raw_hex")=>{
            // Lossy display is never used as a replacement for original bytes.
            let value=Value::Object(parts);
            view[label]=package_display_value(&value);
            record[field]=value;
        }
        Value::Object(mut parts)=>{
            let lines=parts.remove("lines").ok_or("missing multiline package value")?;
            let trailing=parts.remove("trailing_newline").ok_or("missing package newline marker")?;
            record[format!("{field}_trailing_newline").as_str()]=trailing;
            view[label]=lines;
        }
        value=>view[label]=value,
    }
    Ok(())
}

fn package_row(record:&mut Value)->Result<Value>{
    let directory=record["directory"].as_str().ok_or("non-UTF-8 package directory")?;
    let name=record["name"].as_str().ok_or("non-UTF-8 package name")?;
    let path=format!("{}/{}",directory.trim_end_matches('/'),name.trim_start_matches('/'));
    let mut view=json!({"path":path});
    package_display_field(record,"field_a",&mut view,"reference")?;
    package_display_field(record,"text_pool_entry",&mut view,"data")?;
    Ok(view)
}

fn package_view(mut report:Value)->Result<(Value,Value)>{
    let records=report["records"].as_array_mut().ok_or("missing package records")?;
    let mut rows=Vec::with_capacity(records.len());
    let mut seen=BTreeSet::new();
    for record in records{
        let view=package_row(record)?;
        seen.insert(view["path"].as_str().ok_or("missing package path")?.to_owned());
        rows.push(view);
    }
    // Keep all additional paths visible, while existing paths retain the
    // primary values. The exact ordered alternate records remain in metadata.
    if let Some(variants)=report.get("variants").and_then(Value::as_array){
        for variant in variants{
            let delta=&variant["records"];
            let added=delta.get("full").or_else(||delta.get("added")).and_then(Value::as_array)
                .ok_or("missing package variant records")?;
            for record in added{
                let mut record=record.clone();
                let view=package_row(&mut record)?;
                if seen.insert(view["path"].as_str().ok_or("missing package path")?.to_owned()){
                    rows.push(view);
                }
            }
        }
    }
    report["json_version"]=json!(3);
    report["view_count"]=json!(rows.len());
    Ok((Value::Array(rows),report))
}

fn metadata_kind(path:&str)->Option<&'static str>{
    match path.trim_start_matches('/').to_ascii_lowercase().as_str(){
        "packages.bin"=>Some("Packages"),
        "languages.bin"=>Some("Languages"),
        "dependancies.bin"|"dependencies.bin"|"deps.bin"=>Some("Dependencies"),
        "preprocess.bin"=>Some("Preprocess"),
        _=>None,
    }
}

/// Convert the readable primary views and preserve exact format metadata
/// separately. Identical aliases share one output; variant records retain
/// their original order and content in the sidecar.
pub fn convert(source:&Path,output:&Path)->Result<Value>{
    crate::archive_export::check_source(source,true)?;
    let mut inputs=Vec::new();
    let mut known=BTreeSet::new();
    for file in ["Packages.bin","Languages.bin","Dependancies.bin","Dependencies.bin","Deps.bin","Preprocess.bin"]{
        if source.join(file).exists(){
            inputs.push((metadata_kind(file).unwrap(),file.to_owned(),None));
            known.insert(file.to_owned());
        }
    }
    if source.join("manifest.json").is_file(){
        let inspection=crate::archive_export::inspect(source)?;
        for row in inspection["metadata"].as_array().into_iter().flatten(){
            let Some(kind)=row["path"].as_str().and_then(metadata_kind)else{continue;};
            let relative=row["file"].as_str().ok_or("missing metadata source path")?;
            if known.insert(relative.to_owned()){
                inputs.push((kind,relative.to_owned(),Some(row["archive"].clone())));
            }
        }
    }
    if inputs.is_empty(){return Err("no supported metadata files found".into());}
    let mut checked=BTreeSet::new();
    let mut documents=BTreeMap::<&str,Value>::new();
    let mut seen=BTreeMap::<(&str,String),(String,Option<usize>)>::new();
    let mut rows=Vec::new();
    let mut failed=0usize;
    for (kind,relative,archive) in inputs{
        let mut result=json!({"source":relative});
        if let Some(archive)=archive{result["archive"]=archive;}
        let conversion=(||->Result<()>{
            let path=crate::archive_export::legacy_file(source,&relative,&mut checked)?;
            let bytes=fs::read(path)?;
            let digest=format!("{:x}",Sha256::digest(&bytes));
            result["sha256"]=json!(digest);
            let key=(kind,digest.clone());
            if let Some((existing,index))=seen.get(&key){
                result["output"]=json!(existing);
                if let Some(index)=index{result["variant_index"]=json!(index);}
                result["status"]=json!("identical");
                return Ok(());
            }
            let mut report=parse(kind,&bytes)?;
            let (name,index)=if let Some(document)=documents.get_mut(kind){
                let mut variant=match kind{
                    "Packages"=>package_variant(document,&report),
                    "Dependencies"=>dependency_variant(document,&report),
                    _=>json!({"catalog":report}),
                };
                variant["source"]=json!(relative);
                if let Some(archive)=result.get("archive"){variant["archive"]=archive.clone();}
                variant["sha256"]=json!(digest);
                let variants=document["variants"].as_array_mut().unwrap();
                let index=variants.len();
                variants.push(variant);
                (format!("{kind}.metadata.json"),Some(index))
            }else{
                report["variants"]=json!([]);
                documents.insert(kind,report);
                (format!("{kind}.json"),None)
            };
            seen.insert(key,(name.clone(),index));
            result["output"]=json!(name);
            if let Some(index)=index{result["variant_index"]=json!(index);}
            result["status"]=json!("converted");
            Ok(())
        })();
        if let Err(error)=conversion{
            if !documents.contains_key(kind){return Err(format!("{relative}: {error}").into());}
            failed+=1;
            crate::logging::warning(format!("{relative}: {error}"));
            result["status"]=json!("failed");
            result["error"]=json!(error.to_string());
        }
        rows.push(result);
    }
    fs::create_dir(output)?;
    let mut report=json!({"json_version":3,"failed_variants":failed,"files":rows});
    for (kind,document) in documents{
        let (view,metadata)=match kind{
            "Packages"=>package_view(document)?,
            "Languages"=>language_view(document)?,
            "Dependencies"=>dependency_view(document)?,
            "Preprocess"=>{
                let mut document=document;
                let strings=document.as_object_mut().unwrap().remove("strings").ok_or("missing preprocess strings")?;
                (strings,document)
            }
            _=>unreachable!(),
        };
        match kind{
            "Packages"=>{
                report["package_records"]=metadata["record_count"].clone();
                report["package_paths"]=metadata["view_count"].clone();
                report["package_metadata"]=json!("Packages.metadata.json");
            }
            "Languages"=>{
                report["language_entries"]=metadata["entry_count"].clone();
                report["language_metadata"]=json!("Languages.metadata.json");
            }
            "Dependencies"=>{
                report["dependency_paths"]=metadata["path_count"].clone();
                report["dependency_references"]=metadata["reference_count"].clone();
                report["dependency_metadata"]=json!("Dependencies.metadata.json");
            }
            "Preprocess"=>{report["preprocess_metadata"]=json!("Preprocess.metadata.json");}
            _=>unreachable!(),
        }
        crate::write_report(&output.join(format!("{kind}.json")),&view)?;
        crate::write_report(&output.join(format!("{kind}.metadata.json")),&metadata)?;
    }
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

    fn dependency_fixture()->Vec<u8>{
        let mut bytes=header(74);
        u32(&mut bytes,3);
        // Same target, different high bits; do not deduplicate references.
        for value in [1,0xa0000001,0x40004000]{u32(&mut bytes,value);}
        u32(&mut bytes,2);
        blob(&mut bytes,b"/Fixture/");u32(&mut bytes,2);
        blob(&mut bytes,b"A");u32(&mut bytes,0);u32(&mut bytes,3);
        blob(&mut bytes,b"B");u32(&mut bytes,3);u32(&mut bytes,0);
        blob(&mut bytes,b"/Other/");u32(&mut bytes,1);
        blob(&mut bytes,b"Target");u32(&mut bytes,0);u32(&mut bytes,0);
        bytes
    }

    #[test]
    fn dependency_paths_resolve_and_metadata_preserves_packed_details(){
        let bytes=dependency_fixture();
        let parsed=dependencies(&bytes).unwrap();
        let (view,metadata)=dependency_view(parsed.clone()).unwrap();
        assert_eq!(view,json!({"/Fixture/A":["/Other/Target","/Other/Target","/Fixture/B"]}));
        assert_eq!(metadata["groups"][0]["entries"][0]["flags"],json!([0,5,2]));
        assert_eq!(metadata["groups"][0]["entries"][1]["empty_offset"],3);
        assert!(metadata["groups"][0]["entries"][0].get("references").is_none());
        assert_eq!(parsed["reference_count"],3);
        assert_eq!(parsed["path_count"],3);
        let mut invalid=bytes.clone();
        invalid[33..37].copy_from_slice(&2u32.to_le_bytes());
        assert!(dependencies(&invalid).unwrap_err().to_string().contains("directory index"));
        invalid[33..37].copy_from_slice(&0x4001u32.to_le_bytes());
        assert!(dependencies(&invalid).unwrap_err().to_string().contains("entry index"));
        assert!(dependencies(&bytes[..bytes.len()-1]).is_err());
        let mut variant=parsed.clone();
        variant["groups"][1]["entries"][0]["empty_offset"]=json!(3);
        let delta=dependency_variant(&parsed,&variant);
        assert_eq!(delta["groups"]["changed"][0]["base_ordinal"],1);
        assert_eq!(delta["groups"]["changed"][0]["record"],variant["groups"][1]);
    }

    #[test]
    fn preprocess_keeps_opaque_prefix_and_rejects_unexplained_bytes(){
        let mut bytes=Vec::new();
        u32(&mut bytes,2);bytes.extend([0;16]);u32(&mut bytes,1);
        bytes.extend([0,1,1,0,0]);u32(&mut bytes,1);blob(&mut bytes,b"_xx");
        let parsed=preprocess(&bytes).unwrap();
        assert_eq!(parsed["strings"],json!(["_xx"]));
        assert_eq!(parsed["prefix_hex"],hex(&bytes[..29]));
        assert!(preprocess(&bytes[..bytes.len()-1]).is_err());
        bytes.push(0);
        assert!(preprocess(&bytes).is_err());
        bytes[24]=1;
        assert!(preprocess(&bytes).is_err());
    }

    #[test]
    fn metadata_aliases_share_an_output_without_an_archive_manifest(){
        let source=crate::test_scratch("metadata-aliases");
        let output=source.join("output");
        let bytes=dependency_fixture();
        fs::write(source.join("Dependancies.bin"),&bytes).unwrap();
        fs::write(source.join("Deps.bin"),&bytes).unwrap();
        let report=convert(&source,&output).unwrap();
        assert_eq!(report["files"][0]["output"],"Dependencies.json");
        assert_eq!(report["files"][1]["status"],"identical");
        assert_eq!(report["files"][1]["output"],"Dependencies.json");
        assert!(output.join("Dependencies.metadata.json").is_file());
        assert!(!output.join("Deps.json").exists());
        fs::remove_dir_all(source).unwrap();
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
        assert!(report["records"][0].get("text_pool_entry").is_none());
        assert_eq!(report["records"][1]["text_pool_entry"]["raw_hex"],"61ff");
        assert!(report["records"][0].get("field_b").is_none());
        assert_eq!(report["defaults"]["field_b"],"");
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
        assert!(report["groups"][0]["entries"][0].get("flags").is_none());
        assert_eq!(report["defaults"]["flags"],0);
        let (strings,metadata)=language_view(report).unwrap();
        assert_eq!(strings,json!({"/Fixture/one":"First","/Fixture/two":""}));
        assert_eq!(metadata["groups"][0]["entries"][0]["key"],"one");
        assert!(metadata["groups"][0]["entries"][0].get("text").is_none());
        let end=bytes.len();bytes[end-2]=2;
        assert!(languages(&bytes).is_err());
    }

    #[test]
    fn multiline_text_preserves_line_boundaries(){
        assert_eq!(readable("a\n\nb\n"),json!({"lines":["a","","b"],"trailing_newline":true}));
        assert_eq!(readable("a\nb"),json!({"lines":["a","b"],"trailing_newline":false}));
        assert_eq!(readable("a"),json!("a"));
    }

    #[test]
    fn duplicate_language_paths_do_not_silently_overwrite_text(){
        let catalog=json!({"groups":[
            {"path":"/Fixture/","entries":[{"key":"one","text":"First"}]},
            {"path":"/Fixture/","entries":[{"key":"one","text":"Second"}]}
        ]});
        assert!(language_view(catalog).unwrap_err().to_string().contains("duplicate language path"));
    }

    #[test]
    fn simple_configuration_views_preserve_original_text_and_reject_ambiguity(){
        let value=readable("Hosts={\nhttps://example.test\n}\n");
        assert_eq!(structured_config(&value).unwrap(),json!({"Hosts":["https://example.test"]}));
        let mut record=json!({"directory":"/Fixture/","name":"Config","text_pool_entry":value});
        let view=package_row(&mut record).unwrap();
        assert_eq!(view["data"],json!({"Hosts":["https://example.test"]}));
        assert_eq!(record["text_pool_entry"],value);
        assert!(structured_config(&readable("Same=one\nSame=two\n")).is_none());
        assert!(structured_config(&readable("Items={\nvalue\n")).is_none());
        assert!(structured_config(&readable("Items={}\n")).is_none());
        assert_eq!(structured_config(&readable("Parent={\nChild=value\n}\n")).unwrap(),json!({"Parent":{"Child":"value"}}));
    }

    #[test]
    fn package_view_keeps_paths_and_values_separate_from_format_details(){
        let base=json!({"record_count":2,"records":[
            {"directory":"/Fixture/","name":"Empty","kind":1,"flags":64},
            {"directory":"/Fixture/","name":"Data","kind":2,"flags":66,"field_a":"/Fixture/Type",
                "text_pool_entry":{"lines":["One","Two"],"trailing_newline":true}}
        ],"variants":[{"records":{"added":[
            {"directory":"/Fixture/","name":"VariantOnly","kind":1,"flags":64}
        ]}}]});
        let (view,metadata)=package_view(base).unwrap();
        assert_eq!(view,json!([
            {"path":"/Fixture/Empty"},
            {"path":"/Fixture/Data","reference":"/Fixture/Type","data":["One","Two"]},
            {"path":"/Fixture/VariantOnly"}
        ]));
        assert_eq!(metadata["records"][0]["kind"],1);
        assert_eq!(metadata["records"][1]["flags"],66);
        assert_eq!(metadata["records"][1]["text_pool_entry_trailing_newline"],true);
        assert!(metadata["records"][1].get("text_pool_entry").is_none());
        assert_eq!(metadata["view_count"],3);
        let mut invalid=json!({"directory":"/Fixture/","name":"Invalid",
            "text_pool_entry":{"text_lossy":"replacement","raw_hex":"ff"}});
        assert_eq!(package_row(&mut invalid).unwrap()["data"],"replacement");
        assert_eq!(invalid["text_pool_entry"]["raw_hex"],"ff");
    }

    #[test]
    fn variant_delta_preserves_order_edits_and_additions(){
        let base=vec![json!({"name":"A","value":1}),json!({"name":"B"}),json!({"name":"C"})];
        let variant=vec![json!({"name":"B"}),json!({"name":"A","value":2}),json!({"name":"D"})];
        let delta=ordered_delta(&base,&variant,&["name"]);
        assert_eq!(delta["changed"],json!([{"base_ordinal":0,"record":{"name":"A","value":2}}]));
        assert_eq!(delta["added"],json!([{"name":"D"}]));
        assert_eq!(delta["removed_base_ordinals"],json!([2]));
        assert_eq!(delta["order"],json!([{"source":"base","start":1,"count":1},
            {"source":"base","start":0,"count":1},{"source":"added","start":0,"count":1}]));
        let duplicate=vec![json!({"name":"B"}),json!({"name":"B"})];
        assert_eq!(ordered_delta(&base,&duplicate,&["name"])["full"],json!(duplicate));
    }
}
