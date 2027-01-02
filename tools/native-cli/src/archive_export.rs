//! Export independently supplied archives without interpreting asset formats.
#[path = "../../../src/cache.rs"]
mod cache;
pub mod metadata_export;
pub mod asset_inventory;
pub mod texture_blocks;
pub mod texture_batch;
pub mod audio_batch;
pub mod model_inventory;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{self,BufReader,BufWriter,Read,Write},path::{Path,PathBuf},sync::{Mutex,atomic::{AtomicU64,AtomicUsize,Ordering}},time::{Duration,Instant}};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn safe_component(name:&str)->bool{
    let stem=name.split('.').next().unwrap_or("").trim_end_matches(' ').to_uppercase();
    let reserved=matches!(stem.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"CONIN$"|"CONOUT$")||
        ["COM","LPT"].iter().any(|prefix|stem.strip_prefix(*prefix).is_some_and(|n|
            matches!(n,"1"|"2"|"3"|"4"|"5"|"6"|"7"|"8"|"9"|"¹"|"²"|"³")));
    !name.is_empty()&&!name.ends_with([' ','.'])&&!reserved&&name.encode_utf16().count()<=255&&
        !name.chars().any(|c|c.is_control()||matches!(c,'<'|'>'|':'|'"'|'|'|'?'|'*'|'/'|'\\'|'\u{fffd}'))
}

// Plan all archive entries in one namespace, in deterministic TOC order.
// Use the first directory spelling on every host and keep collisions losslessly.
#[derive(Default)]
struct PathPlanner{
    files:BTreeSet<String>,
    directories:BTreeMap<String,String>,
    fallback_count:usize,
}

#[derive(Clone,Debug)]
struct PlannedName{
    path:String,
    reason:Option<&'static str>,
}

impl PathPlanner{
    #[cfg(test)]
    fn entry(&mut self,path:&str,archive:usize,ordinal:usize)->String{
        self.plan(path,archive,ordinal).path
    }

    fn plan(&mut self,path:&str,archive:usize,ordinal:usize)->PlannedName{
        let parts:Vec<_>=path.strip_prefix('/').unwrap_or(path).split(['/','\\']).collect();
        match self.logical(&parts){
            Ok(path)=>PlannedName{path,reason:None},
            Err(reason)=>{
                self.fallback_count+=1;
                PlannedName{path:format!("_oldframe/unmapped/{archive:04}/{ordinal:08}.bin"),reason:Some(reason)}
            }
        }
    }

    fn logical(&mut self,parts:&[&str])->std::result::Result<String,&'static str>{
        if !parts.iter().all(|part|safe_component(part)){return Err("unsafe_logical_path");}
        let first=parts.first().ok_or("unsafe_logical_path")?.to_uppercase();
        if first=="_OLDFRAME"||first=="MANIFEST.JSON"{return Err("reserved_metadata_path");}
        let key=parts.iter().map(|part|part.to_uppercase()).collect::<Vec<_>>().join("/");
        if self.files.contains(&key){return Err("duplicate_logical_path");}
        if self.directories.contains_key(&key){return Err("file_directory_conflict");}
        let parents:Vec<_>=key.match_indices('/').map(|(i,_)|&key[..i]).collect();
        if parents.iter().any(|parent|self.files.contains(*parent)){return Err("file_directory_conflict");}
        let mut path=String::new();
        for (parent,part) in parents.into_iter().zip(parts){
            if let Some(existing)=self.directories.get(parent){path.clone_from(existing);}
            else{
                if !path.is_empty(){path.push('/');}
                path.push_str(part);
                self.directories.insert(parent.to_owned(),path.clone());
            }
        }
        if !path.is_empty(){path.push('/');}
        path.push_str(parts.last().ok_or("unsafe_logical_path")?);
        self.files.insert(key);
        Ok(path)
    }
}

struct OutputTree<'a>{
    root:&'a Path,
    planner:PathPlanner,
    created:BTreeSet<PathBuf>,
}

impl<'a> OutputTree<'a>{
    fn new(root:&'a Path)->Result<Self>{
        fs::create_dir(root)?;
        fs::create_dir(root.join("_oldframe"))?;
        Ok(Self::existing(root))
    }

    fn existing(root:&'a Path)->Self{
        Self{root,planner:PathPlanner::default(),created:BTreeSet::new()}
    }

    fn file(&mut self,name:&str)->Result<File>{
        let path=self.root.join(name);
        let parent=path.parent().ok_or("missing output parent")?;
        if !self.created.contains(parent){
            fs::create_dir_all(parent)?;
            self.created.insert(parent.to_owned());
        }
        Ok(OpenOptions::new().write(true).create_new(true).open(path)?)
    }
}

fn archive_manifest(ordinal:usize)->String{format!("_oldframe/archive-{ordinal:04}.json")}

struct Progress{
    started:Instant,last:Mutex<Instant>,total_entries:u64,total_bytes:u64,total_archives:usize,
    entries:AtomicU64,bytes:AtomicU64,archives:AtomicUsize,
}

impl Progress{
    fn new(total_entries:u64,total_bytes:u64,total_archives:usize)->Self{
        let now=Instant::now();
        let progress=Self{started:now,last:Mutex::new(now),total_entries,total_bytes,total_archives,
            entries:AtomicU64::new(0),bytes:AtomicU64::new(0),archives:AtomicUsize::new(0)};
        progress.show(true);
        progress
    }
    fn show(&self,force:bool){
        let Some(mut last)=(if force{self.last.lock().ok()}else{self.last.try_lock().ok()})else{return;};
        if !force&&last.elapsed()<Duration::from_secs(1){return;}
        let elapsed=self.started.elapsed().as_secs_f64().max(0.001);
        let mib=1024.0*1024.0;
        let entries=self.entries.load(Ordering::Relaxed);
        let bytes=self.bytes.load(Ordering::Relaxed);
        let archives=self.archives.load(Ordering::Relaxed);
        let percent=if self.total_entries==0{100.0}else{100.0*entries as f64/self.total_entries as f64};
        println!("Asset extraction: {entries}/{} entries ({percent:.1}%); {archives}/{} archives; {:.1}/{:.1} MiB; {:.1} MiB/s",
            self.total_entries,self.total_archives,bytes as f64/mib,self.total_bytes as f64/mib,bytes as f64/mib/elapsed);
        *last=Instant::now();
    }
    fn bytes(&self,n:usize){
        let previous=self.bytes.fetch_add(n as u64,Ordering::Relaxed);
        if previous>>20!=(previous+n as u64)>>20{self.show(false);}
    }
    fn entry(&self){
        let previous=self.entries.fetch_add(1,Ordering::Relaxed);
        if previous%64==0{self.show(false);}
    }
    fn archive(&self){self.archives.fetch_add(1,Ordering::Relaxed);self.show(true);}
}

struct DigestWriter<'a,W>{
    writer:W,
    digest:Sha256,
    progress:&'a Progress,
}

impl<W:Write> Write for DigestWriter<'_,W>{
    fn write(&mut self,bytes:&[u8])->io::Result<usize>{
        let count=self.writer.write(bytes)?;
        self.digest.update(&bytes[..count]);
        self.progress.bytes(count);
        Ok(count)
    }

    fn flush(&mut self)->io::Result<()>{self.writer.flush()}
}

fn report_paths(report:&mut Value){
    report["version"]=json!(3);
    report["paths"]=json!("merged_logical_paths_with_fallback");
    report["payload"]=json!("decoded_cache_entry_not_converted");
}

fn open_archive(data:&Path,entries:&[cache::Entry])->Result<(BufReader<File>,u64)>{
    let archive=BufReader::with_capacity(256*1024,File::open(data)?);
    let length=archive.get_ref().metadata()?.len();
    for entry in entries{
        if entry.offset.checked_add(u64::from(entry.packed_size)).is_none_or(|end|end>length){
            return Err(format!("archive entry outside data file: {}",entry.path).into());
        }
    }
    Ok((archive,length))
}

/// Export one TOC/data pair. The source pair is never modified.
pub fn export(toc:&Path,data:&Path,output:&Path)->Result<Value>{
    let entries=cache::read_toc(toc)?;
    let (archive,length)=open_archive(data,&entries)?;
    let mut tree=OutputTree::new(output)?;
    let progress=Progress::new(entries.len() as u64,entries.iter().map(|e|u64::from(e.size)).sum(),1);
    let names:Vec<_>=entries.iter().enumerate().map(|(i,e)|tree.planner.plan(&e.path,0,i)).collect();
    let report=export_entries(toc,archive,length,&mut tree,&names,&entries,&progress)?;
    crate::write_report(&output.join("manifest.json"),&report)?;
    progress.archive();
    Ok(report)
}

fn export_entries(toc:&Path,archive:BufReader<File>,length:u64,tree:&mut OutputTree<'_>,
    names:&[PlannedName],entries:&[cache::Entry],progress:&Progress)->Result<Value>{
    let toc_digest=crate::report_cache::digest_hex(&crate::report_cache::file_digest(toc)?);
    let mut decoder=cache::Decoder::new(archive);
    let mut rows=vec![Value::Null;entries.len()];
    let mut order:Vec<_>=(0..entries.len()).collect();
    order.sort_unstable_by_key(|&ordinal|(entries[ordinal].offset,ordinal));
    for ordinal in order{
        let entry=&entries[ordinal];
        let name=&names[ordinal];
        let mut writer=DigestWriter{writer:BufWriter::new(tree.file(&name.path)?),digest:Sha256::new(),progress};
        decoder.extract(entry,&mut writer)?;
        writer.flush()?;
        rows[ordinal]=json!({"ordinal":ordinal,"path":entry.path,"file":name.path,
            "source_offset":entry.offset,"source_packed_size":entry.packed_size,
            "size":entry.size,"sha256":format!("{:x}",writer.digest.finalize())});
        if let Some(reason)=name.reason{rows[ordinal]["fallback_reason"]=json!(reason);}
        progress.entry();
    }
    let mut report=json!({"toc_sha256":toc_digest,"archive_length":length,
        "entry_count":rows.len(),"fallback_entries":names.iter().filter(|n|n.reason.is_some()).count(),"entries":rows});
    report_paths(&mut report);
    Ok(report)
}

pub fn default_workers()->usize{
    std::thread::available_parallelism().map_or(1,usize::from).min(1024)
}

pub fn export_directory(source:&Path,output:&Path)->Result<Value>{
    export_directory_with_workers(source,output,default_workers())
}

/// Plan paths before starting workers so collisions are deterministic.
/// Each worker reads one archive at a time in physical offset order.
pub fn export_directory_with_workers(source:&Path,output:&Path,workers:usize)->Result<Value>{
    if !(1..=1024).contains(&workers){return Err("workers must be 1..1024".into());}
    let mut tables=Vec::new();
    for row in fs::read_dir(source)?{
        let path=row?.path();
        if path.is_file()&&path.extension().and_then(|ext|ext.to_str()).is_some_and(|ext|ext.eq_ignore_ascii_case("toc")){
            tables.push(path);
        }
    }
    tables.sort();
    if tables.is_empty(){return Err("no TOC files found in archive directory".into());}
    let mut tree=OutputTree::new(output)?;
    let workers=workers.min(tables.len());
    println!("Reading {} archive tables; {workers} extraction worker(s)",tables.len());
    let indexed:Vec<_>=tables.iter().enumerate().map(|(ordinal,toc)|{
        let table=cache::read_toc(toc).map_err(|error|error.to_string()).and_then(|entries|{
            let length=fs::metadata(toc.with_extension("cache")).map_err(|error|error.to_string())?.len();
            if entries.iter().any(|entry|entry.offset.checked_add(u64::from(entry.packed_size)).is_none_or(|end|end>length)){
                return Err("archive entry outside data file".into());
            }
            Ok(entries)
        });
        let names=table.as_ref().map(|entries|entries.iter().enumerate().map(|(i,e)|tree.planner.plan(&e.path,ordinal,i)).collect::<Vec<_>>()).unwrap_or_default();
        (ordinal,toc,table,names)
    }).collect();
    let progress=Progress::new(indexed.iter().filter_map(|(_,_,r,_)|r.as_ref().ok()).map(|e|e.len() as u64).sum(),
        indexed.iter().filter_map(|(_,_,r,_)|r.as_ref().ok()).flatten().map(|e|u64::from(e.size)).sum(),tables.len());
    let rows=crate::ir_generation_cache::parallel_map_with_state(&indexed,workers,||OutputTree::existing(output),|tree,(ordinal,toc,table,names)|{
        let data=toc.with_extension("cache");
        let toc_name=toc.file_name().ok_or("missing TOC filename")?;
        let data_name=data.file_name().ok_or("missing data filename")?;
        let mut row=json!({"toc":toc_name.to_string_lossy(),"data":data_name.to_string_lossy()});
        let result=(||->Result<Value>{
            let entries=table.as_ref().map_err(|error|error.to_owned())?;
            let (archive,length)=open_archive(&data,entries)?;
            export_entries(toc,archive,length,tree,names,entries,&progress)
        })();
        match result{
            Ok(report)=>{
                let manifest=archive_manifest(*ordinal);
                crate::write_report(&output.join(&manifest),&report).map_err(|error|error.to_string())?;
                row["status"]=json!("exported");
                row["manifest"]=json!(manifest);
                row["entry_count"]=report["entry_count"].clone();
                row["fallback_entries"]=report["fallback_entries"].clone();
                progress.archive();
            }
            Err(error)=>{
                row["status"]=json!("failed");
                row["error"]=json!(error.to_string());
                crate::logging::warning(format!("{}: {error}",toc_name.to_string_lossy()));
            }
        }
        Ok(row)
    })?;
    let completed=rows.iter().filter(|row|row["status"]=="exported").count();
    let entries=rows.iter().filter_map(|row|row["entry_count"].as_u64()).sum::<u64>();
    let fallback_entries=rows.iter().filter_map(|row|row["fallback_entries"].as_u64()).sum::<u64>();
    let mut report=json!({"complete":completed==tables.len(),"archive_count":tables.len(),
        "completed_archives":completed,"failed_archives":tables.len()-completed,"entry_count":entries,
        "fallback_entries":fallback_entries,"archives":rows});
    report_paths(&mut report);
    crate::write_report(&output.join("manifest.json"),&report)?;
    Ok(report)
}

fn read_manifest(path:&Path)->Result<Value>{
    check_source(path,false)?;
    Ok(serde_json::from_reader(BufReader::new(File::open(path)?))?)
}

fn check_source(path:&Path,directory:bool)->Result<()>{
    let meta=fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes()&0x400!=0{return Err("reparse point in export".into());}
    }
    if meta.file_type().is_symlink()||if directory{!meta.is_dir()}else{!meta.is_file()}{
        return Err(format!("unexpected export path: {}",crate::logging::path_text(path)).into());
    }
    Ok(())
}

// Legacy paths are relative to each archive. Validate every parent once;
// never follow a symlink or reparse point supplied through a manifest.
fn legacy_file(input:&Path,name:&str,checked:&mut BTreeSet<PathBuf>)->Result<PathBuf>{
    let parts:Vec<_>=name.split('/').collect();
    if !parts.iter().all(|part|safe_component(part)){return Err("invalid legacy entry path".into());}
    let mut path=input.to_owned();
    for part in &parts[..parts.len()-1]{
        path.push(part);
        if !checked.contains(&path){
            check_source(&path,true)?;
            checked.insert(path.clone());
        }
    }
    path.push(parts.last().ok_or("missing legacy filename")?);
    check_source(&path,false)?;
    Ok(path)
}

/// Merge a completed version 1 or 2 directory export without decoding the
/// original archives again. Source payloads must match their saved hashes.
pub fn reorganize(source:&Path,output:&Path)->Result<Value>{
    check_source(source,true)?;
    let mut report=read_manifest(&source.join("manifest.json"))?;
    let version=report["version"].as_u64().ok_or("missing export version")?;
    if !matches!(version,1|2)||report["complete"]!=true{return Err("expected a completed version 1 or 2 directory export".into());}
    let expected_entries=report["entry_count"].as_u64().ok_or("missing export entry count")?;
    let archives=report["archives"].as_array_mut().ok_or("missing archives")?;
    let mut tables=Vec::with_capacity(archives.len());
    let mut used=BTreeSet::new();
    let mut total_entries=0u64;
    let mut total_bytes=0u64;
    for (i,archive) in archives.iter().enumerate(){
        let directory=archive["directory"].as_str().ok_or("missing archive directory")?;
        if !safe_component(directory)||!used.insert(directory.to_uppercase())||
            (version==1&&directory!=format!("archive-{i:04}"))||archive["status"]!="exported"{
            return Err("unexpected legacy archive directory".into());
        }
        let input=source.join(directory);
        check_source(&input,true)?;
        let table=read_manifest(&input.join("manifest.json"))?;
        if table["version"]!=version{return Err("unexpected legacy archive version".into());}
        let rows=table["entries"].as_array().ok_or("missing entries")?;
        if table["entry_count"]!=rows.len()||archive["entry_count"]!=rows.len(){return Err("inconsistent legacy entry count".into());}
        for (ordinal,row) in rows.iter().enumerate(){
            let file=row["file"].as_str().ok_or("missing legacy entry filename")?;
            let valid=if version==1{file==format!("entries/{ordinal:08}.bin")}else{
                file.starts_with("files/")||file==format!("unmapped/{ordinal:08}.bin")
            };
            if row["ordinal"]!=ordinal||!valid||row["path"].as_str().is_none()||row["sha256"].as_str().is_none(){
                return Err("invalid legacy entry manifest".into());
            }
            total_bytes=total_bytes.checked_add(row["size"].as_u64().ok_or("missing entry size")?).ok_or("entry sizes overflow")?;
        }
        total_entries+=rows.len() as u64;
        tables.push((input,table));
    }
    if total_entries!=expected_entries{return Err("inconsistent legacy export entry count".into());}
    let mut tree=OutputTree::new(output)?;
    let progress=Progress::new(total_entries,total_bytes,archives.len());
    for (i,(archive,(input,mut table))) in archives.iter_mut().zip(tables).enumerate(){
        let fallback_before=tree.planner.fallback_count;
        let mut checked=BTreeSet::new();
        let rows=table["entries"].as_array_mut().unwrap();
        let names:Vec<_>=rows.iter().enumerate().map(|(ordinal,row)|
            tree.planner.plan(row["path"].as_str().unwrap(),i,ordinal)).collect();
        let mut order:Vec<_>=(0..rows.len()).collect();
        order.sort_unstable_by_key(|&ordinal|(rows[ordinal]["source_offset"].as_u64().unwrap_or(ordinal as u64),ordinal));
        for ordinal in order{
            let row=&mut rows[ordinal];
            let relative=&names[ordinal];
            let path=legacy_file(&input,row["file"].as_str().unwrap(),&mut checked)?;
            let mut reader=BufReader::new(File::open(path)?);
            let mut writer=DigestWriter{writer:BufWriter::new(tree.file(&relative.path)?),digest:Sha256::new(),progress:&progress};
            let size=io::copy(&mut reader,&mut writer)?;
            writer.flush()?;
            if row["size"]!=size||row["sha256"]!=format!("{:x}",writer.digest.finalize()){
                return Err(format!("legacy entry {i}:{ordinal} differs from its manifest").into());
            }
            row["file"]=json!(relative.path);
            if let Some(reason)=relative.reason{row["fallback_reason"]=json!(reason);}
            else{row.as_object_mut().unwrap().remove("fallback_reason");}
            progress.entry();
        }
        report_paths(&mut table);
        let manifest=archive_manifest(i);
        table["fallback_entries"]=json!(tree.planner.fallback_count-fallback_before);
        crate::write_report(&output.join(&manifest),&table)?;
        archive.as_object_mut().unwrap().remove("directory");
        archive["manifest"]=json!(manifest);
        archive["fallback_entries"]=table["fallback_entries"].clone();
        progress.archive();
    }
    report["fallback_entries"]=json!(tree.planner.fallback_count);
    report_paths(&mut report);
    crate::write_report(&output.join("manifest.json"),&report)?;
    Ok(report)
}

// Read only structural evidence, not inferred record names or text. The
// fixed-header interpretation is a candidate until this version is verified.
fn metadata_header(path:&Path)->Result<Value>{
    let mut file=File::open(path)?;
    let size=file.metadata()?.len();
    let mut prefix=Vec::new();
    (&mut file).take(256).read_to_end(&mut prefix)?;
    let words:Vec<_>=prefix.chunks_exact(4).take(16).map(|word|u32::from_le_bytes(word.try_into().unwrap())).collect();
    let candidate=(words.len()>=7).then(||json!({"size":words[4],"version":words[5],"flags":words[6]}));
    Ok(json!({"size":size,"prefix_hex":prefix.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(""),
        "little_endian_words":words,"candidate_header_at_16":candidate,"format_verified":false}))
}

/// Diagnose an existing merged export without copying payloads or changing it.
pub fn inspect(source:&Path)->Result<Value>{
    check_source(source,true)?;
    let root=read_manifest(&source.join("manifest.json"))?;
    if root["version"]!=3||root["complete"]!=true{return Err("expected a complete merged version 3 export".into());}
    check_source(&source.join("_oldframe"),true)?;
    let mut planner=PathPlanner::default();
    let mut counts=BTreeMap::<String,u64>::new();
    let mut prior_hashes=BTreeMap::<String,String>::new();
    let(mut identical,mut distinct,mut unknown)=(0u64,0u64,0u64);
    let mut metadata=Vec::new();
    let mut checked=BTreeSet::new();
    let mut fallback=0u64;
    let mut entries=0u64;
    for (i,archive) in root["archives"].as_array().ok_or("missing archive inventory")?.iter().enumerate(){
        let manifest=archive_manifest(i);
        if archive["manifest"]!=manifest||archive["status"]!="exported"{return Err("invalid merged archive manifest".into());}
        let table=read_manifest(&source.join(manifest))?;
        let rows=table["entries"].as_array().ok_or("missing archived entries")?;
        if archive["entry_count"]!=rows.len(){return Err("inconsistent merged entry count".into());}
        for (ordinal,row) in rows.iter().enumerate(){
            let logical=row["path"].as_str().ok_or("missing logical path")?;
            let file=row["file"].as_str().ok_or("missing exported filename")?;
            if row["ordinal"]!=ordinal{return Err("invalid entry ordinal".into());}
            let planned=planner.plan(logical,i,ordinal);
            let key=logical.strip_prefix('/').unwrap_or(logical).replace('\\',"/").to_uppercase();
            if planned.reason.is_none(){
                if let Some(hash)=row["sha256"].as_str(){prior_hashes.insert(key.clone(),hash.to_owned());}
            }
            entries+=1;
            if file.starts_with("_oldframe/unmapped/"){
                fallback+=1;
                let reason=if planned.path==file{planned.reason.unwrap_or("unclassified")}else{"unclassified"};
                *counts.entry(reason.to_owned()).or_default()+=1;
                if reason=="duplicate_logical_path"{
                    match (prior_hashes.get(&key),row["sha256"].as_str()){
                        (Some(first),Some(current)) if first.as_str()==current=>identical+=1,
                        (Some(_),Some(_))=>distinct+=1,
                        _=>unknown+=1,
                    }
                }
            }
            let name=logical.rsplit(['/','\\']).next().unwrap_or("").to_ascii_lowercase();
            if matches!(name.as_str(),"packages.bin"|"languages.bin"|"dependancies.bin"|"dependencies.bin"|"deps.bin"|"preprocess.bin"){
                let path=legacy_file(source,file,&mut checked)?;
                metadata.push(json!({"path":logical,"file":file,"archive":archive["toc"],"manifest_size":row["size"],
                    "manifest_sha256":row["sha256"],"structure":metadata_header(&path)?}));
            }
        }
    }
    if root["entry_count"]!=entries||root["fallback_entries"]!=fallback{return Err("inconsistent merged export totals".into());}
    Ok(json!({"version":1,"entries":entries,"fallback_entries":fallback,"fallback_reasons":counts,
        "duplicate_payloads":{"identical":identical,"different":distinct,"unknown":unknown},
        "metadata":metadata,"metadata_conversion":"requires_version_specific_format_evidence"}))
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
        assert_eq!(fs::read(output.join("_oldframe/unmapped/0000/00000000.bin")).unwrap(),b"AAAAAA");
        assert_eq!(fs::read(output.join("_oldframe/unmapped/0000/00000001.bin")).unwrap(),b"raw");
        assert_eq!(report["entries"][1]["sha256"],format!("{:x}",Sha256::digest(b"raw")));
        assert!(export(&toc,&data,&output).is_err());
        assert!(!root.join("duplicate").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn directory_export_reports_missing_pairs_and_keeps_successful_pairs(){
        let root=crate::test_scratch("archive-export-directory");
        let source=root.join("input");
        fs::create_dir(&source).unwrap();
        let mut toc=vec![0x4e,0xc6,0x67,0x18,16,0,0,0];
        toc.extend_from_slice(&record("example",0,3,3));
        fs::write(source.join("a.toc"),&toc).unwrap();
        fs::write(source.join("a.cache"),b"abc").unwrap();
        fs::write(source.join("b.toc"),&toc).unwrap();
        let output=root.join("export");
        let report=export_directory(&source,&output).unwrap();
        assert_eq!(report["complete"],false);
        assert_eq!(report["completed_archives"],1);
        assert_eq!(report["failed_archives"],1);
        assert_eq!(report["archives"][1]["status"],"failed");
        assert_eq!(fs::read(output.join("example")).unwrap(),b"abc");
        assert!(output.join("manifest.json").is_file());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn logical_paths_handle_cross_archive_case_collisions_and_invalid_components(){
        let mut planner=PathPlanner::default();
        assert_eq!(planner.entry("/Example/Texture.dds",0,0),"Example/Texture.dds");
        assert_eq!(planner.entry("example/Other.dds",1,0),"Example/Other.dds");
        assert_eq!(planner.entry("example/texture.DDS",1,1),"_oldframe/unmapped/0001/00000001.bin");
        assert_eq!(planner.entry("Example",1,2),"_oldframe/unmapped/0001/00000002.bin");
        assert_eq!(planner.entry("Example/Texture.dds/child",1,3),"_oldframe/unmapped/0001/00000003.bin");
        for (i,path) in ["../bad","//root","C:/root","x/CON.txt","x/LPT¹","x/trailing.","x//y","_Oldframe/x","manifest.json"].iter().enumerate(){
            assert_eq!(planner.entry(path,2,i),format!("_oldframe/unmapped/0002/{i:08}.bin"));
        }
    }

    #[test]
    fn directory_merges_paths_but_never_overwrites_a_collision(){
        let root=crate::test_scratch("archive-export-merged");
        let source=root.join("input");
        fs::create_dir(&source).unwrap();
        let data=[("a","Example/A.dat",b"abc"),("b","example/B.dat",b"xyz"),("c","example/a.DAT",b"def")];
        for (name,path,bytes) in data{
            let mut toc=vec![0x4e,0xc6,0x67,0x18,16,0,0,0];
            toc.extend_from_slice(&record(path,0,3,3));
            fs::write(source.join(format!("{name}.toc")),toc).unwrap();
            fs::write(source.join(format!("{name}.cache")),bytes).unwrap();
        }
        let output=root.join("export");
        let report=export_directory_with_workers(&source,&output,3).unwrap();
        assert_eq!(report["complete"],true);
        assert_eq!(report["fallback_entries"],1);
        assert_eq!(fs::read(output.join("Example/A.dat")).unwrap(),b"abc");
        assert_eq!(fs::read(output.join("Example/B.dat")).unwrap(),b"xyz");
        assert_eq!(fs::read(output.join("_oldframe/unmapped/0002/00000000.bin")).unwrap(),b"def");
        assert!(output.join("_oldframe/archive-0001.json").is_file());
        let manifest=read_manifest(&output.join("_oldframe/archive-0002.json")).unwrap();
        assert_eq!(manifest["entries"][0]["fallback_reason"],"duplicate_logical_path");
        let serial=root.join("serial");
        assert_eq!(export_directory_with_workers(&source,&serial,1).unwrap(),report);
        assert_eq!(read_manifest(&serial.join("_oldframe/archive-0002.json")).unwrap(),manifest);
        let inspection=inspect(&output).unwrap();
        assert_eq!(inspection["fallback_reasons"]["duplicate_logical_path"],1);
        assert_eq!(inspection["duplicate_payloads"]["different"],1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reorganize_validates_and_preserves_legacy_bytes(){
        let root=crate::test_scratch("archive-export-reorganize");
        let source=root.join("old");
        let archive=source.join("archive-0000");
        fs::create_dir_all(archive.join("entries")).unwrap();
        fs::write(archive.join("entries/00000000.bin"),b"abc").unwrap();
        let table=json!({"version":1,"entry_count":1,"entries":[{"ordinal":0,"path":"Example/Test.dat",
            "file":"entries/00000000.bin","size":3,"sha256":format!("{:x}",Sha256::digest(b"abc"))}]});
        crate::write_report(&archive.join("manifest.json"),&table).unwrap();
        crate::write_report(&source.join("manifest.json"),&json!({"version":1,"complete":true,
            "entry_count":1,"archives":[{"directory":"archive-0000","toc":"B.Test.toc","status":"exported","entry_count":1}]})).unwrap();
        let output=root.join("named");
        let report=reorganize(&source,&output).unwrap();
        assert_eq!(report["version"],3);
        assert_eq!(fs::read(output.join("Example/Test.dat")).unwrap(),b"abc");
        assert_eq!(fs::read(archive.join("entries/00000000.bin")).unwrap(),b"abc");
        fs::write(archive.join("entries/00000000.bin"),b"bad").unwrap();
        assert!(reorganize(&source,&root.join("bad")).is_err());
        assert!(!root.join("bad/manifest.json").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reorganize_merges_named_version_two_exports(){
        let root=crate::test_scratch("archive-export-merge-v2");
        let source=root.join("old");
        for (directory,name) in [("A","Test.dat"),("B","Other.dat")]{
            let archive=source.join(directory);
            let file=format!("files/Example/{name}");
            fs::create_dir_all(archive.join("files/Example")).unwrap();
            fs::write(archive.join(&file),b"abc").unwrap();
            crate::write_report(&archive.join("manifest.json"),&json!({"version":2,"entry_count":1,"entries":[
                {"ordinal":0,"path":format!("/Example/{name}"),"file":file,"size":3,"sha256":format!("{:x}",Sha256::digest(b"abc"))}
            ]})).unwrap();
        }
        crate::write_report(&source.join("manifest.json"),&json!({"version":2,"complete":true,"entry_count":2,"archives":[
            {"directory":"A","toc":"A.toc","status":"exported","entry_count":1},
            {"directory":"B","toc":"B.toc","status":"exported","entry_count":1}
        ]})).unwrap();
        let output=root.join("merged");
        let report=reorganize(&source,&output).unwrap();
        assert_eq!(report["version"],3);
        assert_eq!(report["archives"][0]["manifest"],"_oldframe/archive-0000.json");
        assert_eq!(fs::read(output.join("Example/Test.dat")).unwrap(),b"abc");
        assert_eq!(fs::read(output.join("Example/Other.dat")).unwrap(),b"abc");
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
