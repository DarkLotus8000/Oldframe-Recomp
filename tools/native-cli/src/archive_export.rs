//! Export independently supplied archives without interpreting asset formats.
#[path = "../../../src/cache.rs"]
mod cache;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{self,BufReader,BufWriter,Write},path::{Path,PathBuf},time::{Duration,Instant}};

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

impl PathPlanner{
    fn entry(&mut self,path:&str,archive:usize,ordinal:usize)->String{
        let parts:Vec<_>=path.strip_prefix('/').unwrap_or(path).split(['/','\\']).collect();
        if let Some(name)=self.logical(&parts){return name;}
        self.fallback_count+=1;
        format!("_oldframe/unmapped/{archive:04}/{ordinal:08}.bin")
    }

    fn logical(&mut self,parts:&[&str])->Option<String>{
        if !parts.iter().all(|part|safe_component(part)){return None;}
        let first=parts.first()?.to_uppercase();
        if first=="_OLDFRAME"||first=="MANIFEST.JSON"{return None;}
        let key=parts.iter().map(|part|part.to_uppercase()).collect::<Vec<_>>().join("/");
        if self.files.contains(&key)||self.directories.contains_key(&key){return None;}
        let parents:Vec<_>=key.match_indices('/').map(|(i,_)|&key[..i]).collect();
        if parents.iter().any(|parent|self.files.contains(*parent)){return None;}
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
        path.push_str(parts.last()?);
        self.files.insert(key);
        Some(path)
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
        Ok(Self{root,planner:PathPlanner::default(),created:BTreeSet::new()})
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
    started:Instant,last:Instant,total_entries:u64,total_bytes:u64,total_archives:usize,
    entries:u64,bytes:u64,archives:usize,
}

impl Progress{
    fn new(total_entries:u64,total_bytes:u64,total_archives:usize)->Self{
        let now=Instant::now();
        let mut progress=Self{started:now,last:now,total_entries,total_bytes,total_archives,
            entries:0,bytes:0,archives:0};
        progress.show();
        progress
    }
    fn show(&mut self){
        let elapsed=self.started.elapsed().as_secs_f64().max(0.001);
        let mib=1024.0*1024.0;
        let percent=if self.total_entries==0{100.0}else{100.0*self.entries as f64/self.total_entries as f64};
        println!("Asset extraction: {}/{} entries ({:.1}%); {}/{} archives; {:.1}/{:.1} MiB; {:.1} MiB/s",
            self.entries,self.total_entries,percent,self.archives,self.total_archives,
            self.bytes as f64/mib,self.total_bytes as f64/mib,self.bytes as f64/mib/elapsed);
        self.last=Instant::now();
    }
    fn bytes(&mut self,n:usize){
        self.bytes+=n as u64;
        if self.last.elapsed()>=Duration::from_secs(1){self.show();}
    }
    fn entry(&mut self){self.entries+=1;}
    fn archive(&mut self){self.archives+=1;self.show();}
}

struct DigestWriter<'a,W>{
    writer:W,
    digest:Sha256,
    progress:&'a mut Progress,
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
    let archive=BufReader::new(File::open(data)?);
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
    let mut progress=Progress::new(entries.len() as u64,entries.iter().map(|e|u64::from(e.size)).sum(),1);
    let report=export_entries(toc,archive,length,&mut tree,0,&entries,&mut progress)?;
    crate::write_report(&output.join("manifest.json"),&report)?;
    progress.archive();
    Ok(report)
}

fn export_entries(toc:&Path,mut archive:BufReader<File>,length:u64,tree:&mut OutputTree<'_>,
    archive_ordinal:usize,entries:&[cache::Entry],progress:&mut Progress)->Result<Value>{
    let toc_digest=crate::report_cache::digest_hex(&crate::report_cache::file_digest(toc)?);
    let fallback_before=tree.planner.fallback_count;
    let names:Vec<_>=entries.iter().enumerate().map(|(i,e)|tree.planner.entry(&e.path,archive_ordinal,i)).collect();
    let mut rows=vec![Value::Null;entries.len()];
    let mut order:Vec<_>=(0..entries.len()).collect();
    order.sort_unstable_by_key(|&ordinal|(entries[ordinal].offset,ordinal));
    for ordinal in order{
        let entry=&entries[ordinal];
        let name=&names[ordinal];
        let mut writer=DigestWriter{writer:BufWriter::new(tree.file(name)?),digest:Sha256::new(),progress:&mut *progress};
        cache::extract(&mut archive,entry,&mut writer)?;
        writer.flush()?;
        rows[ordinal]=json!({"ordinal":ordinal,"path":entry.path,"file":name,
            "source_offset":entry.offset,"source_packed_size":entry.packed_size,
            "size":entry.size,"sha256":format!("{:x}",writer.digest.finalize())});
        progress.entry();
    }
    let mut report=json!({"toc_sha256":toc_digest,"archive_length":length,
        "entry_count":rows.len(),"fallback_entries":tree.planner.fallback_count-fallback_before,"entries":rows});
    report_paths(&mut report);
    Ok(report)
}

/// Export all directly paired TOC/cache files into one shared tree.
pub fn export_directory(source:&Path,output:&Path)->Result<Value>{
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
    println!("Reading {} archive tables...",tables.len());
    let indexed:Vec<_>=tables.iter().map(|toc|cache::read_toc(toc)).collect();
    let mut progress=Progress::new(indexed.iter().filter_map(|r|r.as_ref().ok()).map(|e|e.len() as u64).sum(),
        indexed.iter().filter_map(|r|r.as_ref().ok()).flatten().map(|e|u64::from(e.size)).sum(),tables.len());
    let mut rows=Vec::with_capacity(tables.len());
    let mut completed=0;
    let mut entries=0u64;
    let mut fallback_entries=0u64;
    for (ordinal,(toc,table)) in tables.iter().zip(indexed).enumerate(){
        let data=toc.with_extension("cache");
        let toc_name=toc.file_name().ok_or("missing TOC filename")?;
        let data_name=data.file_name().ok_or("missing data filename")?;
        let mut row=json!({"toc":toc_name.to_string_lossy(),"data":data_name.to_string_lossy()});
        let result=table.map_err(|error|->Box<dyn std::error::Error>{error.into()}).and_then(|table|{
            let (archive,length)=open_archive(&data,&table)?;
            export_entries(toc,archive,length,&mut tree,ordinal,&table,&mut progress)
        });
        match result{
            Ok(report)=>{
                let manifest=archive_manifest(ordinal);
                crate::write_report(&output.join(&manifest),&report)?;
                completed+=1;
                entries+=report["entry_count"].as_u64().unwrap_or(0);
                fallback_entries+=report["fallback_entries"].as_u64().unwrap_or(0);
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
        rows.push(row);
    }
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
    let mut progress=Progress::new(total_entries,total_bytes,archives.len());
    for (i,(archive,(input,mut table))) in archives.iter_mut().zip(tables).enumerate(){
        let fallback_before=tree.planner.fallback_count;
        let mut checked=BTreeSet::new();
        let rows=table["entries"].as_array_mut().unwrap();
        let names:Vec<_>=rows.iter().enumerate().map(|(ordinal,row)|
            tree.planner.entry(row["path"].as_str().unwrap(),i,ordinal)).collect();
        let mut order:Vec<_>=(0..rows.len()).collect();
        order.sort_unstable_by_key(|&ordinal|(rows[ordinal]["source_offset"].as_u64().unwrap_or(ordinal as u64),ordinal));
        for ordinal in order{
            let row=&mut rows[ordinal];
            let relative=&names[ordinal];
            let path=legacy_file(&input,row["file"].as_str().unwrap(),&mut checked)?;
            let mut reader=BufReader::new(File::open(path)?);
            let mut writer=DigestWriter{writer:BufWriter::new(tree.file(relative)?),digest:Sha256::new(),progress:&mut progress};
            let size=io::copy(&mut reader,&mut writer)?;
            writer.flush()?;
            if row["size"]!=size||row["sha256"]!=format!("{:x}",writer.digest.finalize()){
                return Err(format!("legacy entry {i}:{ordinal} differs from its manifest").into());
            }
            row["file"]=json!(relative);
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
        let report=export_directory(&source,&output).unwrap();
        assert_eq!(report["complete"],true);
        assert_eq!(report["fallback_entries"],1);
        assert_eq!(fs::read(output.join("Example/A.dat")).unwrap(),b"abc");
        assert_eq!(fs::read(output.join("Example/B.dat")).unwrap(),b"xyz");
        assert_eq!(fs::read(output.join("_oldframe/unmapped/0002/00000000.bin")).unwrap(),b"def");
        assert!(output.join("_oldframe/archive-0001.json").is_file());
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
