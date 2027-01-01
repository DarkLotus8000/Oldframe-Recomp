//! Export independently supplied archives without interpreting asset formats.
#[path = "../../../src/cache.rs"]
mod cache;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet,fs::{self,File,OpenOptions},io::{self,BufReader,BufWriter,Write},path::Path,time::{Duration,Instant}};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn safe_component(name:&str)->bool{
    let stem=name.split('.').next().unwrap_or("").trim_end_matches(' ').to_uppercase();
    let reserved=matches!(stem.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"CONIN$"|"CONOUT$")||
        ["COM","LPT"].iter().any(|prefix|stem.strip_prefix(*prefix).is_some_and(|n|
            matches!(n,"1"|"2"|"3"|"4"|"5"|"6"|"7"|"8"|"9"|"¹"|"²"|"³")));
    !name.is_empty()&&!name.ends_with([' ','.'])&&!reserved&&name.encode_utf16().count()<=255&&
        !name.chars().any(|c|c.is_control()||matches!(c,'<'|'>'|':'|'"'|'|'|'?'|'*'|'/'|'\\'|'\u{fffd}'))
}

// Plan in TOC order so duplicate and prefix clashes do not depend on disk order.
#[derive(Default)]
struct PathPlanner{
    files:BTreeSet<String>,
    directories:BTreeSet<String>,
}

impl PathPlanner{
    fn entry(&mut self,path:&str,ordinal:usize)->String{
        let parts:Vec<_>=path.strip_prefix('/').unwrap_or(path).split(['/','\\']).collect();
        let fallback=format!("unmapped/{ordinal:08}.bin");
        if !parts.iter().all(|part|safe_component(part)){return fallback;}
        let key=parts.iter().map(|part|part.to_uppercase()).collect::<Vec<_>>().join("/");
        if self.files.contains(&key)||self.directories.contains(&key){return fallback;}
        let parents:Vec<_>=key.match_indices('/').map(|(i,_)|key[..i].to_owned()).collect();
        if parents.iter().any(|parent|self.files.contains(parent)){return fallback;}
        self.directories.extend(parents);
        self.files.insert(key);
        format!("files/{}",parts.join("/"))
    }
}

fn archive_name(toc:&Path,ordinal:usize,names:&mut BTreeSet<String>)->String{
    let stem=toc.file_stem().and_then(|s|s.to_str()).unwrap_or("");
    // Reserve fallback names and the root manifest independently of input names.
    if safe_component(stem)&&!stem.to_ascii_lowercase().starts_with("archive-")&&
        !stem.eq_ignore_ascii_case("manifest.json")&&names.insert(stem.to_uppercase()){
        stem.to_owned()
    }else{format!("archive-{ordinal:04}")}
}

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

fn output_file(output:&Path,name:&str)->Result<File>{
    let path=output.join(name);
    fs::create_dir_all(path.parent().ok_or("missing output parent")?)?;
    Ok(OpenOptions::new().write(true).create_new(true).open(path)?)
}

fn report_paths(report:&mut Value){
    report["version"]=json!(2);
    report["paths"]=json!("logical_paths_with_fallback");
    report["payload"]=json!("decoded_cache_entry_not_converted");
}

/// Export one TOC/data pair. The source pair is never modified.
pub fn export(toc:&Path,data:&Path,output:&Path)->Result<Value>{
    let entries=cache::read_toc(toc)?;
    let mut progress=Progress::new(entries.len() as u64,entries.iter().map(|e|u64::from(e.size)).sum(),1);
    let report=export_entries(toc,data,output,&entries,&mut progress)?;
    progress.archive();
    Ok(report)
}

fn export_entries(toc:&Path,data:&Path,output:&Path,entries:&[cache::Entry],progress:&mut Progress)->Result<Value>{
    let toc_digest=crate::report_cache::digest_hex(&crate::report_cache::file_digest(toc)?);
    let mut archive=BufReader::new(File::open(data)?);
    let length=archive.get_ref().metadata()?.len();
    for entry in entries{
        if entry.offset.checked_add(u64::from(entry.packed_size)).is_none_or(|end|end>length){
            return Err(format!("archive entry outside data file: {}",entry.path).into());
        }
    }

    fs::create_dir(output)?;
    let mut planner=PathPlanner::default();
    let names:Vec<_>=entries.iter().enumerate().map(|(i,e)|planner.entry(&e.path,i)).collect();
    let mut rows=vec![Value::Null;entries.len()];
    let mut order:Vec<_>=(0..entries.len()).collect();
    order.sort_unstable_by_key(|&ordinal|(entries[ordinal].offset,ordinal));
    for ordinal in order{
        let entry=&entries[ordinal];
        let name=&names[ordinal];
        let mut writer=DigestWriter{writer:BufWriter::new(output_file(output,name)?),digest:Sha256::new(),progress:&mut *progress};
        cache::extract(&mut archive,entry,&mut writer)?;
        writer.flush()?;
        rows[ordinal]=json!({"ordinal":ordinal,"path":entry.path,"file":name,
            "source_offset":entry.offset,"source_packed_size":entry.packed_size,
            "size":entry.size,"sha256":format!("{:x}",writer.digest.finalize())});
        progress.entry();
    }
    let mut report=json!({"toc_sha256":toc_digest,"archive_length":length,
        "entry_count":rows.len(),"entries":rows});
    report_paths(&mut report);
    crate::write_report(&output.join("manifest.json"),&report)?;
    Ok(report)
}

/// Export all directly paired TOC/cache files. Preload tables for accurate progress.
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
    fs::create_dir(output)?;
    println!("Reading {} archive tables...",tables.len());
    let indexed:Vec<_>=tables.iter().map(|toc|cache::read_toc(toc)).collect();
    let mut progress=Progress::new(indexed.iter().filter_map(|r|r.as_ref().ok()).map(|e|e.len() as u64).sum(),
        indexed.iter().filter_map(|r|r.as_ref().ok()).flatten().map(|e|u64::from(e.size)).sum(),tables.len());
    let mut rows=Vec::with_capacity(tables.len());
    let mut names=BTreeSet::new();
    let mut completed=0;
    let mut entries=0u64;
    for (ordinal,(toc,table)) in tables.iter().zip(indexed).enumerate(){
        let data=toc.with_extension("cache");
        let name=archive_name(toc,ordinal,&mut names);
        let directory=output.join(&name);
        let toc_name=toc.file_name().ok_or("missing TOC filename")?;
        let data_name=data.file_name().ok_or("missing data filename")?;
        let mut row=json!({"toc":toc_name.to_string_lossy(),"data":data_name.to_string_lossy(),"directory":name});
        let result=match table{
            Ok(table)=>export_entries(toc,&data,&directory,&table,&mut progress),
            Err(error)=>Err(error.into()),
        };
        match result{
            Ok(report)=>{
                completed+=1;
                entries+=report["entry_count"].as_u64().unwrap_or(0);
                row["status"]=json!("exported");
                row["entry_count"]=report["entry_count"].clone();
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
        "completed_archives":completed,"failed_archives":tables.len()-completed,"entry_count":entries,"archives":rows});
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

/// Copy an already completed ordinal export into a new named tree, checking
/// each payload against the original manifest without opening the archives.
pub fn reorganize(source:&Path,output:&Path)->Result<Value>{
    check_source(source,true)?;
    let mut report=read_manifest(&source.join("manifest.json"))?;
    if report["version"]!=1||report["complete"]!=true{return Err("expected a completed version 1 directory export".into());}
    let expected_entries=report["entry_count"].as_u64().ok_or("missing export entry count")?;
    let archives=report["archives"].as_array_mut().ok_or("missing archives")?;
    let mut tables=Vec::with_capacity(archives.len());
    let mut total_entries=0u64;
    let mut total_bytes=0u64;
    for (i,archive) in archives.iter().enumerate(){
        let directory=format!("archive-{i:04}");
        if archive["directory"]!=directory||archive["status"]!="exported"{return Err("unexpected legacy archive directory".into());}
        let input=source.join(directory);
        check_source(&input,true)?;
        check_source(&input.join("entries"),true)?;
        let table=read_manifest(&input.join("manifest.json"))?;
        if table["version"]!=1{return Err("unexpected legacy archive version".into());}
        let rows=table["entries"].as_array().ok_or("missing entries")?;
        if table["entry_count"]!=rows.len()||archive["entry_count"]!=rows.len(){return Err("inconsistent legacy entry count".into());}
        for (ordinal,row) in rows.iter().enumerate(){
            if row["ordinal"]!=ordinal||row["file"]!=format!("entries/{ordinal:08}.bin")||
                row["path"].as_str().is_none()||row["sha256"].as_str().is_none(){
                return Err("invalid legacy entry manifest".into());
            }
            total_bytes=total_bytes.checked_add(row["size"].as_u64().ok_or("missing entry size")?).ok_or("entry sizes overflow")?;
        }
        total_entries+=rows.len() as u64;
        tables.push((input,table));
    }
    if total_entries!=expected_entries{return Err("inconsistent legacy export entry count".into());}
    fs::create_dir(output)?;
    let mut progress=Progress::new(total_entries,total_bytes,archives.len());
    let mut used=BTreeSet::new();
    for (i,(archive,(input,mut table))) in archives.iter_mut().zip(tables).enumerate(){
        let toc=archive["toc"].as_str().ok_or("missing TOC filename")?;
        let name=archive_name(Path::new(toc),i,&mut used);
        let destination=output.join(&name);
        fs::create_dir(&destination)?;
        let mut planner=PathPlanner::default();
        for (ordinal,row) in table["entries"].as_array_mut().unwrap().iter_mut().enumerate(){
            let relative=planner.entry(row["path"].as_str().unwrap(),ordinal);
            let path=input.join(format!("entries/{ordinal:08}.bin"));
            check_source(&path,false)?;
            let mut reader=BufReader::new(File::open(path)?);
            let mut writer=DigestWriter{writer:BufWriter::new(output_file(&destination,&relative)?),digest:Sha256::new(),progress:&mut progress};
            let size=io::copy(&mut reader,&mut writer)?;
            writer.flush()?;
            if row["size"]!=size||row["sha256"]!=format!("{:x}",writer.digest.finalize()){
                return Err(format!("legacy entry {i}:{ordinal} differs from its manifest").into());
            }
            row["file"]=json!(relative);
            progress.entry();
        }
        report_paths(&mut table);
        crate::write_report(&destination.join("manifest.json"),&table)?;
        archive["directory"]=json!(name);
        progress.archive();
    }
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
        assert_eq!(fs::read(output.join("unmapped/00000000.bin")).unwrap(),b"AAAAAA");
        assert_eq!(fs::read(output.join("unmapped/00000001.bin")).unwrap(),b"raw");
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
        assert_eq!(fs::read(output.join("a/files/example")).unwrap(),b"abc");
        assert!(output.join("manifest.json").is_file());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn logical_paths_handle_case_collisions_and_invalid_components(){
        let mut planner=PathPlanner::default();
        assert_eq!(planner.entry("/Example/Texture.dds",0),"files/Example/Texture.dds");
        assert_eq!(planner.entry("example/texture.DDS",1),"unmapped/00000001.bin");
        assert_eq!(planner.entry("Example",2),"unmapped/00000002.bin");
        assert_eq!(planner.entry("Example/Texture.dds/child",3),"unmapped/00000003.bin");
        for (i,path) in ["../bad","//root","C:/root","x/CON.txt","x/LPT¹","x/trailing.","x//y"].iter().enumerate(){
            assert_eq!(planner.entry(path,i+4),format!("unmapped/{:08}.bin",i+4));
        }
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
        assert_eq!(report["version"],2);
        assert_eq!(fs::read(output.join("B.Test/files/Example/Test.dat")).unwrap(),b"abc");
        assert_eq!(fs::read(archive.join("entries/00000000.bin")).unwrap(),b"abc");
        fs::write(archive.join("entries/00000000.bin"),b"bad").unwrap();
        assert!(reorganize(&source,&root.join("bad")).is_err());
        assert!(!root.join("bad/manifest.json").exists());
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
