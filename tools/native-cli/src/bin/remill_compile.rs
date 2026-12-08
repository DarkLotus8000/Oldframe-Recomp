use oldframe_tools::{remill_compile,report_cache,write_compact_report,write_report};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,env,fs,path::{Path,PathBuf},sync::atomic::{AtomicUsize,Ordering},time::Instant};

fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}

struct Artifact<'a>{
    bitcode:&'a str,
    bitcode_sha:&'a str,
    object:&'a str,
    object_sha:&'a str,
    object_bytes:u64,
}

// The complete receipt binds the previous report to the exact compiler,
// tools, frontier, audit and scope. Check every selected artifact again;
// the per-object receipts are only needed on the resumable fallback path.
fn artifacts<'a>(input:&'a Value,audit:&'a Value,report:&'a Value)->Option<Vec<Artifact<'a>>>{
    if input["executable_sha256"]!=audit["executable_sha256"]||
        input["executable_sha256"]!=report["executable_sha256"]{return None;}
    let mut paths=BTreeMap::new();
    for (field,kind) in [("outside_instructions","instruction"),("blocks","block")]{
        for row in input[field].as_array()?{
            if row["status"]=="failed"{continue;}
            let key=(kind,row["start"].as_u64()?,row["end"].as_u64()?);
            let path=row["bitcode"].as_str()?;
            if paths.insert(key,path).is_some_and(|previous|previous!=path){return None;}
        }
    }
    let mut verified=BTreeMap::new();
    for row in audit["entries"].as_array()?{
        if row["llvm_status"]!="verified"{continue;}
        let key=(row["start"].as_u64()?,row["end"].as_u64()?,row["bitcode"].as_str()?);
        let hash=row["artifact_sha256"].as_str()?;
        if verified.insert(key,hash).is_some_and(|previous|previous!=hash){return None;}
    }
    let entries=report["entries"].as_array()?;
    if report["summary"]["selected_artifacts"].as_u64()?!=entries.len() as u64{return None;}
    entries.iter().map(|row|{
        if row["status"]!="reused"||row["object_format"]!="COFF-x86"{return None;}
        let (start,end)=(row["start"].as_u64()?,row["end"].as_u64()?);
        let bitcode=*paths.get(&(row["kind"].as_str()?,start,end))?;
        let bitcode_sha=*verified.get(&(start,end,bitcode))?;
        Some(Artifact{bitcode,bitcode_sha,object:row["object"].as_str()?,
            object_sha:row["object_sha256"].as_str()?,object_bytes:row["object_bytes"].as_u64()?})
    }).collect()
}

fn artifacts_match(rows:&[Artifact<'_>],directory:&Path,output:&Path,workers:usize)->bool{
    let check=|row:&Artifact<'_>|{
        let Ok(bitcode)=fs::read(directory.join(row.bitcode))else{return false;};
        if digest(&bitcode)!=row.bitcode_sha{return false;}
        fs::read(output.join(row.object)).is_ok_and(|object|
            object.len() as u64==row.object_bytes&&remill_compile::object_format(&object)=="COFF-x86"&&
            digest(&object)==row.object_sha)
    };
    let workers=workers.max(1).min(rows.len());
    if workers<=1{return rows.iter().all(check);}
    let cursor=AtomicUsize::new(0);
    std::thread::scope(|scope|{
        let handles:Vec<_>=(0..workers).map(|_|{
            let (cursor,check)=(&cursor,&check);
            scope.spawn(move||loop{
                let start=cursor.fetch_add(16,Ordering::Relaxed);
                if start>=rows.len(){return true;}
                if !rows[start..(start+16).min(rows.len())].iter().all(check){return false;}
            })
        }).collect();
        let mut valid=true;
        for handle in handles{valid&=handle.join().unwrap_or(false);}
        valid
    })
}

fn receipt_matches(receipt:&Value,key:&str,bytes:&[u8])->bool{
    receipt["key"]==key&&receipt["report_sha256"]==digest(bytes)
}

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let mut manifest = Path::new("target").join("remill-frontier").join("manifest.json");
    let mut audit = Path::new("target").join("remill-audit.json");
    let mut output = Path::new("target").join("remill-objects");
    let mut llc = None;
    let mut nm = None;
    let mut compare = None;
    let mut reuse_report=false;
    let mut limit = 64;
    let mut workers = std::thread::available_parallelism().map_or(1,usize::from);
    while let Some(flag) = args.next() {
        if flag=="--reuse-report"{reuse_report=true;continue;}
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--manifest") => manifest = value.into(),
            Some("--audit") => audit = value.into(),
            Some("--output") => output = value.into(),
            Some("--llc") => llc = Some(PathBuf::from(value)),
            Some("--nm") => nm = Some(PathBuf::from(value)),
            Some("--compare") => compare = Some(PathBuf::from(value)),
            Some("--limit") => limit = value.to_str().ok_or("invalid limit")?.parse()?,
            Some("--workers") => workers = value.to_str().ok_or("invalid workers")?.parse()?,
            _ => return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let input_bytes=fs::read(&manifest)?;
    let audit_bytes=fs::read(audit)?;
    let input:Value=serde_json::from_slice(&input_bytes)?;
    let audit:Value=serde_json::from_slice(&audit_bytes)?;
    let opt = audit["summary"]["llvm_opt"].as_str().map(Path::new);
    let llc = llc.or_else(|| remill_compile::find_tool("llc",opt)).filter(|p| p.is_file()).ok_or("LLVM llc not found")?;
    let nm = nm.or_else(|| remill_compile::find_tool("llvm-nm",opt)).filter(|p| p.is_file()).ok_or("llvm-nm not found")?;
    let _writer=oldframe_tools::lock_output(&output)?;
    let path = output.join("manifest.json");
    let directory=manifest.parent().unwrap_or(Path::new("."));
    let stamp=output.join("complete-report.json");
    let key=if reuse_report&&compare.is_none(){
        let options=serde_json::to_vec(&(directory,&output,&llc,&nm,limit))?;
        Some(report_cache::key(&[&input_bytes,&audit_bytes,&options,&fs::read(&llc)?,&fs::read(&nm)?])?)
    }else{None};
    drop(input_bytes);
    drop(audit_bytes);
    let previous_bytes=fs::read(&path).unwrap_or_default();
    let mut previous:Value=serde_json::from_slice(&previous_bytes).unwrap_or_default();
    let complete=key.as_deref().is_some_and(|key|{
        let receipt:Value=fs::read(&stamp).ok().and_then(|bytes|serde_json::from_slice(&bytes).ok()).unwrap_or_default();
        receipt_matches(&receipt,key,&previous_bytes)&&artifacts(&input,&audit,&previous)
            .is_some_and(|rows|artifacts_match(&rows,directory,&output,workers))
    });
    drop(previous_bytes);
    let report=if complete{
        println!("LLVM objects: reused complete content-checked report");
        previous
    }else{
        let cached=match previous.as_object_mut().and_then(|report|report.remove("objects")){
            Some(Value::Object(rows))=>rows,
            _=>Default::default(),
        };
        drop(previous);
        remill_compile::compile(&input,&audit,directory,&output,&llc,&nm,cached,limit,workers)?
    };
    if let Some(reference) = compare {
        let expected: Value = serde_json::from_slice(&fs::read(reference)?)?;
        let count = report["entries"].as_array().unwrap().len();
        let expected = remill_compile::comparable(expected,count)?;
        let actual = remill_compile::comparable(report.clone(),count)?;
        if expected != actual {
            if let Some(i) = expected["entries"].as_array().unwrap().iter().zip(actual["entries"].as_array().unwrap()).position(|(a,b)| a != b) {
                eprintln!("First differing object {i}: reference {}, Rust {}",expected["entries"][i],actual["entries"][i]);
            }
            eprintln!("reference summary: {}\nRust summary: {}",expected["summary"],actual["summary"]);
            return Err("Remill object report mismatch".into());
        }
        println!("Rust/reference Remill compile: MATCH");
    }
    if !complete{
        write_compact_report(&path,&report)?;
        if let Some(key)=key.filter(|_|artifacts(&input,&audit,&report).is_some()){
            write_report(&stamp,&json!({"key":key,"report_sha256":digest(&fs::read(&path)?)}))?;
        }
    }
    if env::var("OLDFRAME_COMPACT_LOG").ok().as_deref()==Some("1"){
        let mut summary=report["summary"].clone();
        if let Some(fields)=summary.as_object_mut(){
            fields.remove("top_repeated_definitions");
            fields.remove("top_undefined_symbols");
        }
        println!("{}",serde_json::to_string(&summary)?);
        println!("Full LLVM object report: {}",oldframe_tools::logging::path_text(&path));
    }else{
        println!("{}",serde_json::to_string_pretty(&report["summary"])?);
    }
    println!("Elapsed: {:.3}s",started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn complete_receipt_binds_report_and_key(){
        let bytes=b"report";
        let receipt=json!({"key":"key","report_sha256":digest(bytes)});
        assert!(receipt_matches(&receipt,"key",bytes));
        assert!(!receipt_matches(&receipt,"other",bytes));
        assert!(!receipt_matches(&receipt,"key",b"changed"));
    }

    #[test]
    fn complete_reuse_checks_every_bitcode_and_object(){
        let directory=oldframe_tools::test_scratch("complete-object-report");
        let bitcode=b"BC\xc0\xdebody";
        let mut object=[0u8;20];
        object[..2].copy_from_slice(&0x14cu16.to_le_bytes());
        fs::write(directory.join("a.bc"),bitcode).unwrap();
        fs::write(directory.join("a.obj"),object).unwrap();
        let input=json!({"executable_sha256":"image","outside_instructions":[],"blocks":[
            {"start":1,"end":2,"bitcode":"a.bc","status":"generated"}]});
        let audit=json!({"executable_sha256":"image","entries":[{"start":1,"end":2,"bitcode":"a.bc",
            "llvm_status":"verified","artifact_sha256":digest(bitcode)}]});
        let report=json!({"executable_sha256":"image","summary":{"selected_artifacts":1},"entries":[
            {"start":1,"end":2,"kind":"block","status":"reused","object":"a.obj","object_format":"COFF-x86",
            "object_sha256":digest(&object),"object_bytes":object.len()}]});
        let rows=artifacts(&input,&audit,&report).unwrap();
        assert!(artifacts_match(&rows,&directory,&directory,1));
        assert!(artifacts_match(&rows,&directory,&directory,12));
        object[19]=1;
        fs::write(directory.join("a.obj"),object).unwrap();
        assert!(!artifacts_match(&rows,&directory,&directory,12));
        object[19]=0;
        fs::write(directory.join("a.obj"),object).unwrap();
        fs::write(directory.join("a.bc"),b"BC\xc0\xdechanged").unwrap();
        assert!(!artifacts_match(&rows,&directory,&directory,12));
        fs::remove_file(directory.join("a.bc")).unwrap();
        assert!(!artifacts_match(&rows,&directory,&directory,12));
        let mut damaged=report.clone();
        damaged["entries"][0]["status"]=json!("compiled");
        assert!(artifacts(&input,&audit,&damaged).is_none());
        damaged=report.clone();
        damaged["entries"][0]["start"]=json!(3);
        assert!(artifacts(&input,&audit,&damaged).is_none());
        damaged=report.clone();
        damaged["summary"]["selected_artifacts"]=json!(2);
        assert!(artifacts(&input,&audit,&damaged).is_none());
    }
}
