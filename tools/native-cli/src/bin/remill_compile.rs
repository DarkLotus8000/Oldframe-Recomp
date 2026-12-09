use oldframe_tools::{remill_compile,report_cache,write_compact_report,write_report};
use oldframe_tools::report_cache::digest_matches;
use serde::Deserialize;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{HashMap,HashSet},env,fs,io::Read,path::{Path,PathBuf},sync::atomic::{AtomicBool,AtomicUsize,Ordering},time::Instant};

fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}

struct Artifact<'a>{
    bitcode:&'a str,
    bitcode_sha:&'a str,
    object:&'a str,
    object_sha:&'a str,
    object_bytes:u64,
}

// Deserialize only the fields needed by the complete-hit path. In particular,
// do not allocate the duplicate object cache or thousands of symbol arrays.
#[derive(Deserialize)]
struct AuditView{
    executable_sha256:String,
    summary:Value,
    entries:Vec<AuditEntry>,
}
#[derive(Deserialize)]
struct AuditEntry{
    start:u64,end:u64,
    #[serde(default)]
    llvm_status:Option<String>,
    #[serde(default)]
    bitcode:Option<String>,
    #[serde(default)]
    artifact_sha256:Option<String>,
}
#[derive(Deserialize)]
struct FrontierView{
    executable_sha256:String,
    blocks:Vec<FrontierEntry>,
    outside_instructions:Vec<FrontierEntry>,
}
#[derive(Deserialize)]
struct FrontierEntry{
    start:u64,end:u64,status:String,
    #[serde(default)]
    bitcode:Option<String>,
    #[serde(default)]
    blockers:Value,
}
#[derive(Deserialize)]
struct ObjectView{
    executable_sha256:String,
    summary:Value,
    entries:Vec<ObjectEntry>,
}
#[derive(Deserialize)]
struct ObjectEntry{
    start:u64,end:u64,kind:String,status:String,
    #[serde(default)]
    object_format:Option<String>,
    #[serde(default)]
    object:Option<String>,
    #[serde(default)]
    object_sha256:Option<String>,
    #[serde(default)]
    object_bytes:Option<u64>,
}

// The complete receipt binds the previous report to the exact compiler,
// tools, frontier, audit and scope. Check every selected artifact again;
// the per-object receipts are only needed on the resumable fallback path.
fn artifacts<'a>(input:&'a FrontierView,audit:&'a AuditView,report:&'a ObjectView)->Option<Vec<Artifact<'a>>>{
    if input.executable_sha256!=audit.executable_sha256||
        input.executable_sha256!=report.executable_sha256{return None;}
    let mut paths=HashMap::with_capacity(input.outside_instructions.len()+input.blocks.len());
    for (entries,kind) in [(&input.outside_instructions,"instruction"),(&input.blocks,"block")]{
        for row in entries{
            if row.status=="failed"{continue;}
            let key=(kind,row.start,row.end);
            let path=row.bitcode.as_deref()?;
            if paths.insert(key,path).is_some_and(|previous|previous!=path){return None;}
        }
    }
    let mut verified=HashMap::with_capacity(audit.entries.len());
    for row in &audit.entries{
        if row.llvm_status.as_deref()!=Some("verified"){continue;}
        let key=(row.start,row.end,row.bitcode.as_deref()?);
        let hash=row.artifact_sha256.as_deref()?;
        if verified.insert(key,hash).is_some_and(|previous|previous!=hash){return None;}
    }
    if report.summary["selected_artifacts"].as_u64()?!=report.entries.len() as u64{return None;}
    let mut selected=HashSet::with_capacity(report.entries.len());
    report.entries.iter().map(|row|{
        if !matches!(row.status.as_str(),"compiled"|"reused")||row.object_format.as_deref()!=Some("COFF-x86"){return None;}
        let bitcode=*paths.get(&(row.kind.as_str(),row.start,row.end))?;
        // Compilation selects each bitcode path once, even if the frontier
        // contains multiple references. A duplicate cannot stand in for a missing object.
        if !selected.insert(bitcode){return None;}
        let bitcode_sha=*verified.get(&(row.start,row.end,bitcode))?;
        Some(Artifact{bitcode,bitcode_sha,object:row.object.as_deref()?,
            object_sha:row.object_sha256.as_deref()?,object_bytes:row.object_bytes?})
    }).collect()
}

fn complete_summary(input:&[u8],audit:&AuditView,report:&[u8],directory:&Path,output:&Path,workers:usize)->Option<Value>{
    // Parse the two independent inventories concurrently without exceeding
    // the worker budget.
    let (input,report):(FrontierView,ObjectView)=if workers>1{
        std::thread::scope(|scope|{
            let input=scope.spawn(||serde_json::from_slice::<FrontierView>(input));
            let report=serde_json::from_slice::<ObjectView>(report).ok()?;
            Some((input.join().ok()?.ok()?,report))
        })?
    }else{
        (serde_json::from_slice(input).ok()?,serde_json::from_slice(report).ok()?)
    };
    let rows=artifacts(&input,audit,&report)?;
    if !artifacts_match(&rows,directory,output,workers){return None;}
    let count=rows.len();
    drop(rows);
    let mut summary=report.summary;
    // The persisted report records the original compilation. Only the
    // current console summary describes this complete reuse operation.
    summary["statuses"]=json!({"reused":count});
    Some(summary)
}

fn artifacts_match(rows:&[Artifact<'_>],directory:&Path,output:&Path,workers:usize)->bool{
    // Each worker reuses a single buffer across both artifact kinds. Small
    // files no longer require a new allocation and zeroing on every read.
    let read=|path:&Path,buffer:&mut Vec<u8>|{
        buffer.clear();
        fs::File::open(path).and_then(|mut file|file.read_to_end(buffer)).is_ok()
    };
    let check=|row:&Artifact<'_>,buffer:&mut Vec<u8>|{
        if !read(&directory.join(row.bitcode),buffer)||!digest_matches(buffer,row.bitcode_sha){return false;}
        read(&output.join(row.object),buffer)&&
            buffer.len() as u64==row.object_bytes&&remill_compile::object_format(buffer)=="COFF-x86"&&
            digest_matches(buffer,row.object_sha)
    };
    // Keep nearby hash-directory entries together instead of following the
    // semantic priority order, which scatters reads over the artifact tree.
    let mut ordered: Vec<_> = rows.iter().collect();
    ordered.sort_unstable_by_key(|row| row.bitcode);
    let rows = ordered.as_slice();
    let workers=workers.max(1).min(rows.len());
    if workers<=1{
        let mut buffer=Vec::new();
        return rows.iter().all(|row|check(row,&mut buffer));
    }
    let cursor=AtomicUsize::new(0);
    let cancelled=AtomicBool::new(false);
    let verify=||{
        let mut buffer=Vec::new();
        while !cancelled.load(Ordering::Relaxed){
            let start=cursor.fetch_add(16,Ordering::Relaxed);
            if start>=rows.len(){return true;}
            if !rows[start..(start+16).min(rows.len())].iter().all(|row|check(row,&mut buffer)){
                cancelled.store(true,Ordering::Relaxed);
                return false;
            }
        }
        false
    };
    std::thread::scope(|scope|{
        let handles:Vec<_>=(1..workers).map(|_|scope.spawn(&verify)).collect();
        let mut valid=verify();
        for handle in handles{valid&=handle.join().unwrap_or(false);}
        valid
    })
}

// Bind the object report to the ordered inputs that actually affect compilation.
// Frontier generation/reuse status and elapsed time are bookkeeping only.
fn compilation_inputs(input: &FrontierView, audit: &AuditView) -> Result<[u8; 32], serde_json::Error> {
    let project = |rows: &[FrontierEntry]| -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&rows.iter().map(|row|
            (row.start, row.end, row.status == "failed", &row.bitcode, &row.blockers)
        ).collect::<Vec<_>>())
    };
    let mut hash = Sha256::new();
    for identity in [&input.executable_sha256, &audit.executable_sha256] {
        hash.update(Sha256::digest(identity.as_bytes()));
    }
    hash.update(Sha256::digest(project(&input.outside_instructions)?));
    hash.update(Sha256::digest(project(&input.blocks)?));
    hash.update(Sha256::digest(serde_json::to_vec(&audit.entries.iter().map(|row|
        (row.start, row.end, &row.llvm_status, &row.bitcode, &row.artifact_sha256)
    ).collect::<Vec<_>>())?));
    Ok(hash.finalize().into())
}

fn compilation_key(inputs: impl IntoIterator<Item = [u8; 32]>) -> String {
    let mut hash = Sha256::new();
    // Exact implementation/compiler identities rather than the entire linked
    // executable, which also changes when unrelated instruction probes change.
    for source in [
        env!("OLDFRAME_REFERENCE_BUILD").as_bytes(),
        include_bytes!("remill_compile.rs").as_slice(),
        include_bytes!("../remill_compile.rs"),
        include_bytes!("../remill_audit.rs"),
        include_bytes!("../remill_frontier.rs"),
        include_bytes!("../llvm_cache_identity.rs"),
        include_bytes!("../report_cache.rs"),
        include_bytes!("../lib.rs"),
        include_bytes!("../../build.rs"),
        include_bytes!("../../Cargo.toml"),
        include_bytes!("../../Cargo.lock"),
    ] {
        hash.update(Sha256::digest(source));
    }
    for input in inputs { hash.update(input); }
    format!("{:x}", hash.finalize())
}

#[cfg(test)]
fn receipt_matches(receipt:&Value,key:&str,bytes:&[u8])->bool{
    receipt["key"]==key&&receipt["report_sha256"].as_str().is_some_and(|hash|digest_matches(bytes,hash))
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
    let mut workers=oldframe_tools::available_workers();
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
    let inputs=oldframe_tools::ir_generation_cache::parallel_map(&[&manifest,&audit],workers,|path|
        fs::read(path).map_err(|error|error.to_string()))?;
    let [input_bytes,audit_bytes]:[Vec<u8>;2]=inputs.try_into().map_err(|_|"incomplete object inputs")?;
    let audit_view:AuditView=serde_json::from_slice(&audit_bytes)?;
    let opt = audit_view.summary["llvm_opt"].as_str().map(Path::new);
    let llc = llc.or_else(|| remill_compile::find_tool("llc",opt)).filter(|p| p.is_file()).ok_or("LLVM llc not found")?;
    let nm = nm.or_else(|| remill_compile::find_tool("llvm-nm",opt)).filter(|p| p.is_file()).ok_or("llvm-nm not found")?;
    let _writer=oldframe_tools::lock_output(&output)?;
    let path = output.join("manifest.json");
    let directory=manifest.parent().unwrap_or(Path::new("."));
    let stamp=output.join("complete-report.json");
    let (key,previous_bytes)=if reuse_report&&compare.is_none(){
        let options=serde_json::to_vec(&(directory,&output,&llc,&nm,limit))?;
        // Read the previous report alongside the independent receipt hashes.
        // Do not create an additional worker beyond the assigned budget.
        let results=oldframe_tools::ir_generation_cache::parallel_map(&[0,1,2,3,4],workers,|kind|{
            let hash:[u8;32]=match kind{
                0=>{
                    let input: FrontierView = serde_json::from_slice(&input_bytes).map_err(|error|error.to_string())?;
                    compilation_inputs(&input, &audit_view).map_err(|error|error.to_string())?
                }
                1=>Sha256::digest(&options).into(),
                2=>report_cache::file_digest(&llc).map_err(|error|error.to_string())?,
                3=>report_cache::file_digest(&nm).map_err(|error|error.to_string())?,
                _=>return Ok((None,fs::read(&path).unwrap_or_default())),
            };
            Ok((Some(hash),Vec::new()))
        })?;
        let mut digests=Vec::with_capacity(4);
        let mut previous=Vec::new();
        for (hash,bytes) in results{
            if let Some(hash)=hash{digests.push(hash);}else{previous=bytes;}
        }
        (Some(compilation_key(digests)),previous)
    }else{(None,fs::read(&path).unwrap_or_default())};
    let previous_receipt: Option<Value> = fs::read(&stamp).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let trusted_report = previous_receipt.as_ref().is_some_and(|receipt|
        receipt["report_sha256"].as_str().is_some_and(|hash| digest_matches(&previous_bytes, hash)));
    let summary=key.as_deref().and_then(|key|{
        if !trusted_report || previous_receipt.as_ref()?["key"] != key { return None; }
        complete_summary(&input_bytes,&audit_view,&previous_bytes,directory,&output,workers)
    });
    drop(audit_view);
    let complete=summary.is_some();
    let report=if let Some(summary)=summary{
        drop(input_bytes);
        drop(audit_bytes);
        drop(previous_bytes);
        println!("LLVM objects: reused complete content-checked report");
        json!({"summary":summary})
    }else{
        #[derive(Deserialize)]
        struct Previous{
            objects:serde_json::Map<String,Value>,
        }
        let parse_cached=|bytes:Vec<u8>|serde_json::from_slice::<Previous>(&bytes).map(|report|report.objects).unwrap_or_default();
        let parse=|bytes:Vec<u8>|serde_json::from_slice::<Value>(&bytes);
        let (input,audit,cached)=if workers>=2{
            std::thread::scope(|scope|->Result<_,serde_json::Error>{
                let audit=scope.spawn(move||parse(audit_bytes));
                if workers>=3{
                    let cached=scope.spawn(move||parse_cached(previous_bytes));
                    let input=parse(input_bytes)?;
                    Ok((input,audit.join().unwrap()?,cached.join().unwrap()))
                }else{
                    let input=parse(input_bytes)?;
                    let cached=parse_cached(previous_bytes);
                    Ok((input,audit.join().unwrap()?,cached))
                }
            })?
        }else{(parse(input_bytes)?,parse(audit_bytes)?,parse_cached(previous_bytes))};
        remill_compile::compile(&input,&audit,directory,&output,&llc,&nm,cached,limit,workers,trusted_report)?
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
        let bytes=write_compact_report(&path,&report)?;
        if let Some(key)=key.filter(|_|report["entries"].as_array().is_some_and(|rows|
            rows.iter().all(|row|matches!(row["status"].as_str(),Some("compiled"|"reused"))&&row["object_format"]=="COFF-x86"))){
            write_report(&stamp,&json!({"key":key,"report_sha256":digest(&bytes)}))?;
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
    fn allocation_free_digest_comparison_checks_every_nibble(){
        let bytes=b"fixture artifact";
        let hash=digest(bytes);
        assert!(digest_matches(bytes,&hash));
        assert!(!digest_matches(bytes,&hash.to_uppercase()));
        assert!(!digest_matches(bytes,&hash[..63]));
        for index in 0..64{
            let mut changed=hash.as_bytes().to_vec();
            changed[index]=if changed[index]==b'0'{b'1'}else{b'0'};
            assert!(!digest_matches(bytes,std::str::from_utf8(&changed).unwrap()));
        }
        assert!(!digest_matches(b"changed",&hash));
    }

    #[test]
    fn compilation_projection_ignores_only_unrelated_bookkeeping() {
        let mut frontier = json!({"executable_sha256":"image","outside_instructions":[],"blocks":[
            {"start":1,"end":2,"bitcode":"a.bc","status":"generated","blockers":["fld"]}]});
        let mut audit = json!({"executable_sha256":"image","summary":{},"entries":[
            {"start":1,"end":2,"bitcode":"a.bc","llvm_status":"verified","artifact_sha256":"digest"}]});
        let identity = |frontier: &Value, audit: &Value| compilation_inputs(
            &serde_json::from_value(frontier.clone()).unwrap(),
            &serde_json::from_value(audit.clone()).unwrap()).unwrap();
        let original = identity(&frontier, &audit);
        frontier["blocks"][0]["status"] = json!("reused");
        frontier["elapsed_seconds"] = json!(123);
        audit["summary"]["elapsed_seconds"] = json!(456);
        assert_eq!(identity(&frontier, &audit), original);
        frontier["blocks"][0]["blockers"] = json!(["call"]);
        assert_ne!(identity(&frontier, &audit), original);
        frontier["blocks"][0]["blockers"] = json!(["fld"]);
        frontier["blocks"][0]["status"] = json!("failed");
        assert_ne!(identity(&frontier, &audit), original);
        frontier["blocks"][0]["status"] = json!("reused");
        audit["entries"][0]["artifact_sha256"] = json!("changed");
        assert_ne!(identity(&frontier, &audit), original);
    }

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
        let audit=json!({"executable_sha256":"image","summary":{},"entries":[{"start":1,"end":2,"bitcode":"a.bc",
            "llvm_status":"verified","artifact_sha256":digest(bitcode)}]});
        let report=json!({"executable_sha256":"image","summary":{"selected_artifacts":1,"statuses":{"reused":1}},"entries":[
            {"start":1,"end":2,"kind":"block","status":"reused","object":"a.obj","object_format":"COFF-x86",
            "object_sha256":digest(&object),"object_bytes":object.len()}]});
        let input_view:FrontierView=serde_json::from_value(input.clone()).unwrap();
        let audit_view:AuditView=serde_json::from_value(audit.clone()).unwrap();
        let report_view:ObjectView=serde_json::from_value(report.clone()).unwrap();
        let rows=artifacts(&input_view,&audit_view,&report_view).unwrap();
        let input_bytes=serde_json::to_vec(&input).unwrap();
        let report_bytes=serde_json::to_vec(&report).unwrap();
        assert_eq!(complete_summary(&input_bytes,&audit_view,&report_bytes,&directory,&directory,12),Some(report["summary"].clone()));
        assert_eq!(complete_summary(&input_bytes,&audit_view,&report_bytes,&directory,&directory,1),
            complete_summary(&input_bytes,&audit_view,&report_bytes,&directory,&directory,12));
        assert!(complete_summary(b"{",&audit_view,&report_bytes,&directory,&directory,12).is_none());
        assert!(complete_summary(&input_bytes,&audit_view,b"{",&directory,&directory,12).is_none());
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
        let mut fresh=report.clone();
        fresh["entries"][0]["status"]=json!("compiled");
        fresh["summary"]["statuses"]=json!({"compiled":1});
        let valid=|value:Value|{let view:ObjectView=serde_json::from_value(value).unwrap();artifacts(&input_view,&audit_view,&view).is_some()};
        assert!(valid(fresh));
        let mut damaged=report.clone();
        let duplicate=damaged["entries"][0].clone();
        damaged["entries"].as_array_mut().unwrap().push(duplicate);
        damaged["summary"]["selected_artifacts"]=json!(2);
        assert!(!valid(damaged));
        let mut damaged=report.clone();
        damaged["entries"][0]["status"]=json!("not_llvm_verified");
        assert!(!valid(damaged));
        damaged=report.clone();
        damaged["entries"][0]["start"]=json!(3);
        assert!(!valid(damaged));
        damaged=report.clone();
        damaged["summary"]["selected_artifacts"]=json!(2);
        assert!(!valid(damaged));
    }
}
