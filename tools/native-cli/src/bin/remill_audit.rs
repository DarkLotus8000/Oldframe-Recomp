use oldframe_tools::{remill_audit,report_cache,write_compact_report,write_report};
use oldframe_tools::report_cache::digest_matches;
use serde::Deserialize;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{env,fs,io::Read,path::{Path,PathBuf},sync::atomic::{AtomicBool,AtomicUsize,Ordering},time::Instant};

#[derive(Deserialize)]
struct CompleteAudit{
    summary:Value,
    entries:Vec<AuditArtifact>,
}

#[derive(Deserialize)]
struct AuditArtifact{
    bitcode:String,
    artifact_sha256:String,
    artifact_status:String,
    llvm_status:String,
    reused_inspection:bool,
}

fn complete_inventory(report:&CompleteAudit)->bool{
    let count=report.entries.len() as u64;
    report.summary["audited_entries"]==count&&
        report.summary["reused_llvm_inspections"]==report.entries.iter().filter(|row|row.reused_inspection).count()&&
        report.entries.iter().all(|row|row.artifact_status=="input_key_and_header_match"&&row.llvm_status=="verified")
}

fn complete_report(report:&Value)->bool{
    let Some(rows)=report["entries"].as_array()else{return false;};
    report["summary"]["audited_entries"]==rows.len()&&
        report["summary"]["reused_llvm_inspections"]==rows.iter().filter(|row|row["reused_inspection"]==true).count()&&
        rows.iter().all(|row|row["artifact_status"]=="input_key_and_header_match"&&row["llvm_status"]=="verified"&&
            row["bitcode"].is_string()&&row["artifact_sha256"].is_string()&&row["reused_inspection"].is_boolean())
}

fn artifact_matches(row:&AuditArtifact,directory:&Path,bytes:&mut Vec<u8>)->bool{
    bytes.clear();
    fs::File::open(directory.join(&row.bitcode)).and_then(|mut file|file.read_to_end(bytes)).is_ok()&&
        bytes.len()>4&&(bytes.starts_with(b"BC\xc0\xde")||bytes.starts_with(b"\xde\xc0\x17\x0b"))&&
        digest_matches(bytes,&row.artifact_sha256)
}

fn complete_summary(report:&[u8],receipt:&Value,key:&str,directory:&Path,workers:usize)->Option<Value>{
    if receipt["key"]!=key||!receipt["report_sha256"].as_str().is_some_and(|hash|digest_matches(report,hash)){return None;}
    let report:CompleteAudit=serde_json::from_slice(report).ok()?;
    if !complete_inventory(&report){return None;}
    let mut rows: Vec<_> = report.entries.iter().collect();
    if std::env::var("OLDFRAME_ARTIFACT_READ_ORDER").as_deref() != Ok("candidate") {
        rows.sort_unstable_by(|a,b| a.bitcode.cmp(&b.bitcode));
    }
    let workers=oldframe_tools::ir_generation_cache::artifact_io_workers(workers).min(rows.len());
    let valid=if workers<=1{
        let mut bytes=Vec::new();
        rows.iter().all(|row|artifact_matches(row,directory,&mut bytes))
    }else{
        let cursor=AtomicUsize::new(0);
        let cancelled=AtomicBool::new(false);
        let verify=||{
            let mut bytes=Vec::new();
            while !cancelled.load(Ordering::Relaxed){
                let start=cursor.fetch_add(64,Ordering::Relaxed);
                if start>=rows.len(){return true;}
                if !rows[start..(start+64).min(rows.len())].iter().all(|row|artifact_matches(row,directory,&mut bytes)){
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
    };
    if !valid{return None;}
    let mut summary=report.summary;
    summary["reused_llvm_inspections"]=json!(summary["audited_entries"]);
    Some(summary)
}

// Audit output depends on the executable and ordered artifact inputs, not
// on selection keys, elapsed time, reuse counters or blocker descriptions.
fn audit_inputs(manifest: &Value) -> Result<[u8;32], Box<dyn std::error::Error>> {
    let mut hash = Sha256::new();
    for field in ["executable_sha256", "remill_sha256"] {
        hash.update(Sha256::digest(serde_json::to_vec(&manifest[field])?));
    }
    for field in ["blocks", "outside_instructions"] {
        let rows = manifest[field].as_array().ok_or("missing audit artifact inventory")?;
        let inputs: Vec<_> = rows.iter().map(|row|
            (&row["start"], &row["end"], row["status"] == "failed",
                &row["sha256"], &row["bitcode"], &row["artifact_sha256"])).collect();
        hash.update(Sha256::digest(serde_json::to_vec(&inputs)?));
    }
    Ok(hash.finalize().into())
}

fn audit_key(digests: impl IntoIterator<Item = [u8;32]>) -> String {
    let mut hash = Sha256::new();
    // Unrelated changes to the linked translator must not force another
    // audit report rebuild. Bind the actual audit and mapping implementation.
    for source in [
        env!("OLDFRAME_REFERENCE_BUILD").as_bytes(),
        include_bytes!("remill_audit.rs").as_slice(),
        include_bytes!("../remill_audit.rs"),
        include_bytes!("../pe.rs"),
        include_bytes!("../llvm_cache_identity.rs"),
        include_bytes!("../report_cache.rs"),
        include_bytes!("../lib.rs"),
        include_bytes!("../../build.rs"),
        include_bytes!("../../Cargo.toml"),
        include_bytes!("../../Cargo.lock"),
    ] {
        hash.update(Sha256::digest(source));
    }
    for digest in digests { hash.update(digest); }
    format!("{:x}", hash.finalize())
}

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut manifest = oldframe_tools::logging::native_path("target/remill-frontier/manifest.json");
    let mut output = oldframe_tools::logging::native_path("target/remill-audit.json");
    let mut opt = None;
    let mut compare = None;
    let mut reuse_report=false;
    let mut limit = 0;
    let mut workers=oldframe_tools::available_workers();
    while let Some(flag) = args.next() {
        if flag=="--reuse-report"{reuse_report=true;continue;}
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--manifest") => manifest = value.into(),
            Some("--output") => output = value.into(),
            Some("--opt") => opt = Some(PathBuf::from(value)),
            Some("--compare") => compare = Some(PathBuf::from(value)),
            Some("--limit") => limit = value.to_str().ok_or("invalid limit")?.parse()?,
            Some("--workers") => workers = value.to_str().ok_or("invalid worker count")?.parse()?,
            _ => return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let opt = opt.or_else(remill_audit::find_opt);
    if opt.as_ref().is_some_and(|path| !path.is_file()) { return Err("LLVM opt executable not found".into()); }
    let image_path=installation.join("Warframe.exe");
    let inputs=oldframe_tools::ir_generation_cache::parallel_map(&[(&image_path,true),(&manifest,true),(&output,false)],workers,|(path,required)|{
        match fs::read(path){
            Ok(bytes)=>Ok(bytes),
            Err(error) if *required=>Err(error.to_string()),
            Err(_)=>Ok(Vec::new()),
        }
    })?;
    let [image,input_bytes,previous_bytes]:[Vec<u8>;3]=inputs.try_into().map_err(|_|"incomplete audit inputs")?;
    let input: Value = serde_json::from_slice(&input_bytes)?;
    drop(input_bytes);
    let directory=manifest.parent().unwrap_or(Path::new("."));
    let receipt_path=output.with_extension("complete-receipt.json");
    let key=if reuse_report&&compare.is_none(){
        if let Some(opt)=opt.as_deref(){
            let options=serde_json::to_vec(&(directory,opt,limit))?;
            let digests=oldframe_tools::ir_generation_cache::parallel_map(&[0,1,2,3],workers,|kind|{
                match kind{
                    0=>Ok(Sha256::digest(&image).into()),
                    1=>audit_inputs(&input).map_err(|error| error.to_string()),
                    2=>Ok(Sha256::digest(&options).into()),
                    _=>report_cache::file_digest(opt).map_err(|error|error.to_string()),
                }
            })?;
            Some(audit_key(digests))
        }else{None}
    }else{None};
    if let Some(summary)=key.as_deref().and_then(|key|{
        let receipt:Value=serde_json::from_slice(&fs::read(&receipt_path).ok()?).ok()?;
        complete_summary(&previous_bytes,&receipt,key,directory,workers)
    }){
        drop(image);
        drop(input);
        drop(previous_bytes);
        println!("LLVM audit: reused complete content-checked report");
        println!("{}",serde_json::to_string_pretty(&summary)?);
        println!("Elapsed: {:.3}s",started.elapsed().as_secs_f64());
        return Ok(());
    }
    #[derive(Deserialize)]
    struct Previous{
        inspections:serde_json::Map<String,Value>,
    }
    let parse_cached=|bytes:Vec<u8>|serde_json::from_slice::<Previous>(&bytes).map(|report|report.inspections).unwrap_or_default();
    let cached = parse_cached(previous_bytes);
    let report = remill_audit::audit(&image,&input,manifest.parent().unwrap_or(Path::new(".")),
        opt.as_deref(),cached,limit,workers)?;
    if let Some(reference) = compare {
        let reference: Value = serde_json::from_slice(&fs::read(reference)?)?;
        let expected = remill_audit::comparable(reference)?;
        let actual = remill_audit::comparable(report.clone())?;
        if expected != actual {
            eprintln!("reference summary: {}\nRust summary: {}",expected["summary"],actual["summary"]);
            if let (Some(a),Some(b)) = (expected["entries"].as_array(),actual["entries"].as_array()) {
                if let Some(i) = a.iter().zip(b).position(|(a,b)| a != b) {
                    eprintln!("first differing entry {i}: reference {}, Rust {}",a[i],b[i]);
                }
            }
            return Err("Remill audit report mismatch".into());
        }
        println!("Rust/reference Remill audit: MATCH");
    }
    // The audit just produced this inventory. Check the same fields directly
    // rather than parsing the entire newly serialized report again.
    let complete=key.is_some()&&complete_report(&report);
    let bytes=write_compact_report(&output,&report)?;
    if let Some(key)=key{
        if complete{
            write_report(&receipt_path,&json!({"key":key,"report_sha256":format!("{:x}",Sha256::digest(&bytes))}))?;
        }
    }
    println!("{}",serde_json::to_string_pretty(&report["summary"])?);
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
    fn digest_comparison_rejects_noncanonical_or_changed_hashes(){
        let bytes=b"fixture";
        let hash=format!("{:x}",Sha256::digest(bytes));
        assert!(digest_matches(bytes,&hash));
        assert!(!digest_matches(bytes,&hash.to_uppercase()));
        assert!(!digest_matches(bytes,&hash[..63]));
        assert!(!digest_matches(b"changed",&hash));
    }

    #[test]
    fn audit_identity_ignores_only_unrelated_frontier_metadata() {
        let mut input = json!({"executable_sha256":"image","remill_sha256":"tool",
            "blocks":[{"start":1,"end":2,"status":"generated","sha256":"key",
                "bitcode":"a.bc","artifact_sha256":"body","blockers":["fld"]}],
            "outside_instructions":[]});
        let original = audit_inputs(&input).unwrap();
        input["selection_key"] = json!("changed");
        input["blocks"][0]["status"] = json!("reused");
        input["blocks"][0]["blockers"] = json!(["call"]);
        assert_eq!(audit_inputs(&input).unwrap(), original);
        for (field, replacement) in [("start",json!(3)),("end",json!(4)),
            ("status",json!("failed")),("sha256",json!("changed")),
            ("bitcode",json!("b.bc")),("artifact_sha256",json!("changed"))] {
            let mut changed = input.clone();
            changed["blocks"][0][field] = replacement;
            assert_ne!(audit_inputs(&changed).unwrap(), original, "{field}");
        }
        input["outside_instructions"] = json!([input["blocks"][0].clone()]);
        assert_ne!(audit_inputs(&input).unwrap(), original);
    }

    #[test]
    fn parallel_audit_checks_all_batches(){
        let directory=oldframe_tools::test_scratch("parallel-complete-audit");
        let body=b"BC\xc0\xdebody";
        let entries:Vec<_>=(0..35).map(|i|{
            let bitcode=format!("{i}.bc");
            fs::write(directory.join(&bitcode),body).unwrap();
            json!({"bitcode":bitcode,"artifact_sha256":format!("{:x}",Sha256::digest(body)),
                "artifact_status":"input_key_and_header_match","llvm_status":"verified","reused_inspection":true})
        }).collect();
        let bytes=serde_json::to_vec(&json!({"summary":{"audited_entries":35,"reused_llvm_inspections":35},"entries":entries})).unwrap();
        let receipt=json!({"key":"same","report_sha256":format!("{:x}",Sha256::digest(&bytes))});
        assert_eq!(complete_summary(&bytes,&receipt,"same",&directory,1),
            complete_summary(&bytes,&receipt,"same",&directory,12));
        assert!(complete_summary(&bytes,&receipt,"same",&directory,12).is_some());
        fs::remove_file(directory.join("34.bc")).unwrap();
        assert!(complete_summary(&bytes,&receipt,"same",&directory,12).is_none());
    }

    #[test]
    fn complete_audit_requires_exact_report_and_artifacts(){
        let directory=oldframe_tools::test_scratch("complete-audit");
        let body=b"BC\xc0\xdebody";
        fs::write(directory.join("a.bc"),body).unwrap();
        let mut report=json!({"summary":{"audited_entries":1,"reused_llvm_inspections":1},"entries":[{
            "bitcode":"a.bc","artifact_sha256":format!("{:x}",Sha256::digest(body)),
            "artifact_status":"input_key_and_header_match","llvm_status":"verified","reused_inspection":true}]});
        let bytes=serde_json::to_vec(&report).unwrap();
        let receipt=json!({"key":"same","report_sha256":format!("{:x}",Sha256::digest(&bytes))});
        assert!(complete_report(&report));
        assert!(complete_summary(&bytes,&receipt,"same",&directory,12).is_some());
        assert!(complete_summary(&bytes,&receipt,"other",&directory,12).is_none());
        report["entries"][0]["reused_inspection"]=json!(false);
        assert!(!complete_inventory(&serde_json::from_value(report.clone()).unwrap()));
        report["summary"]["reused_llvm_inspections"]=json!(0);
        assert!(complete_inventory(&serde_json::from_value(report.clone()).unwrap()));
        let fresh=serde_json::to_vec(&report).unwrap();
        let fresh_receipt=json!({"key":"same","report_sha256":format!("{:x}",Sha256::digest(&fresh))});
        assert_eq!(complete_summary(&fresh,&fresh_receipt,"same",&directory,12).unwrap()["reused_llvm_inspections"],1);
        report["entries"][0]["llvm_status"]=json!("failed");
        assert!(!complete_report(&report));
        assert!(!complete_inventory(&serde_json::from_value(report).unwrap()));
        fs::write(directory.join("a.bc"),b"BC\xc0\xdechanged").unwrap();
        assert!(complete_summary(&bytes,&receipt,"same",&directory,12).is_none());
        fs::remove_file(directory.join("a.bc")).unwrap();
        assert!(complete_summary(&bytes,&receipt,"same",&directory,12).is_none());
    }
}
