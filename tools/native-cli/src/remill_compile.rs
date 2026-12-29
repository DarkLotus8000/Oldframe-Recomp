//! Compile independently audited Remill bitcode without retargeting it.
use crate::remill_audit::execute;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, fs, path::{Path, PathBuf},
    process::Command, sync::atomic::{AtomicUsize, Ordering}, thread};

type Result<T> = std::result::Result<T, String>;

fn digest(data: &[u8]) -> String { format!("{:x}", Sha256::digest(data)) }

fn key(value: Value) -> String { digest(serde_json::to_string(&value).unwrap().as_bytes()) }

fn file_digest(path: &Path) -> Result<String> {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for byte in crate::report_cache::file_digest(path).map_err(|e| e.to_string())? {
        write!(result, "{byte:02x}").unwrap();
    }
    Ok(result)
}

pub fn find_tool(name: &str, opt: Option<&Path>) -> Option<PathBuf> {
    if let Some(directory) = opt.and_then(Path::parent) {
        for filename in [format!("{name}.exe"), name.to_owned(), format!("{name}-17.exe"), format!("{name}-17")] {
            let path = directory.join(filename);
            if path.is_file() { return Some(path); }
        }
    }
    let path = std::env::var_os("PATH")?;
    for filename in [format!("{name}-17"), name.to_owned()] {
        for directory in std::env::split_paths(&path) {
            let candidate = directory.join(&filename);
            if candidate.is_file() { return Some(candidate); }
            if cfg!(windows) {
                let candidate = candidate.with_extension("exe");
                if candidate.is_file() { return Some(candidate); }
            }
        }
    }
    None
}

fn select_entries(manifest: &Value) -> Result<Vec<Value>> {
    let mut seen = BTreeSet::new();
    let mut groups = BTreeSet::new();
    let mut first = Vec::new();
    let mut rest = Vec::new();
    for (field, kind) in [("outside_instructions","instruction"), ("blocks","block")] {
        for row in manifest[field].as_array().into_iter().flatten() {
            let mut row = row.clone();
            row["kind"] = json!(kind);
            let identity = row["bitcode"].as_str().filter(|s| !s.is_empty()).map_or_else(
                || json!([kind,row["start"],row["end"]]), |s| json!(s));
            if !seen.insert(identity.to_string()) { continue; }
            let mut blockers = row["blockers"].as_array().ok_or("missing blockers")?.iter()
                .map(|v| v.as_str().ok_or_else(|| "invalid blocker".to_owned())).collect::<Result<Vec<_>>>()?;
            blockers.sort_unstable();
            let fresh = groups.insert((kind,blockers.join("\0")));
            if kind == "instruction" || fresh { first.push(row); } else { rest.push(row); }
        }
    }
    first.extend(rest);
    Ok(first)
}

pub fn object_format(data: &[u8]) -> &'static str {
    if data.starts_with(b"\x7fELF") { return "ELF"; }
    if [b"\xce\xfa\xed\xfe",b"\xcf\xfa\xed\xfe",b"\xfe\xed\xfa\xce",b"\xfe\xed\xfa\xcf"].iter().any(|magic| data.starts_with(*magic)) {
        return "Mach-O";
    }
    if data.len() < 20 { return "unknown"; }
    let offset = if data.starts_with(b"\0\0\xff\xff") && data.len() >= 56 {6} else {0};
    match u16::from_le_bytes(data[offset..offset+2].try_into().unwrap()) {
        0x14c => "COFF-x86", 0x8664 => "COFF-x64", 0xaa64 => "COFF-arm64", _ => "unknown",
    }
}

fn tail(stdout: &[u8], stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(if stderr.is_empty() {stdout} else {stderr});
    let chars: Vec<_> = text.chars().rev().take(2000).collect();
    chars.into_iter().rev().collect::<String>().replace("\r\n","\n").replace('\r',"\n")
}

fn parse_symbols(text: &str) -> Result<Vec<String>> {
    let mut symbols = BTreeSet::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let symbol = fields.next().unwrap();
        if fields.next().is_none() {
            return Err(format!("unrecognized llvm-nm output: {}",line.chars().take(200).collect::<String>()));
        }
        symbols.insert(symbol.to_owned());
    }
    Ok(symbols.into_iter().collect())
}

pub fn external_symbols(nm: &Path, path: &Path, mode: &str) -> Result<Vec<String>> {
    let (success, stdout, stderr) = execute(Command::new(nm).arg("--extern-only")
        .arg(format!("--{mode}-only")).arg("--format=posix").arg(crate::tool_paths::external(path).map_err(|e|e.to_string())?)).map_err(|e| e.to_string())?;
    if !success { return Err(tail(&stdout,&stderr)); }
    parse_symbols(&String::from_utf8_lossy(&stdout))
}

const OBJECT_FIELDS: &[&str] = &["cache_key","object","object_sha256","object_format","object_bytes","defined_symbols","undefined_symbols"];

fn compile_one(row: &Value, evidence: Option<&Value>, directory: &Path, output: &Path,
               llc: &Path, nm: &Path, tool_key: &str, cached: &Map<String,Value>,
               trusted_report: bool) -> Result<Value> {
    let mut result = json!({"start":row["start"],"end":row["end"],"kind":row["kind"],"blockers":row["blockers"]});
    let status = |mut result: Value, status: &str| {result["status"] = json!(status); Ok(result)};
    if row["status"] == "failed" { return status(result,"lifting_failed"); }
    let Some(evidence) = evidence.filter(|e| e["llvm_status"] == "verified") else { return status(result,"not_llvm_verified"); };
    let path = directory.join(row["bitcode"].as_str().ok_or("missing bitcode path")?);
    let Ok(digest) = file_digest(&path) else { return status(result,"missing_bitcode"); };
    if evidence["artifact_sha256"] != digest { return status(result,"bitcode_changed_since_audit"); }
    let key = key(json!([tool_key,digest,row["start"],row["end"]]));
    let relative = Path::new(&key[..2]).join(format!("{key}.obj"));
    let destination = output.join(&relative);
    let matches_object = |previous: &Value| {
        previous["object"] == relative.to_string_lossy().as_ref() &&
            previous["cache_key"] == key && previous["object_format"] == "COFF-x86" &&
            previous["defined_symbols"].is_array() && previous["undefined_symbols"].is_array() &&
            previous["object_sha256"].as_str().is_some_and(|expected|
                crate::report_cache::file_digest_matches(&destination, expected))
    };
    // A report whose bytes match its completed receipt already contains the
    // object evidence. The current tool key, audited bitcode and object hash
    // must still match. No independent receipt read is necessary on this hit.
    if trusted_report {
        if let Some(previous) = cached.get(&key).filter(|row| matches_object(row)) {
            result.as_object_mut().unwrap().extend(previous.as_object().unwrap().clone());
            return status(result, "reused");
        }
    }
    let receipt_path=destination.with_extension("receipt.json");
    let receipt=crate::remill_frontier::read_receipt(&receipt_path,&key);
    if let Some(previous)=receipt.as_ref().map(|row|&row["object"]).or_else(||cached.get(&key)){
        if matches_object(previous) {
            if receipt.is_none(){crate::remill_frontier::write_receipt(&receipt_path,json!({"key":key,"object":previous}))?;}
            result.as_object_mut().unwrap().extend(previous.as_object().ok_or("invalid cached object")?.clone());
            return status(result,"reused");
        }
    }
    fs::create_dir_all(destination.parent().unwrap()).map_err(|e| e.to_string())?;
    let temporary=destination.with_extension(format!("{}.tmp.obj",std::process::id()));
    if temporary.exists(){fs::remove_file(&temporary).map_err(|e|e.to_string())?;}
    let compiled = (|| -> Result<(Vec<u8>,Vec<String>,Vec<String>)> {
        let (success,stdout,stderr) = execute(Command::new(llc).args(["-O2","-filetype=obj"]).arg(crate::tool_paths::external(&path).map_err(|e|e.to_string())?).arg("-o").arg(crate::tool_paths::external(&temporary).map_err(|e|e.to_string())?))
            .map_err(|e| e.to_string())?;
        if !success || !temporary.is_file() || fs::metadata(&temporary).map_err(|e| e.to_string())?.len() == 0 {
            let error = tail(&stdout,&stderr);
            return Err(if error.is_empty() {"no object output".into()} else {error});
        }
        let body = fs::read(&temporary).map_err(|e| e.to_string())?;
        if object_format(&body)!="COFF-x86"{return Err("unexpected compiled object architecture".into());}
        let defined = external_symbols(nm,&temporary,"defined")?;
        let undefined = external_symbols(nm,&temporary,"undefined")?;
        Ok((body,defined,undefined))
    })();
    match compiled {
        Ok((body,defined,undefined)) => {
            if destination.exists(){fs::remove_file(&destination).map_err(|e|e.to_string())?;}
            fs::rename(&temporary,&destination).map_err(|e|e.to_string())?;
            result.as_object_mut().unwrap().extend(json!({"status":"compiled","cache_key":key,
                "object":relative.to_string_lossy(),"object_sha256":format!("{:x}",Sha256::digest(&body)),
                "object_format":object_format(&body),"object_bytes":body.len(),"defined_symbols":defined,"undefined_symbols":undefined})
                .as_object().unwrap().clone());
            let object:Map<_,_>=OBJECT_FIELDS.iter().map(|&field|(field.to_owned(),result[field].clone())).collect();
            crate::remill_frontier::write_receipt(&receipt_path,json!({"key":key,"object":object}))?;
        }
        Err(error) => {
            let _ = fs::remove_file(temporary);
            result["status"] = json!("compile_or_symbol_error");
            result["error"] = json!(error);
        }
    }
    Ok(result)
}

fn count_symbols<'a>(rows: &'a [Value], field: &str) -> (BTreeMap<&'a str,usize>,Vec<(&'a str,usize)>) {
    let mut counts = BTreeMap::<&str,usize>::new();
    let mut order = Vec::new();
    for row in rows.iter().filter(|r| matches!(r["status"].as_str(),Some("compiled"|"reused"))) {
        for symbol in row[field].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let count = counts.entry(symbol).or_default();
            if *count == 0 { order.push(symbol); }
            *count += 1;
        }
    }
    let mut ranked: Vec<_> = order.into_iter().map(|symbol| {let n = counts[symbol]; (symbol,n)}).collect();
    ranked.sort_by_key(|(_,n)| std::cmp::Reverse(*n));
    (counts,ranked)
}

fn summarize(rows: &[Value], total: usize) -> Value {
    let mut statuses = BTreeMap::<&str,usize>::new();
    let mut formats = BTreeMap::<&str,usize>::new();
    let mut bytes = 0;
    for row in rows {
        let status = row["status"].as_str().unwrap();
        *statuses.entry(status).or_default() += 1;
        if matches!(status,"compiled"|"reused") {
            *formats.entry(row["object_format"].as_str().unwrap()).or_default() += 1;
            bytes += row["object_bytes"].as_u64().unwrap();
        }
    }
    let (undefined, top_undefined) = count_symbols(rows,"undefined_symbols");
    let (defined, top_defined) = count_symbols(rows,"defined_symbols");
    json!({"manifest_unique_artifacts":total,"selected_artifacts":rows.len(),"statuses":statuses,"object_formats":formats,
        "object_bytes":bytes,"distinct_undefined_symbols":undefined.len(),
        "undefined_not_defined_in_batch":undefined.keys().filter(|key| !defined.contains_key(*key)).count(),
        "repeated_external_definitions":defined.values().filter(|&&n| n > 1).count(),
        "top_undefined_symbols":top_undefined.into_iter().take(20).collect::<Vec<_>>(),
        "top_repeated_definitions":top_defined.into_iter().take(20).filter(|(_,n)| *n > 1).collect::<Vec<_>>()})
}

fn evidence_key(row: &Value) -> String { json!([row["start"],row["end"],row["bitcode"]]).to_string() }

pub fn compile(manifest: &Value, audit: &Value, directory: &Path, output: &Path, llc: &Path, nm: &Path,
               mut objects: Map<String,Value>, limit: usize, workers: usize, trusted_report: bool) -> Result<Value> {
    if manifest["executable_sha256"] != audit["executable_sha256"] { return Err("manifest and audit belong to different executables".into()); }
    let tool_key = key(json!([file_digest(llc)?,file_digest(nm)?,crate::llvm_cache_identity::compile_source(),
        crate::llvm_cache_identity::audit_source()]));
    let evidence: BTreeMap<_,_> = audit["entries"].as_array().ok_or("missing audit entries")?.iter()
        .map(|r| (evidence_key(r),r)).collect();
    let entries = select_entries(manifest)?;
    let total = entries.len();
    let selected = &entries[..if limit == 0 {total} else {total.min(limit)}];
    let cursor = AtomicUsize::new(0);
    let completed=AtomicUsize::new(0);
    let reused=AtomicUsize::new(0);
    let failed=AtomicUsize::new(0);
    let start=std::time::Instant::now();
    eprintln!("LLVM objects: {} selected (resumable)",selected.len());
    // Cache hits are dominated by file reads. Retain the full budget when
    // compilation/recovery is expected, but avoid flooding the disk for reuse.
    let all_cached = trusted_report && selected.iter().all(|row| {
        evidence.get(&evidence_key(row)).is_some_and(|audit| {
            audit["llvm_status"] == "verified" && audit["artifact_sha256"].as_str().is_some_and(|digest| {
                let key = key(json!([tool_key,digest,row["start"],row["end"]]));
                objects.contains_key(&key)
            })
        })
    });
    let workers = if all_cached {
        std::env::var("OLDFRAME_ARTIFACT_IO_WORKERS").ok()
            .and_then(|value| value.parse::<usize>().ok()).unwrap_or(2).clamp(1, workers.max(1))
    } else { workers };
    eprintln!("LLVM objects: {workers} workers; previous report content checked: {trusted_report}; all selected keys cached: {all_cached}");
    let mut rows = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers.max(1).min(selected.len().max(1)) {
            let (cursor,evidence,tool_key,objects,completed,reused,failed) = (&cursor,&evidence,&tool_key,&objects,&completed,&reused,&failed);
            handles.push(scope.spawn(move || -> Result<Vec<(usize,Value)>> {
                let mut rows = Vec::new();
                loop {
                    let i = cursor.fetch_add(1,Ordering::Relaxed);
                    let Some(row) = selected.get(i) else {break;};
                    let row=compile_one(row,evidence.get(&evidence_key(row)).copied(),directory,output,llc,nm,tool_key,objects,trusted_report)?;
                    match row["status"].as_str(){
                        Some("reused")=>{reused.fetch_add(1,Ordering::Relaxed);}
                        Some("compiled")=>{}
                        _=>{failed.fetch_add(1,Ordering::Relaxed);}
                    }
                    let done=completed.fetch_add(1,Ordering::Relaxed)+1;
                    if done%256==0||done==selected.len(){
                        eprintln!("LLVM objects: {done}/{}; reused {}; unavailable {}; {:.1}s elapsed",
                            selected.len(),reused.load(Ordering::Relaxed),failed.load(Ordering::Relaxed),start.elapsed().as_secs_f64());
                    }
                    rows.push((i,row));
                }
                Ok(rows)
            }));
        }
        let mut rows = Vec::new();
        for handle in handles {rows.extend(handle.join().map_err(|_| "compile worker panicked")??);}
        Ok::<_,String>(rows)
    })?;
    rows.sort_by_key(|(i,_)| *i);
    let rows: Vec<_> = rows.into_iter().map(|(_,row)| row).collect();
    for row in &rows {
        if matches!(row["status"].as_str(),Some("compiled"|"reused")) {
            let object: Map<_,_> = OBJECT_FIELDS.iter().map(|&field| (field.to_owned(),row[field].clone())).collect();
            objects.insert(row["cache_key"].as_str().unwrap().to_owned(),Value::Object(object));
        }
    }
    Ok(json!({"executable_sha256":manifest["executable_sha256"],"status":"objects_not_linked_or_execution_verified",
        "llc":llc.to_string_lossy(),"llvm_nm":nm.to_string_lossy(),"summary":summarize(&rows,total),"entries":rows,"objects":objects}))
}

pub fn comparable(mut report: Value, count: usize) -> Result<Value> {
    let rows = report["entries"].as_array_mut().ok_or("missing object entries")?;
    if rows.len() < count {return Err("reference contains fewer objects than requested".into());}
    rows.truncate(count);
    for row in rows.iter_mut() {
        let row = row.as_object_mut().ok_or("invalid object entry")?;
        if row.get("status").and_then(Value::as_str) == Some("reused") {row.insert("status".into(),json!("compiled"));}
        row.remove("cache_key");
        row.remove("object");
    }
    let total = report["summary"]["manifest_unique_artifacts"].as_u64().ok_or("missing artifact count")? as usize;
    report["summary"] = summarize(report["entries"].as_array().unwrap(),total);
    report.as_object_mut().unwrap().remove("objects");
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_prioritizes_unique_blockers_and_standalone() {
        let row = |start,blocker: &str| json!({"start":start,"end":start+1,"blockers":[blocker],"bitcode":format!("{start}.bc")});
        let manifest = json!({"blocks":[row(1,"a"),row(2,"a"),row(3,"b"),row(1,"a")],"outside_instructions":[row(4,"a")]});
        let order: Vec<_> = select_entries(&manifest).unwrap().iter().map(|r| r["start"].as_u64().unwrap()).collect();
        assert_eq!(order,vec![4,1,3,2]);
    }

    #[test]
    fn formats_symbols_and_stable_counts() {
        assert_eq!(object_format(b"\x7fELF"),"ELF");
        let mut coff = [0;20];
        coff[..2].copy_from_slice(&0x14cu16.to_le_bytes());
        assert_eq!(object_format(&coff),"COFF-x86");
        assert_eq!(parse_symbols("z U 0 0\na T 0 1\nz U 0 0\n").unwrap(),vec!["a","z"]);
        assert!(parse_symbols("invalid").is_err());
        let row = json!({"status":"compiled","object_format":"COFF-x86","object_bytes":20,
            "defined_symbols":["entry"],"undefined_symbols":["z","a"]});
        let report = summarize(&[row.clone(),row],10);
        assert_eq!(report["repeated_external_definitions"],1);
        assert_eq!(report["top_undefined_symbols"],json!([["z",2],["a",2]]));
    }

    #[test]
    fn trusted_object_report_reuses_exact_artifact_without_receipt() {
        let root = crate::test_scratch("trusted-object-report");
        let body = b"BC\xc0\xdebody";
        fs::write(root.join("block.bc"), body).unwrap();
        let digest = digest(body);
        let row = json!({"start":1,"end":2,"kind":"block","blockers":[],"bitcode":"block.bc"});
        let audit = json!({"llvm_status":"verified","artifact_sha256":digest});
        let key = key(json!(["tools",digest,1,2]));
        let relative = Path::new(&key[..2]).join(format!("{key}.obj"));
        let path = root.join(&relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut bytes = [0u8;20];
        bytes[..2].copy_from_slice(&0x14cu16.to_le_bytes());
        fs::write(&path,bytes).unwrap();
        let cached = json!({(key.clone()):{"cache_key":key,"object":relative.to_string_lossy(),
            "object_sha256":file_digest(&path).unwrap(),"object_format":"COFF-x86",
            "object_bytes":20,"defined_symbols":["entry"],"undefined_symbols":[]}});
        let result = compile_one(&row,Some(&audit),&root,&root,&root,&root,"tools",cached.as_object().unwrap(),true).unwrap();
        assert_eq!(result["status"],"reused");
        assert!(!path.with_extension("receipt.json").exists());
    }

    #[test]
    fn unverified_artifacts_are_not_compiled() {
        let row = json!({"start":1,"end":2,"kind":"block","blockers":[]});
        let p = Path::new(".");
        assert_eq!(compile_one(&row,None,p,p,p,p,"",&Map::new(),false).unwrap()["status"],"not_llvm_verified");
    }
}
