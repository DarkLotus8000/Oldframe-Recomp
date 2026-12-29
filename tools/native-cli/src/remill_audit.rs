//! Remill artifact input integrity and independent LLVM module verification.
use crate::pe::FileMappings;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, fs, io::Read, path::{Path, PathBuf},
    process::{Child,Command,Stdio}, sync::atomic::{AtomicUsize, Ordering}, thread};
#[cfg(not(windows))]
use std::time::{Duration,Instant};

type Result<T> = std::result::Result<T, String>;

fn digest(data: &[u8]) -> String { format!("{:x}", Sha256::digest(data)) }

fn unhex(text: &str) -> Result<Vec<u8>> {
    if !text.is_ascii() || text.len() != 64 { return Err("invalid SHA-256 digest".into()); }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i+2],16).map_err(|e| e.to_string())).collect()
}

fn key(artifact: &str, verifier: &str) -> String {
    digest(serde_json::to_string(&[artifact, verifier]).unwrap().as_bytes())
}

pub fn find_opt() -> Option<PathBuf> {
    for directory in [r"C:\Tools\remill\dependencies\install\bin", r"C:\Tools\remill\install\bin", r"C:\Program Files\LLVM\bin"] {
        for name in ["opt-17.exe", "opt.exe"] {
            let path = Path::new(directory).join(name);
            if path.is_file() { return Some(path); }
        }
    }
    let path = std::env::var_os("PATH")?;
    for name in ["opt-17", "opt"] {
        for directory in std::env::split_paths(&path) {
            let candidate = directory.join(name);
            if candidate.is_file() { return Some(candidate); }
            if cfg!(windows) {
                let candidate = candidate.with_extension("exe");
                if candidate.is_file() { return Some(candidate); }
            }
        }
    }
    None
}

pub(crate) fn function_name(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_start_matches(' ');
    let (kind, body) = if let Some(body) = line.strip_prefix("define ") { ("define", body) }
        else { ("declare", line.strip_prefix("declare ")?) };
    let (_, name) = body.split_once('@')?;
    if let Some(quoted) = name.strip_prefix('"') {
        let mut escape = false;
        for (i,c) in quoted.char_indices() {
            if escape { escape = false; continue; }
            if c == '\\' { escape = true; continue; }
            if c == '"' {
                return name.get(i+2..).filter(|tail| tail.starts_with('(')).map(|_| (kind, &name[..i+2]));
            }
        }
        None
    } else {
        let end = name.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(*b,b'-'|b'$'|b'.'|b'_')).count();
        (end > 0 && name.as_bytes().get(end) == Some(&b'(')).then_some((kind, &name[..end]))
    }
}

fn inspect_text(text: &str) -> Value {
    let mut definitions = BTreeSet::new();
    let mut declarations = BTreeSet::new();
    let mut triple = None;
    for line in text.lines() {
        if let Some((kind, name)) = function_name(line) {
            if kind == "define" { definitions.insert(name); }
            else { declarations.insert(name); }
        }
        if triple.is_none() {
            triple = line.strip_prefix("target triple = \"").and_then(|line| line.split_once('"')).map(|(value,_)| value);
        }
    }
    json!({"llvm_status": if definitions.is_empty() {"verified_no_definitions"} else {"verified"},
        "target_triple": triple, "defined_functions": definitions, "declared_functions": declarations})
}

pub(crate) fn execute(command: &mut Command) -> std::io::Result<(bool, Vec<u8>, Vec<u8>)> {
    execute_input(command,None,120)
}

// Windows process handles become signaled on exit; avoid polling a coarse
// sleep timer for every short-lived LLVM process.
#[cfg(windows)]
fn wait_process(child:&mut Child,timeout:u64)->std::io::Result<std::process::ExitStatus>{
    use std::{ffi::c_void,os::windows::io::AsRawHandle};
    #[link(name="kernel32")]
    extern "system"{
        fn WaitForSingleObject(handle:*mut c_void,milliseconds:u32)->u32;
    }
    let milliseconds=timeout.saturating_mul(1000).min(u64::from(u32::MAX-1)) as u32;
    match unsafe{WaitForSingleObject(child.as_raw_handle(),milliseconds)}{
        0=>child.wait(),
        258=>Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"LLVM tool timed out")),
        u32::MAX=>Err(std::io::Error::last_os_error()),
        value=>Err(std::io::Error::other(format!("unexpected process wait result {value}"))),
    }
}

#[cfg(not(windows))]
fn wait_process(child:&mut Child,timeout:u64)->std::io::Result<std::process::ExitStatus>{
    let started=Instant::now();
    loop{
        match child.try_wait()?{
            Some(status)=>return Ok(status),
            None if started.elapsed()<Duration::from_secs(timeout)=>thread::sleep(Duration::from_millis(5)),
            None=>return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"LLVM tool timed out")),
        }
    }
}

pub(crate) fn execute_input(command:&mut Command,input:Option<Vec<u8>>,timeout:u64) -> std::io::Result<(bool,Vec<u8>,Vec<u8>)> {
    execute_input_status(command,input,timeout).map(|(status,stdout,stderr)|(status.success(),stdout,stderr))
}

pub(crate) fn execute_input_status(command:&mut Command,input:Option<Vec<u8>>,timeout:u64) -> std::io::Result<(std::process::ExitStatus,Vec<u8>,Vec<u8>)> {
    use std::io::Write;
    if input.is_some(){command.stdin(Stdio::piped());}
    let mut child = command
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let stdin=child.stdin.take();
    thread::scope(|scope| {
        let writer=input.map(|input|scope.spawn(move || -> std::io::Result<()> {
            if let Some(mut stdin)=stdin{stdin.write_all(&input)?;}
            Ok(())
        }));
        let out = scope.spawn(move || { let mut bytes = Vec::new(); stdout.read_to_end(&mut bytes).map(|_| bytes) });
        let err = scope.spawn(move || { let mut bytes = Vec::new(); stderr.read_to_end(&mut bytes).map(|_| bytes) });
        let status=wait_process(&mut child,timeout);
        if status.is_err(){
            let _=child.kill();
            let _=child.wait();
        }
        let stdout = out.join().unwrap()?;
        let stderr = err.join().unwrap()?;
        let written=writer.map_or(Ok(()),|handle|handle.join().unwrap());
        let status=status?;
        if status.success(){written?;}
        Ok((status, stdout, stderr))
    })
}

fn inspect_module(opt: &Path, path: &Path) -> Value {
    let path=match crate::tool_paths::external(path){Ok(path)=>path,Err(error)=>return json!({"llvm_status":"tool_error","error":error.to_string()})};
    match execute(Command::new(opt).arg("-passes=verify").arg("-S").arg(path).args(["-o","-"])) {
        Ok((true, stdout, _)) => inspect_text(&String::from_utf8_lossy(&stdout)),
        Ok((false, stdout, stderr)) => {
            let text = String::from_utf8_lossy(if stderr.is_empty() { &stdout } else { &stderr });
            let tail: Vec<_> = text.chars().rev().take(2000).collect();
            json!({"llvm_status":"rejected","error":tail.into_iter().rev().collect::<String>().replace("\r\n","\n").replace('\r',"\n")})
        }
        Err(error) => json!({"llvm_status":"tool_error","error":error.to_string()}),
    }
}

fn audit_one(row: &Value, mapped: &FileMappings<'_>, tool_digest: &[u8], directory: &Path,
             opt: Option<&Path>, cached: &Map<String,Value>, verifier: &str) -> Result<Value> {
    let start = row["start"].as_u64().ok_or("missing block start")?;
    let end = row["end"].as_u64().ok_or("missing block end")?;
    let mut result = json!({"start":start,"end":end});
    let status = |mut result: Value, status: &str| { result["artifact_status"] = json!(status); Ok(result) };
    if row["status"] == "failed" { return status(result,"lifting_failed"); }
    let Some(body) = mapped.exact_body(start,end) else { return status(result,"unmapped_input"); };
    let mut hash = Sha256::new();
    hash.update(tool_digest);
    hash.update(start.to_le_bytes());
    hash.update(body);
    if row["sha256"] != format!("{:x}",hash.finalize()) { return status(result,"input_key_mismatch"); }
    let bitcode = row["bitcode"].as_str().ok_or("missing bitcode path")?;
    let path = directory.join(bitcode);
    let Ok(artifact) = fs::read(&path) else { return status(result,"missing_artifact"); };
    let artifact_digest = digest(&artifact);
    result["bitcode"] = json!(bitcode);
    result["artifact_sha256"] = json!(artifact_digest);
    if !artifact.starts_with(b"BC\xc0\xde") && !artifact.starts_with(b"\xde\xc0\x17\x0b") {
        return status(result,"invalid_bitcode_header");
    }
    if row["artifact_sha256"].as_str().is_some_and(|expected|expected!=artifact_digest){
        return status(result,"artifact_digest_mismatch");
    }
    result["artifact_status"] = json!("input_key_and_header_match");
    let Some(opt) = opt else { result["llvm_status"] = json!("not_checked"); return Ok(result); };
    let inspection_key = key(&artifact_digest,verifier);
    let previous = cached.get(&inspection_key);
    let inspection = previous.cloned().unwrap_or_else(|| inspect_module(opt,&path));
    result.as_object_mut().unwrap().extend(inspection.as_object().unwrap().clone());
    result["inspection_key"] = json!(inspection_key);
    result["reused_inspection"] = json!(previous.is_some());
    Ok(result)
}

pub fn audit(image: &[u8], manifest: &Value, directory: &Path, opt: Option<&Path>,
             mut inspections: Map<String,Value>, limit: usize, workers: usize) -> Result<Value> {
    let executable = digest(image);
    if manifest["executable_sha256"] != executable { return Err("Remill manifest belongs to a different executable".into()); }
    let tool = unhex(manifest["remill_sha256"].as_str().ok_or("missing Remill digest")?)?;
    let verifier = if let Some(opt) = opt {
        let tool = fs::read(opt).map_err(|e| e.to_string())?;
        let source = crate::llvm_cache_identity::audit_source();
        key(&digest(&tool),&source)
    } else { String::new() };
    let mapped = FileMappings::new(image)?;
    let entries: Vec<_> = ["blocks","outside_instructions"].into_iter()
        .flat_map(|key| manifest[key].as_array().into_iter().flatten()).collect();
    let total = entries.len();
    let selected = &entries[..if limit == 0 { total } else { total.min(limit) }];
    let cursor = AtomicUsize::new(0);
    let mut rows = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers.max(1).min(selected.len().max(1)) {
            let (mapped, tool, inspections, verifier, cursor) = (&mapped,&tool,&inspections,&verifier,&cursor);
            handles.push(scope.spawn(move || -> Result<Vec<(usize,Value)>> {
                let mut rows = Vec::new();
                loop {
                    let index = cursor.fetch_add(1,Ordering::Relaxed);
                    let Some(row) = selected.get(index) else { break; };
                    rows.push((index,audit_one(row,mapped,tool,directory,opt,inspections,verifier)?));
                }
                Ok(rows)
            }));
        }
        let mut rows = Vec::new();
        for handle in handles { rows.extend(handle.join().map_err(|_| "audit worker panicked")??); }
        Ok::<_,String>(rows)
    })?;
    rows.sort_by_key(|(index,_)| *index);
    let mut rows: Vec<_> = rows.into_iter().map(|(_,row)| row).collect();
    let mut artifact_statuses = BTreeMap::<String,usize>::new();
    let mut llvm_statuses = BTreeMap::<String,usize>::new();
    let mut reused = 0;
    for row in &mut rows {
        let llvm = row["llvm_status"].as_str().unwrap_or("not_checked").to_owned();
        *artifact_statuses.entry(row["artifact_status"].as_str().unwrap().to_owned()).or_default() += 1;
        *llvm_statuses.entry(llvm.clone()).or_default() += 1;
        reused += usize::from(row["reused_inspection"] == true);
        if matches!(llvm.as_str(),"verified"|"verified_no_definitions") {
            let inspection = json!({"llvm_status":llvm,"target_triple":row["target_triple"],
                "defined_functions":row["defined_functions"],"declared_functions":row["declared_functions"]});
            inspections.insert(row["inspection_key"].as_str().unwrap().to_owned(),inspection);
            for (field,count) in [("defined_functions","defined_function_count"),("declared_functions","declared_function_count")] {
                let value = row.as_object_mut().unwrap().remove(field).unwrap();
                row[count] = json!(value.as_array().unwrap().len());
            }
            row.as_object_mut().unwrap().remove("target_triple");
        }
    }
    Ok(json!({"executable_sha256":executable,"status":"artifact_audit_not_execution_verification",
        "summary":{"manifest_entries":total,"audited_entries":rows.len(),"artifact_statuses":artifact_statuses,
            "llvm_statuses":llvm_statuses,"reused_llvm_inspections":reused,"llvm_opt":opt.map(|path| path.to_string_lossy())},
        "entries":rows,"inspections":inspections}))
}

pub fn comparable(mut report: Value) -> Result<Value> {
    let inspections = report.as_object_mut().ok_or("invalid audit report")?.remove("inspections").ok_or("missing inspections")?;
    let summary = report["summary"].as_object_mut().ok_or("missing summary")?;
    summary.remove("reused_llvm_inspections");
    for row in report["entries"].as_array_mut().ok_or("missing entries")? {
        let row = row.as_object_mut().ok_or("invalid audit row")?;
        if let Some(key) = row.remove("inspection_key") {
            if let Some(value) = key.as_str().and_then(|key| inspections.get(key)) {
                if matches!(row.get("llvm_status").and_then(Value::as_str), Some("verified"|"verified_no_definitions")) {
                    row.insert("inspection".into(),value.clone());
                }
            }
        }
        row.remove("reused_inspection");
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_wait_preserves_output_and_exit_status(){
        let mut command=if cfg!(windows){Command::new("cmd.exe")}else{Command::new("sh")};
        if cfg!(windows){command.args(["/D","/C","echo stdout & echo stderr 1>&2 & exit /b 7"]);}
        else{command.args(["-c","echo stdout; echo stderr >&2; exit 7"]);}
        let (success,out,err)=execute(&mut command).unwrap();
        assert!(!success);
        assert_eq!(String::from_utf8_lossy(&out).trim(),"stdout");
        assert_eq!(String::from_utf8_lossy(&err).trim(),"stderr");
    }

    #[test]
    fn llvm_definition_and_declaration_inventory() {
        let report = inspect_text("target triple = \"i386-pc-windows-msvc\"\ndefine void @lifted() {\n ret void\n}\ndeclare void @helper()\ndeclare void @\"quoted symbol\"()\n");
        assert_eq!(report,json!({"llvm_status":"verified","target_triple":"i386-pc-windows-msvc",
            "defined_functions":["lifted"],"declared_functions":["\"quoted symbol\"","helper"]}));
        assert_eq!(inspect_text("declare void @helper()")["llvm_status"],"verified_no_definitions");
    }

    #[test]
    fn comparison_retains_actual_verification_evidence() {
        let make = |key: &str, reused: bool| json!({"summary":{"reused_llvm_inspections":usize::from(reused)},
            "entries":[{"llvm_status":"verified","inspection_key":key,"reused_inspection":reused}],
            "inspections":{(key):{"llvm_status":"verified","defined_functions":["f"]}}});
        assert_eq!(comparable(make("a",true)).unwrap(),comparable(make("b",false)).unwrap());
        let mut changed = make("b",false);
        changed["inspections"]["b"]["defined_functions"] = json!(["g"]);
        assert_ne!(comparable(make("a",true)).unwrap(),comparable(changed).unwrap());
    }

    #[test]
    fn checks_input_key_and_actual_bitcode_header() {
        let mut image = crate::pe::tests::fixture();
        image[0x200] = 0xc3;
        let mapped = FileMappings::new(&image).unwrap();
        let start = 0x401000u64;
        let tool = b"tool";
        let mut hash = Sha256::new();
        hash.update(tool);
        hash.update(start.to_le_bytes());
        hash.update([0xc3]);
        let mut row = json!({"start":start,"end":start+1,"status":"generated","bitcode":"block.bc",
            "sha256":format!("{:x}",hash.finalize())});
        let directory = crate::test_scratch("oldframe-audit-test");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("block.bc");

        let check = |row: &Value| audit_one(row,&mapped,tool,&directory,None,&Map::new(),"").unwrap();
        assert_eq!(check(&row)["artifact_status"],"missing_artifact");
        fs::write(&path,b"not bitcode").unwrap();
        assert_eq!(check(&row)["artifact_status"],"invalid_bitcode_header");
        fs::write(&path,b"BC\xc0\xde").unwrap();
        assert_eq!(check(&row)["llvm_status"],"not_checked");
        row["sha256"] = json!("wrong");
        assert_eq!(check(&row)["artifact_status"],"input_key_mismatch");

    }
}
