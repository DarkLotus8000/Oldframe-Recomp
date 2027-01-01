#[path = "../../../src/logging.rs"]
pub mod logging;
pub mod archive_export;
pub mod bulk_translation;
pub mod cache_lift;
pub mod coverage;
pub mod cross_version_match;
pub mod discovery_frontier;
pub mod executable_gaps;
pub mod formatting;
pub mod ir_probe;
mod ir_shards;
pub mod ida_index_export;
mod probe_vectors;
mod unicorn_probe;
pub mod unicorn_location;
pub mod probe_run;
pub mod report_cache;
pub mod production_admission;
pub mod lua_api_evidence;
pub mod lua_xrefs;
pub mod vtable_evidence;
pub mod normalized_donor_match;
pub mod pe;
pub mod pdb_identity;
pub mod remill_audit;
mod tool_paths;
mod llvm_cache_identity;
pub mod remill_bridge_select;
pub mod remill_bridge_abi;
pub mod remill_bridge_sources;
pub mod remill_bridge_build;
pub mod remill_bridge_run;
pub mod remill_bridge_x64;
pub mod remill_compile;
pub mod remill_frontier;
pub mod remill_integration_evidence;
pub mod remill_link_dependencies;
mod semantic;
pub mod translation_ir;
#[path = "../../native_lower.rs"]
pub mod native_lower;
pub mod winapi_abi;
pub mod winapi_bindings;
pub mod winmd_export;
pub mod worklist;
pub mod startup_index;
pub mod startup_scan;
pub mod startup_checkpoints;
pub mod startup_discovery;
pub mod startup_emit;
pub mod startup_generate;
pub mod generation_cache;
pub mod ir_generation_cache;
pub mod startup_verification;
pub mod startup_verify_run;
mod startup_trace;
#[path = "../../../src/dirty_pages.rs"]
mod dirty_pages;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

/// The scheduler's per-stage budget applies to nested parallel generation too.
pub fn available_workers()->usize{
    let cpus=std::thread::available_parallelism().map_or(1,usize::from);
    worker_budget(cpus,std::env::var("OLDFRAME_WORKER_BUDGET").ok().as_deref())
}

fn worker_budget(cpus:usize,setting:Option<&str>)->usize{
    setting.and_then(|value|value.parse::<usize>().ok()).filter(|&value|value!=0)
        .map_or(cpus,|value|value.min(cpus))
}

/// Consumers of the object report need its selected entries, not the second
/// copy of object metadata used exclusively by resumable compilation.
pub fn object_report_view(bytes:&[u8])->serde_json::Result<Value>{
    #[derive(serde::Deserialize)]
    struct View{
        executable_sha256:Value,
        llc:Value,
        llvm_nm:Value,
        entries:Value,
    }
    let View{executable_sha256,llc,llvm_nm,entries}=serde_json::from_slice(bytes)?;
    Ok(Value::Object([
        ("executable_sha256".into(),executable_sha256),
        ("llc".into(),llc),
        ("llvm_nm".into(),llvm_nm),
        ("entries".into(),entries),
    ].into_iter().collect()))
}

/// Bridge selection needs the audited artifact inventory, not the full
/// inspection cache used by the integration signature sampler.
pub fn bridge_audit_view(bytes:&[u8])->serde_json::Result<Value>{
    #[derive(serde::Deserialize)]
    struct View{
        executable_sha256:Value,
        summary:Value,
        entries:Value,
    }
    let View{executable_sha256,summary,entries}=serde_json::from_slice(bytes)?;
    Ok(serde_json::json!({"executable_sha256":executable_sha256,"summary":summary,"entries":entries}))
}

/// Hold an OS-backed exclusive lock for the lifetime of an artifact writer.
pub fn lock_output(directory:&Path)->Result<fs::File,Box<dyn std::error::Error>>{
    fs::create_dir_all(directory)?;
    let path=directory.join(".writer.lock");
    let file=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path)?;
    file.try_lock().map_err(|error|format!("cannot lock {}: {error}",logging::path_text(&path)))?;
    Ok(file)
}

fn load_inputs_inner(installation: &Path, index_path: &Path, hash_index: bool)
    -> Result<(Vec<u8>, coverage::Index, Option<String>), Box<dyn std::error::Error>> {
    let image = fs::read(installation.join("Warframe.exe"))?;
    let digest = format!("{:x}", Sha256::digest(&image));
    let bytes = fs::read(index_path)?;
    let index: coverage::Index = serde_json::from_slice(&bytes)?;
    if index.executable_sha256 != digest {
        return Err("analysis index belongs to a different executable".into());
    }
    let index_digest = hash_index.then(|| format!("{:x}", Sha256::digest(&bytes)));
    Ok((image, index, index_digest))
}

pub fn load_inputs(installation: &Path, index_path: &Path) -> Result<(Vec<u8>, coverage::Index), Box<dyn std::error::Error>> {
    let (image,index,_) = load_inputs_inner(installation,index_path,false)?;
    Ok((image,index))
}

pub fn load_inputs_with_digest(installation: &Path, index_path: &Path)
    -> Result<(Vec<u8>, coverage::Index, String), Box<dyn std::error::Error>> {
    let (image,index,digest) = load_inputs_inner(installation,index_path,true)?;
    Ok((image,index,digest.unwrap()))
}

pub fn write_report(path: &Path, report: &Value) -> Result<(), Box<dyn std::error::Error>> {
    write_report_bytes(path,&report_bytes(report)?)
}

// A completed receipt can use the bytes just written/compared instead of
// reopening a potentially large report on the same disk.
pub fn write_report_digest(path: &Path, report: &Value) -> Result<String, Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    let bytes = report_bytes(report)?;
    write_report_bytes(path, &bytes)?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}

/// Large machine-consumed inventories need no indentation; keep their JSON schema intact.
pub fn write_compact_report(path:&Path,report:&Value)->Result<Vec<u8>,Box<dyn std::error::Error>>{
    let mut rendered=serde_json::to_vec(report)?;
    rendered.push(b'\n');
    write_report_bytes(path,&rendered)?;
    Ok(rendered)
}

fn report_bytes(report:&Value)->Result<Vec<u8>,serde_json::Error>{
    let mut rendered=serde_json::to_vec_pretty(report)?;
    rendered.push(b'\n');
    Ok(rendered)
}

/// Compare existing large artifacts without allocating a second full copy.
pub fn file_matches(path:&Path,bytes:&[u8])->bool{
    use std::io::Read;
    let Ok(mut file)=fs::File::open(path)else{return false;};
    // For small receipts the exact read and EOF check are cheaper than an
    // additional metadata query. Large mismatches can still reject by size.
    if bytes.len()>65536 && !file.metadata().is_ok_and(|metadata|metadata.len()==bytes.len() as u64){return false;}
    let mut buffer=[0;65536];
    for expected in bytes.chunks(buffer.len()){
        let part=&mut buffer[..expected.len()];
        if file.read_exact(part).is_err()||&*part!=expected{return false;}
    }
    file.read(&mut buffer[..1]).is_ok_and(|count|count==0)
}

fn write_report_bytes(path:&Path,rendered:&[u8])->Result<(),Box<dyn std::error::Error>>{
    if !file_matches(path,rendered) {
        // Most reports already exist on warm runs. Avoid a directory-tree
        // operation unless a write is actually needed.
        if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, rendered)?;
    }
    Ok(())
}

/// Compare generated source byte-for-byte, allowing only the generator name in the first provenance comment to change.
pub fn generated_source_matches(reference:&[u8],actual:&[u8])->bool{
    if reference==actual{return true;}
    fn split(bytes:&[u8])->Option<(&[u8],&[u8])>{
        let end=bytes.iter().position(|&b|b==b'\n')?;
        Some((&bytes[..end],&bytes[end+1..]))
    }
    let Some((a,body_a))=split(reference)else{return false;};
    let Some((b,body_b))=split(actual)else{return false;};
    for (prefix,suffix) in [
        (b"// Generated locally by ".as_slice(),b"; do not edit.".as_slice()),
        (b"// Derived locally from the verified U5.1 executable by ".as_slice(),b".".as_slice()),
    ]{
        let valid=|line:&[u8]|{
            line.len()>prefix.len()+suffix.len()&&line.starts_with(prefix)&&line.ends_with(suffix)&&
                line[prefix.len()..line.len()-suffix.len()].iter().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_'|b'.'))
        };
        if valid(a)&&valid(b)&&body_a==body_b{return true;}
    }
    false
}

pub fn compare_report(path: &Path, report: &Value) -> Result<(), Box<dyn std::error::Error>> {
    let reference: Value = serde_json::from_slice(&fs::read(path)?)?;
    compare_values(&reference, report).map_err(Into::into)
}

fn compare_values(reference: &Value, report: &Value) -> Result<(), String> {
    if reference == report {
        return Ok(());
    }
    if let (Some(a), Some(b)) = (reference.as_object(), report.as_object()) {
        let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
        let mismatches: Vec<_> = keys.into_iter().filter(|key| a.get(*key) != b.get(*key))
            .map(String::as_str).collect();
        return Err(format!("report mismatch in: {}", mismatches.join(", ")));
    }
    Err("report mismatch".into())
}

/// Small isolated fixture directories are retained for manual inspection.
#[doc(hidden)]
pub fn test_scratch(name:&str)->std::path::PathBuf{
    let nonce=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let path=Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-fixtures")
        .join(format!("{name}-{}-{nonce}",std::process::id()));
    fs::create_dir_all(&path).unwrap();
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_audit_view_skips_only_unused_inspections(){
        let full=json!({"executable_sha256":"image","summary":{"llvm_opt":"opt"},
            "entries":[{"start":1,"end":2,"llvm_status":"verified","artifact_sha256":"hash"}],
            "inspections":{"key":{"unused":[1,2,3]}}});
        let bytes=serde_json::to_vec(&full).unwrap();
        let view=bridge_audit_view(&bytes).unwrap();
        for field in ["executable_sha256","summary","entries"]{assert_eq!(view[field],full[field]);}
        assert!(view.get("inspections").is_none());
        assert!(bridge_audit_view(&bytes[..bytes.len()-1]).is_err());
    }

    #[test]
    fn object_report_view_preserves_consumer_fields(){
        let full=json!({"executable_sha256":"image","llc":"llc","llvm_nm":"nm",
            "entries":[{"start":1,"defined_symbols":["entry"]}],"objects":{"key":{"unused":[1,2,3]}},"summary":{"count":1}});
        let bytes=serde_json::to_vec(&full).unwrap();
        let view=object_report_view(&bytes).unwrap();
        for field in ["executable_sha256","llc","llvm_nm","entries"]{assert_eq!(view[field],full[field]);}
        assert!(view.get("objects").is_none());
        assert!(view.get("summary").is_none());
        assert!(object_report_view(&bytes[..bytes.len()-1]).is_err());
    }

    #[test]
    fn nested_worker_budget_stays_within_cpu_capacity(){
        assert_eq!(worker_budget(12,None),12);
        assert_eq!(worker_budget(12,Some("4")),4);
        assert_eq!(worker_budget(12,Some("16")),12);
        assert_eq!(worker_budget(12,Some("0")),12);
        assert_eq!(worker_budget(12,Some("invalid")),12);
    }

    #[test]
    fn streaming_file_comparison_checks_every_byte(){
        let directory=test_scratch("streaming-file-comparison");
        let path=directory.join("data");
        let mut bytes=vec![42;131073];
        assert!(!file_matches(&path,&bytes));
        fs::write(&path,&bytes).unwrap();
        assert!(file_matches(&path,&bytes));
        bytes[65536]=43;
        assert!(!file_matches(&path,&bytes));
        bytes[65536]=42;
        assert!(!file_matches(&path,&bytes[..131072]));
        fs::write(&path,[]).unwrap();
        assert!(file_matches(&path,&[]));
        fs::write(&path,b"small receipt").unwrap();
        assert!(file_matches(&path,b"small receipt"));
        assert!(!file_matches(&path,b"small"));
        assert!(!file_matches(&path,b"small receipt!"));
    }

    #[test]
    fn compact_inventory_preserves_json_and_unchanged_files(){
        let directory=test_scratch("compact-inventory");
        let path=directory.join("report.json");
        let report=serde_json::json!({"entries":[{"start":1,"symbols":["a","b"]}]});
        let bytes=write_compact_report(&path,&report).unwrap();
        assert_eq!(bytes,fs::read(&path).unwrap());
        let data=fs::read(&path).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&data).unwrap(),report);
        assert!(data.len()<report_bytes(&report).unwrap().len());
        let modified=fs::metadata(&path).unwrap().modified().unwrap();
        write_compact_report(&path,&report).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(),modified);
    }
    use serde_json::json;

    #[test]
    fn generator_provenance_does_not_hide_body_changes(){
        let a=b"// Generated locally by reference-tool; do not edit.\nfn a() {}\n";
        let b=b"// Generated locally by oldframe-startup-generate; do not edit.\nfn a() {}\n";
        assert!(generated_source_matches(a,b));
        assert!(!generated_source_matches(a,b"// Generated locally by oldframe-startup-generate; do not edit.\nfn b() {}\n"));
        assert!(!generated_source_matches(a,b"// unrelated comment\nfn a() {}\n"));
        assert!(!generated_source_matches(b"binary",b"binary!"));
    }

    #[test]
    fn report_comparison_checks_values_not_key_order() {
        assert!(compare_values(&json!({"a": 1, "b": [2, 3]}), &json!({"b": [2, 3], "a": 1})).is_ok());
        assert_eq!(compare_values(&json!({"a": 1, "b": [2, 3]}), &json!({"b": [3, 2], "c": 1})),
                   Err("report mismatch in: a, b, c".into()));
    }

    #[test]
    fn index_requires_exact_instruction_metadata_and_identity() {
        let directory = crate::test_scratch("oldframe-index-validation");
        fs::create_dir_all(&directory).unwrap();
        let image = b"fixture executable";
        fs::write(directory.join("Warframe.exe"), image).unwrap();
        let path = directory.join("index.json");
        let mut index = json!({"executable_sha256":format!("{:x}",Sha256::digest(image)),
            "functions":[{"start":1,"instruction_deltas":"","basic_blocks":[]}]});
        write_report(&path,&index).unwrap();
        assert!(load_inputs(&directory,&path).is_ok());
        index["executable_sha256"]=json!("other");
        write_report(&path,&index).unwrap();
        assert!(load_inputs(&directory,&path).err().unwrap().to_string().contains("different executable"));
        index["functions"][0].as_object_mut().unwrap().remove("instruction_deltas");
        write_report(&path,&index).unwrap();
        assert!(load_inputs(&directory,&path).err().unwrap().to_string().contains("instruction_deltas"));

    }
}
