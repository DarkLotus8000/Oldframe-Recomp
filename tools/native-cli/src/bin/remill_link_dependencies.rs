use oldframe_tools::{compare_report,coverage::Index,remill_link_dependencies,report_cache};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf, time::Instant};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let mut objects = oldframe_tools::logging::native_path("target/remill-objects/manifest.json");
    let mut index_path = oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut bindings = oldframe_tools::logging::native_path("target/winapi-bindings.json");
    let mut output = oldframe_tools::logging::native_path("target/remill-link-dependencies.json");
    let mut compare = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--objects") => objects = value.into(),
            Some("--analysis-index") => index_path = value.into(),
            Some("--bindings") => bindings = value.into(),
            Some("--output") => output = value.into(),
            Some("--compare") => compare = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    let object_bytes = fs::read(objects)?;
    let index_bytes = fs::read(index_path)?;
    let binding_bytes = fs::read(bindings)?;
    let key=report_cache::key(&[&object_bytes,&index_bytes,&binding_bytes])?;
    let cached=if compare.is_none(){report_cache::load(&output,&key)}else{None};
    let result=if let Some(result)=cached{
        println!("Remill link dependencies: reused content-checked report");
        result
    }else{
        let report: Value = serde_json::from_slice(&object_bytes)?;
        let index: Index = serde_json::from_slice(&index_bytes)?;
        let bindings: Value = serde_json::from_slice(&binding_bytes)?;
        let digest = report["executable_sha256"].as_str().ok_or("missing executable digest")?;
        if digest != index.executable_sha256 || bindings["executable_sha256"].as_str() != Some(digest) {
            return Err("input reports belong to different executables".into());
        }
        let mut result = remill_link_dependencies::worklist(&report, &index,
            bindings["bindings"].as_array().ok_or("missing bindings")?)?;
        result["executable_sha256"] = json!(digest);
        result["status"] = json!("symbol_evidence_not_link_or_abi_verification");
        result["source_sha256"] = json!({
            "objects": format!("{:x}", Sha256::digest(&object_bytes)),
            "analysis_index": format!("{:x}", Sha256::digest(&index_bytes)),
            "bindings": format!("{:x}", Sha256::digest(&binding_bytes))
        });
        if let Some(reference) = compare {
            compare_report(&reference, &result)?;
            println!("Rust/reference Remill link dependencies: MATCH");
        }
        report_cache::save(&output,&key,&result)?;
        result
    };
    if env::var("OLDFRAME_COMPACT_LOG").ok().as_deref()==Some("1"){
        let mut summary=result["summary"].clone();
        if let Some(categories)=summary["categories"].as_object_mut(){
            for row in categories.values_mut(){
                if let Some(fields)=row.as_object_mut(){fields.remove("top_missing_symbols");}
            }
        }
        println!("{}",serde_json::to_string(&summary)?);
        println!("Full link dependency report: {}",oldframe_tools::logging::path_text(&output));
    }else{
        println!("{}",serde_json::to_string_pretty(&result["summary"])?);
    }
    println!("Elapsed: {:.3}s", started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
