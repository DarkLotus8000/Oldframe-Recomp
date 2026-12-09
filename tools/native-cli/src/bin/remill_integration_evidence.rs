use oldframe_tools::{compare_report,remill_compile,remill_integration_evidence,write_report};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{env,fs,path::{Path,PathBuf},time::Instant};

fn read_hashed(path:&Path)->Result<(Value,String),Box<dyn std::error::Error>>{
    let bytes=fs::read(path)?;
    let hash=format!("{:x}",Sha256::digest(&bytes));
    Ok((serde_json::from_slice(&bytes)?,hash))
}

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let mut dependencies = oldframe_tools::logging::native_path("target/remill-link-dependencies.json");
    let mut objects = oldframe_tools::logging::native_path("target/remill-objects/manifest.json");
    let mut audit = oldframe_tools::logging::native_path("target/remill-audit.json");
    let mut bitcode = oldframe_tools::logging::native_path("target/remill-frontier");
    let mut ir = oldframe_tools::logging::native_path("target/translation-ir");
    let mut output = oldframe_tools::logging::native_path("target/remill-integration-evidence.json");
    let mut dis = None;
    let mut remill_root = PathBuf::from(r"C:\Tools\remill");
    let mut dirs = Vec::new();
    let mut extra = Vec::new();
    let mut workers=oldframe_tools::available_workers();
    let mut compare = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--dependencies") => dependencies = value.into(),
            Some("--objects") => objects = value.into(),
            Some("--audit") => audit = value.into(),
            Some("--bitcode-dir") => bitcode = value.into(),
            Some("--ir") => ir = value.into(),
            Some("--output") => output = value.into(),
            Some("--llvm-dis") => dis = Some(PathBuf::from(value)),
            Some("--remill-root") => remill_root = value.into(),
            Some("--lib-dir") => dirs.push(value.into()),
            Some("--library") => extra.push(value.into()),
            Some("--workers") => workers = value.to_str().ok_or("invalid workers")?.parse()?,
            Some("--compare") => compare = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let manifest=ir.join("manifest.json");
    let inputs=oldframe_tools::ir_generation_cache::parallel_map(&[(&dependencies,0),(&objects,1),(&audit,2),(&manifest,3)],workers,|(path,kind)|{
        if *kind==3{
            // The IR manifest is parsed by the integration engine. Only
            // fingerprint it here, concurrently with the other inputs.
            use std::fmt::Write;
            let mut hash=String::with_capacity(64);
            for byte in oldframe_tools::report_cache::file_digest(path).map_err(|error|error.to_string())?{
                write!(hash,"{byte:02x}").unwrap();
            }
            Ok((Value::Null,hash))
        }else if *kind==1{
            let bytes=fs::read(path).map_err(|error|error.to_string())?;
            let hash=format!("{:x}",Sha256::digest(&bytes));
            let report=oldframe_tools::object_report_view(&bytes).map_err(|error|error.to_string())?;
            Ok((report,hash))
        }else{read_hashed(path).map_err(|error|error.to_string())}
    })?;
    let [(dependencies,dependencies_sha),(objects,objects_sha),(audit,audit_sha),(_,ir_sha)]:[(Value,String);4]=
        inputs.try_into().map_err(|_|"incomplete integration input inventory")?;
    if dependencies["executable_sha256"] != objects["executable_sha256"] || dependencies["executable_sha256"] != audit["executable_sha256"] {
        return Err("input reports belong to different executables".into());
    }
    if dependencies["source_sha256"]["objects"] != objects_sha {
        return Err("refresh oldframe-remill-link-dependencies for the current object report".into());
    }
    let opt = audit["summary"]["llvm_opt"].as_str().map(Path::new);
    let dis = dis.or_else(|| remill_compile::find_tool("llvm-dis",opt)).filter(|p| p.is_file()).ok_or("llvm-dis not found")?;
    let libraries = remill_integration_evidence::library_paths(&dirs,&extra,&dis)?;
    let signature_cache=output.with_extension("signatures.json");
    let mut report = remill_integration_evidence::report(&dependencies,&objects,&audit,&bitcode,&ir,&dis,&remill_root,&libraries,workers,
        if compare.is_none(){Some(signature_cache.as_path())}else{None})?;
    report["source_sha256"]=json!({
        "analysis_index":dependencies["source_sha256"]["analysis_index"],
        "bindings":dependencies["source_sha256"]["bindings"],
        "objects":objects_sha,
        "dependencies":dependencies_sha,
        "audit":audit_sha,
        "ir":ir_sha
    });
    if let Some(reference) = compare {
        compare_report(&reference,&report)?;
        println!("Rust/reference Remill integration evidence: MATCH");
    }
    write_report(&output,&report)?;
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
