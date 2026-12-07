use oldframe_tools::{bulk_translation,write_report};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{env,fs,path::{Path,PathBuf},time::Instant};

fn read(path:&Path) -> Result<Value,Box<dyn std::error::Error>> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started=Instant::now();
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index=PathBuf::from("target/ida-analysis.json");
    let mut cache=PathBuf::from("target/bulk-translation-cache.json");
    let mut report=PathBuf::from("target/bulk-translation-report.json");
    let mut compare_cache=None;
    let mut compare_report=None;
    let mut workers=std::thread::available_parallelism().map_or(1,usize::from).min(12);
    while let Some(flag)=args.next() {
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--analysis-index")=>index=value.into(),
            Some("--cache")=>cache=value.into(),
            Some("--report")=>report=value.into(),
            Some("--compare-cache")=>compare_cache=Some(PathBuf::from(value)),
            Some("--compare-report")=>compare_report=Some(PathBuf::from(value)),
            Some("--workers")=>workers=value.to_str().ok_or("invalid workers")?.parse()?,
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let image=fs::read(installation.join("Warframe.exe"))?;
    let index_bytes=fs::read(&index)?;
    let index:Value=serde_json::from_slice(&index_bytes)?;
    let previous=read(&cache).unwrap_or_default();
    let (mut result,new_cache)=bulk_translation::census(&image,&index,&previous,workers)?;
    result["analysis_index_sha256"]=json!(format!("{:x}",Sha256::digest(&index_bytes)));
    result["translator_sha256"]=new_cache["translator_sha256"].clone();
    if let Some(reference)=compare_cache {
        bulk_translation::compare_cache(&read(&reference)?,&new_cache)?;
        println!("Rust/reference semantic function cache: MATCH");
    }
    if let Some(reference)=compare_report {
        let a=bulk_translation::comparable(read(&reference)?)?;
        let b=bulk_translation::comparable(result.clone())?;
        if a!=b {
            let fields:std::collections::BTreeSet<_>=a.as_object().unwrap().keys().chain(b.as_object().unwrap().keys()).collect();
            for field in fields {
                if a[field]!=b[field] {
                    if let (Some(x),Some(y))=(a[field].as_array(),b[field].as_array()) {
                        eprintln!("{field}: {} reference rows, {} Rust rows",x.len(),y.len());
                        if let Some(i)=x.iter().zip(y).position(|(a,b)|a!=b) {eprintln!("First differing row {i}: reference {}, Rust {}",x[i],y[i]);}
                    } else {eprintln!("{field}: reference {}, Rust {}",a[field],b[field]);}
                }
            }
            return Err("bulk translation report mismatch".into());
        }
        println!("Rust/reference bulk translation report: MATCH");
    }
    let elapsed=(started.elapsed().as_secs_f64()*1000.0).round()/1000.0;
    result["elapsed_seconds"]=json!(elapsed);
    result["instructions_per_second"]=json!((result["decoded_instruction_instances"].as_u64().unwrap_or_default() as f64/elapsed.max(0.001)*10.0).round()/10.0);
    if new_cache!=previous {
        if let Some(parent)=cache.parent().filter(|p|!p.as_os_str().is_empty()) {fs::create_dir_all(parent)?;}
        let mut bytes=serde_json::to_vec(&new_cache)?;
        bytes.push(b'\n');
        fs::write(&cache,bytes)?;
    }
    write_report(&report,&result)?;
    for field in ["unsupported_forms","unresolved_indirect_forms","pe_imports"] {result.as_object_mut().unwrap().remove(field);}
    println!("{}",serde_json::to_string_pretty(&result)?);
    Ok(())
}

fn main() {
    if let Err(error)=run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
