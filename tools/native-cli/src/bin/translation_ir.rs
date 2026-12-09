use oldframe_tools::{translation_ir::{self,Inputs},bulk_translation};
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
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut cache=oldframe_tools::logging::native_path("target/bulk-translation-cache.json");
    let mut output=None;
    let mut remill=oldframe_tools::logging::native_path("target/remill-frontier/manifest.json");
    let mut donor=oldframe_tools::logging::native_path("target/cross-version-matches.json");
    let mut winapi=oldframe_tools::logging::native_path("target/winapi-bindings.json");
    let mut seeds=Vec::new();
    let mut limit=None;
    let mut workers=oldframe_tools::available_workers();
    let mut compare=None;
    let mut reuse_generation=false;
    while let Some(flag)=args.next() {
        if flag=="--reuse-generation"{reuse_generation=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--analysis-index")=>index=value.into(),
            Some("--semantic-cache")=>cache=value.into(),
            Some("--output")=>output=Some(PathBuf::from(value)),
            Some("--remill-manifest")=>remill=value.into(),
            Some("--cross-version-matches")=>donor=value.into(),
            Some("--winapi-manifest")=>winapi=value.into(),
            Some("--seed")=>{
                let value=value.to_str().ok_or("invalid seed")?;
                seeds.push(if let Some(hex)=value.strip_prefix("0x").or_else(||value.strip_prefix("0X")) {
                    u64::from_str_radix(hex,16)?
                } else {value.parse()?});
            }
            Some("--function-limit")=>limit=Some(value.to_str().ok_or("invalid limit")?.parse()?),
            Some("--workers")=>workers=value.to_str().ok_or("invalid workers")?.parse()?,
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    if limit==Some(0) {return Err("function limit must be positive".into());}
    let output=output.unwrap_or_else(||translation_ir::default_output(&seeds,limit));
    if let Some(reference)=&compare{
        if reference==&output || (reference.exists()&&output.exists()&&reference.canonicalize()?==output.canonicalize()?){
            return Err("use a separate output directory for parity verification".into());
        }
    }
    let _writer=oldframe_tools::lock_output(&output)?;
    translation_ir::validate_output_scope(&output,&seeds,limit)?;
    let image=fs::read(installation.join("Warframe.exe"))?;
    let reuse=reuse_generation&&compare.is_none();
    let inputs=[index.as_path(),cache.as_path(),remill.as_path(),donor.as_path(),winapi.as_path()];
    let key=||oldframe_tools::ir_generation_cache::key(&image,&inputs,&seeds,limit,workers);
    let mut receipt_key=if reuse{Some(key()?)}else{None};
    let cached=receipt_key.as_deref().and_then(|key|oldframe_tools::ir_generation_cache::load(&output,key,&remill,workers));
    let mut report=if let Some(report)=cached{
        println!("Translation IR: reused complete content-checked generation");
        report
    }else{
        let index_bytes=fs::read(&index)?;
        let index_sha256=format!("{:x}",Sha256::digest(&index_bytes));
        let index:Value=serde_json::from_slice(&index_bytes)?;
        drop(index_bytes);
        let mut previous=read(&cache).unwrap_or_default();
        if !bulk_translation::cache_current(&index,&previous) {
            println!("Refreshing stale semantic cache before IR generation");
            let (_,fresh)=bulk_translation::census(&image,&index,&previous,workers)?;
            if let Some(parent)=cache.parent().filter(|p|!p.as_os_str().is_empty()) {fs::create_dir_all(parent)?;}
            let mut bytes=serde_json::to_vec(&fresh)?;
            bytes.push(b'\n');
            fs::write(&cache,bytes)?;
            previous=fresh;
            if reuse{receipt_key=Some(key()?);}
        }
        let report=translation_ir::generate(Inputs{image:&image,index:&index,index_sha256:&index_sha256,cache:&previous,output:&output,
            remill_manifest:&remill,donor_matches:&donor,winapi_manifest:&winapi,seeds:&seeds,limit,workers})?;
        if let Some(key)=receipt_key.as_deref(){oldframe_tools::ir_generation_cache::save_generated(&output,key,&report,workers)?;}
        report
    };
    if let Some(reference)=compare {
        translation_ir::compare(&reference,&output)?;
        println!("Rust/reference translation IR: MATCH");
    }
    report["elapsed_seconds"]=json!((started.elapsed().as_secs_f64()*1000.0).round()/1000.0);
    for field in ["missing_dependencies","import_dependencies"] {
        let count=report[field].as_array().unwrap().len();
        report[if field=="missing_dependencies" {"missing_dependency_count"} else {"import_dependency_count"}]=json!(count);
    }
    for field in ["dependency_cycles","missing_dependencies","import_dependencies","shard_inputs"] {
        report.as_object_mut().unwrap().remove(field);
    }
    println!("{}",serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn main() {
    if let Err(error)=run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
