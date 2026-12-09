use oldframe_tools::{coverage, pe, report_cache, compare_report};
use sha2::{Digest,Sha256};
use std::{env,fs,path::PathBuf,time::Instant};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("usage: oldframe-index-coverage INSTALLATION [--analysis-index PATH] [--output PATH] [--compare PATH]")?);
    let mut index_path = oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut output = oldframe_tools::logging::native_path("target/index-coverage.json");
    let mut compare = None;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--analysis-index") => index_path = args.next().ok_or("missing index path")?.into(),
            Some("--output") => output = args.next().ok_or("missing output path")?.into(),
            Some("--compare") => compare = Some(PathBuf::from(args.next().ok_or("missing reference path")?)),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    let inputs=oldframe_tools::ir_generation_cache::parallel_map(&[installation.join("Warframe.exe"),index_path],
        oldframe_tools::available_workers(),|path|{
            let bytes=fs::read(path).map_err(|error|error.to_string())?;
            let digest=Sha256::digest(&bytes);
            Ok((bytes,digest))
        })?;
    let [(image,image_sha),(index_bytes,index_sha)]=
        <[_;2]>::try_from(inputs).map_err(|_|"incomplete coverage inputs")?;
    let key=report_cache::key_from_digests([image_sha.into(),index_sha.into()])?;
    let cached=if compare.is_none(){report_cache::load(&output,&key)}else{None};
    let report=if let Some(report)=cached{
        drop(image);
        drop(index_bytes);
        println!("Index coverage: reused content-checked report");
        report
    }else{
        let index:coverage::Index=serde_json::from_slice(&index_bytes)?;
        drop(index_bytes);
        if index.executable_sha256!=format!("{image_sha:x}"){
            return Err("analysis index belongs to a different executable".into());
        }
        let report=coverage::coverage(&index,&pe::import_slots(&image)?)?;
        if let Some(reference)=compare{
            compare_report(&reference,&report)?;
            println!("Rust/reference index coverage: MATCH");
        }
        report_cache::save(&output,&key,&report)?;
        report
    };
    let mut summary = report;
    let summary = summary.as_object_mut().unwrap();
    for key in ["call_targets", "indirect_target_evidence", "indirect_target_groups",
                "empty_flowchart_details", "instructions_outside_flowchart_details"] {
        summary.remove(key);
    }
    println!("{}", serde_json::to_string_pretty(summary)?);
    println!("Elapsed: {:.3}s", started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
