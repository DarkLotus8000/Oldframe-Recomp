use oldframe_tools::{compare_report,remill_bridge_select::{self,Inputs},write_report};
use serde_json::{json,Value};
use std::{env,fs,path::{Path,PathBuf},time::Instant};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let started=Instant::now();
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut objects=oldframe_tools::logging::native_path("target/remill-objects/manifest.json");
    let mut audit=oldframe_tools::logging::native_path("target/remill-audit.json");
    let mut bitcode=oldframe_tools::logging::native_path("target/remill-frontier");
    let mut ir=oldframe_tools::logging::native_path("target/translation-ir");
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut output=oldframe_tools::logging::native_path("target/remill-bridge-selection-rust.json");
    let (mut limit,mut leaves,mut callers)=(32,8,16);
    let mut compare=None;
    while let Some(flag)=args.next(){
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--objects")=>objects=value.into(),Some("--audit")=>audit=value.into(),
            Some("--bitcode-dir")=>bitcode=value.into(),Some("--ir")=>ir=value.into(),Some("--analysis-index")=>index=value.into(),
            Some("--output")=>output=value.into(),Some("--compare")=>compare=Some(PathBuf::from(value)),
            Some("--limit")=>limit=value.to_str().ok_or("invalid limit")?.parse()?,
            Some("--native-leaves")=>leaves=value.to_str().ok_or("invalid leaf count")?.parse()?,
            Some("--original-callers")=>callers=value.to_str().ok_or("invalid caller count")?.parse()?,
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let image=fs::read(installation.join("Warframe.exe"))?;
    oldframe_tools::ir_probe::checked_manifest(&image,&ir,&index)?;
    let object_dir=objects.parent().unwrap_or(Path::new("."));
    let object_report:Value=serde_json::from_slice(&fs::read(&objects)?)?;
    let audit_report:Value=serde_json::from_slice(&fs::read(audit)?)?;
    let report=remill_bridge_select::select(Inputs{image:&image,objects:&object_report,audit:&audit_report,
        object_dir,bitcode_dir:&bitcode,ir:&ir,limit,native_leaves:leaves,original_callers:callers})?;
    if let Some(reference)=compare{
        compare_report(&reference,&report)?;
        println!("Rust/reference Remill bridge selection: MATCH");
    }
    write_report(&output,&report)?;
    println!("{}",serde_json::to_string_pretty(&json!({"existing":report["existing"].as_array().unwrap().len(),
        "eligible_native_leaves":report["eligible_native_leaves"].as_array().unwrap().len(),
        "native_leaves":report["native_leaves"].as_array().unwrap().len(),
        "original_callers":report["original_callers"].as_array().unwrap().len(),
        "original_caller_selection":report["original_caller_selection"],"elapsed_seconds":started.elapsed().as_secs_f64()}))?);
    Ok(())
}

fn main(){
    if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}
}
