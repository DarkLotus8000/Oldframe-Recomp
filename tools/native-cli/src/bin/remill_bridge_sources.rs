use oldframe_tools::{compare_report,remill_bridge_sources,write_report};
use serde_json::Value;
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let mut selection=oldframe_tools::logging::native_path("target/remill-bridge-selection-rust.json");
    let mut output=oldframe_tools::logging::native_path("target/remill-bridge-sources-rust.json");
    let mut compare=None;
    while let Some(flag)=args.next(){
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--selection")=>selection=value.into(),Some("--output")=>output=value.into(),
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let selection:Value=serde_json::from_slice(&fs::read(selection)?)?;
    let report=remill_bridge_sources::plan(&selection)?;
    if let Some(reference)=compare{
        compare_report(&reference,&report)?;
        println!("Rust/reference Remill bridge source generation: MATCH");
    }
    write_report(&output,&report)?;
    println!("{}",serde_json::json!({"synthetic_artifacts":report["synthetic_artifacts"].as_array().unwrap().len(),
        "native_source_bytes":report["native_steps"].as_str().unwrap().len(),"dispatch_source_bytes":report["dispatch"].as_str().unwrap().len()}));
    Ok(())
}

fn main(){
    if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}
}
