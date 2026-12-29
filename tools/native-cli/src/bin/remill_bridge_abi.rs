use oldframe_tools::{compare_report,remill_bridge_abi,remill_compile,write_report};
use serde_json::{json,Value};
use std::{env,fs,path::{Path,PathBuf},time::Instant};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let started=Instant::now();
    let mut args=env::args_os().skip(1);
    let mut selection=oldframe_tools::logging::native_path("target/remill-bridge-selection-rust.json");
    let mut objects=oldframe_tools::logging::native_path("target/remill-objects/manifest.json");
    let mut audit=oldframe_tools::logging::native_path("target/remill-audit.json");
    let mut output=oldframe_tools::logging::native_path("target/remill-bridge-abi-rust.json");
    let (mut dis,mut nm,mut compare)=(None,None,None);
    while let Some(flag)=args.next(){
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--selection")=>selection=value.into(),Some("--objects")=>objects=value.into(),
            Some("--audit")=>audit=value.into(),Some("--output")=>output=value.into(),
            Some("--llvm-dis")=>dis=Some(PathBuf::from(value)),Some("--llvm-nm")=>nm=Some(PathBuf::from(value)),
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let selection:Value=serde_json::from_slice(&fs::read(selection)?)?;
    let objects:Value=serde_json::from_slice(&fs::read(objects)?)?;
    let audit:Value=serde_json::from_slice(&fs::read(audit)?)?;
    let dis=dis.or_else(||remill_compile::find_tool("llvm-dis",audit["summary"]["llvm_opt"].as_str().map(Path::new))).ok_or("llvm-dis not found")?;
    let nm=nm.or_else(||objects["llvm_nm"].as_str().map(PathBuf::from)).ok_or("llvm-nm not found")?;
    let evidence=remill_bridge_abi::inspect_selection(&selection,&dis,&nm)?;
    if let Some(reference)=compare{
        compare_report(&reference,&evidence)?;
        println!("Rust/reference Remill bridge ABI: MATCH");
    }
    write_report(&output,&evidence)?;
    println!("{}",json!({"inspected_artifacts":evidence.as_array().unwrap().len(),"elapsed_seconds":started.elapsed().as_secs_f64()}));
    Ok(())
}

fn main(){
    if let Err(error)=run(){oldframe_tools::logging::error(error);std::process::exit(1);}
}
