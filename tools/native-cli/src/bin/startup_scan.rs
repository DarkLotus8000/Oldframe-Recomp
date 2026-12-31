use oldframe_tools::{compare_report,startup_scan::{self,Config},write_report};
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let executable=PathBuf::from(args.next().ok_or("missing executable")?);
    let mut config=oldframe_tools::logging::native_path("target/startup-scan/config.json");
    let mut output=oldframe_tools::logging::native_path("target/startup-scan/rust.json");
    let mut compare=None;
    while let Some(flag)=args.next(){
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--config")=>config=value.into(),
            Some("--output")=>output=value.into(),
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let config:Config=serde_json::from_slice(&fs::read(config)?)?;
    let report=startup_scan::scan(&fs::read(executable)?,&config)?;
    if let Some(reference)=compare{
        compare_report(&reference,&report)?;
        println!("Rust/reference startup scan: MATCH");
    }
    write_report(&output,&report)?;
    println!("{}",serde_json::json!({"constructor_targets":report["constructor_targets"].as_array().unwrap().len(),
        "assertion_stops":report["assertion_stops"].as_array().unwrap().len(),
        "factory_roots":report["factory_roots"].as_array().unwrap().len()}));
    Ok(())
}

fn main(){if let Err(error)=run(){oldframe_tools::logging::error(error);std::process::exit(1);}}
