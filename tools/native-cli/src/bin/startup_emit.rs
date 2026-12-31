use oldframe_tools::startup_emit::{self,Config};
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let executable=PathBuf::from(args.next().ok_or("missing executable")?);
    let config=PathBuf::from(args.next().ok_or("missing emission configuration")?);
    let mut output=oldframe_tools::logging::native_path("target/startup-emission-rust");
    let mut compare=None;
    let mut discovery=None;
    while let Some(flag)=args.next(){
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--output")=>output=value.into(),
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            Some("--discovery")=>discovery=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let mut config:Config=serde_json::from_slice(&fs::read(config)?)?;
    if let Some(directory)=discovery{
        let production=serde_json::from_slice(&fs::read(directory.join("production-rust.json"))?)?;
        let fixture=serde_json::from_slice(&fs::read(directory.join("fixture-rust.json"))?)?;
        startup_emit::use_discovery(&mut config,&production,&fixture)?;
    }
    let mut files=startup_emit::render(&fs::read(executable)?,&config)?;
    if let Some(reference)=compare{
        if let Err(error)=startup_emit::compare_files(&reference,&files){
            // Preserve mismatching output only when it cannot overwrite the reference.
            if let Ok(reference)=fs::canonicalize(&reference){
                fs::create_dir_all(&output)?;
                let destination=fs::canonicalize(&output)?;
                if !destination.starts_with(&reference)&&!reference.starts_with(&destination){
                    startup_emit::write_files(&destination,&files)?;
                    eprintln!("Mismatching Rust output saved to {}",oldframe_tools::logging::path_text(&output));
                }
            }
            return Err(error.into());
        }
        println!("Rust/reference startup emission: MATCH ({} files)",files.len());
    }
    startup_emit::instrument_dispatch(&mut files)?;
    let changed=startup_emit::write_files(&output,&files)?;
    println!("Generated {} files; {} changed",files.len(),changed);
    Ok(())
}

fn main(){if let Err(error)=run(){oldframe_tools::logging::error(error);std::process::exit(1);}}
