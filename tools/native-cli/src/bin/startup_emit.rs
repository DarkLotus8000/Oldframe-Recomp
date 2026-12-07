use oldframe_tools::startup_emit::{self,Config};
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let executable=PathBuf::from(args.next().ok_or("missing executable")?);
    let config=PathBuf::from(args.next().ok_or("missing emission configuration")?);
    let mut output=PathBuf::from("target/startup-emission-rust");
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
    let files=startup_emit::render(&fs::read(executable)?,&config)?;
    if let Some(reference)=compare{
        startup_emit::compare_files(&reference,&files)?;
        println!("Rust/reference startup emission: MATCH ({} files)",files.len());
    }
    let changed=startup_emit::write_files(&output,&files)?;
    println!("Generated {} files; {} changed",files.len(),changed);
    Ok(())
}

fn main(){if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}}
