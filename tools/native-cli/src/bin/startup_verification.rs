use oldframe_tools::{compare_report,startup_verification,write_report};
use serde_json::Value;
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let directory=PathBuf::from(args.next().ok_or("missing verification reference directory")?);
    if args.next().is_some(){return Err("unexpected argument".into());}
    for (name,compute) in [
        ("dirty",startup_verification::dirty_report as fn(&Value)->Result<Value,String>),
        ("coverage",startup_verification::report),
    ]{
        let input:Value=serde_json::from_slice(&fs::read(directory.join(format!("{name}-input.json")))?)?;
        let report=compute(&input)?;
        write_report(&directory.join(format!("{name}-rust.json")),&report)?;
        compare_report(&directory.join(format!("{name}-reference.json")),&report)?;
        println!("Rust/reference startup verification {name}: MATCH");
    }
    Ok(())
}

fn main(){if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}}
