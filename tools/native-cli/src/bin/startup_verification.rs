use oldframe_tools::{compare_report,startup_verification,write_report};
use serde_json::Value;
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let first=args.next().ok_or("missing verification reference directory or --coverage")?;
    if first=="--trace-library"{
        let width=args.next().ok_or("missing host pointer width")?;
        let width=width.to_str().ok_or("invalid host pointer width")?.parse()?;
        if args.next().is_some(){return Err("unexpected argument".into());}
        let root=env::current_dir()?;
        println!("{}",startup_verification::build_trace_library(&root,width)?.display());
        return Ok(());
    }
    if first=="--coverage"{
        let input=PathBuf::from(args.next().ok_or("missing coverage input")?);
        let output=PathBuf::from(args.next().ok_or("missing coverage output")?);
        if args.next().is_some(){return Err("unexpected argument".into());}
        let input:Value=serde_json::from_slice(&fs::read(input)?)?;
        write_report(&output,&startup_verification::report(&input)?)?;
        return Ok(());
    }
    let directory=PathBuf::from(first);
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
