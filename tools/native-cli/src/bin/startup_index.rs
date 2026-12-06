use oldframe_tools::{load_inputs,startup_index,write_report};
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("usage: oldframe-startup-index INSTALLATION [--analysis-index PATH] [--output PATH]")?);
    let mut index=PathBuf::from("target/ida-analysis.json");
    let mut output=PathBuf::from("target/startup-index.json");
    let mut failures=None;
    while let Some(flag)=args.next(){
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--analysis-index")=>index=value.into(),Some("--output")=>output=value.into(),
            Some("--rank-failures")=>failures=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let (image,index)=load_inputs(&installation,&index)?;
    let report=if let Some(path)=failures{
        let failures:serde_json::Value=serde_json::from_slice(&fs::read(path)?)?;
        startup_index::rank_unsupported(&index,failures.as_array().ok_or("failures must be an array")?)?
    }else{startup_index::metadata(&image,&index)?};
    write_report(&output,&report)?;
    Ok(())
}

fn main(){if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}}
