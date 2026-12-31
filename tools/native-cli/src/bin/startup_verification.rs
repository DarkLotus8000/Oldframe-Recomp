use oldframe_tools::{compare_report,startup_verification,startup_verify_run,write_report};
use serde_json::Value;
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let first=args.next().ok_or("missing verification reference directory or --coverage")?;
    if first=="--verify"{
        let executable=PathBuf::from(args.next().ok_or("missing original executable")?);
        let mut native=oldframe_tools::logging::native_path("target/release/warframe-u51-decoder-recomp.exe");
        let mut unicorn=None;
        let mut jobs=std::env::var("OLDFRAME_VERIFY_JOBS").map_or_else(
            |_|Ok::<usize,std::num::ParseIntError>(std::thread::available_parallelism().map_or(1,usize::from).min(32)),|s|s.parse())?;
        let mut native_jobs=std::env::var("OLDFRAME_VERIFY_NATIVE_JOBS").map_or_else(
            |_|Ok::<usize,std::num::ParseIntError>(std::thread::available_parallelism().map_or(1,usize::from).min(32)),|s|s.parse())?;
        let mut summary=false;
        let mut reuse_evidence=false;
        while let Some(flag)=args.next(){
            if flag=="--summary"{summary=true;continue;}
            if flag=="--reuse-evidence"{reuse_evidence=true;continue;}
            let value=args.next().ok_or("missing option value")?;
            match flag.to_str(){
                Some("--native")=>native=value.into(),
                Some("--unicorn")=>unicorn=Some(PathBuf::from(value)),
                Some("--jobs")=>jobs=value.to_str().ok_or("invalid worker count")?.parse()?,
                Some("--native-jobs")=>native_jobs=value.to_str().ok_or("invalid native worker count")?.parse()?,
                _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
            }
        }
        let unicorn=oldframe_tools::unicorn_location::resolve(unicorn.as_deref())?;
        return startup_verify_run::verify(startup_verify_run::Options{executable,native,unicorn,jobs,native_jobs,summary,reuse_evidence});
    }
    if first=="--find-unicorn"{
        if args.next().is_some(){return Err("unexpected argument".into());}
        println!("{}",oldframe_tools::logging::path_text(oldframe_tools::unicorn_location::resolve(None)?));
        return Ok(());
    }
    if first=="--compare-current"{
        let reference=PathBuf::from(args.next().ok_or("missing saved coverage report")?);
        if args.next().is_some(){return Err("unexpected argument".into());}
        let current:Value=serde_json::from_slice(&fs::read("target/startup-verification/coverage.json")?)?;
        compare_report(&reference,&current)?;
        println!("Current execution coverage/reference: MATCH");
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

fn main(){if let Err(error)=run(){oldframe_tools::logging::error(error);std::process::exit(1);}}
