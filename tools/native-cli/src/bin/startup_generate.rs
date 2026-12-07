use oldframe_tools::{startup_generate::{self,Inputs,Policy},write_report};
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let executable=PathBuf::from(args.next().ok_or("missing executable")?);
    let policy=PathBuf::from(args.next().ok_or("missing startup policy")?);
    let mut output=PathBuf::from("src");
    let mut report=PathBuf::from("target/startup-discovery.json");
    let(mut index,mut cache,mut compare,mut compare_stages)=(None,None,None,None);
    let(mut expand,mut fixture_only)=(0,false);
    while let Some(flag)=args.next(){
        if flag=="--fixture-only"{fixture_only=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--output")=>output=value.into(),Some("--report")=>report=value.into(),
            Some("--analysis-index")=>index=Some(PathBuf::from(value)),Some("--analysis-cache")=>cache=Some(PathBuf::from(value)),
            Some("--analysis-expand")=>expand=value.to_str().ok_or("invalid expansion")?.parse()?,
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            Some("--compare-stages")=>compare_stages=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let policy:Policy=serde_json::from_slice(&fs::read(policy)?)?;
    let result=startup_generate::generate(Inputs{executable:&executable,policy:&policy,index_path:index.as_deref(),
        cache:cache.as_deref(),expand,output:&output,fixture_only,compare:compare.as_deref(),compare_stages:compare_stages.as_deref()})?;
    write_report(&report,&result)?;
    Ok(())
}

fn main(){if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}}
