use oldframe_tools::{compare_report,startup_discovery::{self,Config},write_report};
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let executable=PathBuf::from(args.next().ok_or("missing executable")?);
    let directory=PathBuf::from(args.next().ok_or("missing discovery reference directory")?);
    if args.next().is_some(){return Err("unexpected argument".into());}
    let image=fs::read(executable)?;
    let mut configs=fs::read_dir(&directory)?.collect::<std::io::Result<Vec<_>>>()?;
    configs.sort_by_key(|row|row.file_name());
    let mut compared=0;
    for entry in configs{
        let name=entry.file_name().to_string_lossy().into_owned();
        let Some(prefix)=name.strip_suffix("-config.json")else{continue;};
        let config:Config=serde_json::from_slice(&fs::read(entry.path())?)?;
        let report=startup_discovery::discover(&image,&config)?;
        write_report(&directory.join(format!("{prefix}-rust.json")),&report)?;
        compare_report(&directory.join(format!("{prefix}-reference.json")),&report)?;
        println!("Rust/reference startup discovery {prefix}: MATCH ({} instructions)",report["addresses"].as_array().unwrap().len());
        compared+=1;
    }
    if compared==0{return Err("no discovery configurations found".into());}
    Ok(())
}

fn main(){if let Err(error)=run(){oldframe_tools::logging::error(error);std::process::exit(1);}}
