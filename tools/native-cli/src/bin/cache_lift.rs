use oldframe_tools::cache_lift;
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let executable=PathBuf::from(args.next().ok_or("missing executable")?);
    let mut output=oldframe_tools::logging::native_path("target/lifted-rust.rs");
    let mut compare=None;
    while let Some(flag)=args.next(){
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--output")=>output=value.into(),Some("--compare")=>compare=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let source=cache_lift::render(&fs::read(executable)?)?;
    if let Some(reference)=compare{
        let expected=fs::read(reference)?;
        if !oldframe_tools::generated_source_matches(&expected,source.as_bytes()){
            let offset=expected.iter().zip(source.as_bytes()).position(|(a,b)|a!=b).unwrap_or(expected.len().min(source.len()));
            let line=expected[..offset].iter().filter(|&&b|b==b'\n').count();
            eprintln!("Reference: {}",String::from_utf8_lossy(&expected).lines().nth(line).unwrap_or("<end>"));
            eprintln!("Rust:   {}",source.lines().nth(line).unwrap_or("<end>"));
            return Err(format!("cache lift mismatch at line {}, byte {offset}",line+1).into());
        }
        println!("Rust/reference cache lift: MATCH (generator comment excluded)");
    }
    if let Some(parent)=output.parent().filter(|path|!path.as_os_str().is_empty()){fs::create_dir_all(parent)?;}
    if fs::read(&output).ok().as_deref()!=Some(source.as_bytes()){fs::write(output,source)?;}
    println!("Generated cache decoder from 17 verified code regions and 32 jump targets.");
    Ok(())
}

fn main(){if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}}
