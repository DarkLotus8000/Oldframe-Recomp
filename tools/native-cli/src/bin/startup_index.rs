use oldframe_tools::{load_inputs,startup_index,write_report};
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("usage: oldframe-startup-index INSTALLATION [--analysis-index PATH] [--output PATH] [--function ADDRESS]")?);
    let mut index=PathBuf::from("target/ida-analysis.json");
    let mut output=PathBuf::from("target/startup-index.json");
    let mut failures=None;
    let mut function=None;
    let mut packet=false;
    while let Some(flag)=args.next(){
        if flag=="--packet"{packet=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--analysis-index")=>index=value.into(),Some("--output")=>output=value.into(),
            Some("--rank-failures")=>failures=Some(PathBuf::from(value)),
            Some("--function")=>{
                let value=value.to_str().ok_or("invalid function address")?;
                function=Some(if let Some(hex)=value.strip_prefix("0x").or_else(||value.strip_prefix("0X")){
                    u64::from_str_radix(hex,16)?
                }else{value.parse()?});
            }
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    if function.is_some() && failures.is_some(){return Err("--function and --rank-failures are mutually exclusive".into());}
    if packet&&function.is_none(){return Err("--packet requires --function ADDRESS".into());}
    let (image,index)=load_inputs(&installation,&index)?;
    let report=if let Some(root)=function{
        if packet{startup_index::function_packet(&image,&index,root)?}else{startup_index::function_evidence(&image,&index,root)?}
    }else if let Some(path)=failures{
        let failures:serde_json::Value=serde_json::from_slice(&fs::read(path)?)?;
        startup_index::rank_unsupported(&index,failures.as_array().ok_or("failures must be an array")?)?
    }else{startup_index::metadata(&image,&index)?};
    write_report(&output,&report)?;
    if packet{println!("Function {}: {} indexed instructions, {} native lowered, {} caller functions; evidence: {}",
        report["start"],report["indexed_instruction_count"],report["native_lowered_instructions"],report["direct_callers"].as_array().unwrap().len(),output.display());}
    Ok(())
}

fn main(){if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}}
