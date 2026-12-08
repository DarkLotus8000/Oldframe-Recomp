use oldframe_tools::{load_inputs,startup_index,write_report};
use std::{env,fs,path::PathBuf};

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("usage: oldframe-startup-index INSTALLATION [--analysis-index PATH] [--output PATH] [--function ADDRESS]")?);
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut output=oldframe_tools::logging::native_path("target/startup-index.json");
    let mut failures=None;
    let mut functions=Vec::new();
    let mut packet=false;
    let mut compact=false;
    while let Some(flag)=args.next(){
        if flag=="--packet"{packet=true;continue;}
        if flag=="--compact"{compact=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--analysis-index")=>index=value.into(),Some("--output")=>output=value.into(),
            Some("--rank-failures")=>failures=Some(PathBuf::from(value)),
            Some("--function")=>{
                let value=value.to_str().ok_or("invalid function address")?;
                functions.push(if let Some(hex)=value.strip_prefix("0x").or_else(||value.strip_prefix("0X")){
                    u64::from_str_radix(hex,16)?
                }else{value.parse()?});
            }
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    if !functions.is_empty() && failures.is_some(){return Err("--function and --rank-failures are mutually exclusive".into());}
    if packet&&functions.is_empty(){return Err("--packet requires --function ADDRESS".into());}
    if compact&&!packet{return Err("--compact requires --packet".into());}
    let (image,index)=load_inputs(&installation,&index)?;
    if !functions.is_empty(){
        let mut reports=Vec::with_capacity(functions.len());
        for root in functions{
            let mut report=if packet{startup_index::function_packet(&image,&index,root)?}else{startup_index::function_evidence(&image,&index,root)?};
            if packet{
                println!("Function {}: {} indexed instructions, {} native lowered, {} caller functions",
                    report["start"],report["indexed_instruction_count"],report["native_lowered_instructions"],report["direct_callers"].as_array().unwrap().len());
                if compact{startup_index::compact_packet(&mut report);}
            }
            reports.push(report);
        }
        let report=if reports.len()==1{reports.pop().unwrap()}else{serde_json::Value::Array(reports)};
        write_report(&output,&report)?;
        println!("Function evidence: {}",oldframe_tools::logging::path_text(&output));
        return Ok(());
    }
    let report=if let Some(path)=failures{
        let failures:serde_json::Value=serde_json::from_slice(&fs::read(path)?)?;
        startup_index::rank_unsupported(&index,failures.as_array().ok_or("failures must be an array")?)?
    }else{startup_index::metadata(&image,&index)?};
    write_report(&output,&report)?;
    Ok(())
}

fn main(){if let Err(error)=run(){oldframe_tools::logging::error(error);std::process::exit(1);}}
