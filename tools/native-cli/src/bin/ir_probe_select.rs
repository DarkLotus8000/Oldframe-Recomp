use oldframe_tools::{ir_probe,write_report,compare_report};
use serde_json::{json,Value};
use std::{env,fs,path::PathBuf,time::Instant};

fn run()->Result<(),Box<dyn std::error::Error>> {
    let started=Instant::now();
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut ir=oldframe_tools::logging::native_path("target/translation-ir");
    let mut output=None;
    let mut compare=None;
    let mut group="integer".to_owned();
    let mut limit=256;
    let mut per_form=4;
    while let Some(flag)=args.next() {
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--analysis-index")=>index=value.into(),
            Some("--ir")=>ir=value.into(),
            Some("--output")=>output=Some(PathBuf::from(value)),
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            Some("--group")=>group=value.into_string().map_err(|_|"invalid group")?,
            Some("--limit")=>limit=value.to_str().ok_or("invalid limit")?.parse()?,
            Some("--per-form")=>per_form=value.to_str().ok_or("invalid per-form")?.parse()?,
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let image=fs::read(installation.join("Warframe.exe"))?;
    ir_probe::checked_manifest(&image,&ir,&index)?;
    let cases=ir_probe::select_cases(&image,&ir,limit,per_form,&group)?;
    if cases.is_empty() {return Err("no eligible IR instructions".into());}
    let count=cases.len();
    let report=Value::Array(cases);
    if let Some(reference)=compare {
        compare_report(&reference,&report)?;
        println!("Rust/reference {group} probe selection: MATCH");
    }
    let output=output.unwrap_or_else(||PathBuf::from(format!("target/native-ir-probe-{group}-selection.json")));
    write_report(&output,&report)?;
    println!("{}",json!({"group":group,"selected_instruction_addresses":count,"elapsed_seconds":started.elapsed().as_secs_f64()}));
    Ok(())
}

fn main() {
    if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}
}
