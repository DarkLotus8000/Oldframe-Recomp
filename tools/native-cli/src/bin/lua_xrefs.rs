use oldframe_tools::{compare_report,load_inputs,lua_xrefs,write_report};
use serde_json::Value;
use std::{env,fs,path::PathBuf,time::Instant};

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index = oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut evidence = oldframe_tools::logging::native_path("target/lua-api-evidence.json");
    let mut output = oldframe_tools::logging::native_path("target/lua-xrefs.json");
    let mut compare = None;
    while let Some(flag) = args.next() {
        let value = PathBuf::from(args.next().ok_or("missing option value")?);
        match flag.to_str() {
            Some("--analysis-index") => index = value,
            Some("--lua-evidence") => evidence = value,
            Some("--output") => output = value,
            Some("--compare") => compare = Some(value),
            _ => return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let (image,index) = load_inputs(&installation,&index)?;
    let evidence: Value = serde_json::from_slice(&fs::read(evidence)?)?;
    if evidence["executable_sha256"] != index.executable_sha256 {return Err("Lua evidence belongs to a different executable".into());}
    let mut report = lua_xrefs::locate(&image,&index,evidence["script_calls"].as_array().ok_or("missing Lua script calls")?)?;
    if let Some(reference) = compare {
        compare_report(&reference,&report)?;
        println!("Rust/reference Lua xrefs: MATCH");
    }
    write_report(&output,&report)?;
    report.as_object_mut().unwrap().remove("candidates");
    report.as_object_mut().unwrap().remove("registration_candidates");
    println!("{}",serde_json::to_string_pretty(&report)?);
    println!("Elapsed: {:.3}s",started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
