use oldframe_tools::{compare_report,winapi_bindings,write_report};
use serde_json::Value;
use std::{env,fs,path::PathBuf,time::Instant};

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let mut abi = oldframe_tools::logging::native_path("target/winapi-abi.json");
    let mut metadata = oldframe_tools::logging::native_path("target/win32metadata/win32-api.json");
    let mut output = oldframe_tools::logging::native_path("target/winapi-bindings.json");
    let mut installation = None;
    let mut compare = None;
    while let Some(flag) = args.next() {
        let value = PathBuf::from(args.next().ok_or("missing option value")?);
        match flag.to_str() {
            Some("--abi") => abi = value,
            Some("--metadata") => metadata = value,
            Some("--output") => output = value,
            Some("--installation") => installation = Some(value),
            Some("--compare") => compare = Some(value),
            _ => return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let abi: Value = serde_json::from_slice(&fs::read(abi)?)?;
    let metadata: Value = serde_json::from_slice(&fs::read(metadata)?)?;
    let mut report = winapi_bindings::generate(&abi,&metadata,installation.as_deref())?;
    if let Some(reference) = compare {
        if let Err(error) = compare_report(&reference,&report) {
            let expected: Value = serde_json::from_slice(&fs::read(reference)?)?;
            if let Some(i) = expected["bindings"].as_array().ok_or("missing reference bindings")?.iter()
                .zip(report["bindings"].as_array().unwrap()).position(|(a,b)| a != b) {
                eprintln!("First differing binding {i}: reference {}, Rust {}",expected["bindings"][i],report["bindings"][i]);
            }
            return Err(error);
        }
        println!("Rust/reference WinAPI bindings: MATCH");
    }
    write_report(&output,&report)?;
    report.as_object_mut().unwrap().remove("bindings");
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
