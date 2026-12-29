use oldframe_tools::{load_inputs, vtable_evidence, write_report};
use std::{env, path::PathBuf};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index = oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut output = oldframe_tools::logging::native_path("target/vtable-evidence.json");
    let mut references=false;
    while let Some(flag) = args.next() {
        if flag=="--references"{references=true;continue;}
        let value = PathBuf::from(args.next().ok_or("missing option value")?);
        match flag.to_str() {
            Some("--analysis-index") => index = value,
            Some("--output") => output = value,
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    let (image, index) = load_inputs(&installation, &index)?;
    let report = vtable_evidence::report_with_references(&image, &index,references)?;
    write_report(&output, &report)?;
    println!("RTTI vtable candidates: {}", report["rtti_vtable_candidates"]);
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        oldframe_tools::logging::error(error);
        std::process::exit(1);
    }
}
