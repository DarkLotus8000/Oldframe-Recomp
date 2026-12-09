use oldframe_tools::{executable_gaps, load_inputs, write_report};
use serde_json::Value;
use std::{env, fs, path::PathBuf, time::Instant};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("usage: oldframe-executable-gaps INSTALLATION [--analysis-index PATH] [--output PATH] [--compare PATH] [--instructions]")?);
    let mut index_path = oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut output = oldframe_tools::logging::native_path("target/executable-gaps.json");
    let mut compare = None;
    let mut instructions=false;
    let mut explicit_output=false;
    while let Some(flag) = args.next() {
        if flag=="--instructions"{instructions=true;continue;}
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--analysis-index") => index_path = value.into(),
            Some("--output") => {output = value.into();explicit_output=true;},
            Some("--compare") => compare = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    let (image, index) = load_inputs(&installation, &index_path)?;
    if instructions{
        if compare.is_some(){return Err("--instructions does not compare executable gap reports".into());}
        if !explicit_output{output=oldframe_tools::logging::native_path("target/instruction-inventory.json");}
        let report=executable_gaps::instruction_inventory(&image,&index)?;
        write_report(&output,&report)?;
        println!("{}",serde_json::to_string_pretty(&serde_json::json!({
            "unique_indexed_addresses":report["unique_indexed_addresses"],
            "decode_failures":report["decode_failures"],
            "modern_instruction_candidates":report["modern_instruction_candidates"],
            "raw_file_opcode_candidates":report["raw_file_opcode_candidates"]
        }))?);
        println!("Instruction inventory: {}",oldframe_tools::logging::path_text(&output));
        println!("Elapsed: {:.3}s",started.elapsed().as_secs_f64());
        return Ok(());
    }
    let report = executable_gaps::inventory(&image, &index)?;
    if let Some(path) = compare {
        let mut reference: Value = serde_json::from_slice(&fs::read(path)?)?;
        // Implementation-specific cache identity is not part of the coverage evidence.
        reference.as_object_mut().ok_or("expected reference report object")?.remove("input_key");
        if reference != report {
            let keys: Vec<_> = report.as_object().unwrap().keys()
                .filter(|key| reference.get(*key) != report.get(*key)).collect();
            return Err(format!("executable gap report mismatch in {keys:?}").into());
        }
        println!("Rust/reference executable gaps: MATCH");
    }
    write_report(&output, &report)?;
    println!("{}", serde_json::to_string_pretty(&report["summary"])?);
    println!("Elapsed: {:.3}s", started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
