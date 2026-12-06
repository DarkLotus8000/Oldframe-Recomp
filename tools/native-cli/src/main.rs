use oldframe_tools::{coverage, load_inputs, pe, write_report, compare_report};
use std::{env, path::PathBuf, time::Instant};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("usage: oldframe-index-coverage INSTALLATION [--analysis-index PATH] [--output PATH] [--compare PATH]")?);
    let mut index_path = PathBuf::from("target/ida-analysis.json");
    let mut output = PathBuf::from("target/index-coverage-rust.json");
    let mut compare = None;
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--analysis-index") => index_path = args.next().ok_or("missing index path")?.into(),
            Some("--output") => output = args.next().ok_or("missing output path")?.into(),
            Some("--compare") => compare = Some(PathBuf::from(args.next().ok_or("missing reference path")?)),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    let (image, index) = load_inputs(&installation, &index_path)?;
    let report = coverage::coverage(&index, &pe::import_slots(&image)?)?;
    if let Some(reference) = compare {
        compare_report(&reference, &report)?;
        println!("Rust/reference index coverage: MATCH");
    }
    write_report(&output, &report)?;
    let mut summary = report;
    let summary = summary.as_object_mut().unwrap();
    for key in ["call_targets", "indirect_target_evidence", "indirect_target_groups",
                "empty_flowchart_details", "instructions_outside_flowchart_details"] {
        summary.remove(key);
    }
    println!("{}", serde_json::to_string_pretty(summary)?);
    println!("Elapsed: {:.3}s", started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
