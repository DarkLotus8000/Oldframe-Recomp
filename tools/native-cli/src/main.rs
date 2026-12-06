mod coverage;
mod pe;

use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf, time::Instant};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("usage: oldframe-index-coverage INSTALLATION [--analysis-index PATH] [--output PATH]")?);
    let mut index_path = PathBuf::from("target/ida-analysis.json");
    let mut output = PathBuf::from("target/index-coverage-rust.json");
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--analysis-index") => index_path = args.next().ok_or("missing index path")?.into(),
            Some("--output") => output = args.next().ok_or("missing output path")?.into(),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    let image = fs::read(installation.join("Warframe.exe"))?;
    let digest = format!("{:x}", Sha256::digest(&image));
    let index: coverage::Index = serde_json::from_slice(&fs::read(index_path)?)?;
    if index.executable_sha256 != digest {
        return Err("analysis index belongs to a different executable".into());
    }
    let report = coverage::coverage(&index, &pe::import_slots(&image)?)?;
    let mut rendered = serde_json::to_vec_pretty(&report)?;
    rendered.push(b'\n');
    if let Some(parent) = output.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    if fs::read(&output).ok().as_deref() != Some(rendered.as_slice()) {
        fs::write(&output, rendered)?;
    }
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
