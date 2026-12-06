use oldframe_tools::{compare_report, load_inputs, worklist, write_report};
use std::{collections::BTreeSet, env, path::PathBuf, time::Instant};

fn address(value: &str) -> Result<u64, std::num::ParseIntError> {
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse()
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("usage: oldframe-worklist INSTALLATION --seed ADDRESS [--exclude ADDRESS] [--limit N] [--analysis-index PATH] [--output PATH] [--compare PATH]")?);
    let mut index_path = PathBuf::from("target/ida-analysis.json");
    let mut output = PathBuf::from("target/worklist-rust.json");
    let mut seeds = Vec::new();
    let mut excluded = BTreeSet::new();
    let mut limit = None;
    let mut compare = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--analysis-index") => index_path = value.into(),
            Some("--output") => output = value.into(),
            Some("--compare") => compare = Some(PathBuf::from(value)),
            Some("--seed") => seeds.push(address(value.to_str().ok_or("invalid seed")?)?),
            Some("--exclude") => { excluded.insert(address(value.to_str().ok_or("invalid exclusion")?)?); }
            Some("--limit") => limit = Some(value.to_str().ok_or("invalid limit")?.parse()?),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    if seeds.is_empty() { return Err("at least one --seed is required".into()); }
    let (_, index) = load_inputs(&installation, &index_path)?;
    let plan = worklist::plan(&index, &seeds, &excluded, limit);
    let report = serde_json::to_value(&plan)?;
    if let Some(reference) = compare {
        compare_report(&reference, &report)?;
        println!("Rust/reference dependency worklist: MATCH");
    }
    write_report(&output, &report)?;
    println!("Planned {} functions, {} cycles, {} missing targets in {:.3}s",
             plan.work.len(), plan.cycles.len(), plan.missing.len(), started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
