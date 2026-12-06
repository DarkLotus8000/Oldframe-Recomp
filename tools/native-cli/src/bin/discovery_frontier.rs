use oldframe_tools::{compare_report, discovery_frontier};
use serde_json::Value;
use std::{env, fs, path::PathBuf};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let startup = PathBuf::from(args.next().ok_or("missing startup report")?);
    let ida = PathBuf::from(args.next().ok_or("missing IDA index")?);
    let compare = match args.next() {
        None => None,
        Some(flag) if flag == "--compare" => Some(PathBuf::from(args.next().ok_or("missing reference path")?)),
        _ => return Err("expected --compare PATH".into()),
    };
    if args.next().is_some() { return Err("unexpected extra argument".into()); }
    let startup: Value = serde_json::from_slice(&fs::read(startup)?)?;
    let ida: Value = serde_json::from_slice(&fs::read(ida)?)?;
    let result = discovery_frontier::report(&startup, &ida)?;
    if let Some(reference) = compare {
        compare_report(&reference, &result)?;
        eprintln!("Rust/reference discovery frontier: MATCH");
    }
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
