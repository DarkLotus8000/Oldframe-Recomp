use oldframe_tools::{coverage::Index, cross_version_match, write_report};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf, time::Instant};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index_path = oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut donor_path = oldframe_tools::logging::native_path("target/ee-function-index.json");
    let mut output = oldframe_tools::logging::native_path("target/cross-version-matches.json");
    let mut compare = None;
    while let Some(flag) = args.next() {
        let value = PathBuf::from(args.next().ok_or("missing option value")?);
        match flag.to_str() {
            Some("--analysis-index") => index_path = value,
            Some("--ee-index") => donor_path = value,
            Some("--output") => output = value,
            Some("--compare") => compare = Some(value),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    let image = fs::read(installation.join("Warframe.exe"))?;
    let index_bytes = fs::read(index_path)?;
    let donor_bytes = fs::read(donor_path)?;
    let index: Index = serde_json::from_slice(&index_bytes)?;
    let digest = Sha256::digest(&image);
    if index.executable_sha256 != format!("{digest:x}") {
        return Err("analysis index belongs to a different executable".into());
    }
    let donor = serde_json::from_slice(&donor_bytes)?;
    let mut result = cross_version_match::matches(&image, &index, &donor)?;
    if let Some(reference) = compare {
        let mut expected: Value = serde_json::from_slice(&fs::read(reference)?)?;
        let expected = expected.as_object_mut().ok_or("invalid reference report")?;
        expected.remove("input_key");
        expected.remove("elapsed_seconds");
        if expected != result.as_object().unwrap() {
            let actual = result.as_object().unwrap();
            let keys: std::collections::BTreeSet<_> = expected.keys().chain(actual.keys()).collect();
            let differences: Vec<_> = keys.into_iter().filter(|key| expected.get(*key) != actual.get(*key)).collect();
            return Err(format!("cross-version report mismatch: {differences:?}").into());
        }
        println!("Rust/reference cross-version matches: MATCH");
    }
    let mut key = Sha256::new();
    key.update(digest);
    key.update(Sha256::digest(&index_bytes));
    key.update(Sha256::digest(&donor_bytes));
    for source in [include_str!("cross_version_match.rs"), include_str!("../cross_version_match.rs"),
                   include_str!("../pe.rs"), include_str!("../coverage.rs"), include_str!("../executable_gaps.rs"),
                   include_str!("../../Cargo.toml")] {
        key.update(Sha256::digest(source.as_bytes()));
    }
    result["input_key"] = json!(format!("{:x}", key.finalize()));
    result["elapsed_seconds"] = json!((started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0);
    write_report(&output, &result)?;
    result.as_object_mut().unwrap().remove("matches");
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
