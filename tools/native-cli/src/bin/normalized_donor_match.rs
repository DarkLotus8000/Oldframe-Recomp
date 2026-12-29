use oldframe_tools::{cross_version_match::DonorIndex, normalized_donor_match::{self, WarframeIndex}, write_report};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf, time::Instant};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index_path = oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut donor_path = oldframe_tools::logging::native_path("target/ee-function-index.json");
    let mut output = oldframe_tools::logging::native_path("target/normalized-donor-matches.json");
    let mut donor_executable = None;
    let mut compare = None;
    let mut minimum = 12usize;
    let mut reference_evidence = false;
    while let Some(flag) = args.next() {
        if flag == "--reference-evidence" { reference_evidence = true; continue; }
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--analysis-index") => index_path = value.into(),
            Some("--ee-index") => donor_path = value.into(),
            Some("--ee-executable") => donor_executable = Some(PathBuf::from(value)),
            Some("--output") => output = value.into(),
            Some("--compare") => compare = Some(PathBuf::from(value)),
            Some("--minimum-instructions") => minimum = value.to_str().ok_or("invalid minimum")?.parse()?,
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    if minimum == 0 { return Err("minimum instructions must be positive".into()); }
    let image = fs::read(installation.join("Warframe.exe"))?;
    let index_bytes = fs::read(index_path)?;
    let donor_bytes = fs::read(donor_path)?;
    let index: WarframeIndex = serde_json::from_slice(&index_bytes)?;
    let donor: DonorIndex = serde_json::from_slice(&donor_bytes)?;
    let donor_path = donor_executable.or_else(|| donor.input_path().map(PathBuf::from))
        .ok_or("donor EE executable not found; supply --ee-executable")?;
    let donor_image = fs::read(donor_path)?;
    let image_digest = Sha256::digest(&image);
    if index.executable_sha256 != format!("{image_digest:x}") {
        return Err("analysis index belongs to a different executable".into());
    }
    let mut result = normalized_donor_match::matches_with_references(&image, &donor_image, &index, &donor, minimum, reference_evidence)?;
    if let Some(reference) = compare {
        let mut expected: Value = serde_json::from_slice(&fs::read(reference)?)?;
        expected.as_object_mut().ok_or("invalid reference report")?.remove("input_key");
        expected["summary"].as_object_mut().ok_or("invalid reference summary")?.remove("elapsed_seconds");
        // Older reference reports did not contain the separate target evidence.
        // Compare every legacy field exactly; compare new evidence when present.
        let mut comparison = result.clone();
        if expected.get("target_anchored_candidates").is_none() {
            comparison.as_object_mut().unwrap().remove("target_anchored_candidates");
            println!("Legacy reference; target-anchored candidates not compared");
        }
        if expected.get("reference_anchored_candidates").is_none() && reference_evidence {
            comparison.as_object_mut().unwrap().remove("reference_anchored_candidates");
            println!("Legacy reference; string/import/vtable candidates not compared");
        }
        if expected != comparison {
            let a = expected.as_object().unwrap();
            let b = comparison.as_object().unwrap();
            let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
            let differences: Vec<_> = keys.into_iter().filter(|key| a.get(*key) != b.get(*key)).collect();
            eprintln!("reference summary: {}", expected["summary"]);
            eprintln!("Rust summary: {}", result["summary"]);
            if let (Some(a), Some(b)) = (expected["matches"].as_array(), result["matches"].as_array()) {
                if let Some(i) = a.iter().zip(b).position(|(a, b)| a != b) {
                    eprintln!("first differing match {i}: reference {}, Rust {}", a[i], b[i]);
                }
            }
            return Err(format!("normalized donor report mismatch: {differences:?}").into());
        }
        println!("Rust/reference normalized donor matches: MATCH");
    }
    let mut key = Sha256::new();
    key.update(image_digest);
    key.update(Sha256::digest(&donor_image));
    key.update(minimum.to_string().as_bytes());
    key.update([u8::from(reference_evidence)]);
    key.update(Sha256::digest(&index_bytes));
    key.update(Sha256::digest(&donor_bytes));
    for source in [include_str!("normalized_donor_match.rs"), include_str!("../normalized_donor_match.rs"),
                   include_str!("../cross_version_match.rs"), include_str!("../pe.rs"),
                   include_str!("../coverage.rs"), include_str!("../executable_gaps.rs"),
                   include_str!("../../Cargo.toml")] {
        key.update(Sha256::digest(source.as_bytes()));
    }
    if reference_evidence {
        key.update(Sha256::digest(include_bytes!("../vtable_evidence.rs")));
    }
    result["input_key"] = json!(format!("{:x}", key.finalize()));
    result["summary"]["elapsed_seconds"] = json!((started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0);
    write_report(&output, &result)?;
    println!("{}", serde_json::to_string_pretty(&result["summary"])?);
    println!("Target-anchored candidates: {}", result["target_anchored_candidates"].as_array().unwrap().len());
    if reference_evidence {
        println!("String/import/vtable-anchored candidates: {}", result["reference_anchored_candidates"].as_array().unwrap().len());
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        oldframe_tools::logging::error(error);
        std::process::exit(1);
    }
}
