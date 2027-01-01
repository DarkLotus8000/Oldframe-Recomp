use oldframe_tools::{cross_version_match::DonorIndex, normalized_donor_match::{self, WarframeIndex}, write_report};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf, time::Instant};

// Retain the identity of the exact parsed bytes, not the raw JSON buffers
// alongside both decoded indexes throughout donor analysis.
fn read_index<T: serde::de::DeserializeOwned>(path: &std::path::Path)
    -> Result<(T, [u8;32]), Box<dyn std::error::Error>> {
    let bytes = fs::read(path)?;
    let index = serde_json::from_slice(&bytes)?;
    Ok((index, Sha256::digest(&bytes).into()))
}

fn differing_fields<'a>(expected: &'a Value, actual: &'a Value, legacy_targets: bool, legacy_references: bool)
    -> Result<Vec<&'a str>, Box<dyn std::error::Error>> {
    let a = expected.as_object().ok_or("invalid reference report")?;
    let b = actual.as_object().ok_or("invalid generated report")?;
    let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).map(String::as_str).collect();
    Ok(keys.into_iter().filter(|&key| {
        if (key == "target_anchored_candidates" && legacy_targets) ||
            (key == "reference_anchored_candidates" && legacy_references) ||
            (matches!(key,"exact_name_candidates"|"donor_pdb_identity"|"pdb_exact_name_candidates") && !a.contains_key(key)) {
            return false;
        }
        a.get(key) != b.get(key)
    }).collect())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index_path = oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut donor_path = oldframe_tools::logging::native_path("target/ee-function-index.json");
    let mut output = oldframe_tools::logging::native_path("target/normalized-donor-matches.json");
    let mut donor_executable = None;
    let mut donor_pdb = None;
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
            Some("--ee-pdb") => donor_pdb = Some(PathBuf::from(value)),
            Some("--output") => output = value.into(),
            Some("--compare") => compare = Some(PathBuf::from(value)),
            Some("--minimum-instructions") => minimum = value.to_str().ok_or("invalid minimum")?.parse()?,
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    if minimum == 0 { return Err("minimum instructions must be positive".into()); }
    let image = fs::read(installation.join("Warframe.exe"))?;
    let (index, index_digest) = read_index::<WarframeIndex>(&index_path)?;
    let (donor, donor_digest) = read_index::<DonorIndex>(&donor_path)?;
    let donor_path = donor_executable.or_else(|| donor.input_path().map(PathBuf::from))
        .ok_or("donor EE executable not found; supply --ee-executable")?;
    let donor_image = fs::read(donor_path)?;
    let image_digest = Sha256::digest(&image);
    if index.executable_sha256 != format!("{image_digest:x}") {
        return Err("analysis index belongs to a different executable".into());
    }
    let pdb=donor_pdb.map(|path|oldframe_tools::pdb_identity::public_functions(&donor_image,&mut fs::File::open(path)?)).transpose()?;
    let mut result = normalized_donor_match::matches_with_pdb(&image,&donor_image,&index,&donor,minimum,reference_evidence,pdb.as_ref())?;
    if let Some(pdb)=&pdb{
        result["donor_pdb_identity"]=json!({"guid_bytes":pdb.guid_bytes,"age":pdb.age,"matches_donor_pe":true,
            "index_symbols_verified":false,"public_function_addresses":pdb.symbols.len()});
    }
    if let Some(reference) = compare {
        let mut expected: Value = serde_json::from_slice(&fs::read(reference)?)?;
        expected.as_object_mut().ok_or("invalid reference report")?.remove("input_key");
        expected["summary"].as_object_mut().ok_or("invalid reference summary")?.remove("elapsed_seconds");
        // Older reference reports did not contain the separate target evidence.
        // Compare every legacy field exactly; compare new evidence when present.
        let legacy_targets = expected.get("target_anchored_candidates").is_none();
        let legacy_references = expected.get("reference_anchored_candidates").is_none() && reference_evidence;
        if legacy_targets {
            println!("Legacy reference; target-anchored candidates not compared");
        }
        if legacy_references {
            println!("Legacy reference; string/import/vtable candidates not compared");
        }
        let differences = differing_fields(&expected, &result, legacy_targets, legacy_references)?;
        if !differences.is_empty() {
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
    key.update(index_digest);
    key.update(donor_digest);
    if let Some(pdb)=&pdb{
        key.update(Sha256::digest(serde_json::to_vec(pdb)?));
        key.update(Sha256::digest(include_bytes!("../pdb_identity.rs")));
    }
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
    println!("Exact body name candidates: {}", result["exact_name_candidates"].as_array().unwrap().len());
    if let Some(pdb)=&pdb{
        let symbols=output.with_extension("pdb-symbols.json");
        let aliases=output.with_extension("aliases.rs");
        write_report(&symbols,&serde_json::to_value(pdb)?)?;
        fs::write(&aliases,normalized_donor_match::render_pdb_aliases(&result)?)?;
        println!("Donor PDB: {} public function addresses; {} exact name candidates",pdb.symbols.len(),
            result["pdb_exact_name_candidates"].as_array().unwrap().len());
        println!("Symbols: {}; source aliases: {}",oldframe_tools::logging::path_text(&symbols),oldframe_tools::logging::path_text(&aliases));
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_comparison_retains_legacy_and_exact_field_rules() {
        let old = json!({"summary":{"count":2},"matches":[1,2]});
        let new = json!({"summary":{"count":2},"matches":[1,2],
            "target_anchored_candidates":[3],"reference_anchored_candidates":[4]});
        assert!(differing_fields(&old,&new,true,true).unwrap().is_empty());
        assert_eq!(differing_fields(&old,&new,false,false).unwrap(),
            vec!["reference_anchored_candidates","target_anchored_candidates"]);
        let changed = json!({"summary":{"count":2},"matches":[1,3]});
        assert_eq!(differing_fields(&changed,&new,true,true).unwrap(),vec!["matches"]);
        let mut changed = new.clone();
        changed["reference_anchored_candidates"] = json!([5]);
        assert_eq!(differing_fields(&new,&changed,false,false).unwrap(),
            vec!["reference_anchored_candidates"]);
    }
}
