pub mod bulk_translation;
pub mod cache_lift;
pub mod coverage;
pub mod cross_version_match;
pub mod discovery_frontier;
pub mod executable_gaps;
pub mod formatting;
pub mod ir_probe;
mod probe_vectors;
mod unicorn_probe;
pub mod unicorn_location;
#[cfg(test)]
#[path = "../../startup_trace.rs"]
mod startup_trace;
pub mod probe_run;
pub mod lua_api_evidence;
pub mod lua_xrefs;
pub mod normalized_donor_match;
pub mod pe;
pub mod remill_audit;
pub mod remill_bridge_select;
pub mod remill_bridge_abi;
pub mod remill_bridge_sources;
pub mod remill_bridge_build;
pub mod remill_bridge_run;
pub mod remill_compile;
pub mod remill_frontier;
pub mod remill_integration_evidence;
pub mod remill_link_dependencies;
mod semantic;
pub mod translation_ir;
#[path = "../../native_lower.rs"]
pub mod native_lower;
pub mod winapi_abi;
pub mod winapi_bindings;
pub mod winmd_export;
pub mod worklist;
pub mod startup_index;
pub mod startup_scan;
pub mod startup_checkpoints;
pub mod startup_discovery;
pub mod startup_emit;
pub mod startup_generate;
pub mod startup_verification;
pub mod startup_verify_run;
#[path = "../../../src/dirty_pages.rs"]
mod dirty_pages;

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

pub fn load_inputs(installation: &Path, index_path: &Path) -> Result<(Vec<u8>, coverage::Index), Box<dyn std::error::Error>> {
    let image = fs::read(installation.join("Warframe.exe"))?;
    let digest = format!("{:x}", Sha256::digest(&image));
    let index: coverage::Index = serde_json::from_slice(&fs::read(index_path)?)?;
    if index.executable_sha256 != digest {
        return Err("analysis index belongs to a different executable".into());
    }
    Ok((image, index))
}

pub fn write_report(path: &Path, report: &Value) -> Result<(), Box<dyn std::error::Error>> {
    let mut rendered = serde_json::to_vec_pretty(report)?;
    rendered.push(b'\n');
    if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    if fs::read(path).ok().as_deref() != Some(rendered.as_slice()) {
        fs::write(path, rendered)?;
    }
    Ok(())
}

pub fn compare_report(path: &Path, report: &Value) -> Result<(), Box<dyn std::error::Error>> {
    let reference: Value = serde_json::from_slice(&fs::read(path)?)?;
    compare_values(&reference, report).map_err(Into::into)
}

fn compare_values(reference: &Value, report: &Value) -> Result<(), String> {
    if reference == report {
        return Ok(());
    }
    if let (Some(a), Some(b)) = (reference.as_object(), report.as_object()) {
        let keys: std::collections::BTreeSet<_> = a.keys().chain(b.keys()).collect();
        let mismatches: Vec<_> = keys.into_iter().filter(|key| a.get(*key) != b.get(*key))
            .map(String::as_str).collect();
        return Err(format!("report mismatch in: {}", mismatches.join(", ")));
    }
    Err("report mismatch".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn report_comparison_checks_values_not_key_order() {
        assert!(compare_values(&json!({"a": 1, "b": [2, 3]}), &json!({"b": [2, 3], "a": 1})).is_ok());
        assert_eq!(compare_values(&json!({"a": 1, "b": [2, 3]}), &json!({"b": [3, 2], "c": 1})),
                   Err("report mismatch in: a, b, c".into()));
    }

    #[test]
    fn index_requires_exact_instruction_metadata_and_identity() {
        let directory = std::env::temp_dir().join(format!("oldframe-index-validation-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let image = b"fixture executable";
        fs::write(directory.join("Warframe.exe"), image).unwrap();
        let path = directory.join("index.json");
        let mut index = json!({"executable_sha256":format!("{:x}",Sha256::digest(image)),
            "functions":[{"start":1,"instruction_deltas":"","basic_blocks":[]}]});
        write_report(&path,&index).unwrap();
        assert!(load_inputs(&directory,&path).is_ok());
        index["executable_sha256"]=json!("other");
        write_report(&path,&index).unwrap();
        assert!(load_inputs(&directory,&path).err().unwrap().to_string().contains("different executable"));
        index["functions"][0].as_object_mut().unwrap().remove("instruction_deltas");
        write_report(&path,&index).unwrap();
        assert!(load_inputs(&directory,&path).err().unwrap().to_string().contains("instruction_deltas"));
        fs::remove_dir_all(directory).unwrap();
    }
}
