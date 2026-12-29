//! Opt-in admission of freshly verified, register-only, straight-line leaf functions.
use crate::{bulk_translation,executable_gaps::Decoder,pe::FileMappings,remill_bridge_select};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet,fs,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

pub fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}

// An i686 bridge result is useful original-x86 differential evidence, but
// does not prove execution through the native x64 production ABI.
pub const PRODUCTION_TARGET:&str="x86_64-pc-windows-msvc";

fn require_production_target(report:&Value)->Result<()>{
    if report["target"]!=PRODUCTION_TARGET{
        return Err("leaf admission requires x64-native execution evidence; the i686 bridge remains reference-only".into());
    }
    Ok(())
}

pub fn proof_identity(image:&[u8],index_sha256:&str)->Value{
    let mut hash=Sha256::new();
    for source in [include_bytes!("production_admission.rs").as_slice(),include_bytes!("remill_bridge_select.rs"),
        include_bytes!("remill_bridge_build.rs"),include_bytes!("remill_bridge_abi.rs"),include_bytes!("remill_bridge_run.rs"),
        include_bytes!("remill_bridge_x64.rs"),include_bytes!("tool_paths.rs"),
        include_bytes!("remill_bridge_sources.rs"),include_bytes!("unicorn_probe.rs"),include_bytes!("probe_vectors.rs"),
        include_bytes!("startup_emit.rs"),include_bytes!("bin/remill_bridge_probe.rs"),
        include_bytes!("../../remill_bridge_probe.rs"),include_bytes!("../../remill_bridge_probe.cpp"),
        include_bytes!("../../../src/guest.rs"),include_bytes!("../Cargo.lock")]{
        hash.update(Sha256::digest(source));
    }
    json!({"executable_sha256":digest(image),"analysis_index_sha256":index_sha256,
        "translator_sha256":bulk_translation::translator_digest(),"verification_contract_sha256":format!("{:x}",hash.finalize())})
}

pub fn empty(image:&[u8],index_sha256:&str)->Value{
    json!({"identity":proof_identity(image,index_sha256),"leaves":[]})
}

// Require the completed two-host comparison, not the i686 reference report
// or a pending AMD64 build. Admission extends Rust discovery only; it does
// not authorize native-only Remill dispatch.
fn require_completed_native_leaf(report:&Value)->Result<()>{
    require_production_target(report)?;
    if report["guest_address_bits"]!=32||
        report["status"]!="experimental_x64_host_x86_guest_differential"||
        report["production_admitted"]!=false||
        report["reference_failed"]!=0||report["failed"]!=0{
        return Err("targeted leaf requires a completed successful AMD64 and i686 comparison".into());
    }
    let leaf=&report["targeted_leaf_evidence"];
    let count=leaf["bounded_cases"].as_u64().ok_or("missing native bounded case count")?;
    let rows=report["results"].as_array().ok_or("missing AMD64 execution results")?;
    let total=count.checked_mul(rows.len() as u64).ok_or("native case count overflow")?;
    if rows.is_empty()||count<256||report["cases_per_block"]!=count||
        leaf["passed"]!=true||leaf["production_admitted"]!=false||
        report["passed"]!=total||report["reference_passed"]!=total||
        rows.iter().any(|row|row["cases"]!=count||row["passed"]!=count||row["failed"]!=0){
        return Err("incomplete or divergent targeted AMD64 execution evidence".into());
    }
    for field in ["binary_sha256","reference_binary_sha256","reference_report_sha256","native_build_report_sha256"]{
        if !report[field].as_str().is_some_and(|hash|hash.len()==64&&hash.bytes().all(|byte|byte.is_ascii_hexdigit())){
            return Err(format!("missing native artifact identity: {field}").into());
        }
    }
    Ok(())
}

pub fn append(manifest:&mut Value,report:Value)->Result<()>{
    require_completed_native_leaf(&report)?;
    let rows=manifest["leaves"].as_array_mut().ok_or("missing admission leaves")?;
    let key=report["targeted_leaf_evidence"]["address"].as_str().ok_or("missing targeted leaf address")?;
    if rows.iter().any(|row|row["report"]["targeted_leaf_evidence"]["address"]==key){return Err("duplicate admitted leaf".into());}
    rows.push(json!({"report_sha256":digest(&serde_json::to_vec(&report)?),"report":report}));
    Ok(())
}

pub fn validated_addresses(image:&[u8],index_sha256:&str,ir:&Path,manifest:&Value)->Result<BTreeSet<u64>>{
    let identity=proof_identity(image,index_sha256);
    if manifest["identity"]!=identity{return Err("admission evidence is stale; repeat targeted verification".into());}
    let ir_manifest:Value=serde_json::from_slice(&fs::read(ir.join("manifest.json"))?)?;
    crate::translation_ir::validate_manifest(&ir_manifest,&digest(image))?;
    if ir_manifest["analysis_index_sha256"]!=index_sha256{return Err("admission IR belongs to another analysis index".into());}
    let leaves=manifest["leaves"].as_array().ok_or("missing admission leaves")?;
    let unicorn_sha256=if leaves.is_empty(){String::new()}else{digest(&fs::read(crate::unicorn_location::resolve(None)?)?)};
    let mut addresses=BTreeSet::new();
    let mut occupied=BTreeSet::new();
    let mut decoder=Decoder::with_details()?;
    for receipt in leaves{
        let report=&receipt["report"];
        require_completed_native_leaf(report)?;
        if receipt["report_sha256"]!=digest(&serde_json::to_vec(report)?)||report["verification_identity"]!=identity||report["executable_sha256"]!=identity["executable_sha256"]||report["unicorn_sha256"]!=unicorn_sha256{
            return Err("targeted leaf evidence integrity or identity mismatch".into());
        }
        let leaf=&report["targeted_leaf_evidence"];
        let root=crate::discovery_frontier::address(leaf["address"].as_str().ok_or("missing leaf address")?)?;
        let current=remill_bridge_select::select_leaf(image,ir,root)?;
        let candidate=&current["native_leaves"][0];
        let count=leaf["bounded_cases"].as_u64().ok_or("missing bounded case count")?;
        if leaf["passed"]!=true||count<256||candidate!=&leaf["candidate"]||!candidate["memory"].is_null(){
            return Err(format!("leaf {root:#x} is not a verified register-only candidate").into());
        }
        let results=report["results"].as_array().ok_or("missing leaf execution results")?;
        let matches:Vec<_>=results.iter().filter(|row|row["kind"]=="native_leaf_call"&&row["native_leaf"]==format!("{root:#x}")).collect();
        if matches.len()!=1||matches[0]["native_leaf_bytes"]!=candidate["body"]||
            results.iter().any(|row|row["failed"]!=0||row["passed"]!=count||row["cases"]!=count){
            return Err(format!("leaf {root:#x} execution inventory mismatch").into());
        }
        let bytes=crate::remill_bridge_build::unhex(candidate["body"].as_str().ok_or("missing leaf bytes")?)?;
        let mut offset=0;
        while offset<bytes.len(){
            let pc=root+offset as u64;
            let insn=decoder.decode_detail(&bytes[offset..],pc)?.ok_or("incomplete verified leaf")?;
            if insn.size==0||offset+insn.size>bytes.len(){return Err("leaf instruction exceeds original bytes".into());}
            if !addresses.insert(pc)||(pc..pc+insn.size as u64).any(|byte|!occupied.insert(byte)){
                return Err("overlapping admitted leaf functions".into());
            }
            offset+=insn.size;
        }
    }
    Ok(addresses)
}

pub fn check_overlap(image:&[u8],existing:&BTreeSet<u64>,additional:&BTreeSet<u64>)->Result<()>{
    let mapped=FileMappings::new(image)?;
    let mut decoder=Decoder::with_details()?;
    for &pc in additional{
        let instruction=decoder.decode_detail(mapped.address_bytes(pc),pc)?.ok_or("cannot decode admitted instruction")?;
        let end=pc+instruction.size as u64;
        for &other in existing.range(pc.saturating_sub(14)..end){
            if other==pc{continue;}
            let instruction=decoder.decode_detail(mapped.address_bytes(other),other)?.ok_or("cannot decode existing instruction")?;
            if other+instruction.size as u64>pc{return Err(format!("admitted instruction at {pc:#x} overlaps {other:#x}").into());}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn production_admission_does_not_accept_i686_execution_as_x64_proof(){
        assert!(require_production_target(&json!({"target":"i686-pc-windows-msvc"})).is_err());
        assert!(require_production_target(&json!({})).is_err());
        assert!(require_production_target(&json!({"target":PRODUCTION_TARGET})).is_ok());
    }
    fn native_report()->Value{
        let hash="a".repeat(64);
        json!({"target":PRODUCTION_TARGET,"guest_address_bits":32,
            "status":"experimental_x64_host_x86_guest_differential","production_admitted":false,
            "reference_failed":0,"failed":0,"passed":256,"reference_passed":256,"cases_per_block":256,
            "binary_sha256":hash,"reference_binary_sha256":hash,
            "reference_report_sha256":hash,"native_build_report_sha256":hash,
            "targeted_leaf_evidence":{"address":"0x401000","bounded_cases":256,"passed":true,"production_admitted":false},
            "results":[{"cases":256,"passed":256,"failed":0}]})
    }

    #[test]
    fn rejects_duplicate_proofs(){
        let mut manifest=json!({"leaves":[]});
        let report=native_report();
        append(&mut manifest,report.clone()).unwrap();
        assert!(append(&mut manifest,report).is_err());
    }

    #[test]
    fn rejects_pending_divergent_or_incomplete_native_proofs(){
        let report=native_report();
        assert!(require_completed_native_leaf(&report).is_ok());
        for (field,value) in [("target",json!("i686-pc-windows-msvc")),
            ("status",json!("pending_native_build_or_execution")),("reference_failed",json!(1)),
            ("guest_address_bits",json!(64)),("passed",json!(255)),("binary_sha256",Value::Null)]{
            let mut changed=report.clone();
            changed[field]=value;
            assert!(require_completed_native_leaf(&changed).is_err(),"{field}");
        }
        let mut changed=report;
        changed["results"][0]["passed"]=json!(255);
        assert!(require_completed_native_leaf(&changed).is_err());
    }
    #[test]
    fn rejects_overlapping_instruction_starts(){
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x205].copy_from_slice(&[0xb8,0x90,0x90,0x90,0x90]);
        assert!(check_overlap(&image,&BTreeSet::from([0x401000]),&BTreeSet::from([0x401001])).is_err());
        assert!(check_overlap(&image,&BTreeSet::from([0x401000]),&BTreeSet::from([0x401000])).is_ok());
    }
}
