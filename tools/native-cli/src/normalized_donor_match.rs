//! Contiguous donor candidates with external near-relative displacements masked.
use crate::{coverage::decode, cross_version_match::{Donor, DonorIndex}, executable_gaps::Decoder, pe::FileMappings};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

type Result<T> = std::result::Result<T, String>;

#[derive(Deserialize)]
pub struct WarframeIndex {
    pub executable_sha256: String,
    functions: Vec<Function>,
}

#[derive(Deserialize)]
struct Function {
    start: u64,
    instruction_count: usize,
    instruction_deltas: String,
    #[serde(rename = "basic_blocks")]
    _basic_blocks: serde::de::IgnoredAny,
}

#[derive(Debug, PartialEq, Eq)]
struct Fingerprint {
    start: u64,
    count: usize,
    size: usize,
    sha256: String,
    normalized_sha256: String,
    external_targets: usize,
}

type Outcome = (&'static str, Option<Fingerprint>);

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 15) as usize] as char);
    }
    result
}

fn rel32(bytes: &[u8], pc: u64) -> Option<(usize, u64)> {
    // The complete instruction was decoded by Capstone. Only actual near branch
    // opcodes with exactly four displacement bytes are admitted.
    let opcode = bytes.iter().position(|byte| !matches!(*byte,
        0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3))?;
    let offset = match bytes.get(opcode..)? {
        [0xe8 | 0xe9, _, _, _, _] => opcode + 1,
        [0x0f, 0x80..=0x8f, _, _, _, _] => opcode + 2,
        _ => return None,
    };
    let displacement = u32::from_le_bytes(bytes[offset..].try_into().ok()?);
    let target = (pc as u32).wrapping_add(bytes.len() as u32).wrapping_add(displacement);
    Some((offset, u64::from(target)))
}

fn fingerprint(body: &[u8], start: u64, count: usize, addresses: Option<&[u64]>,
               decoder: &mut Decoder) -> Result<Outcome> {
    let end = start.checked_add(body.len() as u64).ok_or("function range overflow")?;
    let mut offset = 0;
    let mut normalized = Vec::new();
    let mut external = HashMap::new();
    while offset < body.len() {
        let pc = start + offset as u64;
        if normalized.len() == count || addresses.is_some_and(|a| a.get(normalized.len()) != Some(&pc)) {
            return Ok(("noncontiguous_or_decode_mismatch", None));
        }
        let Some(size) = decoder.length(&body[offset..], pc)? else {
            return Ok(("noncontiguous_or_decode_mismatch", None));
        };
        let mut bytes = body[offset..offset + size].to_vec();
        let mut target_id = None;
        if let Some((immediate, target)) = rel32(&bytes, pc) {
            if !(start..end).contains(&target) {
                bytes[immediate..immediate + 4].fill(0);
                let next = external.len();
                target_id = Some(*external.entry(target).or_insert(next));
            }
        }
        normalized.push((hex(&bytes), target_id));
        offset += size;
    }
    if normalized.len() != count {
        return Ok(("noncontiguous_or_decode_mismatch", None));
    }
    if external.is_empty() {
        return Ok(("no_external_rel32", None));
    }
    let encoded = serde_json::to_vec(&normalized).map_err(|e| e.to_string())?;
    Ok(("candidate", Some(Fingerprint {
        start, count, size: body.len(), sha256: digest(body),
        normalized_sha256: digest(&encoded), external_targets: external.len(),
    })))
}

fn warframe_fingerprint(function: &Function, mapped: &FileMappings<'_>, minimum: usize,
                        decoder: &mut Decoder) -> Result<Outcome> {
    let count = function.instruction_count;
    if count < minimum { return Ok(("too_short", None)); }
    let start = function.start;
    let addresses = decode(&function.instruction_deltas, start)?;
    if addresses.len() != count || addresses.first() != Some(&start) {
        return Ok(("index_mismatch", None));
    }
    let last = *addresses.last().unwrap();
    let Some(tail) = mapped.region(last) else { return Ok(("not_file_backed", None)); };
    let Some(size) = decoder.length(tail, last)? else { return Ok(("decode_failure", None)); };
    let Some(length) = last.checked_add(size as u64).and_then(|end| end.checked_sub(start))
        .and_then(|length| usize::try_from(length).ok()) else {
        return Ok(("not_file_backed", None));
    };
    let Some(body) = mapped.region(start).and_then(|region| region.get(..length)) else {
        return Ok(("not_file_backed", None));
    };
    fingerprint(body, start, count, Some(&addresses), decoder)
}

fn donor_fingerprint(function: &Donor, mapped: &FileMappings<'_>, minimum: usize,
                     decoder: &mut Decoder) -> Result<Outcome> {
    let count = function.instruction_count;
    if count < minimum { return Ok(("too_short", None)); }
    let Some(body) = mapped.region(function.start).and_then(|region| region.get(..function.byte_length)) else {
        return Ok(("donor_not_contiguous_or_hash_mismatch", None));
    };
    if digest(body) != function.sha256 {
        return Ok(("donor_not_contiguous_or_hash_mismatch", None));
    }
    fingerprint(body, function.start, count, None, decoder)
}

fn unique_candidates(warframe: &[Fingerprint], donor: &[Fingerprint], donor_index: &DonorIndex) -> Vec<Value> {
    let group = |items: &[Fingerprint]| {
        let mut groups = HashMap::<String, Vec<usize>>::new();
        for (i, item) in items.iter().enumerate() {
            groups.entry(item.normalized_sha256.clone()).or_default().push(i);
        }
        groups
    };
    let wf_groups = group(warframe);
    let ee_groups = group(donor);
    let names: HashMap<_, _> = donor_index.functions.iter().map(|row| (row.start, row)).collect();
    let mut matches = Vec::new();
    for (key, items) in wf_groups {
        let Some(candidates) = ee_groups.get(&key) else { continue; };
        if items.len() != 1 || candidates.len() != 1 { continue; }
        let (wf, ee) = (&warframe[items[0]], &donor[candidates[0]]);
        if wf.sha256 == ee.sha256 { continue; }
        let metadata = names[&ee.start];
        matches.push((wf.start, json!({
            "warframe_start": wf.start, "ee_start": ee.start, "ee_name": metadata.name,
            "ee_signature": metadata.signature, "instruction_count": wf.count,
            "byte_length": wf.size, "warframe_body_sha256": wf.sha256, "ee_body_sha256": ee.sha256,
            "normalized_sha256": key, "external_targets": wf.external_targets,
            "status": "normalized_candidate_not_verified",
        })));
    }
    matches.sort_by_key(|(start, _)| *start);
    matches.into_iter().map(|(_, row)| row).collect()
}

pub fn matches(image: &[u8], donor_image: &[u8], index: &WarframeIndex,
               donor: &DonorIndex, minimum: usize) -> Result<Value> {
    if minimum == 0 { return Err("minimum instructions must be positive".into()); }
    let mapped = FileMappings::new(image)?;
    let mapped_donor = FileMappings::new(donor_image)?;
    let mut decoder = Decoder::new()?;
    let mut wf_counts = BTreeMap::<&str, usize>::new();
    let mut ee_counts = BTreeMap::<&str, usize>::new();
    let mut wf = Vec::new();
    let mut ee = Vec::new();
    for function in &index.functions {
        let (status, item) = warframe_fingerprint(function, &mapped, minimum, &mut decoder)?;
        *wf_counts.entry(status).or_default() += 1;
        wf.extend(item);
    }
    for function in &donor.functions {
        let (status, item) = donor_fingerprint(function, &mapped_donor, minimum, &mut decoder)?;
        *ee_counts.entry(status).or_default() += 1;
        ee.extend(item);
    }
    let matches = unique_candidates(&wf, &ee, donor);
    Ok(json!({
        "warframe_sha256": index.executable_sha256, "ee_sha256": digest(donor_image),
        "summary": {"warframe": wf_counts, "donor": ee_counts, "normalized_candidates": matches.len()},
        "matches": matches,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_near_external_branches_are_masked() {
        assert_eq!(rel32(&[0x2e, 0xe8, 1, 0, 0, 0], 0x1000), Some((2, 0x1007)));
        assert_eq!(rel32(&[0x0f, 0x85, 0xfa, 0xff, 0xff, 0xff], 0x1000), Some((2, 0x1000)));
        assert_eq!(rel32(&[0xe9, 0, 0, 0, 0], 0xffff_fffb), Some((1, 0)));
        assert_eq!(rel32(&[0x66, 0xe8, 1, 0], 0x1000), None);
        assert_eq!(rel32(&[0xb8, 0xe8, 0, 0, 0], 0x1000), None);
        assert_eq!(rel32(&[0xff, 0x15, 0xe8, 0, 0, 0], 0x1000), None);
        assert_eq!(rel32(&[0x9a, 0, 0, 0, 0, 0, 0], 0x1000), None);
    }

    #[test]
    fn normalized_digest_preserves_target_identity_and_internal_branches() {
        let mut decoder = Decoder::new().unwrap();
        let body = [0xe8, 0x1b, 0, 0, 0, 0xe8, 0x16, 0, 0, 0, 0xeb, 0xf4, 0xc3];
        let (_, value) = fingerprint(&body, 0x1000, 4, None, &mut decoder).unwrap();
        let value = value.unwrap();
        assert_eq!(value.external_targets, 1);
        assert_eq!(value.normalized_sha256, digest(br#"[["e800000000",0],["e800000000",0],["ebf4",null],["c3",null]]"#));
        let mut changed = body;
        changed[6] += 1;
        let (_, other) = fingerprint(&changed, 0x1000, 4, None, &mut decoder).unwrap();
        assert_eq!(other.as_ref().unwrap().external_targets, 2);
        assert_ne!(other.unwrap().normalized_sha256, value.normalized_sha256);
        assert_eq!(fingerprint(&body, 0x1000, 4, Some(&[0x1000, 0x1006, 0x100a, 0x100c]), &mut decoder).unwrap().0,
                   "noncontiguous_or_decode_mismatch");
        assert_eq!(fingerprint(&[0xe9, 0xfb, 0xff, 0xff, 0xff], 0x1000, 1, None, &mut decoder).unwrap().0, "no_external_rel32");
    }

    #[test]
    fn ambiguous_and_exact_matches_are_excluded() {
        let donor: DonorIndex = serde_json::from_value(json!({"functions": [
            {"start": 2, "instruction_count": 1, "byte_length": 5, "sha256": "b", "name": "donor"}
        ]})).unwrap();
        let candidate = |start, sha: &str| Fingerprint {start, count: 1, size: 5, sha256: sha.into(),
            normalized_sha256: "key".into(), external_targets: 1};
        assert_eq!(unique_candidates(&[candidate(1, "a")], &[candidate(2, "b")], &donor).len(), 1);
        assert!(unique_candidates(&[candidate(1, "b")], &[candidate(2, "b")], &donor).is_empty());
        assert!(unique_candidates(&[candidate(1, "a"), candidate(3, "c")], &[candidate(2, "b")], &donor).is_empty());
        assert!(unique_candidates(&[candidate(1, "a")], &[candidate(2, "b"), candidate(2, "b")], &donor).is_empty());
    }

    #[test]
    fn constant_changes_and_internal_targets_are_not_normalized() {
        let mut decoder = Decoder::new().unwrap();
        let body = [0xe8,0,1,0,0,0xb8,1,0,0,0,0xc3];
        let get = |body: &[u8], decoder: &mut Decoder| fingerprint(body,0x401000,3,None,decoder).unwrap().1.unwrap().normalized_sha256;
        let expected = get(&body,&mut decoder);
        let mut other = body;
        other[2] = 2;
        assert_eq!(expected,get(&other,&mut decoder));
        other[6] = 2;
        assert_ne!(expected,get(&other,&mut decoder));
        assert_eq!(fingerprint(&[0xe8,0,0,0,0,0x90,0xc3],0x401000,3,None,&mut decoder).unwrap().0,"no_external_rel32");
    }
}
