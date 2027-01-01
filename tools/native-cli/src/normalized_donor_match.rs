//! Contiguous donor candidates with external near-relative displacements masked.
use crate::{coverage::decode, cross_version_match::{Donor, DonorIndex}, executable_gaps::Decoder, pe::{self, FileMappings, FileSection}};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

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
    targets: Vec<u64>,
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
    let mut targets = Vec::new();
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
                target_id = Some(*external.entry(target).or_insert_with(|| {
                    targets.push(target);
                    next
                }));
            }
        }
        normalized.push((hex(&bytes), target_id));
        offset += size;
    }
    if normalized.len() != count {
        return Ok(("noncontiguous_or_decode_mismatch", None));
    }
    // Retain exact, branch-free bodies as possible target identity anchors.
    let sha256 = digest(body);
    let (status, normalized_sha256) = if external.is_empty() {
        ("no_external_rel32", sha256.clone())
    } else {
        let encoded = serde_json::to_vec(&normalized).map_err(|e| e.to_string())?;
        ("candidate", digest(&encoded))
    };
    Ok((status, Some(Fingerprint {
        start, count, size: body.len(), sha256,
        normalized_sha256, external_targets: external.len(), targets,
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

// A name suggestion requires a unique, complete, byte-identical body on
// both sides, plus unambiguous donor metadata. This is not a PDB or ABI proof.
fn exact_name_candidates(warframe:&[Fingerprint],donor:&[Fingerprint],donor_index:&DonorIndex,
    pdb:Option<&crate::pdb_identity::PublicFunctions>)->Vec<Value>{
    fn groups(items:&[Fingerprint])->BTreeMap<&str,Vec<&Fingerprint>>{
        let mut result=BTreeMap::<&str,Vec<&Fingerprint>>::new();
        for item in items{result.entry(&item.sha256).or_default().push(item);}
        result
    }
    let wf_groups=groups(warframe);
    let ee_groups=groups(donor);
    let mut names=BTreeMap::<u64,Vec<&Donor>>::new();
    let mut counts=BTreeMap::<&str,usize>::new();
    for row in &donor_index.functions{
        names.entry(row.start).or_default().push(row);
        *counts.entry(&row.name).or_default()+=1;
    }
    let mut pdb_counts=BTreeMap::<&str,usize>::new();
    if let Some(pdb)=pdb{
        for name in pdb.symbols.values().flatten(){*pdb_counts.entry(name).or_default()+=1;}
    }
    let mut result=Vec::new();
    for (hash,wf) in wf_groups{
        let Some(ee)=ee_groups.get(hash) else{continue;};
        let ([a],[b])=(wf.as_slice(),ee.as_slice())else{continue;};
        if a.count!=b.count||a.size!=b.size||a.external_targets!=0||b.external_targets!=0{continue;}
        let Some(rows)=names.get(&b.start)else{continue;};
        let [metadata]=rows.as_slice()else{continue;};
        let (name,source)=if let Some(pdb)=pdb{
            let Some(symbols)=pdb.symbols.get(&b.start).filter(|symbols|symbols.len()==1)else{continue;};
            let name=symbols.first().unwrap().as_str();
            if pdb_counts.get(name)!=Some(&1){continue;}
            (name,"matching_pdb_public_function")
        }else{
            let name=metadata.name.as_str();
            if counts.get(name)!=Some(&1){continue;}
            (name,"donor_index_not_pdb_validated")
        };
        if name.is_empty()||["sub_","nullsub_","loc_"].iter().any(|&prefix|name.starts_with(prefix)){continue;}
        result.push((a.start,json!({"warframe_start":a.start,"ee_start":b.start,"ee_name":name,
            "instruction_count":a.count,"byte_length":a.size,"body_sha256":hash,
            "status":"exact_body_name_candidate_not_abi_verified","name_source":source})));
    }
    result.sort_unstable_by_key(|row|row.0);
    result.into_iter().map(|(_,row)|row).collect()
}

fn unique_candidates(warframe: &[Fingerprint], donor: &[Fingerprint], donor_index: &DonorIndex) -> Vec<Value> {
    let group = |items: &[Fingerprint]| {
        let mut groups = HashMap::<String, Vec<usize>>::new();
        for (i, item) in items.iter().enumerate().filter(|(_, item)| item.external_targets != 0) {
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

// Corroborate ambiguous normalized groups with independently unique exact
// body identities at external branch targets. Never use a candidate as an
// anchor for another candidate or treat these results as ABI/semantic proof.
fn target_anchored_candidates(warframe: &[Fingerprint], donor: &[Fingerprint], donor_index: &DonorIndex) -> Vec<Value> {
    fn groups(items: &[Fingerprint], anchors: bool) -> BTreeMap<&str, Vec<&Fingerprint>> {
        let mut result = BTreeMap::<&str, Vec<&Fingerprint>>::new();
        for item in items.iter().filter(|item| (item.external_targets == 0) == anchors) {
            let key = if anchors { &item.sha256 } else { &item.normalized_sha256 };
            result.entry(key).or_default().push(item);
        }
        result
    }

    let wf_exact = groups(warframe, true);
    let ee_exact = groups(donor, true);
    let mut wf_anchors = HashMap::new();
    let mut ee_anchors = HashMap::new();
    for (key, wf) in wf_exact {
        let Some(ee) = ee_exact.get(key) else { continue; };
        if wf.len() != 1 || ee.len() != 1 { continue; }
        let (a, b) = (wf[0], ee[0]);
        if a.count != b.count || a.size != b.size { continue; }
        wf_anchors.insert(a.start, b.start);
        ee_anchors.insert(b.start, b.start);
    }

    fn by_targets<'a>(items: &[&'a Fingerprint], anchors: &HashMap<u64, u64>)
        -> BTreeMap<Vec<Option<u64>>, Vec<&'a Fingerprint>> {
        let mut result = BTreeMap::<Vec<Option<u64>>, Vec<&Fingerprint>>::new();
        for &item in items {
            let key: Vec<_> = item.targets.iter().map(|target| anchors.get(target).copied()).collect();
            if key.iter().any(Option::is_some) {
                result.entry(key).or_default().push(item);
            }
        }
        result
    }

    let names: HashMap<_, _> = donor_index.functions.iter().map(|row| (row.start, row)).collect();
    let ee_groups = groups(donor, false);
    let mut matches = Vec::new();
    for (hash, wf) in groups(warframe, false) {
        let Some(ee) = ee_groups.get(hash) else { continue; };
        if wf.len() == 1 && ee.len() == 1 { continue; }
        let ee_targets = by_targets(ee, &ee_anchors);
        for (key, wf_candidates) in by_targets(&wf, &wf_anchors) {
            let Some(ee_candidates) = ee_targets.get(&key) else { continue; };
            if wf_candidates.len() != 1 || ee_candidates.len() != 1 { continue; }
            let (wf, ee) = (wf_candidates[0], ee_candidates[0]);
            if wf.sha256 == ee.sha256 { continue; }
            let metadata = names[&ee.start];
            let anchors: Vec<_> = wf.targets.iter().zip(&ee.targets).zip(&key)
                .filter_map(|((&a, &b), identity)| identity.map(|_| json!({
                    "warframe_target": a, "ee_target": b,
                }))).collect();
            matches.push((wf.start, json!({
                "warframe_start": wf.start, "ee_start": ee.start, "ee_name": metadata.name,
                "ee_signature": metadata.signature, "instruction_count": wf.count,
                "byte_length": wf.size, "warframe_body_sha256": wf.sha256, "ee_body_sha256": ee.sha256,
                "normalized_sha256": hash, "external_targets": wf.external_targets,
                "anchors": anchors, "status": "target_anchored_candidate_not_verified",
            })));
        }
    }
    matches.sort_by_key(|(start, _)| *start);
    matches.into_iter().map(|(_, row)| row).collect()
}

// Optional symbolic evidence. Only exact PE import identities and bounded
// NUL-terminated ASCII strings and unique RTTI-backed vtable identities are
// normalized. Ordinary constants and unknown pointers remain byte-exact.
struct ReferenceCatalog<'a> {
    sections: Vec<FileSection<'a>>,
    imports: BTreeMap<u64, Value>,
    vtables: BTreeMap<u64,Value>,
    strings: HashMap<u64, Option<String>>,
}

impl<'a> ReferenceCatalog<'a> {
    fn new(image: &[u8], mapped: &FileMappings<'a>, starts:impl Iterator<Item=u64>) -> Result<Self> {
        let sections=mapped.sections()?;
        let indexed:HashSet<_>=starts.filter(|&start|sections.iter().any(|section|
            section.executable&&start>=section.start&&start-section.start<section.body.len() as u64)).collect();
        let vtables=crate::vtable_evidence::unique_table_identities(&sections,&indexed);
        Ok(Self {sections,imports:pe::imports(image)?,vtables,strings:HashMap::new()})
    }

    fn identity(&mut self, target: u64, kind: &str) -> Option<Value> {
        if kind=="absolute_memory" {
            return self.imports.get(&target).map(|row|json!(["import",row]));
        }
        if kind!="immediate" {return None;}
        if let Some(identity)=self.vtables.get(&target){return Some(json!(["rtti_vtable",identity]));}
        let sections=&self.sections;
        let text=self.strings.entry(target).or_insert_with(||{
            let section=sections.iter().find(|section|!section.executable&&
                target>=section.start&&target-section.start<section.body.len() as u64)?;
            let offset=(target-section.start) as usize;
            if offset!=0&&section.body[offset-1]!=0 {return None;}
            let tail=&section.body[offset..];
            let length=tail.iter().take(257).position(|&byte|byte==0)?;
            let bytes=&tail[..length];
            if length<5||!bytes.iter().all(|byte|matches!(*byte,0x20..=0x7e))||
                !bytes.iter().any(u8::is_ascii_alphabetic){return None;}
            Some(std::str::from_utf8(bytes).ok()?.to_owned())
        });
        text.as_ref().map(|text|json!(["string",text]))
    }
}

struct ReferenceFingerprint<'a> {
    function: &'a Fingerprint,
    key: String,
    anchors: Vec<Value>,
}

fn reference_fingerprint<'a>(body: &[u8], function: &'a Fingerprint, catalog: &mut ReferenceCatalog<'_>,
                             decoder: &mut Decoder) -> Result<Option<ReferenceFingerprint<'a>>> {
    let end=function.start.checked_add(body.len() as u64).ok_or("function range overflow")?;
    let mut offset=0;
    let mut count=0;
    let mut hash=Sha256::new();
    let mut branch_targets=HashMap::new();
    let mut reference_targets=HashMap::new();
    let mut anchors=Vec::new();
    while offset<body.len() {
        let pc=function.start+offset as u64;
        let Some(size)=decoder.length(&body[offset..],pc)? else{return Ok(None);};
        let mut bytes=body[offset..offset+size].to_vec();
        let mut branch_id=None;
        if let Some((at,target))=rel32(&bytes,pc) {
            if !(function.start..end).contains(&target) {
                bytes[at..at+4].fill(0);
                let next=branch_targets.len();
                branch_id=Some(*branch_targets.entry(target).or_insert(next));
            }
        }
        let mut symbols=Vec::new();
        let mut operands=decoder.current_operand_references(pc)?;
        operands.sort_unstable();
        operands.dedup();
        for (location,target,kind) in operands {
            let at=usize::try_from(location.checked_sub(pc).ok_or("invalid operand location")?)
                .map_err(|error|error.to_string())?;
            let target_bytes=(target as u32).to_le_bytes();
            if bytes.get(at..at.saturating_add(4))!=Some(target_bytes.as_slice()){continue;}
            let Some(identity)=catalog.identity(target,kind) else{continue;};
            bytes[at..at+4].fill(0);
            let next=reference_targets.len();
            let id=*reference_targets.entry(target).or_insert(next);
            symbols.push(json!([at,kind,id,identity]));
            anchors.push(json!({"operand_location":location,"target":target,"kind":kind,"identity":identity}));
        }
        hash.update(serde_json::to_vec(&(hex(&bytes),branch_id,symbols)).map_err(|error|error.to_string())?);
        hash.update(b"\n");
        count+=1;
        offset+=size;
    }
    if count!=function.count||anchors.is_empty(){return Ok(None);}
    Ok(Some(ReferenceFingerprint{function,key:format!("{:x}",hash.finalize()),anchors}))
}

fn reference_inventory<'a>(functions: &'a [Fingerprint], mapped: &FileMappings<'_>,
                           catalog: &mut ReferenceCatalog<'_>, decoder: &mut Decoder)
    -> Result<Vec<ReferenceFingerprint<'a>>> {
    let mut rows=Vec::new();
    for function in functions {
        let Some(body)=mapped.region(function.start).and_then(|region|region.get(..function.size)) else{continue;};
        rows.extend(reference_fingerprint(body,function,catalog,decoder)?);
    }
    Ok(rows)
}

fn reference_candidates(warframe: &[ReferenceFingerprint<'_>], donor: &[ReferenceFingerprint<'_>],
                        index: &DonorIndex) -> Vec<Value> {
    fn groups<'a,'b>(rows: &'a [ReferenceFingerprint<'b>]) -> BTreeMap<&'a str,Vec<&'a ReferenceFingerprint<'b>>> {
        let mut result=BTreeMap::<&str,Vec<&ReferenceFingerprint<'_>>>::new();
        for row in rows {result.entry(&row.key).or_default().push(row);}
        result
    }
    let names:HashMap<_,_>=index.functions.iter().map(|row|(row.start,row)).collect();
    let ee_groups=groups(donor);
    let mut result=Vec::new();
    for (key,wf) in groups(warframe) {
        let Some(ee)=ee_groups.get(key) else{continue;};
        if wf.len()!=1||ee.len()!=1{continue;}
        let (wf,ee)=(wf[0],ee[0]);
        if wf.function.sha256==ee.function.sha256{continue;}
        let metadata=names[&ee.function.start];
        result.push((wf.function.start,json!({
            "warframe_start":wf.function.start,"ee_start":ee.function.start,
            "ee_name":metadata.name,"ee_signature":metadata.signature,
            "instruction_count":wf.function.count,"byte_length":wf.function.size,
            "warframe_body_sha256":wf.function.sha256,"ee_body_sha256":ee.function.sha256,
            "reference_sha256":key,"warframe_references":wf.anchors,"ee_references":ee.anchors,
            "status":"reference_anchored_candidate_not_verified"
        })));
    }
    result.sort_by_key(|(start,_)|*start);
    result.into_iter().map(|(_,row)|row).collect()
}

pub fn matches(image: &[u8], donor_image: &[u8], index: &WarframeIndex,
               donor: &DonorIndex, minimum: usize) -> Result<Value> {
    matches_with_references(image,donor_image,index,donor,minimum,false)
}

pub fn matches_with_references(image: &[u8], donor_image: &[u8], index: &WarframeIndex,
                               donor: &DonorIndex, minimum: usize, references: bool) -> Result<Value> {
    matches_with_pdb(image,donor_image,index,donor,minimum,references,None)
}

pub fn matches_with_pdb(image:&[u8],donor_image:&[u8],index:&WarframeIndex,donor:&DonorIndex,
    minimum:usize,references:bool,pdb:Option<&crate::pdb_identity::PublicFunctions>)->Result<Value>{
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
    let target_anchored = target_anchored_candidates(&wf, &ee, donor);
    let mut result=json!({
        "warframe_sha256": index.executable_sha256, "ee_sha256": digest(donor_image),
        "summary": {"warframe": wf_counts, "donor": ee_counts, "normalized_candidates": matches.len()},
        "matches": matches,
        "target_anchored_candidates": target_anchored,
        "exact_name_candidates":exact_name_candidates(&wf,&ee,donor,None),
    });
    if let Some(pdb)=pdb{result["pdb_exact_name_candidates"]=json!(exact_name_candidates(&wf,&ee,donor,Some(pdb)));}
    if references {
        let mut decoder=Decoder::with_details()?;
        let mut wf_catalog=ReferenceCatalog::new(image,&mapped,index.functions.iter().map(|row|row.start))?;
        let mut ee_catalog=ReferenceCatalog::new(donor_image,&mapped_donor,donor.functions.iter().map(|row|row.start))?;
        let wf_refs=reference_inventory(&wf,&mapped,&mut wf_catalog,&mut decoder)?;
        let ee_refs=reference_inventory(&ee,&mapped_donor,&mut ee_catalog,&mut decoder)?;
        result["reference_anchored_candidates"]=json!(reference_candidates(&wf_refs,&ee_refs,donor));
    }
    Ok(result)
}

/// Emit address aliases, not replacements of executable symbols or guest ABI contracts.
pub fn render_pdb_aliases(report:&Value)->Result<String>{
    use std::fmt::Write;
    let rows=report["pdb_exact_name_candidates"].as_array().ok_or("missing PDB name evidence")?;
    let mut output=String::from("// Generated address aliases; no callable ABI or execution proof.\n");
    let mut seen=BTreeMap::new();
    for row in rows{
        if row["name_source"]!="matching_pdb_public_function"||row["status"]!="exact_body_name_candidate_not_abi_verified"{
            return Err("unverified PDB name source".into());
        }
        let name=row["ee_name"].as_str().ok_or("missing PDB name")?;
        if name.is_empty(){return Err("empty PDB alias name".into());}
        let address=u32::try_from(row["warframe_start"].as_u64().ok_or("missing guest address")?).map_err(|_|"PDB alias exceeds PE32 address width")?;
        if seen.insert(address,()).is_some(){return Err("duplicate PDB alias address".into());}
        let stem:String=name.chars().take(80).map(|c|if c.is_ascii_alphanumeric(){c.to_ascii_uppercase()}else{'_'}).collect();
        writeln!(output,"#[doc = {name:?}]\npub const SYMBOL_{stem}_{address:08X}: u32 = 0x{address:08x};").map_err(|e|e.to_string())?;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_name_suggestions_require_unique_unmasked_bodies_and_names(){
        let fingerprint=|start,external_targets|Fingerprint{start,count:12,size:24,sha256:"exact".into(),
            normalized_sha256:"normalized".into(),external_targets,targets:Vec::new()};
        let mut donor_index:DonorIndex=serde_json::from_value(json!({"functions":[
            {"start":2,"instruction_count":12,"byte_length":24,"sha256":"exact","name":"Example::Read"}
        ]})).unwrap();
        let wf=fingerprint(1,0);
        let ee=fingerprint(2,0);
        let rows=exact_name_candidates(std::slice::from_ref(&wf),std::slice::from_ref(&ee),&donor_index,None);
        assert_eq!(rows.len(),1);
        assert_eq!(rows[0]["ee_name"],"Example::Read");
        assert!(exact_name_candidates(&[fingerprint(1,0),fingerprint(3,0)],std::slice::from_ref(&ee),&donor_index,None).is_empty());
        assert!(exact_name_candidates(std::slice::from_ref(&wf),&[fingerprint(2,1)],&donor_index,None).is_empty());
        let pdb=crate::pdb_identity::PublicFunctions{guid_bytes:"synthetic".into(),age:1,
            symbols:BTreeMap::from([(2,std::collections::BTreeSet::from(["?Read@Example@@".into()]))])};
        let pdb_rows=exact_name_candidates(std::slice::from_ref(&wf),std::slice::from_ref(&ee),&donor_index,Some(&pdb));
        assert_eq!(pdb_rows[0]["ee_name"],"?Read@Example@@");
        let aliases=render_pdb_aliases(&json!({"pdb_exact_name_candidates":pdb_rows})).unwrap();
        assert!(aliases.contains("pub const SYMBOL__READ_EXAMPLE___00000001: u32 = 0x00000001;"));
        donor_index.functions[0].name="sub_00000002".into();
        assert!(exact_name_candidates(&[wf],&[ee],&donor_index,None).is_empty());
    }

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
            normalized_sha256: "key".into(), external_targets: 1, targets: vec![9]};
        assert_eq!(unique_candidates(&[candidate(1, "a")], &[candidate(2, "b")], &donor).len(), 1);
        assert!(unique_candidates(&[candidate(1, "b")], &[candidate(2, "b")], &donor).is_empty());
        assert!(unique_candidates(&[candidate(1, "a"), candidate(3, "c")], &[candidate(2, "b")], &donor).is_empty());
        assert!(unique_candidates(&[candidate(1, "a")], &[candidate(2, "b"), candidate(2, "b")], &donor).is_empty());
    }

    #[test]
    fn exact_target_anchors_disambiguate_without_promoting_unknowns() {
        let donor: DonorIndex = serde_json::from_value(json!({"functions": [
            {"start": 10, "instruction_count": 1, "byte_length": 5, "sha256": "a", "name": "first"},
            {"start": 20, "instruction_count": 1, "byte_length": 5, "sha256": "b", "name": "second"}
        ]})).unwrap();
        let anchor = |start, sha: &str| Fingerprint {start, count: 1, size: 1,
            sha256: sha.into(), normalized_sha256: sha.into(), external_targets: 0, targets: vec![]};
        let candidate = |start, sha: &str, target| Fingerprint {start, count: 1, size: 5,
            sha256: sha.into(), normalized_sha256: "branch".into(), external_targets: 1, targets: vec![target]};
        let wf = vec![anchor(100, "x"), anchor(200, "y"), candidate(1, "c", 100), candidate(2, "d", 200)];
        let mut ee = vec![anchor(300, "x"), anchor(400, "y"), candidate(10, "a", 300), candidate(20, "b", 400)];
        let result = target_anchored_candidates(&wf, &ee, &donor);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0]["ee_start"], 10);
        assert_eq!(result[1]["anchors"], json!([{"warframe_target": 200, "ee_target": 400}]));
        ee.push(anchor(500, "x"));
        assert_eq!(target_anchored_candidates(&wf, &ee, &donor).len(), 1);
        ee[3].targets = vec![300];
        assert!(target_anchored_candidates(&wf, &ee, &donor).is_empty());
    }

    #[test]
    fn vtable_pointer_candidates_require_same_class_identity(){
        let catalog=|address,identity|ReferenceCatalog{sections:vec![],imports:BTreeMap::new(),
            vtables:BTreeMap::from([(address,identity)]),strings:HashMap::new()};
        let mut a=catalog(0x500000,json!({"type_name":".?AVFoo@@","object_offset":0}));
        let mut b=catalog(0x600000,json!({"type_name":".?AVFoo@@","object_offset":0}));
        let mut decoder=Decoder::with_details().unwrap();
        let first=[0x68,0,0,0x50,0,0xc3];
        let second=[0x68,0,0,0x60,0,0xc3];
        let fa=fingerprint(&first,0x401000,2,None,&mut decoder).unwrap().1.unwrap();
        let fb=fingerprint(&second,0x402000,2,None,&mut decoder).unwrap().1.unwrap();
        let left=reference_fingerprint(&first,&fa,&mut a,&mut decoder).unwrap().unwrap();
        let right=reference_fingerprint(&second,&fb,&mut b,&mut decoder).unwrap().unwrap();
        assert_eq!(left.key,right.key);
        assert_eq!(left.anchors[0]["identity"][0],"rtti_vtable");
        b.vtables.get_mut(&0x600000).unwrap()["object_offset"]=json!(4);
        assert_ne!(left.key,reference_fingerprint(&second,&fb,&mut b,&mut decoder).unwrap().unwrap().key);
    }

    #[test]
    fn exact_string_and_import_operands_normalize_but_constants_do_not() {
        let data=b"EngineName\0";
        let import=json!({"dll":"kernel32.dll","name":"GetLastError","ordinal":null,"delay":false});
        let make_catalog=|address,slot|ReferenceCatalog{
            sections:vec![FileSection{start:address,raw:0,size:data.len(),body:data,executable:false}],
            imports:BTreeMap::from([(slot,import.clone())]),vtables:BTreeMap::new(),strings:HashMap::new()
        };
        let body=|address:u32,slot:u32,constant:u32|{
            let mut bytes=vec![0x68];
            bytes.extend(address.to_le_bytes());
            bytes.extend([0xff,0x15]);
            bytes.extend(slot.to_le_bytes());
            bytes.push(0xb8);
            bytes.extend(constant.to_le_bytes());
            bytes.push(0xc3);
            bytes
        };
        let mut decoder=Decoder::with_details().unwrap();
        let first=body(0x500000,0x600000,7);
        let second=body(0x700000,0x800000,7);
        let a=fingerprint(&first,0x401000,4,None,&mut decoder).unwrap().1.unwrap();
        let b=fingerprint(&second,0x402000,4,None,&mut decoder).unwrap().1.unwrap();
        let mut one=make_catalog(0x500000,0x600000);
        let mut two=make_catalog(0x700000,0x800000);
        let left=reference_fingerprint(&first,&a,&mut one,&mut decoder).unwrap().unwrap();
        let right=reference_fingerprint(&second,&b,&mut two,&mut decoder).unwrap().unwrap();
        assert_eq!(left.key,right.key);
        assert_eq!(left.anchors.len(),2);
        let changed=body(0x700000,0x800000,8);
        let c=fingerprint(&changed,0x402000,4,None,&mut decoder).unwrap().1.unwrap();
        assert_ne!(left.key,reference_fingerprint(&changed,&c,&mut two,&mut decoder).unwrap().unwrap().key);
        two.imports.insert(0x800000,json!({"dll":"kernel32.dll","name":"SetLastError","ordinal":null,"delay":false}));
        assert_ne!(left.key,reference_fingerprint(&second,&b,&mut two,&mut decoder).unwrap().unwrap().key);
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
