//! Locate indexed Lua string operands and adjacent function-pointer candidates.
use crate::{coverage::{decode, Index}, executable_gaps::Decoder, pe::{FileMappings,FileSection}};
use serde_json::{json,Value};
use std::collections::{BTreeMap,BTreeSet,HashMap,HashSet};

type Result<T> = std::result::Result<T,String>;
type Targets = BTreeMap<u64,BTreeSet<String>>;
type Hits = BTreeMap<u64,u64>;
type Reference = (u64,u64,&'static str);

fn string_addresses(image: &[u8], calls: &[Value], sections: &[FileSection<'_>]) -> Result<Targets> {
    let mut targets = Targets::new();
    for call in calls {
        let name = call["name"].as_str().ok_or("missing Lua call name")?;
        if !name.is_ascii() { return Err("non-ASCII Lua call name".into()); }
        let mut text = name.as_bytes().to_vec();
        text.push(0);
        for offset in call["file_offsets"].as_array().ok_or("missing string offsets")? {
            let offset = usize::try_from(offset.as_u64().ok_or("invalid string offset")?).map_err(|e| e.to_string())?;
            let end = offset.checked_add(text.len()).ok_or("string offset overflow")?;
            if image.get(offset..end) != Some(text.as_slice()) {
                return Err(format!("stale Lua string evidence at file offset {offset:#x}"));
            }
            for section in sections {
                if section.raw <= offset && end <= section.raw + section.size {
                    targets.entry(section.start + (offset-section.raw) as u64).or_default().insert(name.to_owned());
                }
            }
        }
    }
    Ok(targets)
}

fn pointer_locations(sections: &[FileSection<'_>], targets: &Targets) -> Hits {
    let wanted: HashSet<_> = targets.keys().copied().collect();
    let mut hits = Hits::new();
    for section in sections {
        for (offset,bytes) in section.body.windows(4).enumerate() {
            let target = u64::from(u32::from_le_bytes(bytes.try_into().unwrap()));
            if wanted.contains(&target) { hits.insert(section.start + offset as u64,target); }
        }
    }
    hits
}

fn registration_candidates(sections: &[FileSection<'_>], hits: &Hits, targets: &Targets, entries: &BTreeSet<u64>) -> Vec<Value> {
    let mut groups = Vec::new();
    for section in sections.iter().filter(|s| !s.executable && s.body.len() >= 4) {
        let start = section.start;
        let end = start + section.body.len() as u64 - 4;
        for displacement in [4i64,-4] {
            let mut run = Vec::<Value>::new();
            let mut last = None;
            for (&address,&string) in hits.range(start..=end).filter(|(address,_)| **address % 4 == 0) {
                let Some(pointer) = address.checked_add_signed(displacement) else { continue; };
                if pointer < start || pointer > end || hits.contains_key(&pointer) { continue; }
                let offset = (pointer-start) as usize;
                let target = u64::from(u32::from_le_bytes(section.body[offset..offset+4].try_into().unwrap()));
                if !entries.contains(&target) { continue; }
                if last.is_some_and(|last| address != last + 8) {
                    groups.push(json!({"function_pointer_displacement":displacement,"entries":std::mem::take(&mut run)}));
                }
                last = Some(address);
                run.push(json!({"names":targets[&string],"name_pointer":address,"string_address":string,"function_candidate":target}));
            }
            if !run.is_empty() { groups.push(json!({"function_pointer_displacement":displacement,"entries":run})); }
        }
    }
    groups.sort_by_key(|row| (std::cmp::Reverse(row["entries"].as_array().unwrap().len()),
        row["entries"][0]["name_pointer"].as_u64().unwrap(),row["function_pointer_displacement"].as_i64().unwrap()));
    groups
}

pub fn locate(image: &[u8], index: &Index, calls: &[Value]) -> Result<Value> {
    let mapped = FileMappings::new(image)?;
    let sections = mapped.sections()?;
    let targets = string_addresses(image,calls,&sections)?;
    let hits = pointer_locations(&sections,&targets);
    let possible: HashSet<_> = hits.keys().flat_map(|&location| (1..12).filter_map(move |delta| location.checked_sub(delta))).collect();
    let mut decoder = Decoder::with_details()?;
    let mut decoded = HashMap::<u64,Vec<Reference>>::new();
    let mut references = BTreeMap::<(u64,u64,u64,&str),BTreeSet<u64>>::new();
    for function in &index.functions {
        for address in decode(&function.instruction_deltas,function.start)? {
            if !possible.contains(&address) { continue; }
            let refs = match decoded.entry(address) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let refs = decoder.operand_references(mapped.address_bytes(address),address)?
                        .into_iter().filter(|(location,target,_)| hits.get(location) == Some(target)).collect();
                    entry.insert(refs)
                }
            };
            for &(location,target,kind) in refs.iter() {
                references.entry((target,address,location,kind)).or_default().insert(function.start);
            }
        }
    }
    let mut by_target = BTreeMap::<u64,Vec<Value>>::new();
    let mut confirmed = BTreeSet::new();
    for ((target,address,location,kind),owners) in references {
        confirmed.insert(location);
        by_target.entry(target).or_default().push(json!({"instruction":address,"operand_location":location,
            "kind":kind,"indexed_functions":owners}));
    }
    let raw: Hits = hits.iter().filter(|(location,_)| !confirmed.contains(*location)).map(|(&a,&b)| (a,b)).collect();
    let mut raw_by_target = BTreeMap::<u64,Vec<u64>>::new();
    for (&location,&target) in &raw { raw_by_target.entry(target).or_default().push(location); }
    let mut by_name = BTreeMap::<&str,Vec<Value>>::new();
    for (&target,names) in &targets {
        for name in names {
            by_name.entry(name).or_default().push(json!({"string_address":target,
                "indexed_operands":by_target.get(&target).map(Vec::as_slice).unwrap_or_default(),
                "unclassified_pointer_locations":raw_by_target.get(&target).map(Vec::as_slice).unwrap_or_default()}));
        }
    }
    let mut candidates = Vec::new();
    for call in calls {
        let name = call["name"].as_str().unwrap();
        if let Some(locations) = by_name.get(name) {
            candidates.push(json!({"name":name,"script_count":call["script_count"],
                "donor_call_name_match":call["donor_call_name_match"],"locations":locations}));
        }
    }
    let registrations = registration_candidates(&sections,&raw,&targets,
        &index.functions.iter().map(|f| f.start).collect());
    let pairs: Vec<_> = registrations.iter().flat_map(|r| r["entries"].as_array().unwrap()).collect();
    let names: BTreeSet<_> = pairs.iter().flat_map(|r| r["names"].as_array().unwrap()).filter_map(Value::as_str).collect();
    Ok(json!({"executable_sha256":index.executable_sha256,"status":"address_evidence_not_verified_bindings",
        "mapped_string_addresses":targets.len(),"raw_pointer_locations":hits.len(),
        "adjacent_function_pointer_candidates":pairs.len(),"names_with_adjacent_function_candidates":names.len(),
        "multi_entry_registration_candidate_groups":registrations.iter().filter(|r| r["entries"].as_array().unwrap().len()>1).count(),
        "registration_candidates":registrations,"indexed_operand_locations":confirmed.len(),
        "names_with_indexed_operands":candidates.iter().filter(|r| r["locations"].as_array().unwrap().iter()
            .any(|l| !l["indexed_operands"].as_array().unwrap().is_empty())).count(),"candidates":candidates}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_operands_from_branch_displacements() {
        let mut decoder = Decoder::with_details().unwrap();
        let start = 0x401000;
        assert_eq!(decoder.operand_references(&[0x68,0x20,0x10,0x40,0],start).unwrap(),
            vec![(start+1,0x401020,"immediate")]);
        assert_eq!(decoder.operand_references(&[0xa1,0x20,0x10,0x40,0],start).unwrap(),
            vec![(start+1,0x401020,"absolute_memory")]);
        assert!(decoder.operand_references(&[0xe8,0x20,0x10,0x40,0],start).unwrap().is_empty());
        assert!(decoder.operand_references(&[0x64,0xa1,0x20,0x10,0x40,0],start).unwrap().is_empty());
    }

    #[test]
    fn adjacent_pairs_exclude_executable_sections_and_unknown_functions() {
        let start = 0x401000;
        let mut body = [0;32];
        for (i,word) in [0x401030u32,0x402000,0x401034,0x402010,0,0,0x401030,0x402020].into_iter().enumerate() {
            body[i*4..i*4+4].copy_from_slice(&word.to_le_bytes());
        }
        let mut section = FileSection {start,raw:0,size:body.len(),body:&body,executable:false};
        let targets = Targets::from([(0x401030,BTreeSet::from(["A".into()])),(0x401034,BTreeSet::from(["B".into()]))]);
        let hits = pointer_locations(std::slice::from_ref(&section),&targets);
        let entries = BTreeSet::from([0x402000,0x402010]);
        let groups = registration_candidates(std::slice::from_ref(&section),&hits,&targets,&entries);
        let forward = groups.iter().find(|r| r["function_pointer_displacement"] == 4).unwrap();
        assert_eq!(forward["entries"].as_array().unwrap().len(),2);
        section.executable = true;
        assert!(registration_candidates(&[section],&hits,&targets,&entries).is_empty());
    }

    #[test]
    fn full_indexed_reference_report_preserves_shared_owners() {
        let mut image = crate::pe::tests::fixture();
        let target = 0x401020u32;
        for (offset,opcode) in [(0x200,0x68),(0x205,0xa1),(0x20a,0xe8)] {
            image[offset] = opcode;
            image[offset+1..offset+5].copy_from_slice(&target.to_le_bytes());
        }
        image[0x218..0x21c].copy_from_slice(&target.to_le_bytes());
        image[0x220..0x224].copy_from_slice(b"Run\0");
        let index: Index = serde_json::from_value(json!({"executable_sha256":"fixture","functions":[
            {"start":0x401000,"instruction_deltas":"AAoK","basic_blocks":[]},
            {"start":0x401005,"instruction_deltas":"AA==","basic_blocks":[]}
        ]})).unwrap();
        let mut calls = vec![json!({"name":"Run","file_offsets":[0x220],"script_count":1,"donor_call_name_match":false})];
        let report = locate(&image,&index,&calls).unwrap();
        assert_eq!(report["raw_pointer_locations"],4);
        assert_eq!(report["indexed_operand_locations"],2);
        let location = &report["candidates"][0]["locations"][0];
        assert_eq!(location["indexed_operands"],json!([
            {"instruction":0x401000,"operand_location":0x401001,"kind":"immediate","indexed_functions":[0x401000]},
            {"instruction":0x401005,"operand_location":0x401006,"kind":"absolute_memory","indexed_functions":[0x401000,0x401005]}
        ]));
        assert_eq!(location["unclassified_pointer_locations"],json!([0x40100b,0x401018]));
        calls[0]["file_offsets"] = json!([0x221]);
        assert!(locate(&image,&index,&calls).is_err());
    }

    #[test]
    fn pointer_scan_checks_all_byte_alignments_and_large_hit_sets() {
        let mut body = vec![0;5003];
        body.extend([0x12,0x34,0x56,0x78]);
        let section = FileSection {start:0x1000,raw:0,size:body.len(),body:&body,executable:false};
        let targets = Targets::from([(0,BTreeSet::new()),(0x78563412,BTreeSet::new())]);
        let hits = pointer_locations(&[section],&targets);
        assert_eq!(hits.len(),5001);
        assert_eq!(hits[&(0x1000+5003)],0x78563412);
        assert_eq!(hits[&0x1001],0);
    }
}
