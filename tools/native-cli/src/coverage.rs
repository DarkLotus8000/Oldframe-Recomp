//! Exact indexed instruction coverage, keeping ownership and indirect evidence separate.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, String>;

#[derive(Deserialize)]
pub struct Index {
    pub executable_sha256: String,
    pub(crate) functions: Vec<Function>,
    #[serde(skip)]
    instruction_bounds: std::sync::OnceLock<Result<Vec<Option<(u64,u64)>>>>,
}

impl Index {
    pub fn function_starts(&self) -> impl Iterator<Item=u64> + '_ {
        self.functions.iter().map(|function|function.start)
    }

    pub fn direct_callees(&self,root:u64)->Option<&[u64]>{
        self.functions.iter().find(|function|function.start==root).map(|function|function.direct_callees.as_slice())
    }

    /// Resolve an exact indexed instruction, not merely a containing range.
    /// Ambiguous ownership is left unresolved rather than guessing a root.
    pub fn instruction_owner(&self,pc:u64)->Result<Option<u64>>{
        if self.functions.iter().any(|function|function.start==pc){return Ok(Some(pc));}
        // IDA can attach noncontiguous tails before or after a primary range.
        // Cache only bounds; exact decoded membership still decides ownership.
        let bounds=self.instruction_bounds.get_or_init(||{
            let mut bounds=Vec::with_capacity(self.functions.len());
            let mut raw=Vec::new();
            let mut addresses=Vec::new();
            for function in &self.functions{
                decode_into(&function.instruction_deltas,function.start,&mut raw,&mut addresses)?;
                bounds.push(addresses.iter().min().zip(addresses.iter().max()).map(|(&lo,&hi)|(lo,hi)));
            }
            Ok(bounds)
        }).as_ref().map_err(|error|error.clone())?;
        let mut owner=None;
        let mut raw=Vec::new();
        let mut addresses=Vec::new();
        for (function,bounds) in self.functions.iter().zip(bounds){
            if !bounds.is_some_and(|(lo,hi)|lo<=pc&&pc<=hi){continue;}
            decode_into(&function.instruction_deltas,function.start,&mut raw,&mut addresses)?;
            if addresses.contains(&pc){
                if owner.is_some_and(|root|root!=function.start){return Ok(None);}
                owner=Some(function.start);
            }
        }
        Ok(owner)
    }
}

#[derive(Deserialize)]
pub(crate) struct Function {
    pub(crate) start: u64,
    #[serde(default)]
    pub(crate) end: u64,
    #[serde(default)]
    pub(crate) instruction_count: usize,
    pub(crate) instruction_deltas: String,
    pub(crate) basic_blocks: Vec<(i64, i64, Vec<i64>)>,
    #[serde(default)]
    pub(crate) direct_callees: Vec<u64>,
    #[serde(default)]
    pub(crate) indirect_sites: Vec<Site>,
}

#[derive(Deserialize)]
pub(crate) struct Site {
    pub(crate) address: u64,
    pub(crate) resolved_targets: Vec<u64>,
}

pub(crate) fn address(base: u64, delta: i64) -> Result<u64> {
    base.checked_add_signed(delta).ok_or_else(|| "instruction address overflow".into())
}

pub fn decode(encoded: &str, base: u64) -> Result<Vec<u64>> {
    let mut result=Vec::new();
    decode_into(encoded,base,&mut Vec::new(),&mut result)?;
    Ok(result)
}

pub(crate) fn decode_into(encoded:&str,base:u64,raw:&mut Vec<u8>,result:&mut Vec<u64>)->Result<()>{
    raw.clear();
    result.clear();
    STANDARD.decode_vec(encoded,raw).map_err(|e|e.to_string())?;
    result.reserve(raw.len());
    let mut pc = base;
    let mut bytes=raw.iter().copied();
    while let Some(first)=bytes.next(){
        // Most consecutive x86 instruction deltas fit in one byte.
        let mut value=u64::from(first&0x7f);
        if first&0x80!=0{
            let mut shift=7;
            loop{
                let byte=bytes.next().ok_or("truncated instruction-address varint")?;
                let digit=u64::from(byte&0x7f);
                if shift>=64||(shift==63&&digit>1){return Err("instruction-address varint overflow".into());}
                value|=digit<<shift;
                if byte&0x80==0{break;}
                shift+=7;
            }
        }
        let delta=((value>>1) as i64)^-((value&1) as i64);
        pc=address(pc,delta)?;
        result.push(pc);
    }
    Ok(())
}

fn boundary(addresses: &[u64], pc: u64) -> usize {
    addresses.partition_point(|&address| address < pc)
}

fn categories(rows: &[Value]) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for row in rows {
        *counts.entry(row["category"].as_str().unwrap()).or_default() += 1;
    }
    counts
}

pub fn coverage(index: &Index, imports: &BTreeSet<u64>) -> Result<Value> {
    let entries: BTreeSet<_> = index.functions.iter().map(|function| function.start).collect();
    let mut addresses = Vec::new();
    let mut references = BTreeMap::<u64, usize>::new();
    let mut callers = BTreeMap::<u64, BTreeSet<u64>>::new();
    let mut indirect = BTreeMap::<u64, BTreeSet<u64>>::new();
    let mut empty_blocks = BTreeMap::<(u64, u64), Vec<Value>>::new();
    let mut outside_blocks = Vec::new();
    let mut outside_addresses = BTreeSet::new();
    let mut outside_count = 0usize;
    let mut raw=Vec::new();
    let mut decoded=Vec::new();
    let mut spans=Vec::new();
    let mut outside=Vec::new();
    let mut targets=Vec::new();

    for function in &index.functions {
        let root = function.start;
        decode_into(&function.instruction_deltas,root,&mut raw,&mut decoded)?;
        decoded.sort_unstable();
        addresses.extend_from_slice(&decoded);
        spans.clear();
        spans.reserve(function.basic_blocks.len());
        for (start, end, successors) in &function.basic_blocks {
            let start = address(root, *start)?;
            let end = address(root, *end)?;
            let first = boundary(&decoded, start);
            let last = boundary(&decoded, end);
            if first < last {
                spans.push((first, last));
            } else {
                let successors = successors.iter().map(|&delta| address(root, delta)).collect::<Result<Vec<_>>>()?;
                empty_blocks.entry((start, end)).or_default()
                    .push(json!({"function": root, "successors": successors}));
            }
        }
        spans.sort_unstable();
        let mut cursor = 0;
        outside.clear();
        for &(first, last) in &spans {
            if first > cursor { outside.extend_from_slice(&decoded[cursor..first]); }
            cursor = cursor.max(last);
        }
        outside.extend_from_slice(&decoded[cursor..]);
        if !outside.is_empty() {
            outside_count += outside.len();
            outside_addresses.extend(outside.iter().copied());
            outside_blocks.push(json!({"function": root, "addresses": outside}));
        }
        targets.clear();
        targets.extend_from_slice(&function.direct_callees);
        targets.sort_unstable();
        targets.dedup();
        for &target in &targets {
            *references.entry(target).or_default() += 1;
            if !entries.contains(&target) && !imports.contains(&target) {
                callers.entry(target).or_default().insert(root);
            }
        }
        for site in &function.indirect_sites {
            indirect.entry(site.address).or_default().extend(site.resolved_targets.iter().copied());
        }
    }
    let instances = addresses.len();
    addresses.sort_unstable();
    addresses.dedup();

    let mut empty_ranges = Vec::with_capacity(empty_blocks.len());
    for ((start, end), owners) in empty_blocks {
        let count = boundary(&addresses, end).saturating_sub(boundary(&addresses, start));
        let category = if end < start { "invalid_range" }
            else if end == start { "zero_length" }
            else if count != 0 { "indexed_elsewhere" }
            else { "nonempty_unindexed" };
        empty_ranges.push(json!({"start": start, "end": end, "category": category,
                                 "global_instruction_count": count, "owners": owners}));
    }
    let category = |pc| {
        if imports.contains(&pc) { "import_slot" }
        else if entries.contains(&pc) { "function_entry" }
        else if addresses.binary_search(&pc).is_ok() { "indexed_instruction" }
        else { "not_indexed" }
    };
    let mut missing_refs: Vec<_> = references.into_iter().filter(|(pc, _)| !entries.contains(pc)).collect();
    missing_refs.sort_unstable_by_key(|&(pc, count)| (std::cmp::Reverse(count), pc));
    let missing: Vec<_> = missing_refs.into_iter().map(|(pc, count)| {
        let samples: Vec<_> = callers.get(&pc).into_iter().flatten().take(8).copied().collect();
        json!({"address": pc, "referencing_functions": count, "category": category(pc), "caller_samples": samples})
    }).collect();
    let mut target_sites = BTreeMap::<u64, Vec<u64>>::new();
    let mut evidence = Vec::new();
    for (&site, targets) in &indirect {
        if !targets.is_empty() {
            evidence.push(json!({"address": site, "targets": targets}));
            for &target in targets { target_sites.entry(target).or_default().push(site); }
        }
    }
    let mut groups: Vec<_> = target_sites.into_iter().collect();
    groups.sort_unstable_by_key(|(pc, sites)| (std::cmp::Reverse(sites.len()), *pc));
    let target_groups: Vec<_> = groups.into_iter().map(|(pc, sites)| {
        json!({"target": pc, "category": category(pc), "site_count": sites.len(),
               "sample_sites": &sites[..sites.len().min(8)]})
    }).collect();

    Ok(json!({
        "executable_sha256": index.executable_sha256,
        "indexed_instruction_instances": instances,
        "unique_indexed_instruction_addresses": addresses.len(),
        "duplicate_instruction_instances": instances - addresses.len(),
        "empty_flowchart_ranges": empty_ranges.len(),
        "empty_flowchart_range_categories": categories(&empty_ranges),
        "instructions_outside_own_flowchart": outside_count,
        "unique_addresses_outside_own_flowchart": outside_addresses.len(),
        "functions_with_instructions_outside_flowchart": outside_blocks.len(),
        "empty_flowchart_details": empty_ranges,
        "instructions_outside_flowchart_details": outside_blocks,
        "call_targets_without_function_entry": missing.len(),
        "target_categories": categories(&missing),
        "unique_indirect_sites": indirect.len(),
        "indirect_sites_with_indexed_target_evidence": evidence.len(),
        "call_targets": missing,
        "distinct_indirect_target_candidates": target_groups.len(),
        "indirect_target_candidate_categories": categories(&target_groups),
        "indirect_target_groups": target_groups,
        "indirect_target_evidence": evidence,
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn signed_address_round_trip_full_u32_range() {
        use base64::{engine::general_purpose::STANDARD,Engine};
        let mut state=51u32;
        let mut values=vec![0,0xffffffff,0,0x80000000,0x80000000];
        for _ in 0..5000 {
            state=state.wrapping_mul(1664525).wrapping_add(1013904223);
            values.push(u64::from(state));
        }
        let base=0x400000u64;
        let mut previous=base;
        let mut data=Vec::new();
        for &address in &values{
            let delta=address as i64-previous as i64;
            let mut value=((delta<<1)^(delta>>63)) as u64;
            while value>=128{
                data.push((value as u8&127)|128);
                value>>=7;
            }
            data.push(value as u8);
            previous=address;
        }
        assert_eq!(decode(&STANDARD.encode(data),base).unwrap(),values);
        assert!(decode("gA==",0).is_err());
    }

    use super::*;

    #[test]
    fn instruction_owner_preserves_noncontiguous_and_shared_tails(){
        let function=|root:u64,end:u64,pcs:&[u64]|json!({
            "start":root,"end":end,"instruction_deltas":crate::ida_index_export::encode(pcs,root).unwrap(),
            "basic_blocks":[]
        });
        let index:Index=serde_json::from_value(json!({"executable_sha256":"synthetic","functions":[
            function(0x401020,0x401024,&[0x401000,0x401020,0x401022,0x401080,0x401090]),
            function(0x401040,0x401042,&[0x401040,0x401090])
        ]})).unwrap();
        assert_eq!(index.instruction_owner(0x401000).unwrap(),Some(0x401020));
        assert_eq!(index.instruction_owner(0x401080).unwrap(),Some(0x401020));
        assert_eq!(index.instruction_owner(0x401090).unwrap(),None);
        assert_eq!(index.instruction_owner(0x401081).unwrap(),None);
        assert_eq!(index.instruction_owner(0x401020).unwrap(),Some(0x401020));
    }

    #[test]
    fn reusable_decoder_matches_fresh_decoder_and_recovers_after_errors(){
        let mut raw=Vec::new();
        let mut addresses=Vec::new();
        for data in [vec![0,2,4,1],vec![0;10000],vec![],vec![0x80],vec![0,2],vec![1]]{
            let encoded=STANDARD.encode(data);
            let fresh=decode(&encoded,100);
            let reused=decode_into(&encoded,100,&mut raw,&mut addresses);
            match fresh{
                Ok(expected)=>{reused.unwrap();assert_eq!(addresses,expected);}
                Err(expected)=>assert_eq!(reused.unwrap_err(),expected),
            }
        }
        assert!(decode_into("invalid!",100,&mut raw,&mut addresses).is_err());
        decode_into("AA==",100,&mut raw,&mut addresses).unwrap();
        assert_eq!(addresses,[100]);
    }

    #[test]
    fn delta_fast_path_preserves_signed_and_wide_values(){
        assert_eq!(decode(&STANDARD.encode([2,4,1,0,0x80,1]),100).unwrap(),[101,103,102,102,166]);
        let mut wide=vec![0xff;9];
        wide.push(1);
        assert_eq!(decode(&STANDARD.encode(&wide),1u64<<63).unwrap(),[0]);
        wide[9]=2;
        assert!(decode(&STANDARD.encode(&wide),0).is_err());
        assert!(decode(&STANDARD.encode([0x80]),0).is_err());
        assert!(decode(&STANDARD.encode([1]),0).is_err());
    }

    #[test]
    fn signed_deltas_and_truncated_streams() {
        assert_eq!(decode(&STANDARD.encode([0x1f, 0x22, 0xfe, 0x01, 0]), 0x401000).unwrap(),
                   [0x400ff0, 0x401001, 0x401080, 0x401080]);
        assert!(decode("gA==", 0).is_err());
    }

    #[test]
    fn preserves_ownership_and_indirect_targets() {
        let index: Index = serde_json::from_value(json!({"executable_sha256": "fixture", "functions": [
            {"start": 10, "instruction_deltas": STANDARD.encode([0, 2, 2, 4]),
             "direct_callees": [20, 12, 30, 40, 40],
             "basic_blocks": [[0, 2, []], [1, 3, []], [6, 6, []], [10, 12, []], [20, 21, []]],
             "indirect_sites": [{"address": 12, "resolved_targets": [20]}]},
            {"start": 20, "instruction_deltas": STANDARD.encode([0, 2]),
             "direct_callees": [40], "basic_blocks": [[0, 2, []]],
             "indirect_sites": [{"address": 12, "resolved_targets": [30]},
                                {"address": 20, "resolved_targets": []}]}
        ]})).unwrap();
        let report = coverage(&index, &BTreeSet::from([30])).unwrap();
        assert_eq!(report["indexed_instruction_instances"], 6);
        assert_eq!(report["unique_indexed_instruction_addresses"], 6);
        assert_eq!(report["instructions_outside_flowchart_details"], json!([{"function": 10, "addresses": [14]}]));
        assert_eq!(report["empty_flowchart_range_categories"], json!({"zero_length": 1, "indexed_elsewhere": 1, "nonempty_unindexed": 1}));
        assert_eq!(report["target_categories"], json!({"indexed_instruction": 1, "import_slot": 1, "not_indexed": 1}));
        assert_eq!(report["call_targets"][0], json!({"address": 40, "referencing_functions": 2, "category": "not_indexed", "caller_samples": [10, 20]}));
        assert_eq!(report["indirect_target_evidence"], json!([{"address": 12, "targets": [20, 30]}]));
    }

    #[test]
    fn duplicate_instruction_instances_are_not_unique_addresses() {
        let index: Index = serde_json::from_value(json!({"executable_sha256": "fixture", "functions": [
            {"start": 10, "instruction_deltas": STANDARD.encode([0,2,2]), "basic_blocks": [[0,3,[]]],
             "direct_callees": [20,12,30,40], "indirect_sites": [{"address":12,"resolved_targets":[20]}]},
            {"start": 20, "instruction_deltas": STANDARD.encode([0,15]), "basic_blocks": [[0,1,[]]],
             "direct_callees": [40], "indirect_sites": [{"address":12,"resolved_targets":[30]},{"address":20,"resolved_targets":[]}]}
        ]})).unwrap();
        let report = coverage(&index, &BTreeSet::from([30])).unwrap();
        assert_eq!(report["indexed_instruction_instances"],5);
        assert_eq!(report["unique_indexed_instruction_addresses"],4);
        assert_eq!(report["duplicate_instruction_instances"],1);
        assert_eq!(report["unique_indirect_sites"],2);
        assert_eq!(report["indirect_sites_with_indexed_target_evidence"],1);
        assert_eq!(report["indirect_target_candidate_categories"],json!({"function_entry":1,"import_slot":1}));
    }
}
