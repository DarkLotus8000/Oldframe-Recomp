//! Linker dependency evidence from compiled Remill objects, not ABI verification.
use crate::coverage::{address, decode, Index};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, String>;
type SymbolMap<'a> = BTreeMap<&'a str, Vec<usize>>;

#[derive(Deserialize)]
struct Object<'a> {
    start: u64,
    end: u64,
    kind: &'a str,
    #[serde(borrow)]
    undefined_symbols: Vec<&'a str>,
    #[serde(borrow)]
    defined_symbols: Vec<&'a str>,
}

pub(crate) fn guest_address(symbol: &str) -> Option<u64> {
    let name = symbol.strip_prefix("_sub_").or_else(|| symbol.strip_prefix("sub_"))?;
    if name.is_empty() || name.len() > 8 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(name, 16).ok()
}

pub(crate) fn category(symbol: &str) -> &'static str {
    let name = if symbol.starts_with("___remill_") { &symbol[1..] } else { symbol };
    if let Some(helper) = name.strip_prefix("__remill_") {
        if ["read_memory_", "write_memory_", "atomic_", "barrier_"].iter().any(|&p| helper.starts_with(p)) {
            return "remill_memory";
        }
        if ["fpu_", "floating_point_", "fenv_"].iter().any(|&p| helper.starts_with(p)) {
            return "remill_floating_point";
        }
        if ["flag_computation_", "compare_", "undefined_"].iter().any(|&p| helper.starts_with(p)) {
            return "remill_flags_and_undefined";
        }
        return if matches!(helper, "missing_block" | "function_call" | "function_return" |
                           "jump" | "error" | "async_hyper_call" | "sync_hyper_call") {
            "remill_control_flow"
        } else { "remill_other" };
    }
    if guest_address(symbol).is_some() { return "guest_address"; }
    if matches!(symbol, "__fltused" | "_fltused" | "__chkstk" | "___chkstk_ms" | "_chkstk" |
                "__alloca_probe" | "__alloca_probe_16" | "__security_check_cookie" |
                "@__security_check_cookie@4" | "___security_cookie" | "_memcpy" | "_memmove" |
                "_memset" | "_memcmp" | "__allmul" | "__alldiv" | "__aulldiv" | "__allrem" |
                "__aullrem" | "__allshl" | "__allshr" | "__aullshr" | "__ftol" | "__ftol2" | "__ftol2_sse") {
        return "compiler_runtime_candidate";
    }
    if symbol.starts_with("__imp_") || symbol.starts_with("_imp__") {
        return "host_import_candidate";
    }
    "unknown"
}

fn slot(row: &Value) -> Result<u64> {
    if let Some(value) = row["slot"].as_u64() { return Ok(value); }
    let value = row["slot"].as_str().ok_or("missing binding slot")?;
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        value.parse::<u64>().map_err(|e| e.to_string())
    }
}

fn ranked<'a>(symbols: &'a SymbolMap<'_>) -> Vec<(&'a str, &'a Vec<usize>)> {
    let mut rows: Vec<_> = symbols.iter().map(|(&symbol, objects)| (symbol, objects)).collect();
    rows.sort_unstable_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));
    rows
}

fn samples(objects: &[Object<'_>], indices: &[usize]) -> Vec<Value> {
    indices.iter().take(8).map(|&i| {
        let row = &objects[i];
        json!({"start": row.start, "end": row.end, "kind": row.kind})
    }).collect()
}

struct Category {
    rows: Vec<Value>,
    affected: Vec<bool>,
    missing_affected: Vec<bool>,
    missing: usize,
    top_missing: Vec<Value>,
}

impl Category {
    fn new(objects: usize) -> Self {
        Self { rows: Vec::new(), affected: vec![false; objects], missing_affected: vec![false; objects],
            missing: 0, top_missing: Vec::new() }
    }
}

fn add_symbols<'a>(map: &mut SymbolMap<'a>, symbols: &[&'a str], number: usize) {
    // Objects are visited in order. Even nonadjacent repeated symbols within
    // one object can be deduplicated using the final index in their posting list.
    for &symbol in symbols {
        let objects = map.entry(symbol).or_default();
        if objects.last() != Some(&number) { objects.push(number); }
    }
}

pub fn worklist(report: &Value, index: &Index, bindings: &[Value]) -> Result<Value> {
    let entries = report["entries"].as_array().ok_or("missing object entries")?;
    let objects: Vec<Object<'_>> = entries.iter()
        .filter(|row| matches!(row["status"].as_str(), Some("compiled" | "reused")))
        .map(Object::deserialize)
        .collect::<std::result::Result<_, _>>().map_err(|e| e.to_string())?;
    let mut references = SymbolMap::new();
    let mut definitions = SymbolMap::new();
    for (number, row) in objects.iter().enumerate() {
        add_symbols(&mut references, &row.undefined_symbols, number);
        add_symbols(&mut definitions, &row.defined_symbols, number);
    }
    let wanted: BTreeSet<_> = references.keys().filter_map(|s| guest_address(s)).collect();
    let mut entries = BTreeSet::new();
    let mut blocks = BTreeSet::new();
    let mut owners = BTreeMap::<u64, BTreeSet<u64>>::new();
    for function in &index.functions {
        let root = function.start;
        if wanted.contains(&root) { entries.insert(root); }
        for &(start, end, _) in &function.basic_blocks {
            if start < end {
                let pc = address(root, start)?;
                if wanted.contains(&pc) { blocks.insert(pc); }
            }
        }
        for pc in decode(&function.instruction_deltas, root)? {
            if wanted.contains(&pc) { owners.entry(pc).or_default().insert(root); }
        }
    }
    let imports: BTreeMap<_, _> = bindings.iter().map(|row| Ok((slot(row)?, row))).collect::<Result<_>>()?;
    let mut categories = BTreeMap::<&str, Category>::new();
    let mut target_kinds = BTreeMap::<&str, usize>::new();
    let mut missing_target_kinds = BTreeMap::<&str, usize>::new();
    let mut defined = 0;
    for (symbol, callers) in ranked(&references) {
        let providers = definitions.get(symbol).map(Vec::as_slice).unwrap_or_default();
        let missing = providers.is_empty();
        defined += (!missing) as usize;
        let mut row = json!({
            "symbol": symbol, "referencing_objects": callers.len(), "defining_objects": providers.len(),
            "availability": if missing { "not_defined_in_batch" } else { "defined_in_batch" },
            "reference_samples": samples(&objects, callers), "definition_samples": samples(&objects, providers)
        });
        if let Some(pc) = guest_address(symbol) {
            let imported = imports.get(&pc);
            let kind = if imported.is_some() { "import_slot" }
                else if entries.contains(&pc) { "function_entry" }
                else if blocks.contains(&pc) { "block_entry" }
                else if owners.contains_key(&pc) { "indexed_instruction" }
                else { "not_indexed" };
            row["guest_address"] = json!(pc);
            row["target_kind"] = json!(kind);
            row["indexed_owners"] = json!(owners.get(&pc).into_iter().flatten().copied().collect::<Vec<_>>());
            if let Some(binding) = imported {
                row["import"] = json!({"dll": binding["dll"], "name": binding["name"], "ordinal": binding["ordinal"]});
            }
            *target_kinds.entry(kind).or_default() += 1;
            if missing { *missing_target_kinds.entry(kind).or_default() += 1; }
        }
        let group = categories.entry(category(symbol)).or_insert_with(|| Category::new(objects.len()));
        for &caller in callers { group.affected[caller] = true; }
        if missing {
            group.missing += 1;
            for &caller in callers { group.missing_affected[caller] = true; }
            if group.top_missing.len() < 5 { group.top_missing.push(json!([symbol, callers.len()])); }
        }
        group.rows.push(row);
    }
    let mut counts = BTreeMap::new();
    let mut grouped = BTreeMap::new();
    for (name, group) in categories {
        counts.insert(name, json!({
            "symbols": group.rows.len(), "not_defined_in_batch": group.missing,
            "referencing_objects": group.affected.iter().filter(|&&value| value).count(),
            "objects_with_missing_symbols": group.missing_affected.iter().filter(|&&value| value).count(),
            "top_missing_symbols": group.top_missing
        }));
        grouped.insert(name, group.rows);
    }
    let duplicates: Vec<_> = ranked(&definitions).into_iter().filter(|(_, rows)| rows.len() > 1)
        .map(|(symbol, rows)| json!({"symbol": symbol, "defining_objects": rows.len(),
                                   "definition_samples": samples(&objects, rows)})).collect();
    Ok(json!({
        "summary": {
            "compiled_objects": objects.len(), "distinct_undefined_symbols": references.len(),
            "defined_in_batch": defined, "not_defined_in_batch": references.len() - defined,
            "repeated_external_definitions": duplicates.len(), "categories": counts,
            "guest_target_kinds": target_kinds, "missing_guest_target_kinds": missing_target_kinds
        },
        "categories": grouped, "repeated_definitions": duplicates
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(functions: Value) -> Index {
        serde_json::from_value(json!({"executable_sha256": "fixture", "functions": functions})).unwrap()
    }

    fn object(start: u64, undefined: &[&str], defined: &[&str], status: &str) -> Value {
        json!({"start": start, "end": start + 1, "kind": "block", "status": status,
               "undefined_symbols": undefined, "defined_symbols": defined})
    }

    #[test]
    fn conservative_symbol_categories() {
        for (symbol, expected) in [
            ("___remill_read_memory_f32", "remill_memory"),
            ("__remill_fpu_exception_clear", "remill_floating_point"),
            ("___remill_flag_computation_sign", "remill_flags_and_undefined"),
            ("___remill_missing_block", "remill_control_flow"),
            ("___remill_unknown_helper", "remill_other"),
            ("__fltused", "compiler_runtime_candidate"),
            ("__imp__GetTickCount@0", "host_import_candidate"),
            ("_sub_421970", "guest_address"),
            ("_sub_421970_extra", "unknown"),
            ("_unrecognized", "unknown"),
        ] { assert_eq!(category(symbol), expected); }
        assert_eq!(guest_address("_sub_421970"), Some(0x421970));
        assert_eq!(guest_address("_sub_123456789"), None);
    }

    #[test]
    fn providers_and_guest_targets() {
        let index = index(json!([{"start": 0x10, "instruction_deltas": "AAQE",
                                "basic_blocks": [[0, 2, [2]], [2, 5, []]]}]));
        let report = json!({"entries": [
            object(0x20, &["_sub_10", "_sub_12", "_sub_14", "_sub_16", "_sub_30", "___remill_error"], &["constant"], "compiled"),
            object(0x10, &["___remill_error", "__fltused"], &["_sub_10", "constant"], "reused"),
            object(0x40, &["ignored"], &[], "compile_or_symbol_error")
        ]});
        let result = worklist(&report, &index, &[json!({"slot": "0x30", "dll": "test.dll", "name": "F"})]).unwrap();
        let summary = &result["summary"];
        assert_eq!(summary["compiled_objects"], 2);
        assert_eq!(summary["distinct_undefined_symbols"], 7);
        assert_eq!(summary["defined_in_batch"], 1);
        assert_eq!(summary["not_defined_in_batch"], 6);
        assert_eq!(summary["repeated_external_definitions"], 1);
        let rows = result["categories"]["guest_address"].as_array().unwrap();
        let targets: BTreeMap<_, _> = rows.iter().map(|row| (row["symbol"].as_str().unwrap(), row)).collect();
        assert_eq!(targets["_sub_10"]["availability"], "defined_in_batch");
        assert_eq!(targets["_sub_12"]["target_kind"], "block_entry");
        assert_eq!(targets["_sub_14"]["target_kind"], "indexed_instruction");
        assert_eq!(targets["_sub_16"]["target_kind"], "not_indexed");
        assert_eq!(targets["_sub_30"]["target_kind"], "import_slot");
        assert_eq!(targets["_sub_14"]["indexed_owners"], json!([0x10]));
        assert_eq!(summary["categories"]["remill_control_flow"]["referencing_objects"], 2);
        assert_eq!(result["repeated_definitions"][0]["symbol"], "constant");
    }

    #[test]
    fn postings_deduplicate_interleaved_symbols_without_changing_order() {
        let mut map=SymbolMap::new();
        add_symbols(&mut map,&["b","a","b","a"],0);
        add_symbols(&mut map,&["a","a","c"],1);
        assert_eq!(map["a"],[0,1]);
        assert_eq!(map["b"],[0]);
        assert_eq!(map["c"],[1]);
    }

    #[test]
    fn object_counts_are_unique() {
        let report = json!({"entries": [object(1, &["___remill_read_memory_8",
            "___remill_read_memory_32", "___remill_read_memory_8"], &[], "compiled")]});
        let result = worklist(&report, &index(json!([])), &[]).unwrap();
        let counts = &result["summary"]["categories"]["remill_memory"];
        assert_eq!(counts["symbols"], 2);
        assert_eq!(counts["referencing_objects"], 1);
        assert_eq!(counts["objects_with_missing_symbols"], 1);
    }
}
