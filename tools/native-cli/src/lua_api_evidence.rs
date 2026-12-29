//! Donor Lua catalog and script call/string evidence, not binding proof.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

fn parse_catalog(text: &str) -> (Vec<Value>, Vec<Value>) {
    let mut declarations = Vec::new();
    let mut types = Vec::new();
    let mut seen = HashSet::new();
    for raw in text.split(|c| matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}')) {
        if !seen.insert(raw) { continue; }
        let line = raw.trim();
        if line.is_empty() { continue; }
        if let Some(inheritance) = line.strip_prefix('\x60') {
            let (child, parent) = inheritance.split_once(' ').unwrap_or((inheritance, ""));
            types.push(json!({"type": child, "base": (!parent.is_empty()).then_some(parent)}));
            continue;
        }
        let call = line.split_once('(');
        let name = call.map_or(line, |(name, _)| name);
        let qualified = name.replace(':', ".");
        let (owner, member) = qualified.rsplit_once('.').map_or((None, name), |(owner, member)| (Some(owner), member));
        declarations.push(json!({"owner": owner, "name": member,
            "kind": if call.is_some() { "call" } else { "member" }, "declaration": line}));
    }
    (declarations, types)
}

fn string_offsets(image: &[u8], wanted: &BTreeSet<&str>) -> BTreeMap<String, Vec<usize>> {
    let mut offsets = BTreeMap::<String, Vec<usize>>::new();
    let mut start = 0;
    for (i, &byte) in image.iter().enumerate() {
        if (0x20..=0x7e).contains(&byte) { continue; }
        if byte == 0 && start < i {
            let name = std::str::from_utf8(&image[start..i]).unwrap();
            if wanted.contains(name) { offsets.entry(name.to_owned()).or_default().push(start); }
        }
        start = i + 1;
    }
    offsets
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind { Name, String, Other }

fn long_string(text: &str) -> Option<usize> {
    let body = text.strip_prefix('[')?;
    let equals = body.bytes().take_while(|&b| b == b'=').count();
    if body.as_bytes().get(equals) != Some(&b'[') { return None; }
    let open = equals + 2;
    let close = format!("]{}]", "=".repeat(equals));
    text[open..].find(&close).map(|pos| open + pos + close.len())
}

fn quoted_string(text: &str) -> Option<usize> {
    let quote = text.as_bytes()[0];
    let mut chars = text[1..].char_indices();
    while let Some((i, c)) = chars.next() {
        if c == '\\' { chars.next()?; }
        else if c as u32 == u32::from(quote) { return Some(i + 2); }
    }
    None
}

fn tokens(mut text: &str) -> Vec<(Kind, &str)> {
    let mut tokens = Vec::new();
    while !text.is_empty() {
        if let Some(comment) = text.strip_prefix("--") {
            let len = long_string(comment).unwrap_or_else(|| comment.find(['\r', '\n']).unwrap_or(comment.len()));
            text = &comment[len..];
            continue;
        }
        let first = text.chars().next().unwrap();
        if first.is_whitespace() || matches!(first, '\x1c' | '\x1d' | '\x1e' | '\x1f') {
            text = &text[first.len_utf8()..];
            continue;
        }
        let string = match first {
            '[' => long_string(text),
            '"' | '\'' => quoted_string(text),
            _ => None,
        };
        let (kind, len) = if let Some(len) = string { (Kind::String, len) }
        else if first.is_ascii_alphabetic() || first == '_' {
            (Kind::Name, text.bytes().take_while(|&b| b.is_ascii_alphanumeric() || b == b'_').count())
        } else if text.starts_with("...") { (Kind::Other, 3) }
        else if text.starts_with("..") { (Kind::Other, 2) }
        else { (Kind::Other, first.len_utf8()) };
        tokens.push((kind, &text[..len]));
        text = &text[len..];
    }
    tokens
}

fn script_calls(text: &str) -> BTreeMap<(&str, &'static str), usize> {
    const KEYWORDS: &[&str] = &["and", "break", "do", "else", "elseif", "end", "false", "for", "function",
        "if", "in", "local", "nil", "not", "or", "repeat", "return", "then", "true", "until", "while"];
    let tokens = tokens(text);
    let mut calls = BTreeMap::new();
    for (i, pair) in tokens.windows(2).enumerate() {
        let (kind, name) = pair[0];
        let (next_kind, next_text) = pair[1];
        if kind != Kind::Name || KEYWORDS.contains(&name)
            || (next_kind != Kind::String && !matches!(next_text, "(" | "{")) { continue; }
        let mut start = i;
        while start >= 2 && matches!(tokens[start - 1].1, "." | ":") && tokens[start - 2].0 == Kind::Name {
            start -= 2;
        }
        if start > 0 && tokens[start - 1] == (Kind::Name, "function") { continue; }
        let form = match i.checked_sub(1).map(|j| tokens[j].1) {
            Some(":") => "method", Some(".") => "qualified", _ => "bare",
        };
        *calls.entry((name, form)).or_default() += 1;
    }
    calls
}

#[derive(Default)]
struct Usage {
    forms: BTreeMap<&'static str, usize>,
    paths: BTreeSet<String>,
}

pub fn report(image: &[u8], catalog: &[u8], scripts: &[(String, String)]) -> Result<Value, std::str::Utf8Error> {
    let text = std::str::from_utf8(catalog)?.trim_start_matches('\u{feff}');
    let (declarations, types) = parse_catalog(text);
    let mut wanted = BTreeSet::new();
    let mut calls = BTreeSet::new();
    for row in &declarations {
        if let Some(name) = row["name"].as_str() {
            wanted.insert(name);
            if row["kind"] == "call" { calls.insert(name); }
        }
        if let Some(owner) = row["owner"].as_str().filter(|s| !s.is_empty()) { wanted.insert(owner); }
    }
    for row in &types {
        if let Some(name) = row["type"].as_str() { wanted.insert(name); }
        if let Some(base) = row["base"].as_str().filter(|s| !s.is_empty()) { wanted.insert(base); }
    }
    let offsets = string_offsets(image, &wanted);
    let mut usage = BTreeMap::<String, Usage>::new();
    for (path, text) in scripts {
        for ((name, form), count) in script_calls(text.trim_start_matches('\u{feff}')) {
            let entry = usage.entry(name.to_owned()).or_default();
            *entry.forms.entry(form).or_default() += count;
            entry.paths.insert(path.clone());
        }
    }
    let names = usage.keys().map(String::as_str).collect();
    let script_offsets = string_offsets(image, &names);
    let mut candidates: Vec<_> = usage.iter().map(|(name, entry)| json!({
        "name": name, "occurrences": entry.forms.values().sum::<usize>(),
        "forms": entry.forms, "script_count": entry.paths.len(),
        "sample_scripts": entry.paths.iter().take(3).collect::<Vec<_>>(),
        "donor_call_name_match": calls.contains(name.as_str()),
        "file_offsets": script_offsets.get(name).map(Vec::as_slice).unwrap_or_default(),
    })).collect();
    candidates.sort_by(|a,b| b["script_count"].as_u64().cmp(&a["script_count"].as_u64())
        .then_with(|| b["occurrences"].as_u64().cmp(&a["occurrences"].as_u64()))
        .then_with(|| a["name"].as_str().cmp(&b["name"].as_str())));
    let has_string = |row: &Value| !row["file_offsets"].as_array().unwrap().is_empty();
    Ok(json!({
        "executable_sha256": format!("{:x}", Sha256::digest(image)),
        "catalog_sha256": format!("{:x}", Sha256::digest(catalog)),
        "declarations": declarations.len(), "type_entries": types.len(),
        "matching_string_names": offsets.len(), "matching_string_occurrences": offsets.values().map(Vec::len).sum::<usize>(),
        "catalog": declarations, "types": types, "file_offsets": offsets,
        "script_files": scripts.len(), "script_call_names": candidates.len(),
        "script_call_name_catalog_matches": candidates.iter().filter(|r| r["donor_call_name_match"] == true).count(),
        "script_call_name_string_matches": candidates.iter().filter(|r| has_string(r)).count(),
        "script_call_names_with_string_not_catalog": candidates.iter().filter(|r| has_string(r) && r["donor_call_name_match"] == false).count(),
        "script_calls": candidates, "status": "donor_catalog_script_calls_and_string_evidence_only",
    }))
}

/// Join a modern contracts.tsv by exact script call name only. The receiver,
/// argument and lifetime contracts remain modern, not U5.1 ABI evidence.
pub fn modern_contract_evidence(report: &Value, contracts: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(contracts).map_err(|error| error.to_string())?;
    let mut lines = text.trim_start_matches('\u{feff}').lines();
    let header: Vec<_> = lines.next().ok_or("empty modern contracts TSV")?.split('\t').collect();
    let fields = ["kind", "owner", "name", "min_args", "max_args", "parameters", "returns",
        "callback_arity", "callback_parameters", "authority", "lifetime", "confidence", "status", "evidence"];
    let columns: Vec<_> = fields.iter().map(|field| {
        let matches: Vec<_> = header.iter().enumerate().filter(|(_, name)| **name == *field)
            .map(|(index, _)| index).collect();
        if matches.len() == 1 { Ok(matches[0]) }
        else { Err(format!("missing or duplicate modern contracts column {field}")) }
    }).collect::<Result<_, _>>()?;
    let names: BTreeMap<_, _> = report["script_calls"].as_array().ok_or("missing script calls")?
        .iter().filter_map(|row| row["name"].as_str().map(|name| (name, row))).collect();
    let mut matches = Vec::new();
    let mut matched_names = BTreeSet::new();
    for (line, row) in lines.enumerate() {
        if row.is_empty() { continue; }
        let cells: Vec<_> = row.split('\t').collect();
        if cells.len() != header.len() {
            return Err(format!("malformed modern contracts row {}", line + 2));
        }
        let name = cells[columns[2]];
        let Some(script) = names.get(name) else { continue; };
        let contract: serde_json::Map<String, Value> = fields.iter().zip(&columns)
            .map(|(&field, &column)| (field.to_owned(), json!(cells[column]))).collect();
        matched_names.insert(name);
        matches.push(json!({"contract":contract,"script_count":script["script_count"],
            "donor_call_name_match":script["donor_call_name_match"],
            "file_offsets":script["file_offsets"]}));
    }
    Ok(json!({"status":"modern_name_overlap_not_verified_u5_binding",
        "contracts_sha256":format!("{:x}", Sha256::digest(contracts)),
        "matched_names":matched_names.len(),"matches":matches}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_and_exact_strings() {
        let (catalog, types) = parse_catalog("Global(value)\nSample:Run(a, b) description\nSample.Field\n\x60Sample Base\n\x60Base\n\x60Sample Base\n");
        assert_eq!(catalog[0], json!({"owner": null, "name": "Global", "kind": "call", "declaration": "Global(value)"}));
        assert_eq!(catalog[1]["owner"], "Sample");
        assert_eq!(catalog[2]["kind"], "member");
        assert_eq!(types, vec![json!({"type": "Sample", "base": "Base"}), json!({"type": "Base", "base": null})]);
        assert_eq!(string_offsets(b"LongRun\0Run\0Sample\0Run\0", &BTreeSet::from(["Run","Sample"])),
            BTreeMap::from([("Run".into(), vec![8,19]), ("Sample".into(), vec![12])]));
    }

    #[test]
    fn comments_strings_and_declarations_are_excluded() {
        let text = "-- Fake()\n--[=[obj:Ignore()]=]\nlocal s=\"str:Fake()\"\nlocal t=[=[Fake()]=]\nfunction obj:Declared() obj:Run() end\nfunction a.b.foo() end\nlocal function hidden() end\nobj:Run(); lib.Go{}; require \"foo\"; Local()\nif (ok) then obj:Run() end";
        assert_eq!(script_calls(text), BTreeMap::from([(("Run", "method"), 3), (("Go", "qualified"), 1),
            (("require", "bare"), 1), (("Local", "bare"), 1)]));
        assert_eq!(script_calls("foo[==[hi]==]; a..bar(); f'abc'; --last"), BTreeMap::from([
            (("foo", "bare"), 1), (("bar", "bare"), 1), (("f", "bare"), 1)]));
    }

    #[test]
    fn modern_contracts_keep_name_overlap_separate_from_donor_evidence() {
        let report = report(b"Run\\0", b"Legacy:Run()\n", &[("a.lua".into(), "obj:Run()".into())]).unwrap();
        let data = b"kind\towner\tname\tmin_args\tmax_args\tparameters\treturns\tcallback_arity\tcallback_parameters\tauthority\tlifetime\tconfidence\tstatus\tevidence\nmethod\tModern\tRun\t1\t1\tx\tnil\t-\t-\tlocal\tunknown\tHIGH\tCONFIRMED\tEV1\nmethod\tModern\tOther\t0\t0\t-\tnil\t-\t-\tlocal\tunknown\tHIGH\tCONFIRMED\tEV2\n";
        let result = modern_contract_evidence(&report, data).unwrap();
        assert_eq!(result["matched_names"], 1);
        assert_eq!(result["matches"][0]["contract"]["owner"], "Modern");
        assert_eq!(result["matches"][0]["file_offsets"], json!([0]));
        assert!(modern_contract_evidence(&report, b"name\nRun\n").is_err());
    }

    #[test]
    fn report_retains_frequency_and_separate_evidence() {
        let scripts = [("a.lua".into(), "obj:Run(); obj:Run(); obj:Field()".into()),
            ("b.lua".into(), "Run(); Other()".into())];
        let report = report(b"Run\0Other\0", b"Sample:Run()\nSample.Field\n", &scripts).unwrap();
        assert_eq!(report["script_calls"][0], json!({"name":"Run","occurrences":3,"forms":{"bare":1,"method":2},
            "script_count":2,"sample_scripts":["a.lua","b.lua"],"donor_call_name_match":true,"file_offsets":[0]}));
        assert_eq!(report["script_call_names_with_string_not_catalog"], 1);
    }
}
