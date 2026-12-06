//! Match x86 SDK short import records to PE imports; evidence, not ABI proof.
use serde_json::{json, Value};
use std::{collections::{BTreeMap, BTreeSet}, fs, path::{Path, PathBuf}};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn convention(symbol: &str, kind: u16) -> (Option<&str>, Option<u64>) {
    if kind != 0 { return (None, None); }
    if let Some(name) = symbol.strip_prefix('_') {
        if identifier(name) { return (Some("cdecl"), None); }
        if let Some((name, size)) = name.split_once('@') {
            if identifier(name) && !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit()) {
                return (Some("stdcall"), size.parse().ok());
            }
        }
    }
    if let Some((name, size)) = symbol.strip_prefix('@').and_then(|name| name.split_once('@')) {
        if identifier(name) && !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit()) {
            return (Some("fastcall"), None);
        }
    }
    (None, None)
}

pub fn short_import(body: &[u8]) -> Result<Option<Value>> {
    if body.len() < 20 || !body.starts_with(b"\0\0\xff\xff") { return Ok(None); }
    let word = |at: usize| u16::from_le_bytes(body[at..at + 2].try_into().unwrap());
    let size = u32::from_le_bytes(body[12..16].try_into().unwrap()) as usize;
    if word(4) != 0 || word(6) != 0x14c || size > body.len() - 20 { return Ok(None); }
    let fields: Vec<_> = body[20..20 + size].split(|&b| b == 0).collect();
    if fields.len() < 3 || !fields.last().unwrap().is_empty() { return Ok(None); }
    fn ascii(bytes: &[u8]) -> Result<&str> {
        if !<[u8]>::is_ascii(bytes) { return Err("non-ASCII import record".into()); }
        Ok(std::str::from_utf8(bytes)?)
    }
    let symbol = ascii(fields[0])?;
    let dll = ascii(fields[1])?.to_ascii_lowercase();
    let flags = word(18);
    let name_type = (flags >> 2) & 7;
    let kind = flags & 3;
    let undecorated = symbol.strip_prefix(['_', '@', '?']).unwrap_or(symbol);
    let name = match name_type {
        0 => None,
        1 => Some(symbol),
        2 => Some(undecorated),
        3 => Some(undecorated.split('@').next().unwrap()),
        4 if fields.len() >= 4 => Some(ascii(fields[2])?),
        _ => return Ok(None),
    };
    let (convention, stack_bytes) = convention(symbol, kind);
    Ok(Some(json!({"dll": dll, "name": name, "ordinal": (name_type == 0).then(|| word(16)),
        "symbol": symbol, "kind": match kind { 0 => "code", 1 => "data", 2 => "const", _ => "unknown" },
        "convention": convention, "stack_bytes": stack_bytes})))
}

pub fn library_imports(image: &[u8]) -> Result<Vec<Value>> {
    if !image.starts_with(b"!<arch>\n") { return Err("not a COFF archive".into()); }
    let mut offset = 8;
    let mut entries = Vec::new();
    while offset < image.len() {
        let header = image.get(offset..offset + 60).ok_or("invalid archive member")?;
        if &header[58..60] != b"\x60\n" { return Err("invalid archive member".into()); }
        let size: usize = std::str::from_utf8(&header[48..58])?.trim().parse()?;
        let start = offset + 60;
        let end = start.checked_add(size).ok_or("archive size overflow")?;
        let body = image.get(start..end).ok_or("truncated archive member")?;
        entries.extend(short_import(body)?);
        offset = end + (size & 1);
    }
    Ok(entries)
}

pub fn sdk_lib_dirs() -> Vec<PathBuf> {
    let kits = PathBuf::from(std::env::var_os("ProgramFiles(x86)").unwrap_or_else(|| r"C:\Program Files (x86)".into()))
        .join("Windows Kits").join("10").join("Lib");
    let Some(version) = fs::read_dir(kits).ok().into_iter().flatten().filter_map(|row| row.ok())
        .map(|row| row.path()).filter(|path| path.join("um/x86").is_dir())
        .max_by_key(|path| path.file_name().and_then(|name| name.to_str()).and_then(|name|
            name.split('.').map(str::parse::<u64>).collect::<std::result::Result<Vec<_>, _>>().ok()).unwrap_or_default())
        else { return Vec::new(); };
    ["um/x86", "ucrt/x86"].into_iter().map(|name| version.join(name)).filter(|path| path.is_dir()).collect()
}

pub(crate) fn path_key(path: &Path) -> Vec<String> {
    path.components().map(|part| {
        let name = part.as_os_str().to_string_lossy();
        if cfg!(windows) { name.to_lowercase() } else { name.into_owned() }
    }).collect()
}

pub fn sdk_libraries(dirs: &[PathBuf], extra: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut paths = BTreeMap::new();
    for path in extra { paths.entry(path_key(path)).or_insert_with(|| path.clone()); }
    for dir in dirs {
        if !dir.is_dir() { continue; }
        for item in fs::read_dir(dir)? {
            let path = item?.path();
            if path.extension().and_then(|s| s.to_str()).is_some_and(|s|
                if cfg!(windows) { s.eq_ignore_ascii_case("lib") } else { s == "lib" }) {
                paths.entry(path_key(&path)).or_insert(path);
            }
        }
    }
    Ok(paths.into_values().collect())
}

pub(crate) fn library_name(path: &Path) -> String {
    // Match pathlib's normalized Windows path spelling, including separators.
    let normalized: PathBuf = path.components().map(|component| component.as_os_str()).collect();
    let text = normalized.to_string_lossy();
    if cfg!(windows) { text.replace('/', "\\") } else { text.into_owned() }
}

type Identity = (String, Option<String>, Option<u64>);

fn identity(entry: &Value) -> Result<Identity> {
    Ok((entry["dll"].as_str().ok_or("missing import DLL")?.to_ascii_lowercase(),
        entry["name"].as_str().map(str::to_owned), entry["ordinal"].as_u64()))
}

fn match_entries(imports: &[Value], entries: impl IntoIterator<Item = Value>) -> Result<Vec<Value>> {
    let wanted = imports.iter().map(identity).collect::<Result<BTreeSet<_>>>()?;
    let mut candidates = BTreeMap::<Identity, Vec<Value>>::new();
    for entry in entries {
        let key = identity(&entry)?;
        if wanted.contains(&key) { candidates.entry(key).or_default().push(entry); }
    }
    let mut results = Vec::new();
    for entry in imports {
        let key = identity(entry)?;
        let matches = candidates.get(&key).map(Vec::as_slice).unwrap_or_default();
        let contract = |row: &Value| json!({"kind": row["kind"], "convention": row["convention"], "stack_bytes": row["stack_bytes"]});
        let first = matches.first().map(contract).unwrap_or(Value::Null);
        let unique = matches.iter().all(|row| contract(row) == first);
        let contract = if unique { first } else { Value::Null };
        let agrees = if contract["kind"] == "code" && entry["fixture_binding"] == "present" {
            match contract["convention"].as_str() {
                Some("stdcall") => Some(entry["fixture_convention"] == "callee_cleanup"
                    && entry["fixture_stack_slots"].as_u64().and_then(|n| n.checked_mul(4)) == contract["stack_bytes"].as_u64()),
                Some("cdecl") => Some(entry["fixture_convention"] == "cdecl"),
                _ => None,
            }
        } else { None };
        let mut row = entry.clone();
        row["sdk_candidates"] = json!(matches);
        row["sdk_contract"] = contract;
        row["fixture_abi_agrees"] = json!(agrees);
        results.push(row);
    }
    Ok(results)
}

pub fn report(input: &Value, libraries: &[PathBuf]) -> Result<Value> {
    if input["pe_import_error"].as_str().is_some_and(|s| !s.is_empty()) {
        return Err(input["pe_import_error"].as_str().unwrap().to_owned().into());
    }
    let imports = input["pe_imports"].as_array().ok_or("missing PE imports")?;
    let wanted = imports.iter().map(identity).collect::<Result<BTreeSet<_>>>()?;
    let mut entries = Vec::new();
    for path in libraries {
        for mut entry in library_imports(&fs::read(path)?)? {
            if wanted.contains(&identity(&entry)?) {
                entry["library"] = json!(library_name(path));
                entries.push(entry);
            }
        }
    }
    let results = match_entries(imports, entries)?;
    Ok(json!({
        "executable_sha256": input["executable_sha256"],
        "imports": results.len(), "libraries_scanned": libraries.len(),
        "sdk_matches": results.iter().filter(|row| !row["sdk_candidates"].as_array().unwrap().is_empty()).count(),
        "stdcall_stack_sizes": results.iter().filter(|row| row["sdk_contract"]["convention"] == "stdcall").count(),
        "fixture_abi_mismatches": results.iter().filter(|row| row["fixture_abi_agrees"] == false).count(),
        "imports_detail": results,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(symbol: &str, name_type: u16, ordinal: u16, kind: u16) -> Vec<u8> {
        let strings = format!("{symbol}\0KERNEL32.dll\0");
        let mut body = vec![0, 0, 255, 255, 0, 0, 0x4c, 1, 0, 0, 0, 0];
        body.extend((strings.len() as u32).to_le_bytes());
        body.extend(ordinal.to_le_bytes());
        body.extend((name_type << 2 | kind).to_le_bytes());
        body.extend(strings.as_bytes());
        body
    }

    fn archive(members: &[Vec<u8>]) -> Vec<u8> {
        let mut result = b"!<arch>\n".to_vec();
        for body in members {
            let mut header = [b' '; 60];
            let size = body.len().to_string();
            header[48..48 + size.len()].copy_from_slice(size.as_bytes());
            header[58..].copy_from_slice(b"\x60\n");
            result.extend(header);
            result.extend(body);
            if body.len() & 1 != 0 { result.push(b'\n'); }
        }
        result
    }

    #[test]
    fn short_import_conventions_and_name_types() {
        let row = short_import(&member("_Foo@12", 3, 0, 0)).unwrap().unwrap();
        assert_eq!(row["name"], "Foo");
        assert_eq!(row["dll"], "kernel32.dll");
        assert_eq!(row["convention"], "stdcall");
        assert_eq!(row["stack_bytes"], 12);
        assert_eq!(short_import(&member("_Foo", 3, 0, 0)).unwrap().unwrap()["convention"], "cdecl");
        assert_eq!(short_import(&member("@Foo@12", 3, 0, 0)).unwrap().unwrap()["convention"], "fastcall");
        assert_eq!(short_import(&member("_Foo@12", 0, 17, 0)).unwrap().unwrap()["ordinal"], 17);
        assert_eq!(short_import(&member("_Foo@12", 1, 0, 0)).unwrap().unwrap()["name"], "_Foo@12");
        assert_eq!(short_import(&member("_Foo", 3, 0, 1)).unwrap().unwrap()["convention"], Value::Null);
        let mut x64 = member("_Foo", 3, 0, 0);
        x64[6..8].copy_from_slice(&0x8664u16.to_le_bytes());
        assert!(short_import(&x64).unwrap().is_none());
    }

    #[test]
    fn archives_and_conflicting_contracts() {
        let rows = library_imports(&archive(&[member("_Foo@12", 3, 0, 0), member("_Bar@0", 3, 0, 0)])).unwrap();
        assert_eq!(rows.len(), 2);
        let mut imports = vec![json!({"dll": "kernel32.dll", "name": "Foo", "ordinal": null,
            "fixture_binding": "present", "fixture_convention": "callee_cleanup", "fixture_stack_slots": 2})];
        assert_eq!(match_entries(&imports, rows.clone()).unwrap()[0]["fixture_abi_agrees"], false);
        imports[0]["fixture_stack_slots"] = json!(3);
        assert_eq!(match_entries(&imports, rows.clone()).unwrap()[0]["fixture_abi_agrees"], true);
        let mut conflicting = rows;
        conflicting.extend(short_import(&member("_Foo@8", 3, 0, 0)).unwrap());
        assert_eq!(match_entries(&imports, conflicting).unwrap()[0]["sdk_contract"], Value::Null);
        assert!(library_imports(b"!<arch>\ntruncated").is_err());
    }
}
