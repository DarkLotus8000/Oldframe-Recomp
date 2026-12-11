//! Join imported SDK contracts, metadata and local DLL export evidence.
use crate::{pe,winapi_abi::{library_name,path_key}};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::{Path,PathBuf}};

type Result<T> = std::result::Result<T,Box<dyn std::error::Error>>;

fn marshal_kind(name: &str) -> &'static str {
    if name.starts_with("fnptr") {"guest_callback"}
    // Native-sized integer aliases occupy one DWORD in the guest ABI but
    // use native pointer width at the host boundary. They are not necessarily
    // dereferenceable pointers; the actual API contract determines conversion.
    else if matches!(name.rsplit('.').next().unwrap_or(name),
        "IntPtr"|"UIntPtr"|"SIZE_T"|"SSIZE_T"|"DWORD_PTR"|"ULONG_PTR"|"LONG_PTR"|"UINT_PTR"|"INT_PTR"|"WPARAM"|"LPARAM"|"LRESULT") {
        "guest_pointer_sized_value"
    }
    else if ["*","&","PWSTR","PSTR","HANDLE","PROC","LP"].iter().any(|marker| name.contains(*marker)) {"guest_pointer_or_handle"}
    else if matches!(name,"Single"|"Double") {"floating"}
    else if ["Int","UInt","Boolean","Char"].iter().any(|prefix| name.starts_with(*prefix)) {"scalar"}
    else {"value_or_struct"}
}

fn export_symbol<'a>(imported: &'a Value,exported: &'a Value) -> Option<&'a str> {
    if exported["x86_code"] != true || !exported["forwarder"].is_null() {return None;}
    let names = exported["names"].as_array()?;
    if let Some(name) = imported["name"].as_str() {
        if names.iter().any(|v| v == name) {return Some(name);}
    }
    if !imported["ordinal"].is_null() && names.len() == 1 {return names[0].as_str();}
    None
}

fn decorated_export_abi(symbol: Option<&str>) -> Value {
    let Some(symbol) = symbol else {return Value::Null;};
    let Some((name,size)) = symbol.strip_prefix('_').and_then(|s| s.split_once('@')) else {return Value::Null;};
    let mut chars = name.bytes();
    if !chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == b'_')
        || size.is_empty() || !size.bytes().all(|c| c.is_ascii_digit()) {return Value::Null;}
    let Ok(bytes) = size.parse::<u64>() else {return Value::Null;};
    if bytes % 4 != 0 {return Value::Null;}
    json!({"source":"x86_export_decoration","symbol":symbol,"convention":"stdcall","stack_bytes":bytes})
}

#[cfg(windows)]
mod demangler {
    use std::ffi::{c_void,CString};
    type Function = unsafe extern "system" fn(*const u8,*mut u8,u32,u32) -> u32;
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(name: *const u16,file: *mut c_void,flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void,name: *const u8) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }
    pub struct Demangler { module: *mut c_void, function: Option<Function> }
    impl Demangler {
        pub fn new() -> Self {
            let name: Vec<_> = "dbghelp.dll\0".encode_utf16().collect();
            unsafe {
                let module = LoadLibraryExW(name.as_ptr(),std::ptr::null_mut(),0x800);
                let function = if module.is_null() {None} else {
                    let address = GetProcAddress(module,b"UnDecorateSymbolName\0".as_ptr());
                    if address.is_null() {None} else {Some(std::mem::transmute::<*mut c_void,Function>(address))}
                };
                Self {module,function}
            }
        }
        pub fn demangle(&self,symbol: Option<&str>) -> Option<String> {
            let symbol = symbol.filter(|s| s.starts_with('?'))?;
            let function = self.function?;
            let name = CString::new(symbol).ok()?;
            let mut output = [0u8;8192];
            if unsafe {function(name.as_ptr().cast(),output.as_mut_ptr(),output.len() as u32,0)} == 0 {return None;}
            let end = output.iter().position(|&b| b == 0)?;
            let value: String = output[..end].iter().map(|&b| if b.is_ascii() {char::from(b)} else {'\u{fffd}'}).collect();
            (value != symbol).then_some(value)
        }
    }
    impl Drop for Demangler {
        fn drop(&mut self) {if !self.module.is_null() {unsafe {FreeLibrary(self.module);}}}
    }
}

#[cfg(not(windows))]
mod demangler {
    pub struct Demangler;
    impl Demangler {
        pub fn new() -> Self {Self}
        pub fn demangle(&self,_: Option<&str>) -> Option<String> {None}
    }
}

fn collect_dlls(root: &Path,wanted: &BTreeSet<String>,found: &mut BTreeMap<String,Vec<PathBuf>>) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {collect_dlls(&path,wanted,found)?;}
        else {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if wanted.contains(&name) && path.is_file() {found.entry(name).or_default().push(path);}
        }
    }
    Ok(())
}

fn local_exports(imports: &[Value],installation: Option<&Path>) -> Result<BTreeMap<String,Value>> {
    let Some(root) = installation else {return Ok(BTreeMap::new());};
    let wanted = imports.iter().filter_map(|row| row["dll"].as_str()).map(str::to_lowercase).collect();
    let mut found = BTreeMap::new();
    collect_dlls(root,&wanted,&mut found)?;
    let mut evidence = BTreeMap::new();
    for (dll,mut paths) in found {
        paths.sort_by_key(|path| path_key(path));
        let mut images = BTreeMap::new();
        for path in paths {images.insert(format!("{:x}",Sha256::digest(fs::read(&path)?)),path);}
        if images.len() != 1 {
            eprintln!("Ambiguous local DLL: {dll} ({} distinct files)",images.len());
            continue;
        }
        let (digest,path) = images.into_iter().next().unwrap();
        let image = fs::read(&path)?;
        let (exports,ranges) = match pe::exports(&image).and_then(|exports| Ok((exports,pe::x86_code_ranges(&image)?))) {
            Ok(value) => value,
            Err(error) => {eprintln!("Cannot read exports from {}: {error}",path.display());continue;}
        };
        let names: BTreeMap<_,_> = exports.iter().flat_map(|(&ordinal,row)| row["names"].as_array().unwrap().iter()
            .filter_map(move |name| Some((name.as_str()?,ordinal)))).collect();
        for imported in imports {
            if imported["dll"].as_str().unwrap_or_default().to_lowercase() != dll {continue;}
            let ordinal = imported["ordinal"].as_u64().or_else(|| names.get(imported["name"].as_str()?).copied());
            let Some((ordinal,entry)) = ordinal.and_then(|ordinal| exports.get(&ordinal).map(|row| (ordinal,row))) else {continue;};
            let address = entry["rva"].as_u64().unwrap();
            let mut result = entry.clone();
            result["dll_sha256"] = json!(digest);
            result["ordinal"] = json!(ordinal);
            result["relative_path"] = json!(library_name(path.strip_prefix(root)?));
            result["x86_code"] = json!(ranges.iter().any(|&(start,end)| start <= address && address < end));
            evidence.insert(imported["slot"].as_str().ok_or("missing import slot")?.to_owned(),result);
        }
    }
    Ok(evidence)
}

fn metadata_contract(candidates: &[&Value]) -> Result<Value> {
    let Some(&exemplar) = candidates.first() else {return Ok(Value::Null);};
    let signature = |row: &Value| -> Result<Value> {
        let params = row["parameters"].as_array().ok_or("missing method parameters")?;
        Ok(json!([row["return_type"],params.iter().map(|v| &v["type"]).collect::<Vec<_>>()]))
    };
    let expected = signature(exemplar)?;
    for row in &candidates[1..] {
        if signature(row)? != expected {return Ok(Value::Null);}
    }
    let return_type = exemplar["return_type"].as_str().ok_or("invalid return type")?;
    let parameters = exemplar["parameters"].as_array().unwrap().iter().map(|parameter| -> Result<Value> {
        let ty = parameter["type"].as_str().ok_or("invalid parameter type")?;
        Ok(json!({"name":parameter["name"],"type":ty,"marshal":marshal_kind(ty),"attributes":parameter["attributes"],
            "custom_attributes":parameter.get("custom_attributes").cloned().unwrap_or(json!([]))}))
    }).collect::<Result<Vec<_>>>()?;
    Ok(json!({"owner":exemplar["owner"],"return_type":return_type,"return_marshal":marshal_kind(return_type),
        "import_attributes":exemplar["import_attributes"],"signature_calling_convention":exemplar["signature_calling_convention"],
        "custom_attributes":exemplar.get("custom_attributes").cloned().unwrap_or(json!([])),"parameters":parameters}))
}

pub fn generate(abi: &Value,metadata: &Value,installation: Option<&Path>) -> Result<Value> {
    let imports = abi["imports_detail"].as_array().ok_or("missing ABI imports")?;
    let mut index = BTreeMap::<(String,&str),Vec<&Value>>::new();
    for row in metadata["methods"].as_array().ok_or("missing metadata methods")? {
        let dll = row["module"].as_str().ok_or("missing method module")?.to_lowercase();
        let name = row["native_name"].as_str().ok_or("missing native name")?;
        index.entry((dll,name)).or_default().push(row);
    }
    let exports = local_exports(imports,installation)?;
    let demangler = demangler::Demangler::new();
    let mut bindings = Vec::new();
    for imported in imports {
        let dll = imported["dll"].as_str().ok_or("missing import DLL")?.to_lowercase();
        let candidates = imported["name"].as_str().and_then(|name| index.get(&(dll,name))).map(Vec::as_slice).unwrap_or_default();
        let metadata = metadata_contract(candidates)?;
        let exported = exports.get(imported["slot"].as_str().ok_or("missing import slot")?).unwrap_or(&Value::Null);
        let symbol = export_symbol(imported,exported);
        bindings.push(json!({"slot":imported["slot"],"dll":imported["dll"],"name":imported["name"],
            "ordinal":imported["ordinal"],"delay":imported["delay"],"references":imported["references"],
            "sdk_abi":imported["sdk_contract"],"local_export":exported,"local_export_abi":decorated_export_abi(symbol),
            "demangled_export":demangler.demangle(symbol),"winmd_contract":metadata,"winmd_candidates":candidates.len(),
            "winmd_candidate_metadata":if candidates.len()>1 {candidates} else {&[]},"fixture_binding":imported["fixture_binding"]}));
    }
    let unresolved: Vec<_> = bindings.iter().filter(|row| row["sdk_abi"].is_null() && row["winmd_contract"].is_null()).collect();
    let mut by_dll = BTreeMap::<&str,usize>::new();
    for row in &unresolved {*by_dll.entry(row["dll"].as_str().unwrap()).or_default() += 1;}
    let count = |field: &str| bindings.iter().filter(|row| !row[field].is_null()).count();
    let unresolved_count = |field: &str| unresolved.iter().filter(|row| !row[field].is_null()).count();
    Ok(json!({"executable_sha256":abi["executable_sha256"],"imports":bindings.len(),
        "local_export_matches":count("local_export"),"sdk_abi_contracts":count("sdk_abi"),"winmd_contracts":count("winmd_contract"),
        "combined_contracts":bindings.iter().filter(|row| !row["sdk_abi"].is_null() && !row["winmd_contract"].is_null()).count(),
        "unresolved_contracts":unresolved.len(),"unresolved_by_dll":by_dll,
        "unresolved_with_local_export":unresolved_count("local_export"),"export_decoration_abi_candidates":count("local_export_abi"),
        "unresolved_with_export_abi_candidate":unresolved_count("local_export_abi"),"demangled_exports":count("demangled_export"),
        "bindings":bindings}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn imported() -> Value {
        json!({"slot":"0x10","dll":"sample.dll","name":"Thing","ordinal":null,"delay":false,"references":3,
            "sdk_contract":{"convention":"stdcall","stack_bytes":4},"fixture_binding":"missing"})
    }

    #[test]
    fn metadata_contracts_are_joined_without_guessing_ambiguous_types() {
        let abi = json!({"imports_detail":[imported()]});
        let method = json!({"module":"SAMPLE.dll","native_name":"Thing","owner":"Apis","return_type":"UInt32",
            "parameters":[{"name":"value","type":"Windows.Win32.Foundation.HANDLE","attributes":"In"}]});
        let report = generate(&abi,&json!({"methods":[method]}),None).unwrap();
        assert_eq!(report["bindings"][0]["winmd_contract"]["parameters"][0]["marshal"],"guest_pointer_or_handle");
        let mut different = method.clone();
        different["return_type"] = json!("Int32");
        let report = generate(&abi,&json!({"methods":[method,different]}),None).unwrap();
        assert!(report["bindings"][0]["winmd_contract"].is_null());
        assert_eq!(report["bindings"][0]["winmd_candidates"],2);
        assert_eq!(marshal_kind("fnptr[StdCall](UInt32)->Void"),"guest_callback");
        for name in ["IntPtr","UIntPtr","Windows.Win32.Foundation.WPARAM","Windows.Win32.Foundation.LPARAM","SIZE_T","DWORD_PTR"] {
            assert_eq!(marshal_kind(name),"guest_pointer_sized_value");
        }
        assert_eq!(marshal_kind("UInt32"),"scalar");
        assert_eq!(marshal_kind("UInt64"),"scalar");
        assert_eq!(marshal_kind("UIntPtr*"),"guest_pointer_or_handle");
        assert_eq!(marshal_kind("Windows.Win32.Foundation.HANDLE"),"guest_pointer_or_handle");
    }

    #[test]
    fn rejects_forwarders_and_ambiguous_aliases_for_abi() {
        let imported = json!({"name":null,"ordinal":5});
        let mut export = json!({"x86_code":true,"names":["_Other@4","Alias"],"forwarder":null});
        assert!(export_symbol(&imported,&export).is_none());
        export["names"] = json!(["_Other@4"]);
        assert_eq!(decorated_export_abi(export_symbol(&imported,&export))["stack_bytes"],4);
        export["forwarder"] = json!("OTHER.Func");
        assert!(export_symbol(&imported,&export).is_none());
        assert!(decorated_export_abi(Some("@Fast@12")).is_null());
        assert!(decorated_export_abi(Some("_Bad@3")).is_null());
    }

    #[test]
    fn local_dll_export_evidence_rejects_distinct_builds() {
        let directory = crate::test_scratch("oldframe-binding-test");
        fs::create_dir_all(directory.join("bin")).unwrap();
        let mut image = crate::pe::tests::export_fixture();
        image[0x19c..0x1a0].copy_from_slice(&0x20000000u32.to_le_bytes());
        image[0x290..0x29b].copy_from_slice(b"_Example@8\0");
        fs::write(directory.join("bin/sample.dll"),&image).unwrap();
        let mut imported = imported();
        imported["name"] = json!("_Example@8");
        let abi = json!({"imports_detail":[imported]});
        let metadata = json!({"methods":[]});
        let report = generate(&abi,&metadata,Some(&directory)).unwrap();
        assert_eq!(report["bindings"][0]["local_export_abi"]["stack_bytes"],8);
        image.push(1);
        fs::write(directory.join("sample.dll"),&image).unwrap();
        let report = generate(&abi,&metadata,Some(&directory)).unwrap();
        assert!(report["bindings"][0]["local_export"].is_null());

    }
}
