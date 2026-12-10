//! Guest dispatch and runtime symbol evidence; not execution or ABI verification.
use crate::{remill_audit::{execute,function_name},winapi_abi::{sdk_lib_dirs,sdk_libraries,path_key,library_name}};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet,HashSet},fs,io::{Read,Seek,SeekFrom},
    path::{Path,PathBuf},process::Command,sync::atomic::{AtomicUsize,Ordering},thread};

type Result<T> = std::result::Result<T,Box<dyn std::error::Error>>;
type Names = BTreeSet<String>;
type Evidence = BTreeMap<String,Vec<Value>>;

fn digest(data: &[u8]) -> String { format!("{:x}",Sha256::digest(data)) }

fn hex_digest(value:&Value)->Result<String>{
    use std::fmt::Write;
    let mut text=String::with_capacity(64);
    for byte in crate::report_cache::json_digest(value)?{write!(text,"{byte:02x}").unwrap();}
    Ok(text)
}

fn read_json(path: &Path) -> Result<Value> { Ok(serde_json::from_slice(&fs::read(path)?)?) }

fn llvm_name(symbol: &str) -> &str { symbol.strip_prefix('_').unwrap_or(symbol) }

fn signature_lines(text: &str,wanted: &Names) -> BTreeMap<String,BTreeSet<String>> {
    let attributes: BTreeMap<_,_> = text.lines().filter_map(|line| {
        let (number,value) = line.strip_prefix("attributes #")?.split_once(" = ")?;
        Some((number,value))
    }).collect();
    let mut result = BTreeMap::<String,BTreeSet<String>>::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((_,name)) = function_name(line) else { continue; };
        let name = name.trim_matches('"');
        if !wanted.contains(name) { continue; }
        let line = line.strip_suffix('{').unwrap_or(line).trim_end();
        let mut expanded = String::new();
        let mut remaining = line;
        while let Some(i) = remaining.find('#') {
            expanded.push_str(&remaining[..i]);
            let tail = &remaining[i+1..];
            let length = tail.bytes().take_while(u8::is_ascii_digit).count();
            if length > 0 && !tail[length..].chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') {
                if let Some(value) = attributes.get(&tail[..length]) { expanded.push_str(value); }
                else { expanded.push_str(&remaining[i..i+1+length]); }
                remaining = &tail[length..];
            } else {
                expanded.push('#');
                remaining = tail;
            }
        }
        expanded.push_str(remaining);
        result.entry(name.to_owned()).or_default().insert(expanded);
    }
    result
}

fn signature_samples(audit: &Value,wanted: &Names,limit: usize) -> BTreeMap<String,Names> {
    let mut selected = BTreeMap::<String,Names>::new();
    let mut counts = BTreeMap::<String,usize>::new();
    for row in audit["entries"].as_array().into_iter().flatten() {
        if counts.len()==wanted.len() && counts.values().all(|&count|count>=limit){break;}
        if row["llvm_status"] != "verified" { continue; }
        let Some(key) = row["inspection_key"].as_str() else {continue;};
        let info = &audit["inspections"][key];
        let names: BTreeSet<_> = ["declared_functions","defined_functions"].into_iter()
            .flat_map(|field| info[field].as_array().into_iter().flatten().filter_map(Value::as_str))
            .filter(|name|wanted.contains(name.trim_matches('"'))).collect();
        for name in names {
            let name = name.trim_matches('"');
            if !wanted.contains(name) { continue; }
            let count = counts.entry(name.to_owned()).or_default();
            if *count < limit {
                if let Some(path) = row["bitcode"].as_str() {
                    selected.entry(path.to_owned()).or_default().insert(name.to_owned());
                    *count += 1;
                }
            }
        }
    }
    selected
}

// The sampled module list and requested symbols are part of the receipt identity.
fn signature_key(dis:&Path,directory:&Path,selected:&[(String,Names)],expected:&BTreeMap<&str,&str>,workers:usize)->Result<String>{
    let hashes=crate::ir_generation_cache::parallel_map_with_state(selected,
        crate::ir_generation_cache::artifact_io_workers(workers),||[0;65536],|buffer,(relative,_)|{
        let hash=expected.get(relative.as_str()).ok_or("missing audited bitcode digest")?;
        if !crate::report_cache::file_digest_matches_buffered(&directory.join(relative),hash,buffer){
            return Err("bitcode changed since audit".into());
        }
        Ok(*hash)
    })?;
    let inputs:Vec<_>=selected.iter().zip(hashes).map(|((relative,names),hash)|(relative,names,hash)).collect();
    Ok(digest(&serde_json::to_vec(&(
        digest(&fs::read(dis)?),digest(include_bytes!("remill_integration_evidence.rs")),
        digest(include_bytes!("remill_audit.rs")),digest(include_bytes!("../Cargo.lock")),inputs
    ))?))
}

fn cached_signatures(path:&Path,key:&str)->Option<Evidence>{
    let mut value=read_json(path).ok()?;
    if value["key"]!=key || value["payload_sha256"]!=hex_digest(&value["payload"]).ok()?{return None;}
    serde_json::from_value(value.as_object_mut()?.remove("payload")?).ok()
}

fn inspect_signatures(dis: &Path,directory: &Path,audit: &Value,wanted: &Names,workers: usize,cache:Option<&Path>) -> Result<(Evidence,Vec<Value>,usize)> {
    let selected: Vec<_> = signature_samples(audit,wanted,3).into_iter().collect();
    let expected: BTreeMap<_,_> = audit["entries"].as_array().into_iter().flatten()
        .filter_map(|row| Some((row["bitcode"].as_str()?,row["artifact_sha256"].as_str()?))).collect();
    let key=cache.and_then(|_|signature_key(dis,directory,&selected,&expected,workers).ok());
    if let Some(evidence)=cache.zip(key.as_deref()).and_then(|(path,key)|cached_signatures(path,key)){
        println!("LLVM signatures: {} content-checked samples reused",selected.len());
        return Ok((evidence,Vec::new(),selected.len()));
    }
    let cursor = AtomicUsize::new(0);
    let mut rows = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers.max(1).min(selected.len().max(1)) {
            let (selected,expected,cursor) = (&selected,&expected,&cursor);
            handles.push(scope.spawn(move || {
                let mut results = Vec::new();
                loop {
                    let i = cursor.fetch_add(1,Ordering::Relaxed);
                    let Some((relative,names)) = selected.get(i) else {break;};
                    let path = directory.join(relative);
                    let result = (|| -> std::result::Result<_,String> {
                        let data = fs::read(&path).map_err(|e| e.to_string())?;
                        if expected.get(relative.as_str()).copied() != Some(digest(&data).as_str()) {
                            return Err("bitcode changed since audit".into());
                        }
                        let (success,stdout,stderr) = execute(Command::new(dis).arg(&path).args(["-o","-"])).map_err(|e| e.to_string())?;
                        if !success {
                            let text = String::from_utf8_lossy(&stderr);
                            return Err(text.chars().rev().take(1000).collect::<Vec<_>>().into_iter().rev().collect());
                        }
                        Ok(signature_lines(&String::from_utf8_lossy(&stdout),names))
                    })();
                    results.push((i,result));
                }
                results
            }));
        }
        handles.into_iter().flat_map(|handle| handle.join().unwrap()).collect::<Vec<_>>()
    });
    rows.sort_by_key(|(i,_)| *i);
    let mut signatures = BTreeMap::<String,BTreeMap<String,Vec<String>>>::new();
    let mut errors = Vec::new();
    for (i,result) in rows {
        let relative = &selected[i].0;
        match result {
            Ok(result) => for (name,lines) in result {
                for line in lines { signatures.entry(name.clone()).or_default().entry(line).or_default().push(relative.clone()); }
            },
            Err(error) => errors.push(json!({"bitcode":relative,"error":error})),
        }
    }
    let evidence:Evidence = signatures.into_iter().map(|(name,lines)| (name,lines.into_iter().map(|(line,modules)|
        json!({"llvm_declaration_or_definition":line,"sample_modules":modules})).collect())).collect();
    if errors.is_empty(){
        if let Some((path,key))=cache.zip(key){
            let payload=serde_json::to_value(&evidence)?;
            crate::write_report(path,&json!({"key":key,"payload_sha256":hex_digest(&payload)?,"payload":payload}))?;
        }
    }
    println!("LLVM signatures: {} samples inspected",selected.len());
    Ok((evidence,errors,selected.len()))
}

fn directory_entries(path: &Path) -> Vec<PathBuf> {
    fs::read_dir(path).ok().into_iter().flatten().filter_map(|entry| entry.ok().map(|entry| entry.path())).collect()
}

fn walk(path: &Path,files: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if let Ok(ty)=entry.file_type(){
                if ty.is_dir(){walk(&entry.path(),files);}
                else if ty.is_file()||ty.is_symlink()&&entry.path().is_file(){files.push(entry.path());}
            }
        }
    }
}

fn header_evidence(roots: &[PathBuf],names: &Names,workers:usize) -> Result<Evidence> {
    let mut paths=Vec::new();
    let mut visited = BTreeSet::new();
    let wanted:HashSet<_>=names.iter().map(String::as_str).collect();
    for root in roots {
        let mut files = Vec::new();
        walk(root,&mut files);
        files.sort_by_key(|path| path_key(path));
        for path in files {
            if !path.extension().and_then(|s| s.to_str()).is_some_and(|s|
                matches!(s.to_ascii_lowercase().as_str(),"h"|"hpp"|"inc"|"c"|"cpp")) { continue; }
            if !visited.insert(path_key(&path.canonicalize()?)) { continue; }
            paths.push(path);
        }
    }
    // Preserve root/file order and the first eight matches per symbol, even
    // when the individual source files are scanned on different workers.
    let batches=crate::ir_generation_cache::parallel_map(&paths,crate::ir_generation_cache::artifact_io_workers(workers),|path|{
            let mut results=Evidence::new();
            let bytes = fs::read(path).map_err(|error|error.to_string())?;
            let text = String::from_utf8_lossy(&bytes);
            let lines: Vec<_> = text.lines().collect();
            let mut display_path=None;
            for (i,line) in lines.iter().enumerate() {
                let words: BTreeSet<_> = line.split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|word| wanted.contains(*word)).collect();
                for word in words {
                    let rows = results.entry(word.to_owned()).or_default();
                    if rows.len() < 8 {
                        rows.push(json!({"path":display_path.get_or_insert_with(||library_name(path)),"line":i+1,
                            "excerpt":lines[i.saturating_sub(2)..(i+4).min(lines.len())].join("\n")}));
                    }
                }
            }
            Ok(results)
    })?;
    let mut results=Evidence::new();
    for batch in batches{
        for (name,rows) in batch{
            let result=results.entry(name).or_default();
            result.extend(rows.into_iter().take(8usize.saturating_sub(result.len())));
        }
    }
    Ok(results)
}

fn dispatch_worklist(dependencies: &[Value],objects: &Value,ir: &Path,manifest:&Value,workers:usize) -> Result<Vec<Value>> {
    let mut wanted = BTreeMap::new();
    for row in dependencies {
        if row["availability"] == "not_defined_in_batch" {
            wanted.insert(row["guest_address"].as_u64().ok_or("missing guest address")?,row);
        }
    }
    let mut by_shard = BTreeMap::<String,BTreeSet<u64>>::new();
    for &address in wanted.keys() {
        by_shard.entry(format!("shard_{:04x}.json",address >> 16)).or_default().insert(address);
    }
    let mut native = BTreeMap::new();
    let batches:Vec<_>=by_shard.iter().collect();
    if !batches.is_empty(){
        let cursor=AtomicUsize::new(0);
        thread::scope(|scope|->Result<()>{
            let handles:Vec<_>=(0..crate::ir_generation_cache::artifact_io_workers(workers).min(batches.len())).map(|_|{
                let (cursor,batches)=(&cursor,&batches);
                scope.spawn(move||->std::result::Result<BTreeMap<u64,Value>,String>{
                let mut entries=BTreeMap::new();
                while let Some(&(name,addresses))=batches.get(cursor.fetch_add(1,Ordering::Relaxed)){
                    let metadata=&manifest["shard_inputs"][name];
                    if metadata.is_null(){continue;}
                    use serde::de::IgnoredAny;
                    type Instruction=(u64,IgnoredAny,IgnoredAny);
                    type Block=(u64,u64,String,IgnoredAny,Vec<Instruction>);
                    let shard=crate::ir_shards::read_selected::<Vec<Block>>(&ir.join(name),metadata,addresses).map_err(|error|error.to_string())?;
                    for (root,blocks) in shard{
                        for (start,end,status,_,instructions) in blocks{
                            if start==root&&instructions.first().is_some_and(|row|row.0==root){
                                entries.insert(root,json!({"shard":name,"start":start,"end":end,"block_status":status}));
                                break;
                            }
                        }
                    }
                }
                Ok(entries)
                })
            }).collect();
            for handle in handles{
                native.extend(handle.join().map_err(|_|"dispatch worklist worker panicked")??);
            }
            Ok(())
        })?;
    }
    let mut remill = BTreeMap::<u64,Vec<Value>>::new();
    for row in objects["entries"].as_array().ok_or("missing objects")? {
        let start = row["start"].as_u64().ok_or("invalid object start")?;
        if matches!(row["status"].as_str(),Some("compiled"|"reused")) && wanted.contains_key(&start) {
            remill.entry(start).or_default().push(json!({"start":row["start"],"end":row["end"],
                "object":row["object"],"defined_symbols":row["defined_symbols"]}));
        }
    }
    let mut outside = BTreeMap::<u64,Vec<Value>>::new();
    for row in read_json(&ir.join("outside_flowchart.json"))?.as_array().ok_or("invalid outside flowchart")? {
        let address = row["address"].as_u64().ok_or("invalid outside address")?;
        if wanted.contains_key(&address) {
            outside.entry(address).or_default().push(json!({"function":row["function"],"status":row["status"]}));
        }
    }
    let mut result = Vec::with_capacity(wanted.len());
    for (address,dependency) in wanted {
        let providers = remill.remove(&address).unwrap_or_default();
        let native_entry = native.remove(&address);
        let isolated = outside.remove(&address).unwrap_or_default();
        let status = if native_entry.is_some() {"native_ir_entry"} else if !providers.is_empty() {"remill_range_at_entry"}
            else if !isolated.is_empty() {"isolated_instruction_at_entry"} else {"entry_artifact_not_found"};
        result.push(json!({"address":address,"symbol":dependency["symbol"],"referencing_objects":dependency["referencing_objects"],
            "target_kind":dependency["target_kind"],"status":status,"native_ir":native_entry,"remill_objects":providers,"outside_flowchart":isolated}));
    }
    result.sort_by_key(|r| (std::cmp::Reverse(r["referencing_objects"].as_u64().unwrap_or_default()),r["address"].as_u64().unwrap()));
    Ok(result)
}

struct ArchiveQuery<'a>{
    wanted:&'a Names,
    ascii:bool,
    exact:HashSet<&'a [u8]>,
    min:usize,
    max:usize,
}

impl<'a> ArchiveQuery<'a>{
    fn new(wanted:&'a Names)->Self{
        Self{wanted,ascii:wanted.iter().all(|name|name.is_ascii()),
            exact:wanted.iter().map(|name|name.as_bytes()).collect(),
            min:wanted.iter().map(String::len).min().unwrap_or(0),
            max:wanted.iter().map(String::len).max().unwrap_or(0)}
    }
}

#[cfg(test)]
fn archive_symbols(path:&Path,query:&ArchiveQuery<'_>)->Result<Names>{
    archive_symbols_buffered(path,query,&mut Vec::new())
}

fn archive_symbols_buffered(path: &Path,query:&ArchiveQuery<'_>,body:&mut Vec<u8>) -> Result<Names> {
    let mut matches = Names::new();
    let mut stream = fs::File::open(path)?;
    let mut magic = [0;8];
    if stream.read_exact(&mut magic).is_err() || &magic != b"!<arch>\n" {return Ok(matches);}
    let mut header = [0;60];
    if stream.read_exact(&mut header).is_err() || std::str::from_utf8(&header[..16])?.trim() != "/" || &header[58..] != b"\x60\n" {
        return Ok(matches);
    }
    let size: usize = std::str::from_utf8(&header[48..58])?.trim().parse()?;
    if size < 4 || size as u64 > stream.metadata()?.len().saturating_sub(68) {return Err("invalid archive linker member size".into());}
    body.resize(size,0);
    stream.read_exact(body)?;
    let count = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
    if count > (size-4)/4 {return Err("invalid archive linker symbol count".into());}
    let mut candidates=Vec::new();
    let ArchiveQuery{wanted,ascii,exact,min,max}=query;
    let (ascii,min,max)=(*ascii,*min,*max);
    let mut names = body[4+4*count..].splitn(count+1,|&b| b == 0);
    for i in 0..count {
        let raw=names.next().ok_or("truncated archive linker names")?;
        // Imported SDK symbol names are normally ASCII. Most names cannot
        // match even by length, so avoid decoding and tree lookups for them.
        if ascii&&(raw.len()<min||raw.len()>max||!exact.contains(raw)){continue;}
        let name=if raw.is_ascii(){
            std::borrow::Cow::Borrowed(std::str::from_utf8(raw)?)
        }else{
            std::borrow::Cow::Owned(raw.iter().map(|&b| if b.is_ascii() {char::from(b)} else {'\u{fffd}'}).collect::<String>())
        };
        if !ascii&&!wanted.contains(name.as_ref()){continue;}
        let offset = u32::from_be_bytes(body[4+i*4..8+i*4].try_into().unwrap());
        candidates.push((offset,name));
    }
    if names.next().is_none(){return Err("truncated archive linker names".into());}
    // Linker names are alphabetically ordered, not physically ordered.
    // Group matching members by offset to reduce seeks and inspect each once.
    candidates.sort_unstable_by_key(|row|row.0);
    for group in candidates.chunk_by(|a,b|a.0==b.0){
        stream.seek(SeekFrom::Start(u64::from(group[0].0)))?;
        let mut member=[0;68];
        if stream.read_exact(&mut member).is_err()||&member[58..60]!=b"\x60\n"{continue;}
        let obj=&member[60..];
        let machine=if obj.starts_with(b"\0\0\xff\xff"){6}else{0};
        if u16::from_le_bytes(obj[machine..machine+2].try_into().unwrap())==0x14c{
            matches.extend(group.iter().map(|(_,name)|name.as_ref().to_owned()));
        }
    }
    Ok(matches)
}

pub fn library_paths(extra_dirs: &[PathBuf],extra_files: &[PathBuf],dis: &Path) -> Result<Vec<PathBuf>> {
    let mut dirs = sdk_lib_dirs();
    dirs.extend_from_slice(extra_dirs);
    for version in directory_entries(Path::new(r"D:\Windows Kits\10\Lib")) {
        dirs.extend([version.join("um/x86"),version.join("ucrt/x86")]);
    }
    if let Some(path) = std::env::var_os("VCToolsInstallDir").filter(|s| !s.is_empty()) {
        dirs.push(PathBuf::from(path).join("lib/x86"));
    }
    for (variable,default) in [("ProgramFiles",r"C:\Program Files"),("ProgramFiles(x86)",r"C:\Program Files (x86)")] {
        let root = PathBuf::from(std::env::var_os(variable).unwrap_or_else(|| default.into())).join("Microsoft Visual Studio");
        for version in directory_entries(&root) {
            for edition in directory_entries(&version) {
                for tools in directory_entries(&edition.join("VC/Tools/MSVC")) {dirs.push(tools.join("lib/x86"));}
            }
        }
    }
    let mut extra = extra_files.to_vec();
    if let Some(root) = dis.parent().and_then(Path::parent) {
        for version in directory_entries(&root.join("lib/clang")) {
            for library in directory_entries(&version.join("lib/windows")) {
                let name = library.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
                if name.contains("i386") && name.ends_with(".lib") {extra.push(library);}
            }
        }
    }
    Ok(sdk_libraries(&dirs,&extra)?.into_iter().filter(|p| p.is_file()).collect())
}

pub fn report(dependencies: &Value,objects: &Value,audit: &Value,bitcode: &Path,ir: &Path,dis: &Path,
              remill_root: &Path,libraries: &[PathBuf],workers: usize,signature_cache:Option<&Path>) -> Result<Value> {
    let manifest=read_json(&ir.join("manifest.json"))?;
    let sha=dependencies["executable_sha256"].as_str().ok_or("missing executable identity")?;
    crate::translation_ir::validate_manifest(&manifest,sha)?;
    if dependencies["source_sha256"]["analysis_index"]!=manifest["analysis_index_sha256"]{return Err("dependency report and IR use different analysis indexes".into());}
    let categories = dependencies["categories"].as_object().ok_or("missing dependency categories")?;
    let mut helpers = Names::new();
    let mut other = Names::new();
    for (category,rows) in categories {
        if category == "guest_address" {continue;}
        for row in rows.as_array().ok_or("invalid dependency category")? {
            if row["availability"] != "not_defined_in_batch" {continue;}
            let symbol = row["symbol"].as_str().ok_or("missing symbol")?.to_owned();
            if category.starts_with("remill_") {helpers.insert(symbol);} else {other.insert(symbol);}
        }
    }
    let names = helpers.union(&other).map(|s| llvm_name(s).to_owned()).collect();
    let started=std::time::Instant::now();
    let (signatures,errors,sampled) = inspect_signatures(dis,bitcode,audit,&names,workers,signature_cache)?;
    let signature_time=started.elapsed();
    let started=std::time::Instant::now();
    let roots: Vec<_> = ["include","install/include","lib/Arch/Runtime","lib/Arch/X86/Runtime"]
        .into_iter().map(|p| remill_root.join(p)).collect();
    let headers = header_evidence(&roots,&helpers.iter().map(|s| llvm_name(s).to_owned()).collect(),workers)?;
    let header_time=started.elapsed();
    let started=std::time::Instant::now();
    let dispatch = dispatch_worklist(dependencies["categories"]["guest_address"].as_array().map(Vec::as_slice).unwrap_or_default(),objects,ir,&manifest,workers)?;
    let dispatch_time=started.elapsed();
    let started=std::time::Instant::now();
    let mut providers = BTreeMap::<String,Vec<String>>::new();
    let mut library_errors = Vec::new();
    // Each archive is independent; keep provider ordering identical to the input list.
    if !libraries.is_empty(){
        let query=ArchiveQuery::new(&other);
        let cursor=AtomicUsize::new(0);
        let rows=std::thread::scope(|scope|->Result<Vec<(usize,std::result::Result<Names,String>)>>{
            let workers=crate::ir_generation_cache::artifact_io_workers(workers).min(libraries.len());
            let handles:Vec<_>=(0..workers).map(|_|{
                let (cursor,query)=(&cursor,&query);
                scope.spawn(move||{
                    let mut rows=Vec::new();
                    let mut body=Vec::new();
                    loop{
                        let start=cursor.fetch_add(8,Ordering::Relaxed);
                        if start>=libraries.len(){break;}
                        for index in start..(start+8).min(libraries.len()){
                            rows.push((index,archive_symbols_buffered(&libraries[index],query,&mut body).map_err(|error|error.to_string())));
                        }
                    }
                    rows
                })
            }).collect();
            let mut rows=Vec::with_capacity(libraries.len());
            for handle in handles{rows.extend(handle.join().map_err(|_|"library scan worker panicked")?);}
            rows.sort_unstable_by_key(|row|row.0);
            Ok(rows)
        })?;
        for (index,result) in rows{
            let library=&libraries[index];
            match result{
                Ok(symbols) if !symbols.is_empty()=>{
                    let name=library_name(library);
                    for symbol in symbols {providers.entry(symbol).or_default().push(name.clone());}
                },
                Ok(_)=>{},
                Err(error) => library_errors.push(json!({"library":library_name(library),"error":error})),
            }
        }
    }
    println!("Integration timing: signatures {:.3}s; headers {:.3}s; dispatch {:.3}s; libraries {:.3}s",
        signature_time.as_secs_f64(),header_time.as_secs_f64(),dispatch_time.as_secs_f64(),started.elapsed().as_secs_f64());
    let runtime: Vec<_> = helpers.union(&other).map(|symbol| json!({"symbol":symbol,
        "llvm_samples":signatures.get(llvm_name(symbol)).map(Vec::as_slice).unwrap_or_default(),
        "remill_source_evidence":headers.get(llvm_name(symbol)).map(Vec::as_slice).unwrap_or_default(),
        "x86_library_candidates":providers.get(symbol).map(Vec::as_slice).unwrap_or_default()})).collect();
    let mut entry_counts = BTreeMap::<&str,usize>::new();
    for row in &dispatch {*entry_counts.entry(row["status"].as_str().unwrap()).or_default() += 1;}
    Ok(json!({"executable_sha256":dependencies["executable_sha256"],"status":"integration_evidence_not_verified_abi_or_dispatch",
        "summary":{"guest_dispatch_targets":dispatch.len(),"guest_entry_artifacts":entry_counts,"remill_helpers":helpers.len(),
            "other_runtime_symbols":other.len(),"sampled_llvm_modules":sampled,"llvm_sample_errors":errors.len(),
            "helpers_with_llvm_signatures":helpers.iter().filter(|s| signatures.contains_key(llvm_name(s))).count(),
            "helpers_with_source_evidence":helpers.iter().filter(|s| headers.contains_key(llvm_name(s))).count(),
            "other_symbols_with_x86_library_candidates":providers.len(),
            "other_symbols_without_library_candidates":other.iter().filter(|s| !providers.contains_key(*s)).collect::<Vec<_>>(),
            "x86_libraries_scanned":libraries.len(),"library_scan_errors":library_errors.len()},
        "runtime_symbols":runtime,"guest_dispatch":dispatch,"llvm_sample_errors":errors,"library_scan_errors":library_errors}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_header_evidence_preserves_first_matches(){
        let root=crate::test_scratch("parallel-header-evidence");
        for i in 0..12{
            fs::write(root.join(format!("{i:02}.h")),format!("// file {i}\nvoid helper();\n")).unwrap();
        }
        let names=Names::from(["helper".to_owned()]);
        let roots=[root.clone(),root];
        let serial=header_evidence(&roots,&names,1).unwrap();
        assert_eq!(serial,header_evidence(&roots,&names,12).unwrap());
        assert_eq!(serial["helper"].len(),8);
        assert!(serial["helper"][7]["path"].as_str().unwrap().ends_with("07.h"));
    }

    #[test]
    fn signature_receipt_requires_matching_inputs_and_payload(){
        let path=crate::test_scratch("oldframe-signatures").join("fixture.json");
        let payload=json!({"helper":[{"llvm_declaration_or_definition":"declare void @helper()","sample_modules":["a.bc"]}]});
        let mut receipt=json!({"key":"same","payload_sha256":digest(&serde_json::to_vec(&payload).unwrap()),"payload":payload});
        crate::write_report(&path,&receipt).unwrap();
        assert!(cached_signatures(&path,"same").is_some());
        assert!(cached_signatures(&path,"changed").is_none());
        receipt["payload"]["helper"]=json!([]);
        crate::write_report(&path,&receipt).unwrap();
        assert!(cached_signatures(&path,"same").is_none());

    }

    #[test]
    fn signatures_expand_module_local_attributes() {
        let text = "declare i32 @__remill_read_memory_32(ptr, i32) #3\nattributes #3 = { nounwind }\n";
        let wanted = Names::from(["__remill_read_memory_32".into()]);
        let lines = signature_lines(text,&wanted);
        assert_eq!(lines["__remill_read_memory_32"],Names::from(["declare i32 @__remill_read_memory_32(ptr, i32) { nounwind }".into()]));
        assert!(signature_lines(text,&Names::new()).is_empty());
    }

    #[test]
    fn sample_limit_uses_existing_audit_evidence() {
        let audit = json!({"entries":(0..5).map(|i| json!({"llvm_status":"verified","inspection_key":"a","bitcode":format!("{i}.bc")})).collect::<Vec<_>>(),
            "inspections":{"a":{"declared_functions":["helper"],"defined_functions":[]}}});
        let selected = signature_samples(&audit,&Names::from(["helper".into()]),2);
        assert_eq!(selected.keys().map(String::as_str).collect::<Vec<_>>(),vec!["0.bc","1.bc"]);
    }

    #[test]
    fn archive_providers_require_exact_symbol_and_x86_machine() {
        fn member(name: &str,body: &[u8]) -> Vec<u8> {
            let mut header = [b' ';60];
            header[..name.len()].copy_from_slice(name.as_bytes());
            let size = body.len().to_string();
            header[48..48+size.len()].copy_from_slice(size.as_bytes());
            header[58..].copy_from_slice(b"\x60\n");
            let mut result = header.to_vec();
            result.extend_from_slice(body);
            if body.len()%2 != 0 {result.push(b'\n');}
            result
        }
        let directory = crate::test_scratch("oldframe-archive-test");
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("runtime.lib");
        let mut linker = Vec::new();
        linker.extend(1u32.to_be_bytes());
        linker.extend(0u32.to_be_bytes());
        linker.extend(b"_sqrtf\0");
        let offset = 8+member("/",&linker).len();
        linker[4..8].copy_from_slice(&(offset as u32).to_be_bytes());
        let wanted = Names::from(["_sqrtf".into(),"_sqrt".into()]);
        for machine in [0x14cu16,0x8664] {
            let mut archive = b"!<arch>\n".to_vec();
            archive.extend(member("/",&linker));
            let mut object = vec![0;20];
            object[..2].copy_from_slice(&machine.to_le_bytes());
            archive.extend(member("obj/",&object));
            fs::write(&path,archive).unwrap();
            let matches = archive_symbols(&path,&ArchiveQuery::new(&wanted)).unwrap();
            assert_eq!(matches,if machine == 0x14c {Names::from(["_sqrtf".into()])} else {Names::new()});
        }

    }

    #[test]
    fn archive_scan_reuses_buffer_and_groups_unsorted_member_offsets(){
        fn append_member(archive:&mut Vec<u8>,name:&str,body:&[u8]){
            let mut header=[b' ';60];
            header[..name.len()].copy_from_slice(name.as_bytes());
            let size=body.len().to_string();
            header[48..48+size.len()].copy_from_slice(size.as_bytes());
            header[58..].copy_from_slice(b"\x60\n");
            archive.extend(header);
            archive.extend_from_slice(body);
            if body.len()%2!=0{archive.push(b'\n');}
        }
        let root=crate::test_scratch("archive-grouped-offsets");
        let path=root.join("runtime.lib");
        let mut linker=vec![0;16];
        linker[..4].copy_from_slice(&3u32.to_be_bytes());
        linker.extend_from_slice(b"_a\0_b\0_c\0");
        let first=68+linker.len()+linker.len()%2;
        let second=first+80;
        for (i,offset) in [second,first,second].into_iter().enumerate(){
            linker[4+i*4..8+i*4].copy_from_slice(&(offset as u32).to_be_bytes());
        }
        let mut archive=b"!<arch>\n".to_vec();
        append_member(&mut archive,"/",&linker);
        let mut object=[0;20];
        object[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        append_member(&mut archive,"first/",&object);
        object[..2].copy_from_slice(&0x14cu16.to_le_bytes());
        append_member(&mut archive,"second/",&object);
        fs::write(&path,&archive).unwrap();
        let wanted=Names::from(["_a".into(),"_b".into(),"_c".into()]);
        let mut scratch=vec![0xff;4096];
        assert_eq!(archive_symbols_buffered(&path,&ArchiveQuery::new(&wanted),&mut scratch).unwrap(),
            Names::from(["_a".into(),"_c".into()]));
        fs::write(&path,b"not an archive").unwrap();
        assert!(archive_symbols_buffered(&path,&ArchiveQuery::new(&wanted),&mut scratch).unwrap().is_empty());
    }

    #[test]
    fn dispatch_requires_instruction_at_function_entry() {
        let directory = crate::test_scratch("oldframe-dispatch-test");
        fs::create_dir_all(&directory).unwrap();
        let rows = json!([[16,[],[[16,17,"supported",[],[[16,1,["ret",0]]]]]],
            [32,[],[[33,34,"supported",[],[[33,1,["ret",0]]]]]]]);
        let data = serde_json::to_vec(&rows).unwrap();
        fs::write(directory.join("shard_0000.json"),&data).unwrap();
        let second=serde_json::to_vec(&json!([[65536,[],[[65536,65537,"supported",[],[[65536,1,["ret",0]]]]]]])).unwrap();
        fs::write(directory.join("shard_0001.json"),&second).unwrap();
        fs::write(directory.join("manifest.json"),json!({"shard_inputs":{
            "shard_0000.json":{"sha256":digest(&data)},"shard_0001.json":{"sha256":digest(&second)}}}).to_string()).unwrap();
        fs::write(directory.join("outside_flowchart.json"),"[]").unwrap();
        let dependencies: Vec<_> = [16,32,48,65536].into_iter().map(|address| json!({"guest_address":address,
            "symbol":format!("_sub_{address:x}"),"referencing_objects":1,"target_kind":"function_entry",
            "availability":"not_defined_in_batch"})).collect();
        let objects = json!({"entries":[{"start":32,"end":33,"status":"compiled","object":"a.obj","defined_symbols":["_other"]}]});
        let manifest=read_json(&directory.join("manifest.json")).unwrap();
        let rows=dispatch_worklist(&dependencies,&objects,&directory,&manifest,1).unwrap();
        assert_eq!(rows,dispatch_worklist(&dependencies,&objects,&directory,&manifest,4).unwrap());
        assert_eq!(rows.iter().map(|r| r["status"].as_str().unwrap()).collect::<Vec<_>>(),
            vec!["native_ir_entry","remill_range_at_entry","entry_artifact_not_found","native_ir_entry"]);

    }
}
