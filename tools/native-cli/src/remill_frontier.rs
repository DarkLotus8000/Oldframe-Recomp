//! Select exact blocked ranges and standalone instructions for Remill lifting.
use crate::{coverage::{address,decode,Index},executable_gaps::Decoder,pe::FileMappings,
    remill_audit::execute,semantic::{control,supported},winapi_abi::library_name};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path,process::Command,
    sync::atomic::{AtomicUsize,Ordering},thread};

type Result<T> = std::result::Result<T,String>;

#[derive(Debug,PartialEq,Eq)]
struct Candidate<'a> {
    priority: usize,
    start: u64,
    end: u64,
    blockers: BTreeSet<String>,
    body: &'a [u8],
}

type Range = (u64,u64);
type Candidates<'a> = BTreeMap<Range,Candidate<'a>>;

fn insert<'a>(candidates: &mut Candidates<'a>,candidate: Candidate<'a>) -> Result<()> {
    let key = (candidate.start,candidate.end);
    if let Some(previous) = candidates.get_mut(&key) {
        if previous.body != candidate.body {return Err(format!("inconsistent bytes for frontier block {:#x}",candidate.start));}
        previous.priority = previous.priority.min(candidate.priority);
        previous.blockers.extend(candidate.blockers);
    } else {candidates.insert(key,candidate);}
    Ok(())
}

fn ordered(candidates: Candidates<'_>) -> Vec<Candidate<'_>> {
    let mut result: Vec<_> = candidates.into_values().collect();
    result.sort_by_key(|row| (row.priority,row.start,row.end));
    result
}

fn span(addresses: &[u64],start:u64,end:u64) -> std::ops::Range<usize> {
    let first = addresses.partition_point(|&address| address<start);
    let last = first + addresses[first..].partition_point(|&address| address<end);
    first..last
}

pub(crate) fn outside_addresses(addresses: &[u64],ranges: &[(u64,u64)]) -> Vec<u64> {
    let mut spans: Vec<_> = ranges.iter().map(|&(start,end)| span(addresses,start,end))
        .filter(|s| !s.is_empty()).collect();
    spans.sort_by_key(|s| (s.start,s.end));
    let mut cursor = 0;
    let mut result = Vec::new();
    for span in spans {
        if span.start>cursor {result.extend_from_slice(&addresses[cursor..span.start]);}
        cursor = cursor.max(span.end);
    }
    result.extend_from_slice(&addresses[cursor..]);
    result
}

struct Selection<'a> {
    blocks: Vec<Candidate<'a>>,
    outside: Vec<Candidate<'a>>,
    exclusions: Vec<Value>,
    eligible: usize,
}

type Exclusions = BTreeMap<Range, Vec<Value>>;

fn select_batch<'a>(image: &'a [u8], functions: &[crate::coverage::Function], cache: &Value,
    rank: &BTreeMap<&str, usize>) -> Result<(Candidates<'a>, Candidates<'a>, Exclusions)> {
    let mapped = FileMappings::new(image)?;
    let mut decoder = Decoder::with_details()?;
    let priority = |form:&str| rank.get(form).copied().unwrap_or(rank.len());
    let mut blocks = Candidates::new();
    let mut outside = Candidates::new();
    let mut excluded = BTreeMap::<Range,Vec<Value>>::new();
    for function in functions {
        let root = function.start;
        let cached = &cache["functions"][&root.to_string()]["result"];
        let statuses = cached["block_statuses"].as_array().map(Vec::as_slice).unwrap_or_default();
        if statuses.len() != function.basic_blocks.len() {return Err(format!("stale semantic cache at {root:#x}"));}
        let unsupported = cached["unsupported"].as_object().is_some_and(|v| !v.is_empty());
        if !unsupported && !statuses.iter().any(|v| v=="blocked") {continue;}
        let addresses = decode(&function.instruction_deltas,root)?;
        let ranges = function.basic_blocks.iter().map(|(s,e,_)| Ok((address(root,*s)?,address(root,*e)?)))
            .collect::<Result<Vec<_>>>()?;
        if unsupported {
            for pc in outside_addresses(&addresses,&ranges) {
                let body = mapped.address_bytes(pc);
                if let Some(instruction) = decoder.decode_detail(body,pc)? {
                    if !control(&instruction.mnemonic) && !supported(&instruction) {
                        let form = instruction.form();
                        insert(&mut outside,Candidate{priority:priority(&form),start:pc,end:pc+instruction.size as u64,
                            blockers:BTreeSet::from([form]),body:&body[..instruction.size]})?;
                    }
                }
            }
        }
        for (&(start,end),status) in ranges.iter().zip(statuses) {
            if status != "blocked" {continue;}
            let addresses = &addresses[span(&addresses,start,end)];
            let reason = if addresses.is_empty() {"no_indexed_instructions"} else {
                let mut blockers = BTreeSet::new();
                for &pc in addresses {
                    let body = mapped.exact_body(pc,(pc+15).min(end)).unwrap_or_default();
                    match decoder.decode_detail(body,pc)? {
                        None => {blockers.insert("decode-failure".to_owned());}
                        Some(instruction) if !control(&instruction.mnemonic) && !supported(&instruction) => {
                            blockers.insert(instruction.form());
                        }
                        _ => {}
                    }
                }
                if blockers.is_empty() {"no_reproduced_semantic_blocker"}
                else if let Some(body) = mapped.exact_body(start,end) {
                    let priority = blockers.iter().map(|form| priority(form)).min().unwrap();
                    insert(&mut blocks,Candidate{priority,start,end,blockers,body})?;
                    continue;
                } else {"range_not_file_backed"}
            };
            excluded.entry((start,end)).or_default().push(json!({"function":root,"reason":reason}));
        }
    }
    Ok((blocks, outside, excluded))
}

fn select<'a>(image: &'a [u8], index: &Index, cache: &Value, report: &Value,
    limit: usize, workers: usize) -> Result<Selection<'a>> {
    let rank: BTreeMap<_, _> = report["unsupported_forms"].as_array().ok_or("missing unsupported forms")?.iter()
        .enumerate().map(|(i, row)| (row["form"].as_str().unwrap_or_default(), i)).collect();
    let workers = workers.max(1).min(index.functions.len().max(1));
    let chunk_size = if workers == 1 { index.functions.len().max(1) }
        else { index.functions.len().div_ceil(workers.saturating_mul(4)).max(1) };
    let batches: Vec<_> = index.functions.chunks(chunk_size).collect();
    let mut batches = crate::ir_generation_cache::parallel_map(&batches, workers, |batch|
        select_batch(image, batch, cache, &rank))?.into_iter();
    // Adopt the first batch's maps rather than reinserting every entry.
    // The single-worker path requires no merge at all.
    let (mut blocks, mut outside, mut excluded) = batches.next().unwrap_or_default();
    // Merge in index order: duplicate ownership, blocker priority and final
    // ordering are identical to the serial selection.
    for (batch_blocks, batch_outside, batch_excluded) in batches {
        for candidate in batch_blocks.into_values() { insert(&mut blocks, candidate)?; }
        for candidate in batch_outside.into_values() { insert(&mut outside, candidate)?; }
        for (range, owners) in batch_excluded {
            excluded.entry(range).or_default().extend(owners);
        }
    }
    let exclusions = excluded.into_iter().filter(|(range,_)| !blocks.contains_key(range))
        .map(|((start,end),owners)| json!({"start":start,"end":end,"owners":owners})).collect();
    let mut blocks = ordered(blocks);
    let eligible = blocks.len();
    if limit != 0 {blocks.truncate(limit);}
    Ok(Selection{blocks,outside:ordered(outside),exclusions,eligible})
}

fn hex(data:&[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(data.len()*2);
    for byte in data {write!(output,"{byte:02x}").unwrap();}
    output
}

fn read_artifact(path: &Path, buffer: &mut Vec<u8>) -> bool {
    crate::report_cache::read_artifact_bytes(path, buffer).is_ok() &&
        buffer.len() > 4 &&
        (buffer.starts_with(b"BC\xc0\xde") || buffer.starts_with(b"\xde\xc0\x17\x0b"))
}

fn artifact_digest_buffered(path: &Path, buffer: &mut Vec<u8>) -> Option<String> {
    read_artifact(path, buffer).then(|| hex(&Sha256::digest(buffer.as_slice())))
}

#[cfg(test)]
fn artifact_digest(path: &Path) -> Option<String> {
    artifact_digest_buffered(path, &mut Vec::new())
}

pub(crate) fn artifact_matches_buffered(path: &Path, row: &Value, buffer: &mut Vec<u8>) -> bool {
    read_artifact(path, buffer) && row["artifact_sha256"].as_str().is_some_and(|expected|
        crate::report_cache::digest_matches(buffer, expected))
}

pub fn artifact_matches(path: &Path, row: &Value) -> bool {
    artifact_matches_buffered(path, row, &mut Vec::new())
}

// A receipt is published only after the bitcode is complete and its digest is known.
pub(crate) fn read_receipt(path:&Path,key:&str)->Option<Value>{
    let mut row:Value=serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let payload=row.as_object_mut()?.remove("payload")?;
    if payload["key"]!=key||row["sha256"]!=hex(&crate::report_cache::json_digest(&payload).ok()?){return None;}
    Some(payload)
}

pub(crate) fn write_receipt(path:&Path,payload:Value)->Result<()>{
    let digest=hex(&crate::report_cache::json_digest(&payload).map_err(|e|e.to_string())?);
    let bytes=serde_json::to_vec(&json!({"payload":payload,"sha256":digest})).map_err(|e|e.to_string())?;
    fs::create_dir_all(path.parent().ok_or("missing receipt directory")?).map_err(|e|e.to_string())?;
    let temporary=path.with_extension(format!("{}.receipt.tmp",std::process::id()));
    fs::write(&temporary,bytes).map_err(|e|e.to_string())?;
    if path.exists(){fs::remove_file(path).map_err(|e|e.to_string())?;}
    fs::rename(temporary,path).map_err(|e|e.to_string())?;
    Ok(())
}

fn candidate_key(tool_digest: &[u8], candidate: &Candidate<'_>) -> String {
    let mut hash = Sha256::new();
    hash.update(tool_digest);
    hash.update(candidate.start.to_le_bytes());
    hash.update(candidate.body);
    format!("{:x}", hash.finalize())
}

// Failure receipts are sensitive to tool paths; successful bitcode identity
// remains based on the original bytes and toolchain, not the output location.
fn failure_context(destination:&Path,temporary:&Path)->Result<Option<String>>{
    if crate::tool_paths::needs_short_stage(temporary).map_err(|error|error.to_string())?{
        return Ok(None);
    }
    let absolute=std::path::absolute(destination).map_err(|error|error.to_string())?;
    let mut hash=Sha256::new();
    hash.update(b"remill-output-v2");
    hash.update(absolute.as_os_str().as_encoded_bytes());
    Ok(Some(hex(&hash.finalize())))
}

fn lift_one(remill:&Path,output:&Path,tool_digest:&[u8],candidate:&Candidate<'_>,known:&BTreeMap<String,String>,failures:&BTreeMap<String,(String,String)>,retry_failed:bool,buffer:&mut Vec<u8>) -> Result<Value> {
    let key = candidate_key(tool_digest, candidate);
    let relative = Path::new(&key[..2]).join(format!("{key}.bc"));
    let destination = output.join(&relative);
    let mut result = json!({"start":candidate.start,"end":candidate.end,"blockers":candidate.blockers});
    let successful = |mut result:Value,status:&str,digest:String| {
        result["status"] = json!(status);
        result["bitcode"] = json!(library_name(&relative));
        result["sha256"] = json!(key);
        result["artifact_sha256"] = json!(digest);
        Ok(result)
    };
    // A validated inventory is sufficient; avoid formatting a new digest
    // and constructing a receipt path for the overwhelmingly common hit.
    let present = read_artifact(&destination, buffer);
    if present {
        if let Some(expected) = known.get(&key).filter(|expected|
            crate::report_cache::digest_matches(buffer, expected)) {
            return successful(result, "reused", expected.clone());
        }
    }
    let digest = present.then(|| hex(&Sha256::digest(buffer.as_slice())));
    let receipt_path = destination.with_extension("receipt.json");
    let receipt=read_receipt(&receipt_path,&key);
    if let Some(digest)=digest{
        if receipt.as_ref().is_some_and(|row|row["artifact_sha256"]==digest){
            return successful(result,"reused",digest);
        }
    }
    let temporary=destination.with_extension(format!("{}.tmp",std::process::id()));
    let context=failure_context(&destination,&temporary)?;
    let saved_failure=receipt.as_ref().filter(|row|context.is_some()&&row["failure_cacheable"]==true&&
        row["failure_context"].as_str()==context.as_deref()).and_then(|row|row["error"].as_str());
    if let Some(error)=(!retry_failed).then(||failures.get(&key)
        .filter(|(saved,_)|context.as_deref()==Some(saved.as_str())).map(|(_,error)|error.as_str())
        .or(saved_failure)).flatten(){
        if saved_failure.is_none(){write_receipt(&receipt_path,json!({"key":key,"error":error,"failure_cacheable":true,"failure_context":context}))?;}
        result["failure_context"]=json!(context);
        result["status"]=json!("failed");
        result["error"]=json!(error);
        result["failure_key"]=json!(key);
        result["failure_cacheable"]=json!(true);
        result["failure_reused"]=json!(true);
        return Ok(result);
    }
    if receipt_path.exists(){fs::remove_file(&receipt_path).map_err(|e|e.to_string())?;}
    if destination.exists(){fs::remove_file(&destination).map_err(|e|e.to_string())?;}
    fs::create_dir_all(destination.parent().unwrap()).map_err(|e| e.to_string())?;
    if temporary.exists(){fs::remove_file(&temporary).map_err(|e|e.to_string())?;}
    let start = candidate.start;
    let output_path=crate::tool_paths::RemillOutput::new(&temporary).map_err(|e|e.to_string())?;
    let run = (|| {
        let mut argument=std::ffi::OsString::from("--bc_out=");
        argument.push(output_path.path());
        let result=execute(Command::new(remill).args(["--arch=x86","--os=windows"])
            .arg(format!("--address={start}")).arg(format!("--entry_address={start}"))
            .arg(format!("--bytes={}",hex(candidate.body))).arg(argument)
            .arg("--logtostderr"))?;
        if result.0 {output_path.finish(&temporary)?;}
        Ok::<_,std::io::Error>(result)
    })();
    if matches!(&run,Ok((true,_,_))){
        if let Some(digest)=artifact_digest_buffered(&temporary,buffer){
            fs::rename(&temporary,&destination).map_err(|e|e.to_string())?;
            write_receipt(&receipt_path,json!({"key":key,"artifact_sha256":digest}))?;
            return successful(result,"generated",digest);
        }
    }
    let cacheable=context.is_some()&&!output_path.staged()&&matches!(&run,Ok((false,_,_)));
    let error = match run {
        Ok((_,stdout,stderr)) => String::from_utf8_lossy(if stderr.is_empty() {&stdout} else {&stderr})
            .trim().lines().last().unwrap_or("no bitcode output").to_owned(),
        Err(error) if error.kind()==std::io::ErrorKind::TimedOut => "Remill timed out".to_owned(),
        Err(error) => error.to_string(),
    };
    let _ = fs::remove_file(temporary);
    if cacheable{write_receipt(&receipt_path,json!({"key":key,"error":error,"failure_cacheable":true,"failure_context":context}))?;}
    result["failure_context"]=json!(context);
    result["status"] = json!("failed");
    result["error"] = json!(error);
    result["failure_key"]=json!(key);
    result["failure_cacheable"]=json!(cacheable);
    result["failure_reused"]=json!(false);
    Ok(result)
}

fn lift_batch(remill:&Path,output:&Path,tool_digest:&[u8],candidates:&[Candidate<'_>],workers:usize,known:&BTreeMap<String,String>,failures:&BTreeMap<String,(String,String)>,retry_failed:bool,label:&str) -> Result<Vec<Value>> {
    use std::{sync::mpsc,time::{Duration,Instant}};
    let cursor = AtomicUsize::new(0);
    let total=candidates.len();
    let workers=workers.max(1).min(total);
    let started=Instant::now();
    eprintln!("Remill {label}: {total} candidates, {workers} workers (resumable)");
    if total == 0 { return Ok(Vec::new()); }

    // Cold HDD reads benefit from keeping directory lookups local. The
    // semantic ordering is restored before publishing the report.
    let mut inventory: Vec<_> = candidates.iter().enumerate().map(|(i, candidate)| {
        let key = candidate_key(tool_digest, candidate);
        let expected = known.get(&key);
        (i, key, expected)
    }).collect();
    if inventory.iter().all(|(_, _, expected)| expected.is_some()) {
        let io_workers = crate::ir_generation_cache::artifact_io_workers(workers);
        // Group by hash directory, retaining candidate order within each.
        // Allow an A/B comparison on drives with different physical layouts.
        if std::env::var("OLDFRAME_ARTIFACT_READ_ORDER").as_deref() != Ok("candidate") {
            inventory.sort_by(|a,b| a.1[..2].cmp(&b.1[..2]));
        }
        let batch_size = total.div_ceil(io_workers * 8).clamp(16, 128);
        let batches: Vec<_> = inventory.chunks(batch_size).collect();
        let checked = crate::ir_generation_cache::parallel_map_with_state(&batches, io_workers, Vec::new, |buffer, batch| {
            let mut rows = Vec::with_capacity(batch.len());
            for (i, key, expected) in *batch {
                let relative = Path::new(&key[..2]).join(format!("{key}.bc"));
                let candidate = &candidates[*i];
                let expected = expected.unwrap();
                let row = if read_artifact(&output.join(&relative), buffer) &&
                    crate::report_cache::digest_matches(buffer, expected) {
                    json!({"start":candidate.start,"end":candidate.end,
                        "blockers":candidate.blockers,"status":"reused","bitcode":library_name(&relative),
                        "sha256":key,"artifact_sha256":expected})
                } else {
                    // Recover only this artifact, not the entire inventory.
                    lift_one(remill,output,tool_digest,candidate,known,failures,retry_failed,buffer)?
                };
                rows.push((*i,row));
            }
            Ok(rows)
        })?;
        let mut ordered: Vec<_> = checked.into_iter().flatten().collect();
        ordered.sort_unstable_by_key(|(i,_)| *i);
        let rows: Vec<_> = ordered.into_iter().map(|(_,row)| row).collect();
        let generated = rows.iter().filter(|row| row["status"] == "generated").count();
        let reused = rows.iter().filter(|row| row["status"] == "reused").count();
        let failed = total - generated - reused;
        let cached_failures = rows.iter().filter(|row| row["failure_reused"] == true).count();
        let elapsed = started.elapsed().as_secs_f64();
        eprintln!("Remill {label}: {total}/{total}; new {generated}; reused {reused}; failed {failed}; {elapsed:.1}s elapsed");
        eprintln!("Remill timing: {label} cached path; {io_workers} I/O workers; {elapsed:.3}s");
        crate::write_report(&output.join("progress.json"), &json!({"phase":label,
            "completed":total,"total":total,"generated":generated,"reused":reused,"failed":failed,
            "cached_failures":cached_failures,"elapsed_seconds":elapsed,"estimated_remaining_seconds":null,
            "complete":true})).map_err(|e|e.to_string())?;
        return Ok(rows);
    }
    drop(inventory);
    eprintln!("Remill timing: {label} resumable path; {workers} workers");
    let mut rows = thread::scope(|scope| -> Result<Vec<(usize,Value)>> {
        let (sender,receiver)=mpsc::channel();
        let mut handles=Vec::new();
        for _ in 0..workers {
            let (cursor,sender)=(&cursor,sender.clone());
            handles.push(scope.spawn(move || {
                let mut buffer = Vec::new();
                loop {
                    let i=cursor.fetch_add(1,Ordering::Relaxed);
                    let Some(candidate)=candidates.get(i) else{break;};
                    let row=lift_one(remill,output,tool_digest,candidate,known,failures,retry_failed,&mut buffer);
                    let failed=row.is_err();
                    if sender.send((i,row)).is_err()||failed{break;}
                }
            }));
        }
        drop(sender);
        let(mut rows,mut generated,mut reused,mut failed,mut cached_failures)=(Vec::with_capacity(total),0usize,0usize,0usize,0usize);
        let mut first_error=None;
        let mut last=Instant::now();
        let progress=|done:usize,generated:usize,reused:usize,failed:usize,cached_failures:usize|->Result<()>{
            let elapsed=started.elapsed().as_secs_f64();
            let eta=if done>0&&done<total{Some(elapsed*(total-done) as f64/done as f64)}else{None};
            let eta_text=eta.map_or_else(||"--".to_owned(),|s|format!("{s:.0}s (rough)"));
            eprintln!("Remill {label}: {done}/{total}; new {generated}; reused {reused}; failed {failed} ({cached_failures} cached); {elapsed:.1}s elapsed; ETA {eta_text}");
            crate::write_report(&output.join("progress.json"),&json!({"phase":label,"completed":done,"total":total,"generated":generated,
                "reused":reused,"failed":failed,"cached_failures":cached_failures,"elapsed_seconds":elapsed,"estimated_remaining_seconds":eta,
                "complete":done==total})).map_err(|e|e.to_string())
        };
        loop{
            match receiver.recv_timeout(Duration::from_secs(5)){
                Ok((i,Ok(row)))=>{
                    match row["status"].as_str(){Some("generated")=>generated+=1,Some("reused")=>reused+=1,_=>failed+=1}
                    if row["failure_reused"]==true{cached_failures+=1;}
                    rows.push((i,row));
                }
                Ok((_,Err(error)))=>{if first_error.is_none(){first_error=Some(error);}}
                Err(mpsc::RecvTimeoutError::Disconnected)=>break,
                Err(mpsc::RecvTimeoutError::Timeout)=>{}
            }
            if last.elapsed()>=Duration::from_secs(5){
                progress(rows.len(),generated,reused,failed,cached_failures)?;
                last=Instant::now();
            }
        }
        for handle in handles{handle.join().map_err(|_|"frontier worker panicked")?;}
        progress(rows.len(),generated,reused,failed,cached_failures)?;
        if let Some(error)=first_error{return Err(error);}
        if rows.len()!=total{return Err("incomplete frontier worker results".into());}
        Ok(rows)
    })?;
    rows.sort_by_key(|(i,_)| *i);
    Ok(rows.into_iter().map(|(_,row)| row).collect())
}

/// Fingerprint the lifter and installed runtime/semantics files, plus explicitly supplied external dependencies.
pub fn toolchain_digest(executable:&Path,workers:usize)->Result<[u8;32]>{
    fn collect(dir:&Path,recursive:bool,files:&mut BTreeSet<std::path::PathBuf>)->Result<()>{
        if !dir.is_dir(){return Ok(());}
        for entry in fs::read_dir(dir).map_err(|e|e.to_string())?{
            let entry=entry.map_err(|e|e.to_string())?;
            let path=entry.path();
            let kind=entry.file_type().map_err(|e|e.to_string())?;
            if kind.is_dir()&&recursive{collect(&path,true,files)?;}
            else if kind.is_file()||kind.is_symlink(){
                let name=path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
                if name.ends_with(".dll")||name.ends_with(".bc")||name.ends_with(".ll")||name.ends_with(".dylib")||name.ends_with(".so")||name.contains(".so."){
                    files.insert(path.canonicalize().map_err(|e|e.to_string())?);
                }
            }
        }
        Ok(())
    }
    let executable=executable.canonicalize().map_err(|e|e.to_string())?;
    let mut files=BTreeSet::from([executable.clone()]);
    if let Some(bin)=executable.parent(){
        collect(bin,false,&mut files)?;
        if bin.file_name().is_some_and(|name|name.eq_ignore_ascii_case("bin")){
            if let Some(root)=bin.parent(){
                collect(&root.join("lib"),true,&mut files)?;
                collect(&root.join("share"),true,&mut files)?;
            }
        }
    }
    if let Some(extra)=std::env::var_os("OLDFRAME_REMILL_DEPENDENCIES"){
        for path in std::env::split_paths(&extra){files.insert(path.canonicalize().map_err(|e|e.to_string())?);}
    }
    ordered_toolchain_digest(&files.into_iter().collect::<Vec<_>>(),workers)
}

fn ordered_toolchain_digest(files:&[std::path::PathBuf],workers:usize)->Result<[u8;32]>{
    let digests=crate::ir_generation_cache::parallel_map(files,workers,|file|
        crate::report_cache::file_digest(file).map_err(|error|error.to_string()))?;
    let mut hash=Sha256::new();
    for (file,digest) in files.iter().zip(digests){
        hash.update(Sha256::digest(file.to_string_lossy().as_bytes()));
        hash.update(digest);
    }
    Ok(hash.finalize().into())
}

pub fn selection_key(index:[u8;32],cache:[u8;32],report:&Value,image:[u8;32],tool:&[u8],limit:usize) -> String {
    let forms: Vec<_> = report["unsupported_forms"].as_array().into_iter().flatten().map(|row| &row["form"]).collect();
    let mut hash = Sha256::new();
    for digest in [index,cache,Sha256::digest(serde_json::to_string(&forms).unwrap().as_bytes()).into(),image]{
        hash.update(digest);
    }
    for input in [include_bytes!("remill_frontier.rs").as_slice(),include_bytes!("semantic.rs"),include_bytes!("fallback_lower.rs"),include_bytes!("executable_gaps.rs"),
        include_bytes!("pe.rs"),include_bytes!("coverage.rs"),include_bytes!("remill_audit.rs"),include_bytes!("tool_paths.rs")] {
        hash.update(Sha256::digest(input));
    }
    hash.update(tool);
    hash.update((limit as u64).to_le_bytes());
    format!("{:x}",hash.finalize())
}

pub fn inventory_digest(report:&Value)->String{
    hex(&crate::report_cache::json_digest(&(&report["selection_key"],&report["eligible_block_ranges"],
        &report["selected_blocks"],&report["selected_outside_instructions"],&report["excluded_block_ranges"],
        &report["blocks"],&report["outside_instructions"],&report["excluded_ranges"])).unwrap())
}

pub fn reusable(previous:&Value,key:&str,output:&Path,workers:usize) -> bool {
    if previous["selection_key"]!=key || previous["inventory_sha256"]!=inventory_digest(previous) ||
        !previous["excluded_ranges"].as_array().is_some_and(|rows|previous["excluded_block_ranges"]==rows.len()){
        return false;
    }
    let mut artifacts=Vec::new();
    for (field,count) in [("blocks","selected_blocks"),("outside_instructions","selected_outside_instructions")]{
        let Some(rows)=previous[field].as_array().filter(|rows|previous[count]==rows.len())else{return false;};
        for row in rows{
            if !matches!(row["status"].as_str(),Some("generated"|"reused"))||!row["artifact_sha256"].is_string(){return false;}
            let Some(path)=row["bitcode"].as_str()else{return false;};
            artifacts.push((path,row));
        }
    }
    if std::env::var("OLDFRAME_ARTIFACT_READ_ORDER").as_deref() != Ok("candidate") {
        artifacts.sort_unstable_by(|a,b| a.0.cmp(b.0));
    }
    let batches: Vec<_> = artifacts.chunks(64).collect();
    crate::ir_generation_cache::parallel_map_with_state(&batches,
        crate::ir_generation_cache::artifact_io_workers(workers), Vec::new, |buffer, batch| {
            if batch.iter().all(|(path,row)| artifact_matches_buffered(&output.join(path),row,buffer)) {
                Ok(())
            } else {
                Err("frontier artifact changed".into())
            }
        }).is_ok()
}

// A translator revision may change its identity without changing a single
// selected range. Match the exact current candidate keys and blocker metadata
// before reusing the complete previous inventory; all files are still hashed.
fn same_selection(previous: &Value, selection: &Selection<'_>, tool: &[u8]) -> bool {
    if previous["eligible_block_ranges"] != selection.eligible ||
        previous["excluded_block_ranges"] != selection.exclusions.len() ||
        previous["excluded_ranges"].as_array() != Some(&selection.exclusions) {
        return false;
    }
    for (field, candidates) in [("blocks", &selection.blocks), ("outside_instructions", &selection.outside)] {
        let Some(rows) = previous[field].as_array() else { return false; };
        if rows.len() != candidates.len() { return false; }
        for (row, candidate) in rows.iter().zip(candidates) {
            let key = candidate_key(tool, candidate);
            let relative = Path::new(&key[..2]).join(format!("{key}.bc"));
            if row["start"] != candidate.start || row["end"] != candidate.end ||
                row["sha256"] != key || row["bitcode"] != library_name(&relative) ||
                row["blockers"] != json!(candidate.blockers) {
                return false;
            }
        }
    }
    true
}

pub fn report(image:&[u8],index:Index,cache:Value,coverage:Value,remill:&Path,output:&Path,tool:&[u8],
    selection_key:&str,limit:usize,workers:usize,previous:Value,retry_failed:bool) -> Result<Value> {
    if coverage["executable_sha256"]!=index.executable_sha256 {return Err("coverage report belongs to a different executable".into());}
    if cache["executable_sha256"]!=index.executable_sha256 {return Err("semantic cache belongs to a different executable".into());}
    let started = std::time::Instant::now();
    let selection = select(image,&index,&cache,&coverage,limit,workers)?;
    let executable_sha256 = index.executable_sha256;
    // Selection borrows only executable bytes. Release the large JSON census
    // and analysis index before the potentially long artifact I/O phase.
    drop(cache);
    drop(coverage);
    drop(index.functions);
    eprintln!("Remill selection: {:.3}s; {} workers", started.elapsed().as_secs_f64(), workers);
    let mut reasons = BTreeMap::<&str,usize>::new();
    for row in &selection.exclusions {
        let names:BTreeSet<_> = row["owners"].as_array().unwrap().iter().filter_map(|row| row["reason"].as_str()).collect();
        for name in names {*reasons.entry(name).or_default()+=1;}
    }
    let mut previous = previous;
    if !retry_failed && previous["executable_sha256"] == executable_sha256 &&
        previous["remill_sha256"] == hex(tool) && same_selection(&previous, &selection, tool) {
        let old_key = previous["selection_key"].as_str().unwrap_or_default();
        let checked = std::time::Instant::now();
        if reusable(&previous, old_key, output, workers) {
            eprintln!("Remill timing: unchanged selection cached path; {} I/O workers; {:.3}s",
                crate::ir_generation_cache::artifact_io_workers(workers),checked.elapsed().as_secs_f64());
            previous["selection_key"] = json!(selection_key);
            previous["deferred_block_ranges"] = json!(selection.eligible - selection.blocks.len());
            previous["excluded_block_reasons"] = json!(reasons);
            previous["failed_blocks"] = json!(0);
            previous["failed_outside_instructions"] = json!(0);
            previous["reused_failures"] = json!(0);
            for (field, generated, reused, selected) in [
                ("blocks", "generated_blocks", "reused_blocks", "selected_blocks"),
                ("outside_instructions", "generated_outside_instructions", "reused_outside_instructions", "selected_outside_instructions")
            ] {
                for row in previous[field].as_array_mut().unwrap() { row["status"] = json!("reused"); }
                previous[generated] = json!(0);
                previous[reused] = previous[selected].clone();
            }
            previous["inventory_sha256"] = json!(inventory_digest(&previous));
            return Ok(previous);
        }
    }
    let valid_inventory=previous["inventory_sha256"]==inventory_digest(&previous);
    let known:BTreeMap<String,String>=if valid_inventory{
        ["blocks","outside_instructions"].iter()
            .flat_map(|field|previous[*field].as_array().into_iter().flatten())
            .filter(|row|matches!(row["status"].as_str(),Some("generated"|"reused")))
            .filter_map(|row|Some((row["sha256"].as_str()?.to_owned(),row["artifact_sha256"].as_str()?.to_owned()))).collect()
    }else{BTreeMap::new()};
    eprintln!("Remill timing: previous inventory valid {valid_inventory}; {} known artifacts", known.len());
    let failures:BTreeMap<String,(String,String)>=if !retry_failed&&valid_inventory&&previous["selection_key"]==selection_key{
        ["blocks","outside_instructions"].iter().flat_map(|field|previous[*field].as_array().into_iter().flatten())
            .filter(|row|row["status"]=="failed"&&row["failure_cacheable"]==true)
            .filter_map(|row|Some((row["failure_key"].as_str()?.to_owned(),(row["failure_context"].as_str()?.to_owned(),row["error"].as_str()?.to_owned())))).collect()
    }else{BTreeMap::new()};
    drop(previous);
    let lift_started = std::time::Instant::now();
    let blocks = lift_batch(remill,output,tool,&selection.blocks,workers,&known,&failures,retry_failed,"blocks")?;
    let outside = lift_batch(remill,output,tool,&selection.outside,workers,&known,&failures,retry_failed,"outside instructions")?;
    eprintln!("Remill timing: artifact reuse/lifting {:.3}s", lift_started.elapsed().as_secs_f64());
    let count = |rows:&[Value],status:&str| rows.iter().filter(|r| r["status"]==status).count();
    let cached_failures=blocks.iter().chain(&outside).filter(|row|row["failure_reused"]==true).count();
    Ok(json!({"executable_sha256":executable_sha256,"remill_sha256":hex(tool),"selection_key":selection_key,
        "selected_blocks":blocks.len(),"eligible_block_ranges":selection.eligible,"reused_failures":cached_failures,
        "deferred_block_ranges":selection.eligible-blocks.len(),"excluded_block_ranges":selection.exclusions.len(),
        "excluded_block_reasons":reasons,"generated_blocks":count(&blocks,"generated"),"reused_blocks":count(&blocks,"reused"),
        "failed_blocks":count(&blocks,"failed"),"selected_outside_instructions":outside.len(),
        "generated_outside_instructions":count(&outside,"generated"),"reused_outside_instructions":count(&outside,"reused"),
        "failed_outside_instructions":count(&outside,"failed"),"blocks":blocks,"outside_instructions":outside,
        "excluded_ranges":selection.exclusions}))
}

pub fn comparable(mut report:Value) -> Result<Value> {
    let map = report.as_object_mut().ok_or("invalid frontier report")?;
    for field in ["inventory_sha256","selection_key","elapsed_seconds","generated_blocks","reused_blocks",
        "generated_outside_instructions","reused_outside_instructions","reused_failures"] {map.remove(field);}
    for field in ["blocks","outside_instructions"] {
        for row in report[field].as_array_mut().ok_or("missing frontier rows")? {
            if matches!(row["status"].as_str(),Some("generated"|"reused")) {row["status"]=json!("available");}
            let fields=row.as_object_mut().ok_or("invalid frontier row")?;
            for field in ["artifact_sha256","failure_key","failure_cacheable","failure_reused","failure_context"]{fields.remove(field);}
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_selection_requires_exact_order_bytes_and_blockers() {
        let tool = b"fixture";
        let candidate = Candidate { priority: 0, start: 1, end: 2,
            blockers: BTreeSet::from(["fixture".into()]), body: &[0x90] };
        let key = candidate_key(tool, &candidate);
        let path = library_name(&Path::new(&key[..2]).join(format!("{key}.bc")));
        let selection = Selection { blocks: vec![candidate], outside: vec![], exclusions: vec![], eligible: 1 };
        let mut previous = json!({"eligible_block_ranges":1,"excluded_block_ranges":0,"excluded_ranges":[],
            "blocks":[{"start":1,"end":2,"blockers":["fixture"],"sha256":key,"bitcode":path}],
            "outside_instructions":[]});
        assert!(same_selection(&previous, &selection, tool));
        assert!(!same_selection(&previous, &selection, b"changed tool"));
        previous["blocks"][0]["blockers"] = json!(["different"]);
        assert!(!same_selection(&previous, &selection, tool));
    }

    #[test]
    fn durable_receipts_reject_corruption_and_wrong_identity(){
        let directory=crate::test_scratch("oldframe-remill-receipt");
        fs::create_dir_all(&directory).unwrap();
        let path=directory.join("entry.receipt.json");
        let payload=json!({"key":"abc","artifact_sha256":"valid"});
        write_receipt(&path,payload.clone()).unwrap();
        assert_eq!(read_receipt(&path,"abc"),Some(payload));
        assert!(read_receipt(&path,"def").is_none());
        let mut row:Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        row["payload"]["artifact_sha256"]=json!("damaged");
        fs::write(&path,serde_json::to_vec(&row).unwrap()).unwrap();
        assert!(read_receipt(&path,"abc").is_none());

    }

    #[test]
    fn old_or_moved_failure_receipts_are_not_reused(){
        let directory=crate::test_scratch("remill-failure-context");
        let tool=b"fixture";
        let candidate=Candidate{priority:0,start:1,end:2,blockers:BTreeSet::new(),body:&[0x90]};
        let key=candidate_key(tool,&candidate);
        let destination=directory.join(&key[..2]).join(format!("{key}.bc"));
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        let receipt=destination.with_extension("receipt.json");
        let temporary=destination.with_extension(format!("{}.tmp",std::process::id()));
        let context=failure_context(&destination,&temporary).unwrap();
        for previous in [Value::Null,json!("another output path")] {
            write_receipt(&receipt,json!({"key":key,"error":"old failure","failure_cacheable":true,"failure_context":previous})).unwrap();
            let result=lift_one(&directory.join("missing-tool"),&directory,tool,&candidate,&BTreeMap::new(),
                &BTreeMap::new(),false,&mut Vec::new()).unwrap();
            assert_eq!(result["failure_reused"],false);
        }
        if let Some(context)=context{
            write_receipt(&receipt,json!({"key":key,"error":"known failure","failure_cacheable":true,"failure_context":context})).unwrap();
            let result=lift_one(&directory.join("missing-tool"),&directory,tool,&candidate,&BTreeMap::new(),
                &BTreeMap::new(),false,&mut Vec::new()).unwrap();
            assert_eq!(result["failure_reused"],true);
        }
    }

    #[test]
    fn parallel_toolchain_hash_preserves_exact_serial_identity(){
        let root=crate::test_scratch("parallel-toolchain-digest");
        let files:Vec<_>=(0..17).map(|i|{
            let path=root.join(format!("{i:02}.bc"));
            fs::write(&path,vec![i as u8;2048+i*31]).unwrap();
            path
        }).collect();
        let mut expected=Sha256::new();
        for path in &files{
            expected.update(Sha256::digest(path.to_string_lossy().as_bytes()));
            expected.update(Sha256::digest(fs::read(path).unwrap()));
        }
        let expected:[u8;32]=expected.finalize().into();
        assert_eq!(ordered_toolchain_digest(&files,1).unwrap(),expected);
        assert_eq!(ordered_toolchain_digest(&files,12).unwrap(),expected);
        fs::write(&files[16],b"changed").unwrap();
        assert_ne!(ordered_toolchain_digest(&files,12).unwrap(),expected);
        fs::remove_file(&files[16]).unwrap();
        assert!(ordered_toolchain_digest(&files,12).is_err());
    }

    #[test]
    fn inventory_digest_preserves_array_serialization(){
        let report=json!({"selection_key":"key","eligible_block_ranges":2,"selected_blocks":1,
            "selected_outside_instructions":0,"excluded_block_ranges":1,"blocks":[{"start":1}],
            "outside_instructions":[],"excluded_ranges":[{"start":2}]});
        let old=json!([report["selection_key"],report["eligible_block_ranges"],report["selected_blocks"],
            report["selected_outside_instructions"],report["excluded_block_ranges"],report["blocks"],
            report["outside_instructions"],report["excluded_ranges"]]);
        assert_eq!(inventory_digest(&report),hex(&Sha256::digest(serde_json::to_vec(&old).unwrap())));
    }

    #[test]
    fn artifact_reuse_checks_header_and_recorded_digest(){
        let root=crate::test_scratch("oldframe-remill-artifact");
        fs::create_dir_all(&root).unwrap();
        let file=root.join("block.bc");
        fs::write(&file,b"invalid").unwrap();
        assert!(!artifact_matches(&file,&json!({})));
        fs::write(&file,b"BC\xc0\xdebody").unwrap();
        assert!(!artifact_matches(&file,&json!({})));
        let row=json!({"artifact_sha256":artifact_digest(&file).unwrap()});
        assert!(artifact_matches(&file,&row));
        fs::write(&file,b"BC\xc0\xdeother").unwrap();
        assert!(!artifact_matches(&file,&row));

    }

    #[test]
    fn batched_frontier_reuse_preserves_order_and_recovers_from_receipt() {
        let directory = crate::test_scratch("batched-frontier-reuse");
        let tool = b"fixture tool identity";
        let candidates: Vec<_> = (0..35).map(|i| Candidate {
            priority: 0, start: 0x401000 + i, end: 0x401001 + i,
            blockers: BTreeSet::from(["fixture".into()]), body: &[0x90]
        }).collect();
        let mut known = BTreeMap::new();
        for candidate in &candidates {
            let key = candidate_key(tool, candidate);
            let path = directory.join(&key[..2]).join(format!("{key}.bc"));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, b"BC\xc0\xdebody").unwrap();
            let digest = artifact_digest(&path).unwrap();
            write_receipt(&path.with_extension("receipt.json"),
                json!({"key":key,"artifact_sha256":digest})).unwrap();
            known.insert(key, digest);
        }
        let missing_lifter = directory.join("not-installed");
        let run = |known: &BTreeMap<String, String>, workers| lift_batch(
            &missing_lifter, &directory, tool, &candidates, workers, known, &BTreeMap::new(), false, "fixture").unwrap();
        let serial = run(&known, 1);
        assert_eq!(serial, run(&known, 4));
        assert_eq!(serial.len(), candidates.len());
        assert!(serial.iter().zip(&candidates).all(|(row, candidate)|
            row["start"] == candidate.start && row["status"] == "reused"));
        // An incorrect inventory digest must fall back to independent receipts.
        let key = candidate_key(tool, &candidates[10]);
        known.insert(key, "invalid".into());
        assert_eq!(serial, run(&known, 4));
    }

    #[test]
    fn duplicate_ranges_merge_priority_and_blockers() {
        let mut candidates = Candidates::new();
        for (priority,form) in [(2,"a"),(1,"b")] {
            insert(&mut candidates,Candidate{priority,start:1,end:2,blockers:BTreeSet::from([form.to_owned()]),body:&[0x90]}).unwrap();
        }
        let result = ordered(candidates);
        assert_eq!(result[0].priority,1);
        assert_eq!(result[0].blockers,BTreeSet::from(["a".into(),"b".into()]));
        assert_eq!(outside_addresses(&[1,2,3,4,5],&[(1,3),(2,4)]),vec![4,5]);
    }

    #[test]
    fn frontier_selects_exact_unsupported_bytes_and_empty_ranges() {
        let mut image = crate::pe::tests::fixture();
        image[0x200..0x208].copy_from_slice(&[0xc3,0xdd,0x05,0x78,0x56,0x34,0x12,0x90]);
        let index:Index = serde_json::from_value(json!({"executable_sha256":"fixture","functions":[
            {"start":0x401000,"instruction_deltas":"AAIM","basic_blocks":[[0,1,[]],[7,7,[]]]},
            {"start":0x401000,"instruction_deltas":"AAIM","basic_blocks":[[0,1,[]],[7,7,[]]]}
        ]})).unwrap();
        let cache = json!({"functions":{"4198400":{"result":{"block_statuses":["fully_supported","blocked"],"unsupported":{"fld mem:8":1}}}}});
        let coverage = json!({"unsupported_forms":[{"form":"fld mem:8"}]});
        let selected = select(&image,&index,&cache,&coverage,0,1).unwrap();
        let parallel = select(&image,&index,&cache,&coverage,0,4).unwrap();
        assert_eq!(selected.blocks, parallel.blocks);
        assert_eq!(selected.outside, parallel.outside);
        assert_eq!(selected.exclusions, parallel.exclusions);
        assert_eq!(selected.eligible, parallel.eligible);
        assert_eq!(selected.eligible,0);
        assert_eq!(selected.exclusions[0]["owners"][0]["reason"],"no_indexed_instructions");
        assert_eq!(selected.outside.len(),1);
        assert_eq!(selected.outside[0].body,&image[0x201..0x207]);
        assert_eq!(selected.outside[0].blockers,BTreeSet::from(["fld mem:8".into()]));
    }
}
