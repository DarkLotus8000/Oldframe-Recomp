//! Generate dependency-selected IR shards and retain unresolved evidence.
use crate::{bulk_translation,coverage::{address,decode,Index},executable_gaps::Decoder,native_lower,
    pe::{self,FileMappings},remill_frontier::outside_addresses,semantic::{self,Instruction,OperandKind},
    winapi_abi::library_name,worklist,write_report};
use serde::{Deserialize,Serialize};
use serde_json::{json,Map,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path,sync::atomic::{AtomicUsize,Ordering},thread,
    fmt::Write};

type Result<T> = std::result::Result<T,Box<dyn std::error::Error>>;
type WorkerResult<T> = std::result::Result<T,String>;
type Task<'a> = (&'a Value,&'a [Value]);
type Tasks<'a> = BTreeMap<u64,Vec<Task<'a>>>;
type Counts = BTreeMap<String,usize>;

fn digest(data:&[u8]) -> String {format!("{:x}",Sha256::digest(data))}
fn content(value:&impl Serialize) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for byte in crate::report_cache::json_digest(value).unwrap() {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}
fn number(row:&Value,key:&str) -> u64 {row[key].as_u64().unwrap_or_default()}
fn inc(counts:&mut Counts,key:&str,value:usize) {
    if let Some(count)=counts.get_mut(key){*count+=value;}else{counts.insert(key.to_owned(),value);}
}

fn read(path:&Path) -> Result<Value> {Ok(serde_json::from_slice(&fs::read(path)?)?)}

fn write_bytes(path:&Path,bytes:&[u8]) -> std::io::Result<bool> {
    if crate::file_matches(path, bytes) { return Ok(false); }
    fs::write(path,bytes)?;
    Ok(true)
}

fn sidecar(path:&Path,rows:&[Value],optional:bool) -> Result<Option<String>> {
    if optional && rows.is_empty() {
        if path.exists() {fs::remove_file(path)?;}
        Ok(None)
    } else {
        let mut bytes=serde_json::to_vec(rows)?;
        bytes.push(b'\n');
        write_bytes(path,&bytes)?;
        Ok(Some(digest(&bytes)))
    }
}

fn lower_instruction(instruction:&Instruction,pc:u64,imports:&[u32]) -> Option<Value> {
    let op=instruction.mnemonic.as_str();
    if semantic::control(op)&&instruction.prefix.contains(&0x66){return None;}
    let operands=&instruction.operands;
    if op=="ret" {
        let pop=operands.first().and_then(|o|if let OperandKind::Immediate(v)=o.kind {Some(v)} else {None}).unwrap_or_default();
        return Some(json!(["ret",pop]));
    }
    if op=="int3" {return Some(json!(["trap","int3"]));}
    if semantic::control(op) {
        if operands.len()==1 {
            match &operands[0].kind {
                OperandKind::Immediate(v)=>return Some(json!([op,v])),
                OperandKind::Memory{base,index,segment,disp,..} if matches!(op,"call"|"jmp") &&
                    base.is_empty() && index.is_empty() && segment.is_empty() && imports.binary_search(&(*disp as u32)).is_ok()=>
                    return Some(json!(["import",op,*disp as u32])),
                _=>{}
            }
        }
        return Some(json!(["unresolved",op,instruction.operands_text]));
    }
    let mut result=vec![json!("rust")];
    result.extend(semantic::translate(instruction,pc)?.into_iter().map(Value::String));
    Some(json!(result))
}

fn block(row:&Value,root:u64) -> WorkerResult<(u64,u64,Vec<u64>)> {
    let start=address(root,row[0].as_i64().ok_or("missing block start")?)?;
    let end=address(root,row[1].as_i64().ok_or("missing block end")?)?;
    let successors=row[2].as_array().ok_or("missing successors")?.iter().map(|delta|
        address(root,delta.as_i64().ok_or("invalid successor delta")?)).collect::<WorkerResult<Vec<_>>>()?;
    Ok((start,end,successors))
}

fn indices(addresses:&[u64],start:u64,end:u64) -> std::ops::Range<usize> {
    let first=addresses.partition_point(|&pc|pc<start);
    let last=first+addresses[first..].partition_point(|&pc|pc<end);
    first..last
}

fn function_addresses(function:&Value) -> WorkerResult<Vec<u64>> {
    decode(function["instruction_deltas"].as_str().ok_or("missing instruction deltas")?,number(function,"start"))
}

fn render_function(out: &mut String, task:Task<'_>,mapped:&FileMappings<'_>,imports:&[u32],decoder:&mut Decoder) -> WorkerResult<[usize;5]> {
    let (function,statuses)=task;
    let root=number(function,"start");
    let addresses=function_addresses(function)?;
    let blocks=function["basic_blocks"].as_array().ok_or("missing basic blocks")?;
    if statuses.len()!=blocks.len() {return Err(format!("stale block statuses at {root:#x}"));}
    let empty=json!([]);
    let callees=function.get("direct_callees").unwrap_or(&empty);
    write!(out, "[{root},{callees},[").unwrap();
    let mut counts=[0usize,0,0,0,1];
    for (row,status) in blocks.iter().zip(statuses) {
        if status=="blocked" {continue;}
        let (start,end,successors)=block(row,root)?;
        if counts[0]>0 {out.push(',');}
        counts[0]+=1;
        counts[2]+=usize::from(status=="supported_with_unresolved_exit");
        counts[3]+=usize::from(status=="translated_trap");
        write!(out,"[{start},{end},{status},{},[",json!(successors)).unwrap();
        for (i,&pc) in addresses[indices(&addresses,start,end)].iter().enumerate() {
            if i>0 {out.push(',');}
            let body=mapped.address_bytes(pc);
            if let Some(row)=native_lower::lower(body,pc,imports) {
                native_lower::json_instruction(out,pc,&row).ok_or("invalid native IR")?;
            } else {
                counts[4]=0;
                let instruction=decoder.decode_detail(body,pc)?.ok_or_else(||format!("indexed instruction no longer decodes at {pc:#x}"))?;
                let lowered=lower_instruction(&instruction,pc,imports).ok_or_else(||format!("unsupported instruction {} at {pc:#x}",instruction.mnemonic))?;
                write!(out,"[{pc},{},{}]",instruction.size,lowered).unwrap();
            }
            counts[1]+=1;
        }
        out.push_str("]]");
    }
    out.push_str("]]");
    Ok(counts)
}

fn emit_shard(batch:&[Task<'_>],mapped:&FileMappings<'_>,imports:&[u32],path:&Path,key:&str,decoder:&mut Decoder,
    text: &mut String, offsets: &mut Vec<(u64,usize,usize)>) -> WorkerResult<(Value,bool)> {
    let mut counts=[0usize;5];
    // Render directly into the shard, avoiding a separate allocation and
    // copy for every function (including very large individual functions).
    text.clear();
    text.push('[');
    offsets.clear();
    offsets.reserve(batch.len());
    for (i, &task) in batch.iter().enumerate() {
        if i > 0 { text.push(','); }
        let start = text.len();
        let n = render_function(text, task, mapped, imports, decoder)?;
        offsets.push((number(task.0, "start"), start, text.len() - start));
        for (total,n) in counts.iter_mut().zip(n) {*total+=n;}
    }
    text.push_str("]\n");
    let bytes = text.as_bytes();
    let changed=write_bytes(path,bytes).map_err(|e|e.to_string())?;
    let index=crate::ir_shards::offset_index(offsets);
    write_bytes(&path.with_extension("idx"),&index).map_err(|e|e.to_string())?;
    Ok((json!({"key":key,"sha256":digest(bytes),"offset_index_sha256":digest(&index),"functions":batch.len(),"blocks":counts[0],
        "instructions":counts[1],"unresolved":counts[2],"traps":counts[3],"native_functions":counts[4]}),changed))
}

fn remill(path:&Path,manifest:&Value,field:&str,workers:usize) -> Result<Vec<Value>> {
    let mut selected:Vec<_>=manifest[field].as_array().into_iter().flatten()
        .filter(|row|row["status"]!="failed").enumerate().collect();
    if selected.is_empty(){return Ok(vec![]);}
    if std::env::var("OLDFRAME_ARTIFACT_READ_ORDER").as_deref()!=Ok("candidate") {
        selected.sort_unstable_by(|a,b| a.1["bitcode"].as_str().cmp(&b.1["bitcode"].as_str()));
    }
    let directory=path.parent().unwrap_or(Path::new("."));
    let batches:Vec<_>=selected.chunks(64).collect();
    let results=crate::ir_generation_cache::parallel_map_with_state(&batches,
        crate::ir_generation_cache::artifact_io_workers(workers),Vec::new,|buffer,batch|{
        let mut rows=Vec::with_capacity(batch.len());
        for &(position,row) in *batch{
            let bitcode=directory.join(row["bitcode"].as_str().ok_or("missing bitcode path")?);
            if !crate::remill_frontier::artifact_matches_buffered(&bitcode,row,buffer){
                return Err(format!("missing Remill bitcode for {:#x}",number(row,"start")));
            }
            rows.push((position,json!({"start":row["start"],"end":row["end"],"blockers":row["blockers"],
                "status":"remill_generated_unverified","bitcode":library_name(&bitcode),"cache_key":row["sha256"]})));
        }
        Ok(rows)
    })?;
    let mut rows:Vec<_>=results.into_iter().flatten().collect();
    rows.sort_unstable_by_key(|(position,_)|*position);
    Ok(rows.into_iter().map(|(_,row)|row).collect())
}

fn contracts(path:&Path,sha:&str) -> Result<Vec<Value>> {
    if !path.is_file() {return Ok(vec![]);}
    let report=read(path)?;
    if report["warframe_sha256"]!=sha {return Err("cross-version matches belong to a different executable".into());}
    Ok(report["matches"].as_array().into_iter().flatten().map(|row|
        json!({"warframe_start":row["warframe_start"],"ee_name":row["ee_name"],"ee_signature":row["ee_signature"],
            "status":"exact_byte_validated_evidence"})).collect())
}

fn bindings(path:&Path,sha:&str) -> Result<Vec<Value>> {
    if !path.is_file() {return Ok(vec![]);}
    let report=read(path)?;
    if report["executable_sha256"]!=sha {return Err("WinAPI bindings belong to a different executable".into());}
    Ok(report["bindings"].as_array().ok_or("missing bindings")?.clone())
}

fn bounds(row:&Value) -> (u64,u64) {(number(row,"start"),number(row,"end"))}

fn blocked_worklist(tasks:&Tasks<'_>,remill:&[Value]) -> WorkerResult<(Vec<Value>,Value)> {
    let available:BTreeMap<_,_>=remill.iter().map(|row|(bounds(row),row)).collect();
    let mut rows=BTreeMap::<(u64,u64),Vec<Value>>::new();
    for &(function,statuses) in tasks.values().flatten() {
        if !statuses.iter().any(|status|status=="blocked") {continue;}
        let root=number(function,"start");
        let addresses=function_addresses(function)?;
        for (row,status) in function["basic_blocks"].as_array().ok_or("missing basic blocks")?.iter().zip(statuses) {
            if status!="blocked" {continue;}
            let (start,end,successors)=block(row,root)?;
            rows.entry((start,end)).or_default().push(json!({"function":root,"successors":successors,
                "instruction_count":indices(&addresses,start,end).len()}));
        }
    }
    let unmatched=available.keys().filter(|key|!rows.contains_key(*key)).count();
    let mut result=Vec::new();
    let (mut matched,mut instances,mut matched_instances,mut matched_instructions)=(0,0,0,0u64);
    for ((start,end),mut owners) in rows {
        owners.sort_by_key(|row|number(row,"function"));
        instances+=owners.len();
        let mut row=json!({"start":start,"end":end,"owners":owners,"status":"blocked"});
        if let Some(remill)=available.get(&(start,end)) {
            row["status"]=json!("remill_generated_unverified");
            row["remill_cache_key"]=remill["cache_key"].clone();
            matched+=1;
            matched_instances+=owners.len();
            matched_instructions+=owners.iter().map(|row|number(row,"instruction_count")).sum::<u64>();
        }
        result.push(row);
    }
    let summary=json!({"unique_blocked_ranges":result.len(),"remill_matched_block_ranges":matched,
        "remaining_blocked_ranges":result.len()-matched,"remill_unmatched_ranges":unmatched,"blocked_block_instances":instances,
        "remill_matched_block_instances":matched_instances,"remill_matched_instruction_instances":matched_instructions});
    Ok((result,summary))
}

fn outside(tasks:&Tasks<'_>,mapped:&FileMappings<'_>,imports:&[u32],remill:&[Value]) -> WorkerResult<(Vec<Value>,Counts)> {
    let available:BTreeMap<_,_>=remill.iter().map(|row|(bounds(row),row)).collect();
    let mut decoder=Decoder::with_details()?;
    let mut result=Vec::new();
    let mut counts=Counts::new();
    for &(function,_) in tasks.values().flatten() {
        let root=number(function,"start");
        let addresses=function_addresses(function)?;
        let ranges=function["basic_blocks"].as_array().ok_or("missing blocks")?.iter().map(|row| {
            let (start,end,_)=block(row,root)?;
            Ok((start,end))
        }).collect::<WorkerResult<Vec<_>>>()?;
        for pc in outside_addresses(&addresses,&ranges) {
            let mut row=json!({"function":root,"address":pc});
            let status=if let Some(instruction)=decoder.decode_detail(mapped.address_bytes(pc),pc)? {
                row["size"]=json!(instruction.size);
                row["mnemonic"]=json!(instruction.mnemonic);
                row["operands"]=json!(instruction.operands_text);
                if let Some(lowered)=lower_instruction(&instruction,pc,imports) {
                    let status=match lowered[0].as_str() {
                        Some("unresolved")=>"unresolved_control",Some("trap")=>"translated_trap",_=>"generated_unverified",
                    };
                    row["ir"]=lowered;
                    status
                } else if let Some(remill)=available.get(&(pc,pc+instruction.size as u64)) {
                    row["remill"]=(**remill).clone();
                    "remill_generated_unverified"
                } else {"unsupported"}
            } else {"decode_failure"};
            row["status"]=json!(status);
            inc(&mut counts,status,1);
            result.push(row);
        }
    }
    result.sort_by_key(|row|(number(row,"address"),number(row,"function")));
    Ok((result,counts))
}

pub struct Inputs<'a> {
    pub image:&'a [u8],
    pub index:&'a Value,
    pub index_sha256:&'a str,
    pub cache:&'a Value,
    pub output:&'a Path,
    pub remill_manifest:&'a Path,
    pub donor_matches:&'a Path,
    pub winapi_manifest:&'a Path,
    pub seeds:&'a [u64],
    pub limit:Option<usize>,
    pub workers:usize,
}

pub fn default_output(seeds:&[u64],limit:Option<usize>)->std::path::PathBuf{
    if seeds.is_empty()&&limit.is_none(){return crate::logging::native_path("target/translation-ir");}
    let key=content(&json!([seeds,limit]));
    crate::logging::native_path("target/translation-ir-focused").join(&key[..16])
}

fn previous_in_scope(output:&Path,seeds:&[u64],limit:Option<usize>)->Result<Value>{
    let manifest=output.join("manifest.json");
    if manifest.exists(){
        let previous=read(&manifest)?;
        if previous["seeds"]!=json!(seeds)||previous["function_limit"]!=json!(limit){
            return Err(format!("IR output {} belongs to a different generation scope; use a separate --output",output.display()).into());
        }
        return Ok(previous);
    }else if (!seeds.is_empty()||limit.is_some())&&output.is_dir(){
        for entry in fs::read_dir(output)?{
            let name=entry?.file_name();
            if name.to_str().is_some_and(|v|v.starts_with("shard_")&&v.ends_with(".json")){
                return Err("existing IR shards have no scope manifest; use a separate --output for focused generation".into());
            }
        }
    }
    Ok(Value::Null)
}

pub fn validate_output_scope(output:&Path,seeds:&[u64],limit:Option<usize>)->Result<()>{
    previous_in_scope(output,seeds,limit).map(|_|())
}

// Validate a complete semantic cache exactly once. Only this wrapper can
// bypass the redundant per-function hashes in the private generator.
pub fn generate_if_current(input:Inputs<'_>) -> Result<Option<Value>> {
    if !bulk_translation::cache_current(input.index,input.cache){return Ok(None);}
    generate_inner(input,true).map(Some)
}

pub fn generate(input:Inputs<'_>) -> Result<Value> {
    generate_inner(input,false)
}

fn generate_inner(input:Inputs<'_>,validated_cache:bool) -> Result<Value> {
    let Inputs{image,index,index_sha256,cache,output,remill_manifest,donor_matches,winapi_manifest,seeds,limit,workers}=input;
    let previous=previous_in_scope(output,seeds,limit)?;
    let sha=digest(image);
    let translator=bulk_translation::translator_digest();
    if index["executable_sha256"]!=sha {return Err("analysis index belongs to a different executable".into());}
    if cache["executable_sha256"]!=sha || cache["translator_sha256"]!=translator {
        return Err("regenerate semantic cache with oldframe-bulk-translation".into());
    }
    let typed=Index::deserialize(index)?;
    let functions:BTreeMap<_,_>=index["functions"].as_array().ok_or("missing functions")?.iter().map(|row|(number(row,"start"),row)).collect();
    let defaults:Vec<_>=functions.keys().copied().collect();
    let plan=worklist::plan(&typed,if seeds.is_empty(){&defaults}else{seeds},&BTreeSet::new(),limit);
    let import_slots=pe::import_slots(image)?;
    let imports:Vec<_>=import_slots.iter().map(|&pc|pc as u32).collect();
    let (import_dependencies,missing_dependencies):(Vec<_>,Vec<_>)=plan.missing.iter().copied().partition(|pc|import_slots.contains(pc));
    // The dependency plan owns its results. Do not retain the duplicate typed
    // analysis index while validating and rendering the complete IR inventory.
    drop(typed);
    let mut tasks=Tasks::new();
    // Validate independent function receipts in parallel, retaining plan order.
    let batches:Vec<_>=plan.work.chunks(128).collect();
    let validated=crate::ir_generation_cache::parallel_map_with_state(&batches,workers,Vec::new,|buffer,roots|{
        let mut batch=Vec::with_capacity(roots.len());
        for &root in *roots{
            let function=functions[&root];
            let cached=&cache["functions"][root.to_string().as_str()];
            let statuses=cached["result"]["block_statuses"].as_array().ok_or("missing cached block statuses")?;
            if !validated_cache && !bulk_translation::current_function_entry(cached,function,buffer){
                return Err(format!("regenerate semantic cache for {root:#x}"));
            }
            batch.push((root,(function,statuses.as_slice())));
        }
        Ok(batch)
    })?;
    for (root,task) in validated.into_iter().flatten(){
        tasks.entry(root>>16).or_default().push(task);
    }
    let remill_inventory=if remill_manifest.is_file(){
        let manifest=read(remill_manifest)?;
        if manifest["executable_sha256"]!=sha{return Err("Remill manifest belongs to a different executable".into());}
        manifest
    }else{Value::Null};
    let remill_blocks=remill(remill_manifest,&remill_inventory,"blocks",workers)?;
    let remill_instructions=remill(remill_manifest,&remill_inventory,"outside_instructions",workers)?;
    drop(remill_inventory);
    let contracts=contracts(donor_matches,&sha)?;
    let bindings=bindings(winapi_manifest,&sha)?;
    let (blocked,blocked_summary)=blocked_worklist(&tasks,&remill_blocks)?;
    let mapped=FileMappings::new(image)?;
    let identity=content(&json!([sha,translator,include_str!("translation_ir.rs")]));
    fs::create_dir_all(output)?;
    let mut shard_inputs=Map::new();
    let mut jobs=Vec::new();
    let mut expected=BTreeSet::new();
    // Each shard's key and file hashes are independent. Bound concurrent
    // disk reads separately from CPU-heavy shard rendering.
    let batches:Vec<_>=tasks.iter().collect();
    let checks=crate::ir_generation_cache::parallel_map_with_state(&batches,crate::ir_generation_cache::artifact_io_workers(workers),||[0;65536],|buffer,&(shard,batch)|{
        let name=format!("shard_{shard:04x}.json");
        // Both digests were independently verified above. They bind the full
        // function row and its semantic result (including block statuses).
        // Hash this compact inventory instead of serializing the same large
        // index records again for each shard.
        let inputs: Vec<_> = batch.iter().map(|(function, _)| {
            let row = &cache["functions"][number(function, "start").to_string().as_str()];
            (&row["content_sha256"], &row["result_sha256"])
        }).collect();
        let key=content(&(&identity,inputs));
        let old=&previous["shard_inputs"][&name];
        let path=output.join(&name);
        let hit = old["key"] == key &&
            old["sha256"].as_str().is_some_and(|expected| crate::report_cache::file_digest_matches_buffered(&path, expected,buffer)) &&
            old["offset_index_sha256"].as_str().is_some_and(|expected|
                crate::report_cache::file_digest_matches_buffered(&path.with_extension("idx"), expected,buffer));
        Ok((name,key,batch,hit))
    })?;
    for (name,key,batch,hit) in checks{
        expected.insert(name.clone());
        if hit{shard_inputs.insert(name.clone(),previous["shard_inputs"][&name].clone());}
        else{jobs.push((name,key,batch));}
    }
    jobs.sort_by_key(|(_,_,batch)|std::cmp::Reverse(batch.iter().map(|(function,_)|number(function,"instruction_count")).sum::<u64>()));
    let cursor=AtomicUsize::new(0);
    let results=thread::scope(|scope| {
        let mut handles=Vec::new();
        for _ in 0..workers.max(1).min(jobs.len()) {
            let (cursor,jobs,mapped,imports)=(&cursor,&jobs,&mapped,&imports);
            handles.push(scope.spawn(move || -> WorkerResult<Vec<(String,Value,bool)>> {
                let mut decoder=Decoder::with_details()?;
                let mut results=Vec::new();
                let mut text = String::new();
                let mut offsets = Vec::new();
                loop {
                    let i=cursor.fetch_add(1,Ordering::Relaxed);
                    let Some((name,key,batch))=jobs.get(i) else {break;};
                    let (row,changed)=emit_shard(batch,mapped,imports,&output.join(name),key,&mut decoder,&mut text,&mut offsets)?;
                    // Keep typical scratch allocations, but release exceptional
                    // large shards before processing the smaller tail.
                    if text.capacity() > 8 * 1024 * 1024 { text = String::new(); }
                    results.push((name.clone(),row,changed));
                }
                Ok(results)
            }));
        }
        let mut results=Vec::new();
        for handle in handles {results.extend(handle.join().map_err(|_|"IR worker panicked")??);}
        Ok::<_,String>(results)
    })?;
    let mut changed=0;
    for (name,row,modified) in results {shard_inputs.insert(name,row);changed+=usize::from(modified);}
    for entry in fs::read_dir(output)? {
        let entry=entry?;
        let name=entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("shard_") && name.ends_with(".json") && !expected.contains(&name) {fs::remove_file(entry.path())?;}
    }
    let outside_path=output.join("outside_flowchart.json");
    let outside_key=content(&json!([identity,shard_inputs.values().map(|row|&row["key"]).collect::<Vec<_>>(),remill_instructions]));
    let cached_outside = (previous["outside_cache"]["key"] == outside_key)
        .then(|| fs::read(&outside_path).ok()).flatten()
        .filter(|bytes| previous["outside_cache"]["sha256"].as_str().is_some_and(|expected|
            crate::report_cache::digest_matches(bytes, expected)))
        .and_then(|bytes| serde_json::from_slice::<Vec<Value>>(&bytes).ok());
    let outside_reused = cached_outside.is_some();
    let (outside,outside_counts)=if let Some(rows)=cached_outside{
        let mut counts=Counts::new();
        for row in &rows{inc(&mut counts,row["status"].as_str().ok_or("missing outside instruction status")?,1);}
        (rows,counts)
    }else{outside(&tasks,&mapped,&imports,&remill_instructions)?};
    for (name,rows,optional) in [
        ("remill_blocks.json",&remill_blocks,true),("cross_version_contracts.json",&contracts,true),
        ("winapi_bindings.json",&bindings,true),("blocked_blocks.json",&blocked,false)
    ] {let _ = sidecar(&output.join(name),rows,optional)?;}
    let outside_sha256 = if outside_reused {
        // The existing file was already fully hashed and parsed above.
        previous["outside_cache"]["sha256"].as_str().unwrap().to_owned()
    } else {
        sidecar(&outside_path, &outside, false)?.ok_or("missing outside sidecar digest")?
    };
    let sum=|key:&str|shard_inputs.values().map(|row|number(row,key)).sum::<u64>();
    let mut manifest=json!({"executable_sha256":sha,"analysis_index_sha256":index_sha256,"translator_sha256":translator,"ir_generator_sha256":digest(include_bytes!("translation_ir.rs")),"seeds":seeds,"function_limit":limit,"planned_functions":plan.work.len(),
        "generated_functions":sum("functions"),"native_rendered_functions":sum("native_functions"),"generated_blocks":sum("blocks"),
        "generated_instruction_instances":sum("instructions"),"generated_unresolved_exit_blocks":sum("unresolved"),"generated_trap_blocks":sum("traps"),
        "remill_generated_unverified_blocks":remill_blocks.len(),"remaining_nonempty_blocked_ranges":blocked.iter().filter(|row|
            row["status"]=="blocked" && number(row,"start")<number(row,"end")).count(),
        "outside_flowchart_instruction_instances":outside.len(),"outside_flowchart_statuses":outside_counts,
        "remill_manifest":if remill_blocks.is_empty(){None}else{Some(library_name(remill_manifest))},
        "exact_cross_version_contracts":contracts.len(),"winapi_binding_records":bindings.len(),"dependency_cycles":plan.cycles,
        "missing_dependencies":missing_dependencies,"import_dependencies":import_dependencies,"shards":shard_inputs.len(),"shard_inputs":shard_inputs});
    manifest["outside_cache"]=json!({"key":outside_key,"sha256":outside_sha256});
    manifest.as_object_mut().unwrap().extend(blocked_summary.as_object().unwrap().clone());
    write_report(&output.join("manifest.json"),&manifest)?;
    manifest["changed_shards"]=json!(changed);
    manifest["reused_shards"]=json!(expected.len()-jobs.len());
    // Regenerated shards can be byte-identical and require no disk rewrite.
    manifest["unchanged_regenerated_shards"]=json!(jobs.len()-changed);
    Ok(manifest)
}

pub fn validate_manifest(manifest:&Value,sha:&str)->Result<()>{
    if manifest["executable_sha256"]!=sha{return Err("IR manifest has missing or different executable identity; regenerate IR".into());}
    if manifest["translator_sha256"]!=bulk_translation::translator_digest()||manifest["ir_generator_sha256"]!=digest(include_bytes!("translation_ir.rs")){
        return Err("IR manifest has stale translator or generator identity; regenerate IR".into());
    }
    Ok(())
}

pub fn validate_index_identity(manifest:&Value,index:&Path)->Result<()>{
    if !manifest["analysis_index_sha256"].as_str().is_some_and(|expected|
        crate::report_cache::file_digest_matches(index, expected)){
        return Err("IR manifest belongs to a different analysis index; regenerate IR".into());
    }
    Ok(())
}

pub fn compare(reference:&Path,output:&Path) -> Result<()> {
    let mut a=read(&reference.join("manifest.json"))?;
    let mut b=read(&output.join("manifest.json"))?;
    // Check both actual shard contents and their recorded hashes.
    let shards=a["shard_inputs"].as_object().ok_or("missing reference shards")?.keys().cloned().collect::<Vec<_>>();
    for name in shards {
        let expected=fs::read(reference.join(&name))?;
        let actual=fs::read(output.join(&name))?;
        if a["shard_inputs"][&name]["sha256"]!=digest(&expected) || b["shard_inputs"][&name]["sha256"]!=digest(&actual) {
            return Err(format!("shard digest mismatch: {name}").into());
        }
        if expected!=actual {
            let x:Value=serde_json::from_slice(&expected)?;
            let y:Value=serde_json::from_slice(&actual)?;
            let x=x.as_array().ok_or("invalid reference shard")?;
            let y=y.as_array().ok_or("invalid Rust shard")?;
            if let Some(i)=x.iter().zip(y).position(|(a,b)|a!=b) {
                eprintln!("First differing function in {name}: reference {:#x}, Rust {:#x}",x[i][0].as_u64().unwrap_or_default(),y[i][0].as_u64().unwrap_or_default());
                if let (Some(a),Some(b))=(x[i][2].as_array(),y[i][2].as_array()) {
                    if let Some(j)=a.iter().zip(b).position(|(a,b)|a!=b) {
                        eprintln!("First differing block: reference {}, Rust {}",a[j],b[j]);
                    }
                }
            }
            return Err(format!("IR shard byte mismatch: {name}").into());
        }
    }
    for manifest in [&mut a,&mut b] {
        manifest.as_object_mut().ok_or("invalid IR manifest")?.remove("outside_cache");
        for row in manifest["shard_inputs"].as_object_mut().ok_or("missing shard inputs")?.values_mut() {
            let row=row.as_object_mut().ok_or("invalid shard row")?;
            row.remove("key");
            row.remove("offset_index_sha256");
        }
    }
    if a!=b {
        let fields:BTreeSet<_>=a.as_object().unwrap().keys().chain(b.as_object().unwrap().keys()).collect();
        return Err(format!("IR manifest differs in {:?}",fields.into_iter().filter(|field|a[*field]!=b[*field]).collect::<Vec<_>>()).into());
    }
    for name in ["remill_blocks.json","cross_version_contracts.json","winapi_bindings.json","blocked_blocks.json","outside_flowchart.json"] {
        let (a,b)=(reference.join(name),output.join(name));
        if a.exists()!=b.exists() || (a.exists() && read(&a)?!=read(&b)?) {
            return Err(format!("IR sidecar differs: {name}").into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ir_manifest_requires_current_executable_and_translator(){
        let manifest=json!({"executable_sha256":"a","translator_sha256":bulk_translation::translator_digest(),
            "ir_generator_sha256":digest(include_bytes!("translation_ir.rs"))});
        assert!(validate_manifest(&manifest,"a").is_ok());
        assert!(validate_manifest(&manifest,"b").is_err());
        assert!(validate_manifest(&Value::Null,"a").is_err());
        let mut stale=manifest;
        stale["translator_sha256"]=json!("old");
        assert!(validate_manifest(&stale,"a").is_err());
    }

    #[test]
    fn focused_scope_cannot_replace_full_output(){
        let root=crate::test_scratch("oldframe-ir-scope");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("manifest.json"),br#"{"seeds":[],"function_limit":null}"#).unwrap();
        assert!(validate_output_scope(&root,&[],None).is_ok());
        assert!(validate_output_scope(&root,&[0x401000],Some(1)).is_err());
        assert!(validate_output_scope(&root,&[],Some(1)).is_err());
        assert_ne!(default_output(&[],None),default_output(&[0x401000],None));
        assert_ne!(default_output(&[1],Some(1)),default_output(&[1],Some(2)));
        fs::remove_file(root.join("manifest.json")).unwrap();
        fs::write(root.join("shard_0040.json"),"[]").unwrap();
        assert!(validate_output_scope(&root,&[1],None).is_err());

    }

    #[test]
    fn fallback_ir_preserves_control_and_native_rendered_flag() {
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x208].copy_from_slice(&[0x64,0xa1,0,0,0,0,0xc3,0xcc]);
        let mapped=FileMappings::new(&image).unwrap();
        let mut decoder=Decoder::with_details().unwrap();
        let function=json!({"start":0x401000,"instruction_deltas":"AAwC","basic_blocks":[[0,7,[]],[7,8,[]]]});
        let statuses=[json!("fully_supported"),json!("translated_trap")];
        let mut text = String::new();
        let counts = render_function(&mut text, (&function,&statuses),&mapped,&[],&mut decoder).unwrap();
        let row:Value=serde_json::from_str(&text).unwrap();
        assert_eq!(row[2][0][4][0],json!([0x401000,6,["rust","r.eax = m.read32(m.fs_base);"]]));
        assert_eq!(row[2][1][4][0],json!([0x401007,1,["trap","int3"]]));
        assert_eq!(counts,[2,3,0,1,0]);

        // Appending a second function must leave byte offsets and serialized
        // rows identical to rendering each function on its own.
        let mut shard = String::from("[");
        let start = shard.len();
        render_function(&mut shard, (&function,&statuses),&mapped,&[],&mut decoder).unwrap();
        assert_eq!(&shard[start..], text);
        shard.push(',');
        let start = shard.len();
        render_function(&mut shard, (&function,&statuses),&mapped,&[],&mut decoder).unwrap();
        assert_eq!(&shard[start..], text);
        shard.push_str("]\n");
        assert_eq!(serde_json::from_str::<Value>(&shard).unwrap(), json!([row,row]));
    }

    #[test]
    fn blocked_worklist_preserves_owners_and_exact_ranges() {
        let a=json!({"start":10,"instruction_deltas":"AAI=","basic_blocks":[[0,3,[]]]});
        let b=json!({"start":9,"instruction_deltas":"AgI=","basic_blocks":[[1,4,[]]]});
        let statuses=[json!("blocked")];
        let tasks=Tasks::from([(0,vec![(&a,statuses.as_slice()),(&b,statuses.as_slice())])]);
        let remill=vec![json!({"start":10,"end":13,"cache_key":"exact"}),json!({"start":10,"end":14,"cache_key":"wrong"})];
        let (rows,summary)=blocked_worklist(&tasks,&remill).unwrap();
        assert_eq!(rows.len(),1);
        assert_eq!(rows[0]["owners"][0]["function"],9);
        assert_eq!(rows[0]["remill_cache_key"],"exact");
        assert_eq!(summary["remill_matched_instruction_instances"],4);
        assert_eq!(summary["remill_unmatched_ranges"],1);
    }
}
