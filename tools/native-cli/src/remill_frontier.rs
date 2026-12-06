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

fn select<'a>(image: &'a [u8],index: &Index,cache:&Value,report:&Value,limit:usize) -> Result<Selection<'a>> {
    let mapped = FileMappings::new(image)?;
    let mut decoder = Decoder::with_details()?;
    let rank: BTreeMap<_,_> = report["unsupported_forms"].as_array().ok_or("missing unsupported forms")?.iter()
        .enumerate().map(|(i,row)| (row["form"].as_str().unwrap_or_default(),i)).collect();
    let priority = |form:&str| rank.get(form).copied().unwrap_or(rank.len());
    let mut blocks = Candidates::new();
    let mut outside = Candidates::new();
    let mut excluded = BTreeMap::<Range,Vec<Value>>::new();
    for function in &index.functions {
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

fn present(path:&Path) -> bool {fs::metadata(path).is_ok_and(|m| m.is_file() && m.len()>0)}

fn lift_one(remill:&Path,output:&Path,tool_digest:&[u8],candidate:&Candidate<'_>) -> Result<Value> {
    let mut hash = Sha256::new();
    hash.update(tool_digest);
    hash.update(candidate.start.to_le_bytes());
    hash.update(candidate.body);
    let key = format!("{:x}",hash.finalize());
    let relative = Path::new(&key[..2]).join(format!("{key}.bc"));
    let destination = output.join(&relative);
    let mut result = json!({"start":candidate.start,"end":candidate.end,"blockers":candidate.blockers});
    let successful = |mut result:Value,status:&str| {
        result["status"] = json!(status);
        result["bitcode"] = json!(library_name(&relative));
        result["sha256"] = json!(key);
        Ok(result)
    };
    if present(&destination) {return successful(result,"reused");}
    fs::create_dir_all(destination.parent().unwrap()).map_err(|e| e.to_string())?;
    let temporary = destination.with_extension(format!("{}.tmp",std::process::id()));
    let start = candidate.start;
    let run = execute(Command::new(remill).args(["--arch=x86","--os=windows"])
        .arg(format!("--address={start}")).arg(format!("--entry_address={start}"))
        .arg(format!("--bytes={}",hex(candidate.body))).arg(format!("--bc_out={}",temporary.display()))
        .arg("--logtostderr"));
    let error = match run {
        Ok((true,_,_)) if present(&temporary) => {
            fs::rename(&temporary,&destination).map_err(|e| e.to_string())?;
            return successful(result,"generated");
        }
        Ok((_,stdout,stderr)) => String::from_utf8_lossy(if stderr.is_empty() {&stdout} else {&stderr})
            .trim().lines().last().unwrap_or("no bitcode output").to_owned(),
        Err(error) if error.kind()==std::io::ErrorKind::TimedOut => "Remill timed out".to_owned(),
        Err(error) => error.to_string(),
    };
    let _ = fs::remove_file(temporary);
    result["status"] = json!("failed");
    result["error"] = json!(error);
    Ok(result)
}

fn lift_batch(remill:&Path,output:&Path,tool_digest:&[u8],candidates:&[Candidate<'_>],workers:usize) -> Result<Vec<Value>> {
    let cursor = AtomicUsize::new(0);
    let mut rows = thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers.max(1).min(candidates.len().max(1)) {
            let cursor = &cursor;
            handles.push(scope.spawn(move || -> Result<Vec<(usize,Value)>> {
                let mut rows = Vec::new();
                loop {
                    let i = cursor.fetch_add(1,Ordering::Relaxed);
                    let Some(candidate) = candidates.get(i) else {break;};
                    rows.push((i,lift_one(remill,output,tool_digest,candidate)?));
                }
                Ok(rows)
            }));
        }
        let mut rows = Vec::new();
        for handle in handles {rows.extend(handle.join().map_err(|_| "frontier worker panicked")??);}
        Ok::<_,String>(rows)
    })?;
    rows.sort_by_key(|(i,_)| *i);
    Ok(rows.into_iter().map(|(_,row)| row).collect())
}

pub fn selection_key(index:&[u8],cache:&[u8],report:&Value,image:&[u8],tool:&[u8],limit:usize) -> String {
    let forms: Vec<_> = report["unsupported_forms"].as_array().into_iter().flatten().map(|row| &row["form"]).collect();
    let mut hash = Sha256::new();
    for input in [index,cache,serde_json::to_string(&forms).unwrap().as_bytes(),image,
        include_bytes!("remill_frontier.rs"),include_bytes!("semantic.rs"),include_bytes!("fallback_lower.rs"),include_bytes!("executable_gaps.rs"),
        include_bytes!("pe.rs"),include_bytes!("coverage.rs"),include_bytes!("remill_audit.rs")] {
        hash.update(Sha256::digest(input));
    }
    hash.update(tool);
    hash.update((limit as u64).to_le_bytes());
    format!("{:x}",hash.finalize())
}

pub fn reusable(previous:&Value,key:&str,output:&Path) -> bool {
    previous["selection_key"] == key && ["blocks","outside_instructions"].iter().all(|field|
        previous[*field].as_array().is_some_and(|rows| rows.iter().all(|row|
            row["status"]!="failed" && row["bitcode"].as_str().is_some_and(|p| present(&output.join(p))))))
}

pub fn report(image:&[u8],index:&Index,cache:&Value,coverage:&Value,remill:&Path,output:&Path,tool:&[u8],
    selection_key:&str,limit:usize,workers:usize) -> Result<Value> {
    if coverage["executable_sha256"]!=index.executable_sha256 {return Err("coverage report belongs to a different executable".into());}
    if cache["executable_sha256"]!=index.executable_sha256 {return Err("semantic cache belongs to a different executable".into());}
    let selection = select(image,index,cache,coverage,limit)?;
    let mut reasons = BTreeMap::<&str,usize>::new();
    for row in &selection.exclusions {
        let names:BTreeSet<_> = row["owners"].as_array().unwrap().iter().filter_map(|row| row["reason"].as_str()).collect();
        for name in names {*reasons.entry(name).or_default()+=1;}
    }
    let blocks = lift_batch(remill,output,tool,&selection.blocks,workers)?;
    let outside = lift_batch(remill,output,tool,&selection.outside,workers)?;
    let count = |rows:&[Value],status:&str| rows.iter().filter(|r| r["status"]==status).count();
    Ok(json!({"executable_sha256":index.executable_sha256,"remill_sha256":hex(tool),"selection_key":selection_key,
        "selected_blocks":blocks.len(),"eligible_block_ranges":selection.eligible,
        "deferred_block_ranges":selection.eligible-blocks.len(),"excluded_block_ranges":selection.exclusions.len(),
        "excluded_block_reasons":reasons,"generated_blocks":count(&blocks,"generated"),"reused_blocks":count(&blocks,"reused"),
        "failed_blocks":count(&blocks,"failed"),"selected_outside_instructions":outside.len(),
        "generated_outside_instructions":count(&outside,"generated"),"reused_outside_instructions":count(&outside,"reused"),
        "failed_outside_instructions":count(&outside,"failed"),"blocks":blocks,"outside_instructions":outside,
        "excluded_ranges":selection.exclusions}))
}

pub fn comparable(mut report:Value) -> Result<Value> {
    let map = report.as_object_mut().ok_or("invalid frontier report")?;
    for field in ["selection_key","elapsed_seconds","generated_blocks","reused_blocks",
        "generated_outside_instructions","reused_outside_instructions"] {map.remove(field);}
    for field in ["blocks","outside_instructions"] {
        for row in report[field].as_array_mut().ok_or("missing frontier rows")? {
            if matches!(row["status"].as_str(),Some("generated"|"reused")) {row["status"]=json!("available");}
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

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
            {"start":0x401000,"instruction_deltas":"AAIM","basic_blocks":[[0,1,[]],[7,7,[]]]}
        ]})).unwrap();
        let cache = json!({"functions":{"4198400":{"result":{"block_statuses":["fully_supported","blocked"],"unsupported":{"fld mem:8":1}}}}});
        let coverage = json!({"unsupported_forms":[{"form":"fld mem:8"}]});
        let selected = select(&image,&index,&cache,&coverage,0).unwrap();
        assert_eq!(selected.eligible,0);
        assert_eq!(selected.exclusions[0]["owners"][0]["reason"],"no_indexed_instructions");
        assert_eq!(selected.outside.len(),1);
        assert_eq!(selected.outside[0].body,&image[0x201..0x207]);
        assert_eq!(selected.outside[0].blockers,BTreeSet::from(["fld mem:8".into()]));
    }
}
