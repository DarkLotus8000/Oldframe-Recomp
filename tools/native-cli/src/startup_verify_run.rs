//! Native orchestration of independent original-x86 checkpoint workers.
use crate::{startup_checkpoints::{Contracts,Plan},startup_generate::{self,Inputs,Policy},
    startup_verification,startup_trace::ReferenceTrace,pe::FileMappings,write_report};
use serde::{Deserialize,Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::PathBuf,
    process::Command,time::Instant};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const DIGEST:&str="614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae";

pub struct Options{
    pub executable:PathBuf,
    pub native:PathBuf,
    pub unicorn:PathBuf,
    pub jobs:usize,
    pub native_jobs:usize,
    pub summary:bool,
    pub reuse_evidence:bool,
}

struct Row{
    index:usize,
    visited:BTreeSet<u64>,
    expected:Option<Value>,
    seconds:f64,
}

#[derive(Default)]
struct Aggregate{
    counts:BTreeMap<String,usize>,
    visited:BTreeSet<u64>,
    messages:Vec<String>,
    seconds:f64,
    expected:Vec<Option<Value>>,
}

fn select_lines(output:&str,only:Option<&str>)->Result<Vec<String>>{
    let mut lines:Vec<_>=output.lines().map(str::to_owned).collect();
    if let Some(label)=only{
        let prefix=format!("{label} ");
        lines.retain(|line|line.starts_with(&prefix));
        if lines.len()!=1{return Err(format!("expected exactly one native checkpoint named {label}, got {}",lines.len()).into());}
    }
    Ok(lines)
}

fn merge_shards(outputs:&[String])->Result<String>{
    let mut groups=BTreeMap::<usize,Vec<&str>>::new();
    for output in outputs{
        let mut current=None;
        for line in output.lines(){
            if let Some(index)=line.strip_prefix("OLDFRAME_CHECKPOINT_GROUP "){
                let index=index.parse::<usize>()?;
                if groups.insert(index,Vec::new()).is_some(){return Err(format!("duplicate native checkpoint group {index}").into());}
                current=Some(index);
            }else{
                let index=current.ok_or("native output before first group marker")?;
                groups.get_mut(&index).unwrap().push(line);
            }
        }
        if current.is_none(){return Err("empty native checkpoint shard".into());}
    }
    let mut merged=String::with_capacity(outputs.iter().map(String::len).sum());
    for (expected,(index,lines)) in groups.into_iter().enumerate(){
        if index!=expected||lines.is_empty(){return Err(format!("missing or empty native checkpoint group {expected}").into());}
        for line in lines{merged.push_str(line);merged.push('\n');}
    }
    Ok(merged)
}

fn extract_dispatch(output:&str)->Result<(String,BTreeSet<u64>)>{
    let mut lines=Vec::new();
    let mut trace=None;
    for line in output.lines(){
        if let Some(values)=line.strip_prefix("OLDFRAME_DISPATCH_TRACE "){
            if trace.is_some(){return Err("duplicate native dispatch trace".into());}
            trace=Some(values.split(',').map(|value|u64::from_str_radix(value,16)).collect::<std::result::Result<BTreeSet<_>,_>>()?);
        }else{lines.push(line);}
    }
    let trace=trace.ok_or("missing native dispatch trace; regenerate startup and rebuild the runtime")?;
    if trace.is_empty(){return Err("empty native dispatch trace".into());}
    Ok((lines.join("\n")+"\n",trace))
}

type CheckpointTraces=BTreeMap<usize,BTreeSet<u64>>;

fn extract_checkpoint_traces(output:String)->Result<(String,CheckpointTraces)>{
    if !output.contains("OLDFRAME_CHECKPOINT_TRACE "){return Ok((output,CheckpointTraces::new()));}
    let mut lines:Vec<&str>=Vec::new();
    let mut traces=CheckpointTraces::new();
    for line in output.lines(){
        if let Some(values)=line.strip_prefix("OLDFRAME_CHECKPOINT_TRACE "){
            let index=lines.len().checked_sub(1).ok_or("checkpoint trace before any checkpoint")?;
            if !lines[index].starts_with("STARTUP_"){return Err("checkpoint trace does not follow a checkpoint".into());}
            let addresses=values.split(',').filter(|v|!v.is_empty()).map(|value|u64::from_str_radix(value,16)).collect::<std::result::Result<BTreeSet<_>,_>>()?;
            if addresses.is_empty()||traces.insert(index,addresses).is_some(){return Err("empty or duplicate per-checkpoint dispatch trace".into());}
        }else{lines.push(line);}
    }
    Ok((lines.join("\n")+"\n",traces))
}

// Greedy longest-first assignment balances expensive checkpoint groups without
// sharing guest state or changing the serial order of the merged evidence.
fn balanced_assignment(times:&[u64],jobs:usize)->Vec<usize>{
    if times.len()<jobs||jobs==0{return Vec::new();}
    // Give each worker an early group, even if a future runtime removes
    // trailing groups. Balance the remaining work longest-first.
    let mut order:Vec<_>=(jobs..times.len()).collect();
    order.sort_unstable_by_key(|&index|(std::cmp::Reverse(times[index]),index));
    let mut loads:Vec<_>=times[..jobs].iter().map(|&time|time.max(1)).collect();
    let mut assignment=vec![0;times.len()];
    for (index,worker) in assignment[..jobs].iter_mut().enumerate(){*worker=index;}
    for index in order{
        let worker=(0..jobs).min_by_key(|&worker|(loads[worker],worker)).unwrap();
        assignment[index]=worker;
        loads[worker]=loads[worker].saturating_add(times[index].max(1));
    }
    assignment
}

fn separate_group_timings(outputs:Vec<String>)->Result<(Vec<String>,Vec<u64>)>{
    let mut times=BTreeMap::new();
    let mut groups=BTreeSet::new();
    let mut clean=Vec::with_capacity(outputs.len());
    for output in outputs{
        let mut text=String::with_capacity(output.len());
        let mut active=None;
        for line in output.lines(){
            if let Some(index)=line.strip_prefix("OLDFRAME_CHECKPOINT_GROUP "){
                let index=index.parse::<usize>()?;
                if !groups.insert(index){return Err("duplicate native checkpoint group".into());}
                active=Some(index);
            }
            if let Some(timing)=line.strip_prefix("OLDFRAME_CHECKPOINT_TIMING "){
                let (index,micros)=timing.split_once(' ').ok_or("invalid checkpoint timing")?;
                let index=index.parse::<usize>()?;
                if active!=Some(index)||times.insert(index,micros.parse::<u64>()?).is_some(){
                    return Err("unexpected or duplicate checkpoint timing".into());
                }
            }else{
                text.push_str(line);
                text.push('\n');
            }
        }
        clean.push(text);
    }
    if times.keys().copied().ne(groups.iter().copied())||groups.iter().copied().ne(0..groups.len()){
        return Err("incomplete native checkpoint timing inventory".into());
    }
    Ok((clean,times.into_values().collect()))
}

fn native_shard_error(shard:usize,status:impl std::fmt::Display,stderr:&[u8])->String{
    let diagnostic=String::from_utf8_lossy(stderr);
    let diagnostic=diagnostic.trim_end();
    let message=format!("native startup shard {shard} failed: {status}");
    if diagnostic.is_empty(){message}else{format!("{message}; {}",diagnostic.strip_prefix("ERROR: ").unwrap_or(diagnostic))}
}

fn native_output(native:&std::path::Path,root:&std::path::Path,jobs:usize)->Result<(String,BTreeSet<u64>,CheckpointTraces,Vec<u64>)>{
    let timing_path=root.join("target").join("startup-verification").join("native-group-timings.json");
    let previous:Vec<u64>=fs::read(timing_path).ok().and_then(|bytes|serde_json::from_slice(&bytes).ok()).unwrap_or_default();
    let assignment=balanced_assignment(&previous,jobs);
    let assignment=assignment.iter().map(usize::to_string).collect::<Vec<_>>().join(",");
    if jobs>1&&!assignment.is_empty(){println!("Native checkpoint scheduling: using measured group costs");}
    let outputs=std::thread::scope(|scope|->Result<Vec<String>>{
        let handles:Vec<_>=(0..jobs).map(|shard|{
            let assignment=&assignment;
            scope.spawn(move||->std::result::Result<String,String>{
                let mut command=Command::new(native);
                command.args([".","--startup"]).current_dir(root)
                    .env("OLDFRAME_VERIFY_NATIVE_SHARDS",jobs.to_string())
                    .env("OLDFRAME_VERIFY_NATIVE_SHARD",shard.to_string())
                    .env("OLDFRAME_VERIFY_NATIVE_TRACE","1")
                    .env_remove("OLDFRAME_VERIFY_NATIVE_ASSIGNMENT").env_remove("OLDFRAME_VERIFY_NATIVE_TIMING");
                if jobs>1{command.env("OLDFRAME_VERIFY_NATIVE_ASSIGNMENT",assignment).env("OLDFRAME_VERIFY_NATIVE_TIMING","1");}
                let output=command.output().map_err(|e|e.to_string())?;
                if !output.status.success(){return Err(native_shard_error(shard,output.status,&output.stderr));}
                String::from_utf8(output.stdout).map_err(|e|e.to_string())
            })
        }).collect();
        let mut outputs=Vec::with_capacity(jobs);
        for handle in handles{outputs.push(handle.join().map_err(|_|"native checkpoint worker panicked")??);}
        Ok(outputs)
    })?;
    let (outputs,timings)=if jobs>1{separate_group_timings(outputs)?}else{(outputs,Vec::new())};
    let mut visited=BTreeSet::new();
    let mut clean=Vec::with_capacity(outputs.len());
    let parsed=crate::ir_generation_cache::parallel_map(&outputs,jobs,|output|
        extract_dispatch(output).map_err(|error|error.to_string()))?;
    drop(outputs);
    for (lines,trace) in parsed{
        visited.extend(trace);
        clean.push(lines);
    }
    let merged=if jobs==1{clean.into_iter().next().unwrap()}else{merge_shards(&clean)?};
    let (merged,traces)=extract_checkpoint_traces(merged)?;
    Ok((merged,visited,traces,timings))
}

fn aggregate(rows:Vec<Row>,lines:&[String],plans:&[Option<Plan>],save_expected:bool,workers:usize)->Result<Aggregate>{
    if plans.len()!=lines.len(){return Err("checkpoint plan/output inventory mismatch".into());}
    let mut ordered=BTreeMap::new();
    for row in rows{
        if row.index>=lines.len()||ordered.insert(row.index,row).is_some(){return Err("duplicate or unknown worker result index".into());}
    }
    if ordered.len()!=lines.len(){return Err(format!("expected {} worker results, got {}",lines.len(),ordered.len()).into());}
    let ordered:Vec<_>=ordered.into_values().collect();
    // Independently compare every fresh translated checkpoint with its
    // reference, then retain the original inventory and message order.
    let comparisons=crate::ir_generation_cache::parallel_map(&ordered,workers,|row|{
        let index=row.index;
        if let Some(plan)=&plans[index]{
            let expected=row.expected.as_ref().ok_or("missing original-x86 checkpoint evidence")?;
            Ok(Some(plan.compare(expected)?))
        }else{
            if row.expected.is_some(){return Err("unexpected planned checkpoint evidence".into());}
            if lines[index].starts_with("STARTUP_"){return Err(format!("unverified native checkpoint: {}",lines[index]));}
            Ok(None)
        }
    })?;
    let mut result=Aggregate::default();
    if save_expected{result.expected.reserve(lines.len());}
    result.messages.reserve(comparisons.len());
    for (row,message) in ordered.into_iter().zip(comparisons){
        if let Some(message)=message{
            result.messages.push(message);
            if let Some(name)=plans[row.index].as_ref().and_then(|plan|plan.count.as_ref()){
                *result.counts.entry(name.clone()).or_default()+=1;
            }
        }
        result.visited.extend(row.visited);
        result.seconds+=row.seconds;
        if save_expected{result.expected.push(row.expected);}
    }
    Ok(result)
}

// Store only the union of visited addresses: normal verification compares that union.
#[derive(Serialize,Deserialize)]
struct ReferenceEvidence{
    expected:Vec<Option<Value>>,
    visited:BTreeSet<u64>,
}

fn evidence_digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}

// Fingerprint the reference executor, checkpoint planning and their transitive
// fixture/ABI inputs rather than unrelated code linked into the tooling crate.
// The build identity includes the actual compiler, target, profile and flags.
// IR probe selection and randomized instruction vectors are not used by the
// startup reference executor. They retain their separate evidence identity.
fn reference_implementation()->String{
    let mut hash=Sha256::new();
    for source in [
        env!("OLDFRAME_REFERENCE_BUILD").as_bytes(),
        include_bytes!("../build.rs").as_slice(),
        include_bytes!("../Cargo.toml"),include_bytes!("../Cargo.lock"),
        include_bytes!("startup_verify_run.rs"),include_bytes!("startup_reference.rs"),
        include_bytes!("startup_constructor_evidence.rs"),include_bytes!("startup_trace.rs"),
        include_bytes!("startup_checkpoints.rs"),include_bytes!("startup_verification.rs"),
        include_bytes!("unicorn_probe.rs"),include_bytes!("pe.rs"),
        include_bytes!("../../../src/dirty_pages.rs"),
        include_bytes!("../../fixture_imports.json"),include_bytes!("../../startup_checkpoints.json"),
        include_bytes!("../../startup_specialized.json"),include_bytes!("../../startup_fixture_inputs.json"),
    ]{
        hash.update(Sha256::digest(source));
    }
    format!("{:x}",hash.finalize())
}

fn reference_key(plans:&[Option<Plan>],budget:usize,verifier:&str,unicorn:&str,dirty_page:Option<&str>)->Result<String>{
    // Exact fixture inputs and reference implementation identity; native checkpoints
    // are always independently compared against the cached original results.
    let inputs:Vec<_>=plans.iter().map(|plan|plan.as_ref().map(|p|(&p.label,&p.arguments))).collect();
    Ok(evidence_digest(&serde_json::to_vec(&json!([DIGEST,verifier,unicorn,budget,dirty_page,inputs]))?))
}

#[derive(Serialize,Deserialize)]
struct ReferenceReceipt{
    key:String,
    payload_sha256:String,
}

fn reference_payload_path(path:&std::path::Path)->PathBuf{
    path.with_extension("payload.json")
}

fn read_reference_evidence(path:&std::path::Path,key:&str,plans:&[Option<Plan>])->Option<ReferenceEvidence>{
    let receipt:ReferenceReceipt=serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    if receipt.key!=key{return None;}
    // Hash the exact saved bytes before deserialization. Re-encoding the
    // entire parsed reference payload was expensive and doubled live data.
    let bytes=fs::read(reference_payload_path(path)).ok()?;
    if receipt.payload_sha256!=evidence_digest(&bytes){return None;}
    let payload:ReferenceEvidence=serde_json::from_slice(&bytes).ok()?;
    if payload.visited.is_empty() || payload.expected.len()!=plans.len() ||
        !payload.expected.iter().zip(plans).all(|(expected,plan)|expected.is_some()==plan.is_some() &&
            expected.as_ref().is_none_or(Value::is_array)){return None;}
    Some(payload)
}

fn write_reference_evidence(path:&std::path::Path,key:&str,payload:ReferenceEvidence)->Result<()>{
    let bytes=serde_json::to_vec(&payload)?;
    let receipt=ReferenceReceipt{key:key.to_owned(),payload_sha256:evidence_digest(&bytes)};
    drop(payload);
    fs::write(reference_payload_path(path),bytes)?;
    // Publish the small receipt only after the complete payload is saved.
    write_report(path,&serde_json::to_value(receipt)?)
}

fn reference_budget()->Result<usize>{
    let input=std::env::var("OLDFRAME_ORIGINAL_X86_BUDGET").unwrap_or_else(|_|"1048576".into());
    let budget=if let Some(value)=input.strip_prefix("0x").or_else(||input.strip_prefix("0X")){
        usize::from_str_radix(value,16)?
    }else if let Some(value)=input.strip_prefix("0o").or_else(||input.strip_prefix("0O")){
        usize::from_str_radix(value,8)?
    }else if let Some(value)=input.strip_prefix("0b").or_else(||input.strip_prefix("0B")){
        usize::from_str_radix(value,2)?
    }else{input.parse()?};
    if !(524288..=16777216).contains(&budget){return Err("OLDFRAME_ORIGINAL_X86_BUDGET outside supported range".into());}
    Ok(budget)
}

pub fn verify(options:Options)->Result<()>{
    let started=Instant::now();
    if options.jobs==0||options.native_jobs==0||options.native_jobs>32{return Err("--jobs must be positive and --native-jobs must be 1..32".into());}
    let root=std::env::current_dir()?;
    let executable=options.executable.canonicalize()?;
    let native=options.native.canonicalize()?;
    let image=fs::read(&executable)?;
    let image_sha=Sha256::digest(&image);
    if format!("{image_sha:x}")!=DIGEST{return Err("reference executable hash mismatch".into());}
    let layout=FileMappings::new(&image)?.reference_layout();
    let dirty=std::env::var("OLDFRAME_VERIFY_DIRTY_CHECKPOINT").unwrap_or_else(|_|"0".into());
    let only=std::env::var("OLDFRAME_VERIFY_ONLY_CHECKPOINT").ok().filter(|v|!v.is_empty());
    let native_start=Instant::now();
    let native_jobs=if only.is_some(){1}else{options.native_jobs};
    let (output,native_visited,native_traces,group_timings)=native_output(&native,&root,native_jobs)?;
    println!("Timing: native startup checkpoints {:.3}s ({native_jobs} worker(s))",native_start.elapsed().as_secs_f64());
    let lines=select_lines(&output,only.as_deref())?;
    if lines.is_empty(){return Err("native startup returned no checkpoints".into());}
    let jobs=if only.is_some(){1}else{options.jobs.min(lines.len().div_ceil(4)).max(1)};
    println!("Verifying {} native output lines with {jobs} reference worker(s)",lines.len());
    println!("Trace backend: native Rust / Unicorn C API");
    let reference_start=Instant::now();
    let contracts=Contracts::load();
    let plans=crate::ir_generation_cache::parallel_map(&lines,jobs,|line|contracts.plan(line,&dirty))?;
    for (line,plan) in lines.iter().zip(&plans){
        if line.starts_with("STARTUP_")&&plan.is_none(){return Err(format!("unverified native checkpoint: {line}").into());}
    }
    crate::startup_checkpoints::validate_fixture_inputs(&plans,only.is_none())?;
    if only.is_none(){contracts.validate_inventory(&plans)?;}
    let planned=plans.iter().filter(|p|p.is_some()).count();
    println!("Native checkpoint plans: {planned}");
    let directory=root.join("target").join("startup-verification");
    fs::create_dir_all(&directory)?;
    let budget=reference_budget()?;
    let dll=options.unicorn;
    let detailed=std::env::var("OLDFRAME_VERIFY_TRACE_DETAIL").ok().as_deref()==Some("1");
    let evidence_path=directory.join("reference-evidence.json");
    // Targeted/detailed verification always executes fresh, since the compact receipt
    // deliberately stores no per-checkpoint traces.
    let evidence_key=if only.is_none()&&!detailed{
        let fingerprints=crate::ir_generation_cache::parallel_map(&[false,true],jobs,|dll_only|{
            if *dll_only{
                let bytes=crate::report_cache::file_digest(&dll).map_err(|error|error.to_string())?;
                use std::fmt::Write;
                let mut digest=String::with_capacity(64);
                for byte in bytes{write!(digest,"{byte:02x}").unwrap();}
                Ok(digest)
            }else{Ok(reference_implementation())}
        })?;
        let [verifier,unicorn]:[String;2]=fingerprints.try_into().map_err(|_|"missing reference fingerprints")?;
        Some(reference_key(&plans,budget,&verifier,&unicorn,std::env::var("OLDFRAME_VERIFY_DIRTY_PAGE").ok().as_deref())?)
    }else{None};
    let cached=if options.reuse_evidence{
        evidence_key.as_deref().and_then(|key|read_reference_evidence(&evidence_path,key,&plans))
    }else{None};
    let mut reference_visited=BTreeSet::new();
    let reused=cached.is_some();
    let cursor=std::sync::atomic::AtomicUsize::new(0);
    let rows=if let Some(evidence)=cached{
        reference_visited=evidence.visited;
        evidence.expected.into_iter().enumerate().map(|(index,expected)|Row{
            index,expected,visited:BTreeSet::new(),seconds:0.0
        }).collect()
    }else{std::thread::scope(|scope|->Result<Vec<Row>>{
        let handles:Vec<_>=(0..jobs).map(|_|{
            let (dll,image,layout,plans,cursor)=(&dll,&image,&layout,&plans,&cursor);
            scope.spawn(move||->std::result::Result<(Vec<Row>,ReferenceTrace),String>{
                let api=crate::unicorn_probe::Unicorn::load(dll).map_err(|e|e.to_string())?;
                let mut rows=Vec::new();
                let mut trace=ReferenceTrace::new();
                loop{
                    let index=cursor.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
                    if index>=plans.len(){break;}
                    let started=Instant::now();
                    let (expected,visited)=if let Some(plan)=&plans[index]{
                        let mut arguments=plan.arguments.clone();
                        if arguments["constructor_batch_case"]!=true{
                            if let Some(number)=plan.label.strip_prefix("STARTUP_CONSTRUCTOR_").and_then(|v|v.strip_suffix("_READY")){
                                arguments["native_constructor_number"]=json!(number.parse::<u32>().map_err(|e|e.to_string())?);
                            }
                        }
                        let (expected,visited)=api.early_reference(image,layout,&arguments,budget)
                            .map_err(|error|format!("checkpoint {index} {}: {error}",plan.label))?;
                        let visited=if detailed{visited.addresses()}else{
                            trace.merge(visited);
                            BTreeSet::new()
                        };
                        (Some(expected),visited)
                    }else{(None,BTreeSet::new())};
                    rows.push(Row{index,expected,visited,seconds:started.elapsed().as_secs_f64()});
                }
                Ok((rows,trace))
            })
        }).collect();
        let mut rows=Vec::with_capacity(lines.len());
        let mut trace=ReferenceTrace::new();
        for handle in handles{
            let (batch,visited)=handle.join().map_err(|_|"native reference worker panicked")??;
            rows.extend(batch);
            trace.merge(visited);
        }
        if !detailed{reference_visited=trace.addresses();}
        Ok(rows)
    })?};
    let count=rows.iter().filter(|row|row.expected.is_some()).count();
    if count!=planned{return Err(format!("native reference inventory mismatch: expected {planned}, got {count}").into());}
    if reused{println!("Rust original-x86 evidence: {count} reused, 0 freshly executed");}
    else{println!("Rust original-x86 execution: {count} checkpoints");}
    if detailed{
        if native_traces.len()!=planned{return Err(format!("expected {planned} detailed traces, got {}",native_traces.len()).into());}
        let mut details=Vec::with_capacity(planned);
        for row in &rows{
            let Some(plan)=&plans[row.index]else{continue;};
            let native=native_traces.get(&row.index).ok_or("missing detailed checkpoint observation")?;
            details.push((row.index,json!({"label":plan.label,"arguments":plan.arguments,
                "native_observed":native.len(),"reference_observed":row.visited.len(),"common_observed":native.intersection(&row.visited).count(),
                "native_only":native.difference(&row.visited).count(),"reference_only":row.visited.difference(native).count(),
                "native_only_sample":native.difference(&row.visited).take(16).collect::<Vec<_>>(),
                "reference_only_sample":row.visited.difference(native).take(16).collect::<Vec<_>>()})));
        }
        details.sort_by_key(|(index,_)|*index);
        write_report(&directory.join("dispatch-checkpoints.json"),&json!({"status":"dispatch_observations_not_instruction_path_equivalence",
            "checkpoints":details.into_iter().map(|(_,row)|row).collect::<Vec<_>>()}))?;
        println!("Detailed checkpoint observations: {}",crate::logging::path_text(directory.join("dispatch-checkpoints.json")));
    }
    let save_expected=evidence_key.is_some()&&!reused;
    let mut result=aggregate(rows,&lines,&plans,save_expected,jobs)?;
    result.visited.extend(reference_visited);
    println!("Original PE mapping: validated executable SHA-256 and section layout");
    if options.summary&&only.is_none(){
        let log=directory.join("checkpoint-results.txt");
        let messages=result.messages.join("\n")+"\n";
        if fs::read(&log).ok().as_deref()!=Some(messages.as_bytes()){fs::write(&log,messages)?;}
        println!("{} matched checkpoints; full results: {}",result.messages.len(),crate::logging::path_text(&log));
    }else{
        for message in &result.messages{println!("{message}");}
    }
    println!("Timing: reference comparisons {:.3}s wall; {:.3}s summed worker time",reference_start.elapsed().as_secs_f64(),result.seconds);
    if let Some(label)=only{
        if result.messages.len()!=1{return Err("targeted checkpoint was not verified".into());}
        crate::logging::pass(format_args!("targeted original-x86 comparison for {label}"));
        return Ok(());
    }
    let coverage_start=Instant::now();
    let mut policy=Policy::builtin();
    policy.apply_environment()?;
    let fixture_path=directory.join("fixture-discovery.json");
    // Fixture-only discovery is deterministic and independent of the runtime binary.
    // The full generator executable and policy remain part of the receipt identity.
    let fixture_key=crate::report_cache::key_from_digests([image_sha.into(),
        Sha256::digest(serde_json::to_vec(&policy)?).into()])?;
    let cached_fixture=if options.reuse_evidence{crate::report_cache::load(&fixture_path,&fixture_key)}else{None};
    let fixture=if let Some(fixture)=cached_fixture{
        println!("Fixture discovery: reused content-checked report");
        fixture
    }else{
        let fixture=startup_generate::generate_from_image(Inputs{executable:&executable,policy:&policy,index_path:None,cache:None,expand:0,
            output:&root.join("src"),fixture_only:true,admissions:None,compare:None,compare_stages:None},&image)?;
        crate::report_cache::save(&fixture_path,&fixture_key,&fixture)?;
        fixture
    };
    let code=BTreeSet::<u64>::deserialize(&fixture["addresses"])?;
    let native_scope:BTreeSet<_>=code.intersection(&native_visited).copied().collect();
    let reference_scope:BTreeSet<_>=code.intersection(&result.visited).copied().collect();
    let common:BTreeSet<_>=native_scope.intersection(&reference_scope).copied().collect();
    let reference_only:Vec<_>=reference_scope.difference(&native_scope).copied().collect();
    let native_only:Vec<_>=native_scope.difference(&reference_scope).copied().collect();
    write_report(&directory.join("dispatch-observations.json"),&json!({
        "status":"observed_dispatch_addresses_not_instruction_path_equivalence",
        "executable_sha256":DIGEST,"native_dispatch_observed":native_scope.len(),
        "reference_observed":reference_scope.len(),"common_observed":common.len(),
        "reference_only":reference_only,"native_only":native_only,"common":common
    }))?;
    println!("Dispatch observations: {} common, {} reference-only, {} native-only (includes stop boundaries and summarized helpers)",
        common.len(),reference_only.len(),native_only.len());
    if !reference_only.is_empty()||!native_only.is_empty(){return Err("native/reference fixture dispatch sets differ; see dispatch-observations.json".into());}
    let input=json!({"counts":result.counts,"code":fixture["addresses"],"visited":common,
        "allowed":fixture["allowed"],"ranges":fixture["ranges"]});
    write_report(&directory.join("coverage-input.json"),&input)?;
    let coverage=startup_verification::report(&input)?;
    write_report(&directory.join("coverage.json"),&coverage)?;
    println!("INFO: {} translated instructions are explicitly not execution-verified",coverage["missing"].as_array().unwrap().len());
    if let Some(key)=evidence_key.filter(|_|save_expected){
        write_reference_evidence(&evidence_path,&key,ReferenceEvidence{expected:result.expected,visited:result.visited})?;
    }
    if !group_timings.is_empty(){
        write_report(&directory.join("native-group-timings.json"),&json!(group_timings))?;
    }
    crate::logging::pass(format_args!("{} original-x86 checkpoint comparisons; {} constructor comparisons; {} fixture-scope translated, {} execution-verified; production-only code not included.",
        result.messages.len(),coverage["constructor_total"],coverage["fixture_scope_translated"],coverage["execution_verified"]));
    println!("Timing: coverage validation {:.3}s; total {:.3}s",coverage_start.elapsed().as_secs_f64(),started.elapsed().as_secs_f64());
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn native_shard_errors_have_one_diagnostic_and_no_trailing_blank_lines(){
        assert_eq!(native_shard_error(1,"exit code: 1",b"ERROR: checkpoint failed\r\n\r\n"),
            "native startup shard 1 failed: exit code: 1; checkpoint failed");
        assert_eq!(native_shard_error(1,"exit code: 1",b"\n"),"native startup shard 1 failed: exit code: 1");
    }

    fn row(index:usize)->Row{
        Row{index,visited:BTreeSet::from([1,index as u64+2]),
            expected:Some(json!([0x12345678u32,0xedcba987u32,0x20000,[]])),seconds:0.25}
    }

    #[test]
    fn dispatch_observations_are_separated_from_checkpoint_output(){
        let (lines,addresses)=extract_dispatch("STARTUP_CASE x\nOLDFRAME_DISPATCH_TRACE 1,3,ff\n").unwrap();
        assert_eq!(lines,"STARTUP_CASE x\n");
        assert_eq!(addresses,BTreeSet::from([1,3,255]));
        assert!(extract_dispatch("STARTUP_CASE x\n").is_err());
        assert!(extract_dispatch("OLDFRAME_DISPATCH_TRACE 1\nOLDFRAME_DISPATCH_TRACE 2\n").is_err());
    }

    #[test]
    fn workers_merge_in_original_order(){
        let line="STARTUP_COOKIE_READY initial=bb40e64e entropy=12345678 cookie=12345678 complement=edcba987 stack=00020000 calls=";
        let lines=vec![line.to_owned(),line.to_owned()];
        let contracts=Contracts::load();
        let plans=lines.iter().map(|line|contracts.plan(line,"0").unwrap()).collect::<Vec<_>>();
        let result=aggregate(vec![row(1),row(0)],&lines,&plans,true,12).unwrap();
        let serial=aggregate(vec![row(1),row(0)],&lines,&plans,true,1).unwrap();
        assert_eq!(result.messages,serial.messages);
        assert_eq!(result.counts,serial.counts);
        assert_eq!(result.visited,serial.visited);
        assert_eq!(result.counts["cases"],2);
        assert_eq!(result.visited,BTreeSet::from([1,2,3]));
        assert_eq!(result.messages,vec![format!("{line} original-x86=MATCH");2]);
        assert_eq!(result.seconds,0.5);
        assert_eq!(result.expected,vec![row(0).expected,row(1).expected]);
        assert!(aggregate(vec![row(0)],&lines,&plans,false,12).is_err());
        assert!(aggregate(vec![row(0),row(0)],&lines,&plans,false,12).is_err());
        assert!(aggregate(vec![row(1),row(0)],&lines,&plans[..1],false,12).is_err());
    }

    #[test]
    fn reference_evidence_requires_exact_identity_and_payload(){
        let line="STARTUP_COOKIE_READY initial=bb40e64e entropy=12345678 cookie=12345678 complement=edcba987 stack=00020000 calls=";
        let contracts=Contracts::load();
        let plans=vec![contracts.plan(line,"0").unwrap()];
        let key=reference_key(&plans,524288,"verifier","dll",None).unwrap();
        assert_ne!(key,reference_key(&plans,1048576,"verifier","dll",None).unwrap());
        assert_ne!(key,reference_key(&plans,524288,"verifier","changed",None).unwrap());
        assert_ne!(key,reference_key(&plans,524288,"changed","dll",None).unwrap());
        assert_ne!(key,reference_key(&plans,524288,"verifier","dll",Some("1000")).unwrap());
        let path=crate::test_scratch("oldframe-startup-reference").join("fixture.json");
        write_reference_evidence(&path,&key,ReferenceEvidence{
            expected:vec![row(0).expected],visited:BTreeSet::from([1,2])
        }).unwrap();
        assert_eq!(read_reference_evidence(&path,&key,&plans).unwrap().visited,BTreeSet::from([1,2]));
        assert!(read_reference_evidence(&path,"changed",&plans).is_none());
        assert!(read_reference_evidence(&path,&key,&[]).is_none());
        let payload=reference_payload_path(&path);
        let original=fs::read(&payload).unwrap();
        let mut damaged:Value=serde_json::from_slice(&original).unwrap();
        damaged["visited"]=json!([3]);
        write_report(&payload,&damaged).unwrap();
        assert!(read_reference_evidence(&path,&key,&plans).is_none());
        fs::write(&payload,&original).unwrap();
        assert!(read_reference_evidence(&path,&key,&plans).is_some());
        fs::remove_file(&payload).unwrap();
        assert!(read_reference_evidence(&path,&key,&plans).is_none());

    }

    #[test]
    fn measured_assignment_balances_heavy_groups(){
        let times=[9,1,9,1,9,1,9,1];
        let assignment=balanced_assignment(&times,2);
        let mut loads=[0;2];
        for (index,worker) in assignment.into_iter().enumerate(){loads[worker]+=times[index];}
        assert_eq!(loads,[20,20]);
        assert!(balanced_assignment(&times,9).is_empty());
    }

    #[test]
    fn timing_markers_do_not_change_checkpoint_evidence(){
        let input=vec!["OLDFRAME_CHECKPOINT_GROUP 1\nB\nOLDFRAME_CHECKPOINT_TIMING 1 4\n".into(),
            "OLDFRAME_CHECKPOINT_GROUP 0\nA\nOLDFRAME_CHECKPOINT_TIMING 0 2\n".into()];
        let (clean,times)=separate_group_timings(input.clone()).unwrap();
        assert_eq!(times,[2,4]);
        assert_eq!(merge_shards(&clean).unwrap(),"A\nB\n");
        assert!(separate_group_timings(vec![input[0].clone()]).is_err());
        assert!(separate_group_timings(vec![input[1].replace("TIMING 0 2","TIMING 1 2")]).is_err());
    }

    #[test]
    fn checkpoint_trace_fast_path_preserves_native_output(){
        let text="STARTUP_CASE x\n".to_owned();
        let (actual,traces)=extract_checkpoint_traces(text.clone()).unwrap();
        assert_eq!(actual,text);
        assert!(traces.is_empty());
        let (actual,traces)=extract_checkpoint_traces("STARTUP_CASE x\nOLDFRAME_CHECKPOINT_TRACE 1,2\n".into()).unwrap();
        assert_eq!(actual,text);
        assert_eq!(traces[&0],BTreeSet::from([1,2]));
        assert!(extract_checkpoint_traces("OLDFRAME_CHECKPOINT_TRACE 1\n".into()).is_err());
    }

    #[test]
    fn native_shards_preserve_serial_group_order(){
        let outputs=["OLDFRAME_CHECKPOINT_GROUP 0\nA\nB\nOLDFRAME_CHECKPOINT_GROUP 2\nD\n".into(),
            "OLDFRAME_CHECKPOINT_GROUP 1\nC\n".into()];
        assert_eq!(merge_shards(&outputs).unwrap(),"A\nB\nC\nD\n");
        assert!(merge_shards(&outputs[..1]).is_err());
        assert!(merge_shards(&[outputs[0].clone(),outputs[0].clone()]).is_err());
        assert!(merge_shards(&["unmarked output\n".into()]).is_err());
    }

    #[test]
    fn targeted_checkpoint_requires_exactly_one_match(){
        assert_eq!(select_lines("A x=1\nAB x=2\n",Some("A")).unwrap(),["A x=1"]);
        assert!(select_lines("AB x=2\n",Some("A")).is_err());
        assert!(select_lines("A x=1\nA x=2\n",Some("A")).is_err());
    }
}
