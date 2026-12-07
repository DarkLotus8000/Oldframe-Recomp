//! Native orchestration of independent original-x86 checkpoint workers.
use crate::{startup_checkpoints::{Contracts,Plan},startup_generate::{self,Inputs,Policy},
    startup_verification::{self,build_trace_library},pe::FileMappings,write_report};
use serde::Deserialize;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},ffi::OsString,fs,path::{Path,PathBuf},
    process::Command,time::Instant};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const DIGEST:&str="614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae";

pub struct Options{
    pub executable:PathBuf,
    pub native:PathBuf,
    pub python:OsString,
    pub jobs:usize,
    pub python_trace:bool,
}

#[derive(Deserialize)]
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

fn partitions(count:usize,jobs:usize)->Vec<Vec<usize>>{
    let mut groups=vec![Vec::new();jobs];
    for index in 0..count{groups[(index/4)%jobs].push(index);}
    groups
}

fn aggregate(rows:Vec<Row>,lines:&[String],plans:&[Option<Plan>])->Result<Aggregate>{
    let mut ordered=BTreeMap::new();
    for row in rows{
        if row.index>=lines.len()||ordered.insert(row.index,row).is_some(){return Err("duplicate or unknown worker result index".into());}
    }
    if ordered.len()!=lines.len(){return Err(format!("expected {} worker results, got {}",lines.len(),ordered.len()).into());}
    let mut result=Aggregate::default();
    for (index,row) in ordered{
        if let Some(plan)=&plans[index]{
            let expected=row.expected.as_ref().ok_or("missing original-x86 checkpoint evidence")?;
            result.messages.push(plan.compare(expected)?);
            if let Some(name)=&plan.count{*result.counts.entry(name.clone()).or_default()+=1;}
        }else{
            if row.expected.is_some(){return Err("unexpected planned checkpoint evidence".into());}
            if lines[index].starts_with("STARTUP_"){
                return Err(format!("unverified native checkpoint: {}",lines[index]).into());
            }
        }
        result.visited.extend(row.visited);
        result.seconds+=row.seconds;
    }
    Ok(result)
}

fn native_case(plan:&Plan)->bool{
    if plan.arguments["constructor_batch_case"]==true||plan.label.starts_with("STARTUP_CONSTRUCTOR_"){return true;}
    let label=plan.label.as_str();
    matches!(label,"STARTUP_COOKIE_READY"|"STARTUP_FRAME_READY"|"STARTUP_ALLOCATOR_READY"|"STARTUP_LOCALE_READY"|
        "STARTUP_RUNTIME_READY"|"STARTUP_ENVIRONMENT_READY"|"STARTUP_ARGV_READY"|"STARTUP_ENVP_READY"|
        "STARTUP_CINIT_POINTERS_READY"|"STARTUP_PREINITIALIZERS_READY"|"STARTUP_ATEXIT_READY")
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

fn run_worker(root:&Path,python:&OsString,input:&Path,output:&Path)->Result<Vec<Row>>{
    let _=fs::remove_file(output);
    let status=Command::new(python).arg(root.join("verify_startup.py")).arg("--worker")
        .arg(input).arg(output).current_dir(root).status()?;
    if !status.success(){return Err(format!("original-x86 worker failed: {status} ({})",input.display()).into());}
    Ok(serde_json::from_slice(&fs::read(output)?)?)
}

pub fn verify(options:Options)->Result<()>{
    let started=Instant::now();
    if options.jobs==0{return Err("--jobs must be positive".into());}
    let root=std::env::current_dir()?;
    let executable=options.executable.canonicalize()?;
    let native=options.native.canonicalize()?;
    let image=fs::read(&executable)?;
    if format!("{:x}",Sha256::digest(&image))!=DIGEST{return Err("reference executable hash mismatch".into());}
    let layout=FileMappings::new(&image)?.reference_layout();
    let dirty=std::env::var("OLDFRAME_VERIFY_DIRTY_CHECKPOINT").unwrap_or_else(|_|"0".into());
    let only=std::env::var("OLDFRAME_VERIFY_ONLY_CHECKPOINT").ok().filter(|v|!v.is_empty());
    let native_start=Instant::now();
    let output=Command::new(native).args([".","--startup"]).current_dir(&root).output()?;
    if !output.status.success(){return Err(format!("native startup failed: {}\n{}",output.status,String::from_utf8_lossy(&output.stderr)).into());}
    println!("Timing: native startup checkpoints {:.3}s",native_start.elapsed().as_secs_f64());
    let lines=select_lines(std::str::from_utf8(&output.stdout)?,only.as_deref())?;
    if lines.is_empty(){return Err("native startup returned no checkpoints".into());}
    let jobs=if only.is_some(){1}else{options.jobs.min(lines.len().div_ceil(4)).max(1)};
    println!("Verifying {} native output lines with {jobs} reference worker(s)",lines.len());
    let trace_start=Instant::now();
    let width=Command::new(&options.python).args(["-c","import struct; print(struct.calcsize('P') * 8)"]).output()?;
    if !width.status.success(){return Err("could not determine Python host pointer width".into());}
    let width=std::str::from_utf8(&width.stdout)?.trim().parse()?;
    let trace=build_trace_library(&root,width)?;
    println!("Trace backend: {}; preparation {:.3}s",if options.python_trace{"Python"}else{"Rust"},trace_start.elapsed().as_secs_f64());
    let reference_start=Instant::now();
    let contracts=Contracts::load();
    let plans=lines.iter().map(|line|contracts.plan(line,&dirty)).collect::<std::result::Result<Vec<_>,_>>()?;
    for (line,plan) in lines.iter().zip(&plans){
        if line.starts_with("STARTUP_")&&plan.is_none(){return Err(format!("unverified native checkpoint: {line}").into());}
    }
    if only.is_none(){contracts.validate_inventory(&plans)?;}
    let planned=plans.iter().filter(|p|p.is_some()).count();
    println!("Native checkpoint plans: {planned}");
    let directory=root.join("target/startup-verification");
    fs::create_dir_all(&directory)?;
    let worker_dir=directory.join(format!("workers-{}",std::process::id()));
    fs::create_dir_all(&worker_dir)?;
    let mut workers=Vec::new();
    for (worker,indices) in partitions(lines.len(),jobs).into_iter().enumerate(){
        let input=worker_dir.join(format!("{worker}-input.json"));
        let output=worker_dir.join(format!("{worker}-output.json"));
        let rows:Vec<_>=indices.iter().map(|&index|json!({"index":index,"arguments":plans[index].as_ref().map(|plan|&plan.arguments)})).collect();
        write_report(&input,&json!({"executable":executable,"trace_library":trace,"python_trace":options.python_trace,
            "layout":layout,"rows":rows}))?;
        workers.push((input,output));
    }
    let mut rows=std::thread::scope(|scope|->Result<Vec<Row>>{
        let handles:Vec<_>=workers.iter().map(|(input,output)|{
            let root=&root;
            let python=&options.python;
            scope.spawn(move||run_worker(root,python,input,output).map_err(|e|e.to_string()))
        }).collect();
        let mut rows=Vec::new();
        for handle in handles{
            rows.extend(handle.join().map_err(|_|"reference worker thread panicked")??);
        }
        Ok(rows)
    })?;
    if !options.python_trace{
        let mut early=0;
        if plans.iter().flatten().any(|plan|native_case(plan)){
            let dll=if let Some(path)=std::env::var_os("UNICORN_DLL"){PathBuf::from(path)}else{
                let output=Command::new(&options.python).args(["-c",
                    "from pathlib import Path; from unicorn.unicorn_py3.unicorn import uclib; print(Path(uclib._name).resolve())"]).output()?;
                if !output.status.success(){return Err("could not locate Unicorn DLL".into());}
                PathBuf::from(std::str::from_utf8(&output.stdout)?.trim())
            };
            let budget=reference_budget()?;
            let chunk_size=rows.len().div_ceil(jobs).max(1);
            early=std::thread::scope(|scope|->Result<usize>{
                let handles:Vec<_>=rows.chunks_mut(chunk_size).map(|chunk|{
                    let (dll,image,layout,plans)=(&dll,&image,&layout,&plans);
                    scope.spawn(move||->std::result::Result<usize,String>{
                        let api=crate::unicorn_probe::Unicorn::load(dll).map_err(|e|e.to_string())?;
                        let mut count=0;
                        for row in chunk{
                            if let Some(plan)=plans.get(row.index).and_then(Option::as_ref).filter(|p|native_case(p)){
                                let started=Instant::now();
                                let mut arguments=plan.arguments.clone();
                                if arguments["constructor_batch_case"]!=true{
                                    if let Some(number)=plan.label.strip_prefix("STARTUP_CONSTRUCTOR_").and_then(|v|v.strip_suffix("_READY")){
                                        arguments["native_constructor_number"]=json!(number.parse::<u32>().map_err(|e|e.to_string())?);
                                    }
                                }
                                let (expected,visited)=api.early_reference(image,layout,&arguments,budget)
                                    .map_err(|error|format!("checkpoint {} {}: {error}",row.index,plan.label))?;
                                if row.expected.as_ref()!=Some(&expected){
                                    let field=expected.as_array().and_then(|values|row.expected.as_ref().and_then(Value::as_array)
                                        .and_then(|other|values.iter().zip(other).position(|(a,b)|a!=b)));
                                    let name=field.and_then(|i|plan.fields.get(i)).map(String::as_str).unwrap_or("field count");
                                    return Err(format!("native/Python reference evidence mismatch: checkpoint {} {} ({name})",row.index,plan.label));
                                }
                                if row.visited!=visited{
                                    return Err(format!("native/Python reference coverage mismatch: checkpoint {} {} ({} versus {} addresses)",row.index,plan.label,visited.len(),row.visited.len()));
                                }
                                row.expected=Some(expected);
                                row.visited=visited;
                                row.seconds+=started.elapsed().as_secs_f64();
                                count+=1;
                            }
                        }
                        Ok(count)
                    })
                }).collect();
                let mut count=0;
                for handle in handles{count+=handle.join().map_err(|_|"native reference worker panicked")??;}
                Ok(count)
            })?;
        }
        if early!=planned{return Err(format!("native reference inventory mismatch: expected {planned}, got {early}").into());}
        println!("Native/Python original-x86 execution: MATCH ({early} checkpoints)");
    }
    let result=aggregate(rows,&lines,&plans)?;
    println!("Native/reference PE mapping: MATCH");
    for message in &result.messages{println!("{message}");}
    println!("Timing: reference comparisons {:.3}s wall; {:.3}s summed worker time",reference_start.elapsed().as_secs_f64(),result.seconds);
    if let Some(label)=only{
        if result.messages.len()!=1{return Err("targeted checkpoint was not verified".into());}
        println!("PASS: targeted original-x86 comparison for {label}");
        fs::remove_dir_all(worker_dir)?;
        return Ok(());
    }
    let coverage_start=Instant::now();
    let mut policy=Policy::builtin();
    policy.apply_environment()?;
    let fixture=startup_generate::generate(Inputs{executable:&executable,policy:&policy,index_path:None,cache:None,expand:0,
        output:&root.join("src"),fixture_only:true,compare:None,compare_stages:None})?;
    let input=json!({"counts":result.counts,"code":fixture["addresses"],"visited":result.visited,
        "allowed":fixture["allowed"],"ranges":fixture["ranges"]});
    write_report(&directory.join("coverage-input.json"),&input)?;
    let coverage=startup_verification::report(&input)?;
    write_report(&directory.join("coverage.json"),&coverage)?;
    println!("INFO: {} translated instructions are explicitly not execution-verified",coverage["missing"].as_array().unwrap().len());
    println!("PASS: {} original-x86 checkpoint comparisons; {} constructor comparisons; {} fixture-scope translated, {} execution-verified; production-only code not included.",
        result.messages.len(),coverage["constructor_total"],coverage["fixture_scope_translated"],coverage["execution_verified"]);
    println!("Timing: coverage validation {:.3}s; total {:.3}s",coverage_start.elapsed().as_secs_f64(),started.elapsed().as_secs_f64());
    fs::remove_dir_all(worker_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    fn row(index:usize)->Row{
        Row{index,visited:BTreeSet::from([1,index as u64+2]),
            expected:Some(json!([0x12345678u32,0xedcba987u32,0x20000,[]])),seconds:0.25}
    }

    #[test]
    fn workers_partition_and_merge_in_original_order(){
        assert_eq!(partitions(9,2),vec![vec![0,1,2,3,8],vec![4,5,6,7]]);
        let line="STARTUP_COOKIE_READY initial=bb40e64e entropy=12345678 cookie=12345678 complement=edcba987 stack=00020000 calls=";
        let lines=vec![line.to_owned(),line.to_owned()];
        let contracts=Contracts::load();
        let plans=lines.iter().map(|line|contracts.plan(line,"0").unwrap()).collect::<Vec<_>>();
        let result=aggregate(vec![row(1),row(0)],&lines,&plans).unwrap();
        assert_eq!(result.counts["cases"],2);
        assert_eq!(result.visited,BTreeSet::from([1,2,3]));
        assert_eq!(result.messages,vec![format!("{line} original-x86=MATCH");2]);
        assert_eq!(result.seconds,0.5);
        assert!(aggregate(vec![row(0)],&lines,&plans).is_err());
        assert!(aggregate(vec![row(0),row(0)],&lines,&plans).is_err());
    }

    #[test]
    fn targeted_checkpoint_requires_exactly_one_match(){
        assert_eq!(select_lines("A x=1\nAB x=2\n",Some("A")).unwrap(),["A x=1"]);
        assert!(select_lines("AB x=2\n",Some("A")).is_err());
        assert!(select_lines("A x=1\nA x=2\n",Some("A")).is_err());
    }
}
