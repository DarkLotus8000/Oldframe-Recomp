//! Native orchestration of independent original-x86 checkpoint workers.
use crate::{startup_checkpoints::{Contracts,Plan},startup_generate::{self,Inputs,Policy},
    startup_verification,pe::FileMappings,write_report};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::{Path,PathBuf},
    process::Command,time::Instant};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const DIGEST:&str="614c08f25b531d590c5aa6d9cf35b1e406e83d35fbd50e61188f19247fb176ae";

pub struct Options{
    pub executable:PathBuf,
    pub native:PathBuf,
    pub unicorn:PathBuf,
    pub jobs:usize,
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
    println!("Trace backend: native Rust / Unicorn C API");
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
    let budget=reference_budget()?;
    let dll=options.unicorn;
    let rows=std::thread::scope(|scope|->Result<Vec<Row>>{
        let handles:Vec<_>=partitions(lines.len(),jobs).into_iter().map(|indices|{
            let (dll,image,layout,plans)=(&dll,&image,&layout,&plans);
            scope.spawn(move||->std::result::Result<Vec<Row>,String>{
                let api=crate::unicorn_probe::Unicorn::load(dll).map_err(|e|e.to_string())?;
                let mut rows=Vec::with_capacity(indices.len());
                for index in indices{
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
                        (Some(expected),visited)
                    }else{(None,BTreeSet::new())};
                    rows.push(Row{index,expected,visited,seconds:started.elapsed().as_secs_f64()});
                }
                Ok(rows)
            })
        }).collect();
        let mut rows=Vec::with_capacity(lines.len());
        for handle in handles{rows.extend(handle.join().map_err(|_|"native reference worker panicked")??);}
        Ok(rows)
    })?;
    let count=rows.iter().filter(|row|row.expected.is_some()).count();
    if count!=planned{return Err(format!("native reference inventory mismatch: expected {planned}, got {count}").into());}
    println!("Rust original-x86 execution: {count} checkpoints");
    let result=aggregate(rows,&lines,&plans)?;
    println!("Original PE mapping: validated executable SHA-256 and section layout");
    for message in &result.messages{println!("{message}");}
    println!("Timing: reference comparisons {:.3}s wall; {:.3}s summed worker time",reference_start.elapsed().as_secs_f64(),result.seconds);
    if let Some(label)=only{
        if result.messages.len()!=1{return Err("targeted checkpoint was not verified".into());}
        println!("PASS: targeted original-x86 comparison for {label}");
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
