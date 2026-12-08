use oldframe_tools::{compare_report,ir_probe,probe_run::{self,Options}};
use std::{env,fs,path::PathBuf,time::Instant};

fn run()->Result<(),Box<dyn std::error::Error>> {
    let started=Instant::now();
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut ir=oldframe_tools::logging::native_path("target/translation-ir");
    let mut output=None;
    let mut compare=None;
    let mut reuse=false;
    let mut replay=None;
    let mut unicorn=env::var_os("UNICORN_DLL").map(PathBuf::from);
    let mut group="integer".to_owned();
    let(mut limit,mut per_form,mut count,mut seed)=(256,4,40,0x51i64);
    while let Some(flag)=args.next(){
        if flag=="--reuse-evidence"{reuse=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--analysis-index")=>index=value.into(),
            Some("--ir")=>ir=value.into(),
            Some("--output")=>output=Some(PathBuf::from(value)),
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            Some("--replay-report")=>replay=Some(PathBuf::from(value)),
            Some("--unicorn")=>unicorn=Some(PathBuf::from(value)),
            Some("--group")=>group=value.into_string().map_err(|_|"invalid group")?,
            Some("--limit")=>limit=value.to_str().ok_or("invalid limit")?.parse()?,
            Some("--per-form")=>per_form=value.to_str().ok_or("invalid per-form")?.parse()?,
            Some("--cases")=>count=value.to_str().ok_or("invalid cases")?.parse()?,
            Some("--seed")=>seed=value.to_str().ok_or("invalid seed")?.parse()?,
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let unicorn=oldframe_tools::unicorn_location::resolve(unicorn.as_deref())?;
    if let Some(path)=replay{
        if reuse||compare.is_some(){return Err("regression replay requires fresh execution".into());}
        let previous:serde_json::Value=serde_json::from_slice(&fs::read(path)?)?;
        let image=fs::read(installation.join("Warframe.exe"))?;
        let output=output.unwrap_or_else(||oldframe_tools::logging::native_path("target/native-ir-replay"));
        let report=probe_run::replay_failures(&image,&previous,&output,&unicorn)?;
        println!("{}",serde_json::to_string_pretty(&report["summary"])?);
        if report["summary"]["failed_cases"]!=0{return Err("regression replay still diverges".into());}
        return Ok(());
    }
    let all=group=="all";
    if all&&(compare.is_some()||output.is_some()){return Err("--group all uses separate default output directories and cannot compare a single report".into());}
    if reuse&&compare.is_some(){return Err("historical comparison requires fresh execution".into());}
    let groups:Vec<&str>=if all{ir_probe::GROUPS.to_vec()}else{vec![group.as_str()]};
    let image=fs::read(installation.join("Warframe.exe"))?;
    let selection=ir.join(format!("probe-selection-{group}-{limit}-{per_form}.json"));
    let (mut cases,hit)=ir_probe::cached_groups(&image,&ir,&index,limit,per_form,&groups,&selection,reuse)?;
    println!("IR case selection: {} ({:.3}s)",if hit{"reused verified shard inventory"}else{"scanned current IR shards"},started.elapsed().as_secs_f64());
    let identity=probe_run::EvidenceIdentity::new(&image,&unicorn)?;
    let mut failed_groups=0;
    for group in groups{
        println!("=== Independent IR probe: {group} ===");
        let probe_started=Instant::now();
        let cases=cases.remove(group).ok_or("missing group selection")?;
        let output=output.clone().unwrap_or_else(||PathBuf::from(if group=="integer"{"target/native-ir-probe".to_owned()}else{format!("target/native-ir-probe-{group}")}));
        if let Some(reference)=&compare{
            if reference.canonicalize().ok()==output.join("report.json").canonicalize().ok()&&reference.is_file(){
                return Err("use a separate probe output for parity verification".into());
            }
        }
        let (report,reused)=probe_run::run_with_evidence(Options{image:&image,cases:&cases,group,count,seed,output:&output,unicorn:&unicorn},reuse,&identity)?;
        println!("IR differential evidence: {}",if reused{"reused exact prior successful evidence"}else{"fresh execution"});
        if let Some(reference)=&compare{
            compare_report(reference,&report)?;
            println!("Rust/reference {group} differential IR probe: MATCH");
        }
        let mut summary=report["summary"].clone();
        summary["elapsed_seconds"]=serde_json::json!(probe_started.elapsed().as_secs_f64());
        let failed=summary["failed_cases"].as_u64().ok_or("missing failed case count")?;
        if failed==0&&env::var("OLDFRAME_COMPACT_LOG").ok().as_deref()==Some("1"){
            println!("{group}: {} passed, {} failed, {} forms, {} addresses ({:.3}s)",
                summary["passed_cases"],failed,summary["instruction_forms"],summary["selected_instruction_addresses"],
                probe_started.elapsed().as_secs_f64());
        }else{
            println!("{}",serde_json::to_string_pretty(&summary)?);
        }
        if failed!=0{
            eprintln!("{group}: differential cases failed; details: {}",oldframe_tools::logging::path_text(&output.join("report.json")));
            failed_groups+=1;
        }
    }
    println!("Total IR verification: {:.3}s",started.elapsed().as_secs_f64());
    if failed_groups!=0{return Err(format!("{failed_groups} differential probe group(s) failed").into());}
    Ok(())
}

fn main(){
    if let Err(error)=run(){eprintln!("{error}");std::process::exit(1);}
}
