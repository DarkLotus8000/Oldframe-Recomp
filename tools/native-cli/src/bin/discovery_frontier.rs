use oldframe_tools::{compare_report, discovery_frontier,write_report};
use sha2::{Digest,Sha256};
use serde_json::Value;
use std::{env, fs, path::PathBuf};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let startup = PathBuf::from(args.next().ok_or("missing startup report")?);
    let ida = PathBuf::from(args.next().ok_or("missing IDA index")?);
    let (mut compare,mut limit,mut blocker,mut output)=(None,None,None,None);
    let mut runtime_log=None;
    let mut runtime_binary=None;
    let mut agent_text=false;
    let mut cache=oldframe_tools::logging::native_path("target/bulk-translation-cache.json");
    let mut integration=oldframe_tools::logging::native_path("target/remill-integration-evidence.json");
    while let Some(flag)=args.next(){
        if flag=="--agent-text"{agent_text=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            Some("--agent-limit")=>limit=Some(value.to_str().ok_or("invalid limit")?.parse::<usize>()?),
            Some("--blocker")=>blocker=Some(discovery_frontier::address(value.to_str().ok_or("invalid blocker")?)?),
            Some("--output")=>output=Some(PathBuf::from(value)),
            Some("--runtime-log")=>runtime_log=Some(PathBuf::from(value)),
            Some("--probe-production")=>runtime_binary=Some(PathBuf::from(value)),
            Some("--semantic-cache")=>cache=value.into(),
            Some("--integration")=>integration=value.into(),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let startup:Value=serde_json::from_slice(&fs::read(startup)?)?;
    let index_bytes=fs::read(ida)?;
    let ida:Value=serde_json::from_slice(&index_bytes)?;
    if let Some(limit)=limit{
        if limit==0||compare.is_some(){return Err("--agent-limit must be positive and cannot be combined with --compare".into());}
        let index_sha=format!("{:x}",Sha256::digest(&index_bytes));
        if startup["analysis_index_sha256"]!=index_sha{
            return Err("startup discovery report was not generated from this index; refresh it with indexed tools\\generate.cmd".into());
        }
        let optional=|path:PathBuf|->Result<Value,Box<dyn std::error::Error>>{
            if path.exists(){Ok(serde_json::from_slice(&fs::read(path)?)?)}else{Ok(Value::Null)}
        };
        let mut evidence=optional(integration)?;
        if !evidence.is_null(){
            let matches=|path:&str,field:&str|fs::read(path).ok().is_some_and(|bytes|
                evidence["source_sha256"][field]==format!("{:x}",Sha256::digest(&bytes)));
            if evidence["source_sha256"]["analysis_index"]!=index_sha||
                !matches("target/winapi-bindings.json","bindings")||
                !matches("target/remill-objects/manifest.json","objects")||
                !matches("target/remill-link-dependencies.json","dependencies")||
                !matches("target/remill-audit.json","audit")||
                !matches("target/translation-ir/manifest.json","ir"){
                oldframe_tools::logging::warning("Ignoring stale integration evidence; refresh with tools\\prepare-integration.cmd");
                evidence=Value::Null;
            }
        }
        let mut binary_sha=None;
        if let Some(binary)=runtime_binary{
            if runtime_log.is_some()||blocker.is_some(){return Err("choose only one runtime blocker source".into());}
            binary_sha=Some(format!("{:x}",Sha256::digest(fs::read(&binary)?)));
            let path=oldframe_tools::logging::native_path("target/production-probe.log");
            discovery_frontier::probe_production(&binary,&path)?;
            runtime_log=Some(path);
        }
        let mut observed=None;
        let mut console_log=None;
        if let Some(path)=runtime_log{
            if blocker.is_some(){return Err("--blocker and --runtime-log are mutually exclusive".into());}
            let log=fs::read_to_string(path)?;
            let (pc,kind)=discovery_frontier::production_blocker(&log).ok_or("no recognized production blocker in runtime log")?;
            blocker=Some(pc);
            let observation=serde_json::json!({"address":format!("{pc:#010x}"),"kind":kind,
                "binary_sha256":binary_sha,"log_sha256":format!("{:x}",Sha256::digest(log.as_bytes())),
                "executable_sha256":ida["executable_sha256"],"analysis_index_sha256":startup["analysis_index_sha256"]});
            let history=oldframe_tools::logging::native_path("target/production-blockers.json");
            let mut rows:Vec<Value>=if history.exists(){serde_json::from_slice(&fs::read(&history)?)?}else{Vec::new()};
            if !rows.contains(&observation){rows.push(observation.clone());write_report(&history,&serde_json::json!(rows))?;}
            observed=Some(observation);
            if binary_sha.is_some(){console_log=Some(log);}
        }
        let mut report=discovery_frontier::agent_worklist(&startup,&ida,&optional(cache)?,&evidence,blocker)?;
        if let Some(observed)=observed{report["observed_blocker"]=observed;}
        let output=output.unwrap_or_else(||oldframe_tools::logging::native_path("target/agent-worklist.json"));
        write_report(&output,&report)?;
        let compact=discovery_frontier::compact_worklist(&report,limit)?;
        if agent_text{
            println!("Worklist: {} candidates; {} shown (not execution-verified)",compact["candidate_count"],compact["shown"]);
            for row in compact["next"].as_array().ok_or("missing compact worklist")?{
                let address=row["address"].as_str().ok_or("missing candidate address")?;
                let action=row["action"].as_str().ok_or("missing candidate action")?;
                let reason=row["first_scan_error"].as_str().unwrap_or(action);
                println!("{address} | {} instructions | {reason}",row["indexed_instructions"]);
            }
            for group in compact["top_failure_groups"].as_array().into_iter().flatten(){
                println!("Shared failure {}: {} functions, {} potential instructions",
                    group["form"].as_str().unwrap_or("unknown"),group["blocked_functions"],group["potential_instructions"]);
            }
        }else if env::var("OLDFRAME_COMPACT_LOG").ok().as_deref()==Some("1"){
            println!("{}",serde_json::to_string(&compact)?);
        }else{
            println!("{}",serde_json::to_string_pretty(&compact)?);
        }
        println!("Full worklist: {}",oldframe_tools::logging::path_text(&output));
        if let Some(log)=console_log{
            for line in log.lines().filter(|line|!line.is_empty()){
                if let Some(message)=line.strip_prefix("ERROR: ").or_else(||line.strip_prefix("[Error] ")){
                    oldframe_tools::logging::error(message);
                }else if let Some(message)=line.strip_prefix("WARNING: "){
                    oldframe_tools::logging::warning(message);
                }else{
                    eprintln!("{line}");
                }
            }
        }
        return Ok(());
    }
    if agent_text||blocker.is_some()||output.is_some()||runtime_log.is_some()||runtime_binary.is_some(){return Err("runtime blocker and output options require --agent-limit".into());}
    let result = discovery_frontier::report(&startup, &ida)?;
    if let Some(reference) = compare {
        compare_report(&reference, &result)?;
        eprintln!("Rust/reference discovery frontier: MATCH");
    }
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        oldframe_tools::logging::error(error);
        std::process::exit(1);
    }
}
