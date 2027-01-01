use oldframe_tools::{compare_report, discovery_frontier,report_cache,write_report};
use sha2::{Digest,Sha256};
use serde::Deserialize;
use serde_json::Value;
use std::{env, fs, path::PathBuf};

#[derive(Deserialize)]
struct IntegrationIdentity{
    #[serde(default)]
    source_sha256:Value,
}

fn file_hash(path:&std::path::Path)->Result<String,Box<dyn std::error::Error>>{
    use std::fmt::Write;
    let mut text=String::with_capacity(64);
    for byte in report_cache::file_digest(path)?{write!(text,"{byte:02x}").unwrap();}
    Ok(text)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let startup = PathBuf::from(args.next().ok_or("missing startup report")?);
    let ida = PathBuf::from(args.next().ok_or("missing IDA index")?);
    let (mut compare,mut limit,mut blocker,mut output)=(None,None,None,None);
    let mut runtime_log=None;
    let mut runtime_binary=None;
    let mut agent_text=false;
    let mut reuse_report=false;
    let mut startup_only=false;
    let mut cache=oldframe_tools::logging::native_path("target/bulk-translation-cache.json");
    let mut integration=oldframe_tools::logging::native_path("target/remill-integration-evidence.json");
    while let Some(flag)=args.next(){
        if flag=="--agent-text"{agent_text=true;continue;}
        if flag=="--reuse-report"{reuse_report=true;continue;}
        if flag=="--startup-only"{startup_only=true;continue;}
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
    let startup_bytes=fs::read(startup)?;
    let startup:Value=serde_json::from_slice(&startup_bytes)?;
    if let Some(limit)=limit{
        if limit==0||compare.is_some(){return Err("--agent-limit must be positive and cannot be combined with --compare".into());}
        // Probe first: budget exhaustion or a crash cannot produce a ranking.
        let mut binary_sha=None;
        if let Some(binary)=runtime_binary{
            if runtime_log.is_some()||blocker.is_some(){return Err("choose only one runtime blocker source".into());}
            let path=oldframe_tools::logging::native_path("target/production-probe.log");
            discovery_frontier::probe_production(&binary,&path)?;
            binary_sha=Some(file_hash(&binary)?);
            runtime_log=Some(path);
        }
        let mut observed=None;
        let mut console_log=None;
        if let Some(path)=runtime_log{
            if blocker.is_some(){return Err("--blocker and --runtime-log are mutually exclusive".into());}
            let log=fs::read_to_string(path)?;
            if let Some((pc,_))=discovery_frontier::production_budget_error(&log){
                return Err(format!("runtime log contains dispatch budget exhaustion at {pc:#x}, not a missing instruction or import").into());
            }
            let (pc,kind)=discovery_frontier::production_blocker(&log).ok_or("no recognized production blocker in runtime log")?;
            blocker=Some(pc);
            let target = discovery_frontier::production_indirect_target(&log).map(|(_,target)| format!("{target:#010x}"));
            let dispatch=discovery_frontier::production_import_dispatch(&log).map(|site|format!("{site:#010x}"));
            let mut observation=serde_json::json!({"address":format!("{pc:#010x}"),"kind":kind,"target":target,"dispatch":dispatch,
                "details":discovery_frontier::production_blocker_details(&log),"binary_sha256":binary_sha,"log_sha256":format!("{:x}",Sha256::digest(log.as_bytes())),
                "executable_sha256":startup["executable_sha256"],"analysis_index_sha256":startup["analysis_index_sha256"]});
            if let Some(previous)=discovery_frontier::production_previous_dispatch(&log){
                observation["previous_dispatch"]=serde_json::json!(format!("{previous:#010x}"));
            }
            observed=Some(observation);
            if binary_sha.is_some(){console_log=Some(log);}
        }
        // A missing host API is not an instruction-ranking problem.
        // Agent mode only needs the startup/index identity and blocker.
        let import_only=agent_text&&observed.as_ref().is_some_and(|row|row["kind"]=="host_import");
        let focused_ranking=startup_only||import_only;
        let inputs=oldframe_tools::ir_generation_cache::parallel_map(&[(&ida,true),(&cache,false),(&integration,false)],
            oldframe_tools::ir_generation_cache::artifact_io_workers(oldframe_tools::available_workers()),|(path,required)|{
                let bytes=if !*required&&(focused_ranking||!path.exists()){b"null".to_vec()}
                    else{fs::read(path).map_err(|error|error.to_string())?};
                let hash=Sha256::digest(&bytes);
                Ok((bytes,hash))
            })?;
        let [(index_bytes,index_digest),(cache_bytes,cache_digest),(mut evidence_bytes,mut evidence_digest)]=
            <[_;3]>::try_from(inputs).map_err(|_|"incomplete worklist inputs")?;
        let index_sha=format!("{index_digest:x}");
        if startup["analysis_index_sha256"]!=index_sha{
            return Err("startup discovery report was not generated from this index; refresh it with indexed tools\\generate.cmd".into());
        }
        let identity:Option<IntegrationIdentity>=serde_json::from_slice(&evidence_bytes)?;
        if let Some(identity)=identity{
            let matches=|path:&str,field:&str|file_hash(std::path::Path::new(path)).ok().is_some_and(|digest|
                identity.source_sha256[field]==digest);
            let sources=[("target/winapi-bindings.json","bindings"),
                ("target/remill-objects/manifest.json","objects"),
                ("target/remill-link-dependencies.json","dependencies"),
                ("target/remill-audit.json","audit"),
                ("target/translation-ir/manifest.json","ir")];
            let current=identity.source_sha256["analysis_index"]==index_sha&&
                oldframe_tools::ir_generation_cache::parallel_map(&sources,oldframe_tools::ir_generation_cache::artifact_io_workers(oldframe_tools::available_workers()),|(path,field)|
                    Ok(matches(path,field)))?.into_iter().all(|valid|valid);
            if !current{
                oldframe_tools::logging::warning("Ignoring stale integration evidence; refresh with tools\\prepare-integration.cmd");
                evidence_bytes=b"null".to_vec();
                evidence_digest=Sha256::digest(&evidence_bytes);
            }
        }
        let output=output.unwrap_or_else(||oldframe_tools::logging::native_path("target/agent-worklist.json"));
        // The production process above always runs. Only deterministic ranking
        // is reusable, including the newly observed blocker in the key.
        let key=if reuse_report{
            let options=serde_json::to_vec(&(blocker,&observed,startup_only,import_only))?;
            Some(report_cache::key_from_digests([Sha256::digest(&startup_bytes).into(),index_digest.into(),
                cache_digest.into(),evidence_digest.into(),Sha256::digest(&options).into()])?)
        }else{None};
        drop(startup_bytes);
        let report=if let Some(report)=key.as_deref().and_then(|key|report_cache::load(&output,key)){
            drop(index_bytes);
            drop(cache_bytes);
            drop(evidence_bytes);
            println!("Worklist: reused content-checked ranking");
            report
        }else{
            // The import packet resolves actual call sites separately. Avoid
            // allocating the executable-wide function JSON just to rank a slot.
            #[derive(Deserialize)]
            struct IndexIdentity{executable_sha256:String}
            let ida:Value=if import_only{
                let identity:IndexIdentity=serde_json::from_slice(&index_bytes)?;
                serde_json::json!({"executable_sha256":identity.executable_sha256})
            }else{serde_json::from_slice(&index_bytes)?};
            drop(index_bytes);
            let cache:Value=serde_json::from_slice(&cache_bytes)?;
            drop(cache_bytes);
            let evidence:Value=serde_json::from_slice(&evidence_bytes)?;
            drop(evidence_bytes);
            let mut report=if import_only{
                if ida["executable_sha256"]!=startup["executable_sha256"]{return Err("startup report belongs to a different executable".into());}
                let slot=blocker.ok_or("missing observed import slot")?;
                serde_json::json!({"executable_sha256":ida["executable_sha256"],"status":"observed_host_import_not_execution_verified",
                    "candidate_count":1,"failure_groups":[],"candidates":[{"address":format!("{slot:#010x}"),
                    "priority":0,"action":"inspect_import_abi","reasons":["observed_runtime_blocker"],"execution_verified":false}]})
            }else{discovery_frontier::agent_worklist(&startup,&ida,&cache,&evidence,blocker)?};
            report["analysis_index_sha256"]=serde_json::json!(index_sha);
            if import_only{report["ranking_scope"]=serde_json::json!("host_import");}
            else if startup_only{report["ranking_scope"]=serde_json::json!("startup_only");}
            if let Some(observed)=&observed{
                report["observed_blocker"]=observed.clone();
                if let Some(target) = observed["target"].as_str() {
                    let target = discovery_frontier::address(target)?;
                    let function = ida["functions"].as_array().into_iter().flatten()
                        .find(|row| row["start"].as_u64() == Some(target));
                    report["observed_blocker"]["target_is_indexed_entry"] = serde_json::json!(function.is_some());
                    report["observed_blocker"]["target_indexed_instructions"] =
                        function.map(|row| row["instruction_count"].clone()).unwrap_or_default();
                }
            }
            if let Some(key)=key{report_cache::save(&output,&key,&report)?;}
            else{write_report(&output,&report)?;}
            report
        };
        if let Some(observation)=observed{
            let history=oldframe_tools::logging::native_path("target/production-blockers.json");
            let mut rows:Vec<Value>=if history.exists(){serde_json::from_slice(&fs::read(&history)?)?}else{Vec::new()};
            if !rows.contains(&observation){rows.push(observation);write_report(&history,&serde_json::json!(rows))?;}
        }
        // An import blocker needs an ABI packet, not unrelated speculative
        // function rankings. Non-agent ranking can still include all inputs.
        let host_import=agent_text&&report["observed_blocker"]["kind"]=="host_import";
        let compact=discovery_frontier::compact_worklist(&report,if host_import{1}else{limit})?;
        if agent_text{
            if let Some(confirmed) = startup["timer_frequency_import"]["contract_confirmed"].as_bool() {
                let import = &startup["timer_frequency_import"]["pe_import"];
                println!("Timer import slot 0x10a7128: {} / {}; contract {}",
                    import["dll"].as_str().unwrap_or("unknown"),import["name"].as_str().unwrap_or("unknown"),
                    if confirmed { "confirmed" } else { "not confirmed" });
            }
            if let Some(rows)=startup["original_manifest_resources"].as_array(){
                let ids=rows.iter().filter_map(|row|row["resource_id"].as_u64()).collect::<std::collections::BTreeSet<_>>();
                println!("Original manifest resources: {}; IDs {:?}",rows.len(),ids);
            }
            if let (Some(total),Some(fixture),Some(production))=(startup["discovered_instructions"].as_u64(),
                startup["fixture_discovered_instructions"].as_u64(),startup["production_discovered_instructions"].as_u64()){
                println!("Startup coverage: {total} generated unique addresses; {fixture} fixture discovery, {production} production discovery (overlapping, not execution-verified)");
            }
            if let (Some(site), Some(target)) = (report["observed_blocker"]["address"].as_str(),
                report["observed_blocker"]["target"].as_str()) {
                println!("Production indirect evidence: {site} -> {target}; indexed target entry: {}",
                    report["observed_blocker"]["target_is_indexed_entry"]);
                println!("Inspect both addresses: tools\\function-evidence.cmd \"{site},{target}\"");
            }
            if host_import{println!("Worklist: observed host import; semantic/LLVM ranking omitted");}
            else if startup_only{println!("Worklist: startup boundaries and observed runtime; semantic/LLVM ranking omitted in focused mode");}
            println!("Worklist: {} candidates; {} shown (not execution-verified)",compact["candidate_count"],compact["shown"]);
            for row in compact["next"].as_array().ok_or("missing compact worklist")?{
                let address=row["address"].as_str().ok_or("missing candidate address")?;
                let action=row["action"].as_str().ok_or("missing candidate action")?;
                let reason=row["first_scan_error"].as_str().unwrap_or(action);
                let count=if let Some(owner)=row["indexed_owner"].as_str(){format!("interior of {owner}")}
                    else{row["indexed_instructions"].as_u64().map(|n|format!("{n} instructions")).unwrap_or_else(||"unindexed".into())};
                if host_import{println!("{address}; host import; inspect PE metadata and ABI");}
                else{println!("{address}; {count}; {reason}");}
                if let Some(dependencies)=row["direct_dependency_evidence"].as_array().filter(|rows|!rows.is_empty()){
                    let sample=dependencies.iter().take(8).map(|d|format!("{} ({})",
                        d["address"].as_str().unwrap_or("?"),d["status"].as_str().unwrap_or("?"))).collect::<Vec<_>>().join("; ");
                    println!("Observed direct dependencies ({}): {sample}",dependencies.len());
                }
                let closure=&row["dependency_closure"];
                if let Some(indexed)=closure["indexed_functions"].as_u64(){
                    println!("Dependency closure: {indexed} indexed; {} leaves; {} missing; {} indirect; {} unknown",
                        closure["leaf_functions"],closure["missing_targets"],closure["indirect_functions"],closure["unknown_edges"]);
                    if let Some(rows)=closure["nearest_dependency_evidence"].as_array().filter(|rows|!rows.is_empty()){
                        let sample=rows.iter().take(6).map(|d|format!("{} (depth {}; {})",
                            d["address"].as_str().unwrap_or("?"),d["depth"],d["status"].as_str().unwrap_or("?"))).collect::<Vec<_>>().join("; ");
                        println!("Nearest dependency evidence: {sample}");
                    }
                }
                let context=&row["fixture_stop_context"];
                if context["known_fixture_stop"]==true{
                    let range=context["range"].as_array().and_then(|v|Some((v.first()?.as_str()?,v.get(1)?.as_str()?)));
                    if let Some((lo,hi))=range{
                        println!("Production fixture boundary: {address}; mapped range {lo}..{hi}; resume requested: {}",context["production_resume_requested"]);
                    }else{println!("Production fixture boundary: {address}; resume requested: {}",context["production_resume_requested"]);}
                }
            }
            for group in compact["top_failure_groups"].as_array().into_iter().flatten().filter(|_|!host_import){
                println!("Shared failure {}: {} functions, {} potential instructions",
                    group["form"].as_str().unwrap_or("unknown"),group["blocked_functions"],group["potential_instructions"]);
            }
        }else if env::var("OLDFRAME_COMPACT_LOG").ok().as_deref()==Some("1"){
            println!("{}",serde_json::to_string(&compact)?);
        }else{
            println!("{}",serde_json::to_string_pretty(&compact)?);
        }
        if !agent_text{println!("Full worklist: {}",oldframe_tools::logging::path_text(&output));}
        if let Some(log)=console_log{
            for line in log.lines().filter(|line|!line.is_empty()){
                if let Some(message)=oldframe_tools::logging::error_message(line){
                    oldframe_tools::logging::error(message);
                }else if let Some(message)=oldframe_tools::logging::warning_message(line){
                    oldframe_tools::logging::warning(message);
                }else if !agent_text||!line.starts_with("Oldframe production startup:"){
                    eprintln!("{line}");
                }
            }
        }
        return Ok(());
    }
    if startup_only||reuse_report||agent_text||blocker.is_some()||output.is_some()||runtime_log.is_some()||runtime_binary.is_some(){return Err("runtime blocker and output options require --agent-limit".into());}
    let ida:Value=serde_json::from_slice(&fs::read(ida)?)?;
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
