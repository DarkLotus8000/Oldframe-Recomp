use serde_json::{json, Value};
use std::collections::{BTreeMap,BTreeSet,HashMap};

type Result<T> = std::result::Result<T, String>;

pub fn report(startup: &Value, ida: &Value) -> Result<Value> {
    let mut functions = HashMap::new();
    for function in ida["functions"].as_array().ok_or("missing functions")? {
        functions.insert(function["start"].as_u64().ok_or("invalid function start")?, function);
    }
    let mut targets = Vec::new();
    for text in startup["unresolved_direct_targets"].as_array().ok_or("missing targets")? {
        let text = text.as_str().ok_or("invalid target string")?;
        let address = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else {
            text.parse::<u64>()
        }.map_err(|e| e.to_string())?;
        let function = functions.get(&address).copied();
        let mut callees = Vec::new();
        if let Some(row) = function {
            for target in row["direct_callees"].as_array().ok_or("missing direct callees")? {
                callees.push(format!("{:#010x}", target.as_u64().ok_or("invalid callee")?));
            }
        }
        targets.push(json!({
            "address": text, "recognized_function": function.is_some(),
            "name": function.map(|row| &row["name"]),
            "instruction_count": function.map(|row| &row["instruction_count"]),
            "direct_callees": callees,
            "indirect_transfers": function.map(|row| &row["indirect_transfers"]),
        }));
    }
    Ok(json!({
        "discovered_instructions": startup["discovered_instructions"],
        "translated_instructions": startup["translated_instructions"],
        "execution_verified_instructions": startup["execution_verified_instructions"],
        "unresolved_direct_target_count": targets.len(), "targets": targets,
    }))
}

pub fn address(value:&str)->Result<u64>{
    if let Some(hex)=value.strip_prefix("0x").or_else(||value.strip_prefix("0X")){
        u64::from_str_radix(hex,16).map_err(|e|e.to_string())
    }else{value.parse::<u64>().map_err(|e|e.to_string())}
}

#[derive(Default)]
struct Candidate{
    direct:bool,
    runtime:bool,
    errors:BTreeSet<String>,
    integration:Option<Value>,
}

// Walk only indexed direct edges; this is a dependency inventory, not an
// execution proof. A visited set bounds recursive and shared callees.
fn dependency_closure(root:u64,functions:&BTreeMap<u64,&Value>)->Value{
    let mut pending=std::collections::VecDeque::from([(root,0usize)]);
    let mut visited=BTreeSet::from([root]);
    let mut missing=BTreeSet::new();
    let mut indirect=BTreeSet::new();
    let mut unknown=BTreeSet::new();
    let mut leaves=0usize;
    let mut next=Vec::new();
    while let Some((pc,depth))=pending.pop_front(){
        let mut note=|status:&str|{
            if next.len()<16{next.push(json!({"address":format!("{pc:#010x}"),"depth":depth,"status":status}));}
        };
        let Some(row)=functions.get(&pc)else{missing.insert(pc);note("not_indexed");continue;};
        let Some(callees)=row["direct_callees"].as_array()else{unknown.insert(pc);note("unknown_edges");continue;};
        if row["indirect_transfers"].as_u64().is_some_and(|n|n>0){indirect.insert(pc);note("indirect_transfers");}
        else if row["indirect_transfers"].as_u64().is_none(){unknown.insert(pc);note("unknown_edges");}
        else if callees.is_empty(){leaves+=1;note("indexed_leaf");}
        for target in callees{
            if let Some(target)=target.as_u64(){
                if visited.insert(target){pending.push_back((target,depth+1));}
            }else if unknown.insert(pc){note("unknown_edges");}
        }
    }
    let sample=|values:&BTreeSet<u64>|values.iter().take(16).map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>();
    json!({"indexed_functions":visited.len()-missing.len(),"leaf_functions":leaves,
        "missing_targets":missing.len(),"missing_sample":sample(&missing),
        "indirect_functions":indirect.len(),"indirect_sample":sample(&indirect),
        "unknown_edges":unknown.len(),"unknown_sample":sample(&unknown),"nearest_dependency_evidence":next,
        "execution_verified":false})
}

pub fn agent_worklist(startup:&Value,ida:&Value,cache:&Value,integration:&Value,blocker:Option<u64>)->Result<Value>{
    let sha=ida["executable_sha256"].as_str().ok_or("missing index executable hash")?;
    if startup["executable_sha256"]!=sha{return Err("startup report has missing or different executable identity; regenerate startup".into());}
    let mut candidates=BTreeMap::<u64,Candidate>::new();
    if let Some(pc)=blocker{candidates.entry(pc).or_default().runtime=true;}
    for target in startup["unresolved_direct_targets"].as_array().ok_or("missing direct targets")?{
        candidates.entry(address(target.as_str().ok_or("invalid direct target")?)?).or_default().direct=true;
    }
    for failure in startup["automatic_scan_errors"].as_array().ok_or("missing automatic scan errors")?{
        let pc=address(failure["root"].as_str().ok_or("invalid scan failure root")?)?;
        candidates.entry(pc).or_default().errors.insert(failure["error"].as_str().ok_or("invalid scan error")?.to_owned());
    }
    let integration_current=integration["executable_sha256"]==sha;
    if integration_current{
        for row in integration["guest_dispatch"].as_array().into_iter().flatten(){
            let pc=row["address"].as_u64().ok_or("invalid integration address")?;
            candidates.entry(pc).or_default().integration=Some(json!({"status":row["status"],
                "referencing_objects":row["referencing_objects"],"target_kind":row["target_kind"]}));
        }
    }
    let cache_current=cache["executable_sha256"]==sha && cache["translator_sha256"]==crate::bulk_translation::translator_digest();
    let functions:BTreeMap<_,_>=ida["functions"].as_array().ok_or("missing functions")?.iter()
        .filter_map(|row|Some((row["start"].as_u64()?,row))).collect();
    let mut rows=Vec::new();
    let mut buffer=Vec::new();
    // Match exact indexed membership, including chunks outside the primary
    // range. Do not assign a shared tail to an arbitrary function.
    let interior=if let Some(pc)=blocker.filter(|pc|!functions.contains_key(pc)){
        let mut owner=None;
        let mut raw=Vec::new();
        let mut addresses=Vec::new();
        for (&root,row) in &functions{
            let Some(encoded)=row["instruction_deltas"].as_str() else{continue;};
            crate::coverage::decode_into(encoded,root,&mut raw,&mut addresses)?;
            if addresses.contains(&pc){
                if owner.is_some(){owner=None;break;}
                owner=Some(root);
            }
        }
        owner
    }else{None};
    let fixture_stop=blocker.and_then(|pc|crate::startup_generate::Policy::builtin().fixture_stop_context(sha,pc));
    let dependency_evidence=blocker.and_then(|pc|functions.get(&interior.unwrap_or(pc))).map(|function|{
        let targets:BTreeSet<_>=function["direct_callees"].as_array().into_iter().flatten().filter_map(Value::as_u64).collect();
        targets.into_iter().map(|target|{
            let candidate=candidates.get(&target);
            let status=if candidate.is_some_and(|row|!row.errors.is_empty()){"scan_failure"}
                else if candidate.is_some_and(|row|row.direct){"reported_boundary"}
                else if functions.contains_key(&target){"indexed_not_execution_verified"}
                else{"not_indexed"};
            json!({"address":format!("{target:#010x}"),"status":status})
        }).collect::<Vec<_>>()
    });
    let closure=blocker.map(|pc|interior.unwrap_or(pc)).filter(|pc|functions.contains_key(pc))
        .map(|pc|dependency_closure(pc,&functions));
    for (pc,candidate) in candidates{
        let function=functions.get(&pc).copied();
        let entry=&cache["functions"][&pc.to_string()];
        let semantic=if cache_current && function.is_some_and(|f|crate::bulk_translation::current_function_entry(entry,f,&mut buffer)){
            Some(&entry["result"])
        }else{None};
        let native_ready=semantic.is_some_and(|r|r["supported"].is_u64()&&r["supported"]==r["expected"]&&
            r["unresolved_control"].as_object().is_some_and(|v|v.is_empty()));
        let mut reasons=Vec::new();
        if candidate.runtime{reasons.push("observed_runtime_blocker");}
        if candidate.direct{reasons.push("production_direct_boundary");}
        if !candidate.errors.is_empty(){reasons.push("automatic_scan_failure");}
        if candidate.integration.is_some(){reasons.push("remill_dispatch_dependency");}
        let integration_status=candidate.integration.as_ref().and_then(|v|v["status"].as_str()).unwrap_or("");
        let owner=if candidate.runtime&&function.is_none(){interior}else{None};
        let action=if candidate.runtime&&fixture_stop.as_ref().is_some_and(|v|v["production_resume_requested"]==false){"inspect_production_fixture_boundary"}
            else if owner.is_some(){"inspect_indexed_interior_address"}
            else if candidate.runtime&&function.is_none(){"inspect_exact_runtime_address"}
            else if !candidate.errors.is_empty(){"resolve_reported_scan_failure"}
            else if native_ready&&function.is_some_and(|f|f["direct_callees"].as_array().is_some_and(|v|!v.is_empty())){"verify_dependency_closure"}
            else if native_ready{"verify_native_admission_candidate"}
            else if matches!(integration_status,"native_ir_entry"|"remill_range_at_entry"){"verify_existing_entry_artifact_and_abi"}
            else if function.is_some(){"inspect_indexed_function_and_dependencies"}
            else{"resolve_address_ownership_or_import"};
        let priority=if candidate.runtime{0}else if candidate.direct{1}else if !candidate.errors.is_empty(){2}else{3};
        let refs=candidate.integration.as_ref().and_then(|v|v["referencing_objects"].as_u64()).unwrap_or_default();
        let size=function.and_then(|v|v["instruction_count"].as_u64()).unwrap_or_default();
        let mut row=json!({"address":format!("{pc:#010x}"),"priority":priority,"reasons":reasons,
            "name":function.map(|v|&v["name"]),"indexed_instruction_count":function.map(|v|&v["instruction_count"]),
            "scan_errors":candidate.errors,"semantic":semantic.map(|r|json!({"supported":r["supported"],"expected":r["expected"],
                "unsupported":r["unsupported"],"unresolved_control":r["unresolved_control"]})),
            "integration_evidence":candidate.integration,"action":action,"execution_verified":false});
        if let Some(owner)=owner{row["indexed_owner"]=json!(format!("{owner:#010x}"));}
        if candidate.runtime{
            if let Some(context)=&fixture_stop{row["fixture_stop_context"]=context.clone();}
            if let Some(dependencies)=&dependency_evidence{row["direct_dependency_evidence"]=json!(dependencies);}
            if let Some(closure)=&closure{row["dependency_closure"]=closure.clone();}
        }
        rows.push(((priority,std::cmp::Reverse(refs),std::cmp::Reverse(size),pc),row));
    }
    rows.sort_by_key(|(key,_)|*key);
    let rows:Vec<_>=rows.into_iter().map(|(_,row)|row).collect();
    let mut grouped=BTreeMap::<String,(BTreeSet<u64>,u64)>::new();
    for row in &rows{
        let pc=address(row["address"].as_str().ok_or("invalid candidate address")?)?;
        let size=row["indexed_instruction_count"].as_u64().unwrap_or_default();
        for error in row["scan_errors"].as_array().into_iter().flatten(){
            let form=crate::startup_index::normalized_form(error.as_str().ok_or("invalid scan error")?);
            let entry=grouped.entry(form).or_default();
            if entry.0.insert(pc){entry.1+=size;}
        }
    }
    let mut groups:Vec<_>=grouped.into_iter().map(|(form,(roots,size))|json!({
        "form":form,"blocked_functions":roots.len(),"potential_instructions":size,"sample_address":roots.first().map(|pc|format!("{pc:#010x}"))
    })).collect();
    groups.sort_by_key(|row|(std::cmp::Reverse(row["potential_instructions"].as_u64().unwrap_or_default()),
        std::cmp::Reverse(row["blocked_functions"].as_u64().unwrap_or_default()),row["form"].as_str().unwrap_or_default().to_owned()));
    Ok(json!({"executable_sha256":sha,"status":"prioritized_candidates_not_execution_verified",
        "failure_groups":groups,
        "semantic_cache_identity_current":cache_current,"integration_executable_matches":integration_current,
        "candidate_count":rows.len(),"candidates":rows}))
}

#[derive(Debug,PartialEq,Eq)]
pub enum ProductionOutcome{
    ExitedSuccessfully,
    Blocked{address:u64,kind:String},
    BudgetExhausted{address:u64},
    UnrecognizedFailure,
    TimedOut,
}

pub fn classify_production(success:bool,output:&str)->ProductionOutcome{
    if success{return ProductionOutcome::ExitedSuccessfully;}
    if let Some((address,_))=production_budget_error(output){return ProductionOutcome::BudgetExhausted{address};}
    match production_blocker(output){
        Some((address,kind))=>ProductionOutcome::Blocked{address,kind:kind.to_owned()},
        None=>ProductionOutcome::UnrecognizedFailure,
    }
}

// Inspect only the native executable's headers, never the original PE32
// input or the separately verified i686 Remill probe.
fn validate_production_image(reader:&mut (impl std::io::Read+std::io::Seek))->std::io::Result<()>{
    crate::pe::validate_amd64_executable(reader).map_err(|error|std::io::Error::new(error.kind(),
        format!("{error}; rebuild for x86_64-pc-windows-msvc")))
}

pub fn production_outcome(binary:&std::path::Path,log:&std::path::Path)->std::result::Result<ProductionOutcome,Box<dyn std::error::Error>>{
    if let Some(parent)=log.parent().filter(|p|!p.as_os_str().is_empty()){std::fs::create_dir_all(parent)?;}
    let binary=match binary.canonicalize().and_then(|path|{
        validate_production_image(&mut std::fs::File::open(&path)?)?;
        Ok(path)
    }){
        Ok(path)=>path,
        Err(error)=>{
            std::fs::write(log,format!("Production probe failed: {error}\n"))?;
            return Err(format!("production probe failed: {error}; log: {}",crate::logging::path_text(log)).into());
        }
    };
    let (status,stdout,stderr)=match crate::remill_audit::execute_input_status(
        std::process::Command::new(&binary).current_dir(binary.parent().ok_or("missing runtime directory")?),None,30){
        Ok(result)=>result,
        Err(error) if error.kind()==std::io::ErrorKind::TimedOut=>{
            std::fs::write(log,"Production probe timed out; no blocker established\n")?;
            return Ok(ProductionOutcome::TimedOut);
        }
        Err(error)=>{
            std::fs::write(log,format!("Production probe failed: {error}\n"))?;
            return Err(format!("production probe failed: {error}; see {}",crate::logging::path_text(log)).into());
        }
    };
    let mut output=String::from_utf8(stdout).unwrap_or_else(|error|String::from_utf8_lossy(error.as_bytes()).into_owned());
    if !output.is_empty()&&!output.ends_with('\n')&&!stderr.is_empty(){output.push('\n');}
    output.push_str(&String::from_utf8_lossy(&stderr));
    let outcome=classify_production(status.success(),&output);
    if !status.success()&&matches!(outcome,ProductionOutcome::UnrecognizedFailure|ProductionOutcome::BudgetExhausted{..}){
        if !output.ends_with('\n'){output.push('\n');}
        output.push_str(&format!("Production process exit: {status}\n"));
    }
    std::fs::write(log,&output)?;
    Ok(outcome)
}

pub fn probe_production(binary:&std::path::Path,log:&std::path::Path)->std::result::Result<(),Box<dyn std::error::Error>>{
    let log=std::path::absolute(log)?;
    let outcome=production_outcome(binary,&log)?;
    match outcome{
        ProductionOutcome::Blocked{..}=>Ok(()),
        ProductionOutcome::BudgetExhausted{address}=>{
            let output=std::fs::read_to_string(&log)?;
            let (_,details)=production_budget_error(&output).ok_or("missing budget diagnostic")?;
            for line in output.lines().filter(|line|line.starts_with("Production checkpoint:")||line.starts_with("Production stack:")){
                println!("{line}");
            }
            println!("Production budget: {details}");
            println!("Inspect runtime address {address:#x} with function-evidence; this is not a missing instruction or import.");
            Err(format!("production dispatch budget exhausted; log: {}",crate::logging::path_text(&log)).into())
        }
        ProductionOutcome::ExitedSuccessfully=>Err("production exited successfully; no unresolved startup blocker established".into()),
        ProductionOutcome::TimedOut=>Err(format!("production probe timed out; log: {}",crate::logging::path_text(&log)).into()),
        ProductionOutcome::UnrecognizedFailure=>{
            let output=std::fs::read_to_string(&log)?;
            let mut error=None;
            for line in output.lines(){
                if line.starts_with("Oldframe production startup:")||line.trim().is_empty(){continue;}
                if let Some(message)=crate::logging::error_message(line){
                    error=Some(message);
                }else if let Some(message)=crate::logging::warning_message(line){
                    crate::logging::warning(message);
                }else{println!("{line}");}
            }
            Err(format!("{}; log: {}",error.unwrap_or("unrecognized production failure"),crate::logging::path_text(&log)).into())
        }
    }
}

// Use only the most recent recognized blocker and its own diagnostic details.
fn latest_blocker(log:&str)->Option<(u64,&'static str,&str)>{
    for line in log.lines().rev(){
        let Some(error)=crate::logging::error_message(line)else{continue;};
        for (prefix,kind) in [("unresolved startup address ","untranslated_address"),("unimplemented production import slot ","host_import"),
            ("unresolved indirect call at ","indirect_call"),("unresolved indirect jump at ","indirect_jump")]{
            if let Some(rest)=error.strip_prefix(prefix){
                let token=rest.split(|c:char|c.is_whitespace()||c==':'||c=='\u{1b}').next()?;
                if let Ok(pc)=address(token){return Some((pc,kind,rest));}
            }
        }
    }
    None
}

pub fn production_indirect_target(log:&str)->Option<(u64,u64)>{
    let (site,kind,rest)=latest_blocker(log)?;
    if !matches!(kind,"indirect_call"|"indirect_jump"){return None;}
    let (_,target)=rest.split_once(": target ")?;
    Some((site,address(target.split(|c:char|c.is_whitespace()||c=='\u{1b}').next()?).ok()?))
}

// Budget exhaustion is a distinct diagnostic, not an unresolved code target.
pub fn production_budget_error(log:&str)->Option<(u64,&str)>{
    for line in log.lines().rev(){
        let Some(error)=crate::logging::error_message(line)else{continue;};
        let Some(rest)=error.strip_prefix("startup execution budget exceeded at ")else{continue;};
        if let Some(pc)=rest.split_whitespace().next().and_then(|token|address(token).ok()){
            return Some((pc,rest));
        }
    }
    None
}

pub fn production_import_dispatch(log:&str)->Option<u64>{
    let (_,kind,rest)=latest_blocker(log)?;
    if kind!="host_import"{return None;}
    let (_,dispatch)=rest.split_once(": dispatch ")?;
    address(dispatch.split(|c:char|c.is_whitespace()||c=='\u{1b}').next()?).ok()
}

pub fn production_previous_dispatch(log:&str)->Option<u64>{
    let (_,kind,rest)=latest_blocker(log)?;
    if kind!="untranslated_address"{return None;}
    let (_,previous)=rest.split_once("; previous=")?;
    address(previous.split(|c:char|c.is_whitespace()||c==';'||c=='\u{1b}').next()?).ok()
}

pub fn production_blocker(log:&str)->Option<(u64,&str)>{
    latest_blocker(log).map(|(pc,kind,_)|(pc,kind))
}

pub fn production_blocker_details(log:&str)->Option<&str>{
    latest_blocker(log).map(|(_,_,details)|details)
}

pub fn compact_worklist(report:&Value,limit:usize)->Result<Value>{
    let rows=report["candidates"].as_array().ok_or("missing worklist candidates")?;
    let top:Vec<_>=rows.iter().take(limit).map(|row|{
        let first_error=row["scan_errors"].as_array().and_then(|v|v.first()).cloned();
        json!({"address":row["address"],"action":row["action"],"reasons":row["reasons"],
            "indexed_instructions":row["indexed_instruction_count"],"indexed_owner":row["indexed_owner"],"first_scan_error":first_error,"fixture_stop_context":row["fixture_stop_context"],
            "direct_dependency_evidence":row["direct_dependency_evidence"],"dependency_closure":row["dependency_closure"]})
    }).collect();
    let groups:Vec<_>=report["failure_groups"].as_array().into_iter().flatten().take(6).collect();
    Ok(json!({"status":report["status"],"candidate_count":rows.len(),"shown":top.len(),"next":top,"top_failure_groups":groups,
        "observed_blocker":report["observed_blocker"]}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_runtime_indirect_call_target() {
        let log = "ERROR: unresolved indirect call at 0x41d075: target 0xe88dd8";
        assert_eq!(production_indirect_target(log), Some((0x41d075, 0xe88dd8)));
        assert_eq!(production_indirect_target(&format!("{log}\u{1b}[0m")), Some((0x41d075, 0xe88dd8)));
        assert_eq!(production_indirect_target("ERROR: unresolved indirect call at 0x41d075"), None);
        assert_eq!(production_indirect_target(&format!("{log}\nERROR: unresolved startup address 0x401000")), None);
    }

    #[test]
    fn colored_blockers_and_latest_details_are_preserved(){
        let call="\x1b[31mERROR:\x1b[0m unresolved indirect call at 0x401000: target 0x402000";
        assert_eq!(production_blocker(call),Some((0x401000,"indirect_call")));
        assert_eq!(production_indirect_target(call),Some((0x401000,0x402000)));
        assert_eq!(production_blocker_details(&format!("{call}\nERROR: unresolved startup address 0x401010: esp=0x1000; stack=0x2000")),
            Some("0x401010: esp=0x1000; stack=0x2000"));
        assert_eq!(production_indirect_target(&format!("{call}\nERROR: unresolved indirect call at 0x401000")),None);
        assert_eq!(production_indirect_target(&format!("{call}\nERROR: unresolved indirect jump at 0x401000: target 0x403000")),Some((0x401000,0x403000)));
        let import="\x1b[31mERROR:\x1b[0m unimplemented production import slot 0x10a7000: dispatch 0x401000";
        assert_eq!(production_import_dispatch(import),Some(0x401000));
        assert_eq!(production_import_dispatch(&format!("{import}\nERROR: unimplemented production import slot 0x10a7000")),None);
        let budget="\x1b[31mERROR:\x1b[0m startup execution budget exceeded at 0x401000 after 1048576 dispatches";
        assert_eq!(classify_production(false,budget),ProductionOutcome::BudgetExhausted{address:0x401000});
    }

    #[test]
    fn invalid_production_binary_replaces_previous_log(){
        let root=crate::test_scratch("invalid-production-probe-log");
        let binary=root.join("invalid.exe");
        let log=root.join("production-probe.log");
        std::fs::write(&binary,[0u8;64]).unwrap();
        std::fs::write(&log,"ERROR: unresolved startup address 0x401000\n").unwrap();
        assert!(production_outcome(&binary,&log).is_err());
        let output=std::fs::read_to_string(&log).unwrap();
        assert!(output.starts_with("Production probe failed: "));
        assert_eq!(production_blocker(&output),None);
    }

    #[test]
    fn distinguishes_process_exit_from_recognized_blocker(){
        let log="ERROR: unresolved startup address 0x401000";
        assert_eq!(classify_production(true,log),ProductionOutcome::ExitedSuccessfully);
        assert_eq!(classify_production(false,log),ProductionOutcome::Blocked{address:0x401000,kind:"untranslated_address".into()});
        assert_eq!(classify_production(false,"unexpected crash"),ProductionOutcome::UnrecognizedFailure);
        let budget="ERROR: startup execution budget exceeded at 0xf19105 after 4194304 dispatches; eax=0x011dc03c";
        assert_eq!(classify_production(false,budget),ProductionOutcome::BudgetExhausted{address:0xf19105});
        assert_eq!(production_budget_error(budget),Some((0xf19105,"0xf19105 after 4194304 dispatches; eax=0x011dc03c")));
        assert_eq!(production_blocker(budget),None);
        assert_eq!(classify_production(true,budget),ProductionOutcome::ExitedSuccessfully);
    }

    #[test]
    fn prioritizes_observed_runtime_and_deduplicates_scan_and_dispatch_evidence(){
        let startup=json!({"executable_sha256":"x","unresolved_direct_targets":["0x20","32","0x40"],
            "automatic_scan_errors":[{"root":"0x20","error":"unsupported instruction"}]});
        let index=json!({"executable_sha256":"x","functions":[{"start":32,"instruction_count":10,"name":"sub_20"}]});
        let integration=json!({"executable_sha256":"x","guest_dispatch":[
            {"address":32,"status":"native_ir_entry","referencing_objects":2},{"address":48,"status":"entry_artifact_not_found","referencing_objects":100}]});
        let report=agent_worklist(&startup,&index,&Value::Null,&integration,Some(64)).unwrap();
        assert_eq!(report["candidate_count"],3);
        assert_eq!(report["candidates"][0]["address"],"0x00000040");
        assert_eq!(report["candidates"][1]["address"],"0x00000020");
        assert_eq!(report["candidates"][1]["reasons"].as_array().unwrap().len(),3);
        assert_eq!(report["candidates"][1]["execution_verified"],false);
        assert_eq!(compact_worklist(&report,1).unwrap()["shown"],1);
    }

    #[test]
    fn runtime_interior_requires_an_exact_unambiguous_instruction(){
        let startup=json!({"executable_sha256":"x","unresolved_direct_targets":[],"automatic_scan_errors":[]});
        let mut index=json!({"executable_sha256":"x","functions":[{"start":16,"end":20,"instruction_count":2,"instruction_deltas":"AAQ="}]});
        let run=|index:&Value,pc|agent_worklist(&startup,index,&Value::Null,&Value::Null,Some(pc)).unwrap();
        let report=run(&index,18);
        assert_eq!(report["candidates"][0]["indexed_owner"],"0x00000010");
        assert_eq!(report["candidates"][0]["action"],"inspect_indexed_interior_address");
        assert_eq!(compact_worklist(&report,1).unwrap()["next"][0]["indexed_owner"],"0x00000010");
        assert!(run(&index,17)["candidates"][0]["indexed_owner"].is_null());
        index["functions"].as_array_mut().unwrap().push(json!({"start":17,"end":20,"instruction_count":2,"instruction_deltas":"AAI="}));
        assert!(run(&index,18)["candidates"][0]["indexed_owner"].is_null());
        index["functions"]=json!([{"start":16,"end":20,"instruction_count":3,
            "instruction_deltas":crate::ida_index_export::encode(&[10,16,30],16).unwrap()}]);
        assert_eq!(run(&index,10)["candidates"][0]["indexed_owner"],"0x00000010");
        assert_eq!(run(&index,30)["candidates"][0]["indexed_owner"],"0x00000010");
        assert!(run(&index,29)["candidates"][0]["indexed_owner"].is_null());
    }

    #[test]
    fn observed_entry_lists_direct_dependency_evidence_without_admission(){
        let startup=json!({"executable_sha256":"synthetic","unresolved_direct_targets":["0x30"],
            "automatic_scan_errors":[{"root":"0x20","error":"unresolved branch"}]});
        let index=json!({"executable_sha256":"synthetic","functions":[
            {"start":16,"direct_callees":[32,48,64,80,32]},
            {"start":32},{"start":48},{"start":64}
        ]});
        let report=agent_worklist(&startup,&index,&Value::Null,&Value::Null,Some(16)).unwrap();
        let top=compact_worklist(&report,1).unwrap();
        assert_eq!(top["next"][0]["direct_dependency_evidence"],json!([
            {"address":"0x00000020","status":"scan_failure"},
            {"address":"0x00000030","status":"reported_boundary"},
            {"address":"0x00000040","status":"indexed_not_execution_verified"},
            {"address":"0x00000050","status":"not_indexed"}
        ]));
        assert_eq!(report["candidates"][0]["execution_verified"],false);
    }

    #[test]
    fn dependency_closure_counts_shared_and_recursive_edges_once(){
        let index=json!([
            {"start":16,"direct_callees":[32,48,32],"indirect_transfers":0},
            {"start":32,"direct_callees":[16,80],"indirect_transfers":1},
            {"start":48,"direct_callees":[64],"indirect_transfers":0},
            {"start":64,"direct_callees":[],"indirect_transfers":0}
        ]);
        let functions=index.as_array().unwrap().iter().map(|row|(row["start"].as_u64().unwrap(),row)).collect();
        let closure=dependency_closure(16,&functions);
        assert_eq!(closure["indexed_functions"],4);
        assert_eq!(closure["leaf_functions"],1);
        assert_eq!(closure["missing_targets"],1);
        assert_eq!(closure["missing_sample"],json!(["0x00000050"]));
        assert_eq!(closure["indirect_functions"],1);
        assert_eq!(closure["unknown_edges"],0);
        assert_eq!(closure["nearest_dependency_evidence"],json!([
            {"address":"0x00000020","depth":1,"status":"indirect_transfers"},
            {"address":"0x00000050","depth":2,"status":"not_indexed"},
            {"address":"0x00000040","depth":2,"status":"indexed_leaf"}
        ]));
        assert_eq!(closure["execution_verified"],false);
    }

    #[test]
    fn production_probe_rejects_wrong_machine_or_optional_header(){
        let mut image=vec![0u8;432];
        image[..2].copy_from_slice(b"MZ");
        image[60..64].copy_from_slice(&128u32.to_le_bytes());
        image[128..134].copy_from_slice(b"PE\0\0\x64\x86");
        image[134..136].copy_from_slice(&1u16.to_le_bytes());
        image[148..150].copy_from_slice(&0xf0u16.to_le_bytes());
        image[150..152].copy_from_slice(&2u16.to_le_bytes());
        image[152..154].copy_from_slice(&0x20bu16.to_le_bytes());
        let check=|bytes:&[u8]|validate_production_image(&mut std::io::Cursor::new(bytes)).is_ok();
        assert!(check(&image));
        assert!(!check(&image[..431]));
        image[132..134].copy_from_slice(&0x14cu16.to_le_bytes());
        assert!(!check(&image));
        image[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        image[152..154].copy_from_slice(&0x10bu16.to_le_bytes());
        assert!(!check(&image));
        assert!(!check(&image[..64]));
    }

    #[test]
    fn unresolved_dispatch_predecessor_uses_only_latest_miss(){
        let log="ERROR: unresolved startup address 0x401020: esp=0x1000; stack=0x2000; previous=0x401010";
        assert_eq!(production_previous_dispatch(log),Some(0x401010));
        assert_eq!(production_previous_dispatch(&format!("{log}\nERROR: unresolved startup address 0x401030")),None);
        assert_eq!(production_previous_dispatch(&format!("{log}\nERROR: unresolved indirect call at 0x401030: target 0x401040")),None);
        assert_eq!(production_previous_dispatch("ERROR: unresolved startup address 0x401020; previous=not-address"),None);
    }

    #[test]
    fn import_dispatch_preserves_actual_runtime_location(){
        let log="ERROR: unimplemented production import slot 0x10a75f8: dispatch 0xcb8c26";
        assert_eq!(production_blocker(log),Some((0x10a75f8,"host_import")));
        assert_eq!(production_import_dispatch(log),Some(0xcb8c26));
        assert_eq!(production_import_dispatch("ERROR: unimplemented production import slot 0x10a75f8"),None);
        assert_eq!(production_import_dispatch(&format!("{log}\u{1b}[0m")),Some(0xcb8c26));
        assert_eq!(production_import_dispatch(&format!("{log}\nERROR: unresolved startup address 0x401000")),None);
    }

    #[test]
    fn production_blocker_only_accepts_real_runtime_errors(){
        assert_eq!(production_blocker("Oldframe production startup\n[Error] unresolved startup address 0xf2ab5d\n"),Some((0xf2ab5d,"untranslated_address")));
        assert_eq!(production_blocker("[Error] unresolved indirect call at 0x401000: target 0x1234"),Some((0x401000,"indirect_call")));
        assert_eq!(production_blocker("[Error] unimplemented production import slot 0x10a7000"),Some((0x10a7000,"host_import")));
        assert_eq!(production_blocker("ERROR: unimplemented production import slot 0xf2209f"),Some((0xf2209f,"host_import")));
        assert_eq!(production_blocker("ERROR: unresolved startup address 0x401000: esp=0x00020000; stack=0x00402000"),Some((0x401000,"untranslated_address")));
        assert_eq!(production_blocker("WARNING: unresolved startup address 0x1000"),None);
        assert_eq!(production_blocker("unresolved startup address 0x1000"),None);
        assert_eq!(production_blocker("[Error] startup execution budget exceeded at 0x1000"),None);
    }

    #[test]
    fn recognized_and_missing_targets_preserve_order() {
        let startup = json!({"discovered_instructions": 9, "translated_instructions": 8,
            "execution_verified_instructions": 7, "unresolved_direct_targets": ["0x20", "16", "0x20"]});
        let ida = json!({"functions": [{"start": 16, "name": "sub_10", "instruction_count": 2,
            "direct_callees": [32, 1], "indirect_transfers": 3}]});
        let result = report(&startup, &ida).unwrap();
        assert_eq!(result, json!({"discovered_instructions": 9, "translated_instructions": 8,
            "execution_verified_instructions": 7, "unresolved_direct_target_count": 3, "targets": [
                {"address": "0x20", "recognized_function": false, "name": null, "instruction_count": null,
                 "direct_callees": [], "indirect_transfers": null},
                {"address": "16", "recognized_function": true, "name": "sub_10", "instruction_count": 2,
                 "direct_callees": ["0x00000020", "0x00000001"], "indirect_transfers": 3},
                {"address": "0x20", "recognized_function": false, "name": null, "instruction_count": null,
                 "direct_callees": [], "indirect_transfers": null}
            ]}));
    }
}
