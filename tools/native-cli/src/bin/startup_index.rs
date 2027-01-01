use oldframe_tools::{load_inputs,startup_index,write_report};
use serde_json::Value;
use std::{collections::BTreeSet,env,fs,io::Write,path::PathBuf};

fn print_agent_packet(report:&Value,limit:usize,mut out:impl Write)->std::io::Result<()>{
    let string=|key:&str|report[key].as_str().unwrap_or("?");
    let count=|key:&str|report[key].as_array().map_or(0,Vec::len);
    if report["status"] == "unowned_address_disassembly_not_execution_verified" {
        writeln!(out, "Exact address {}..{}; unowned disassembly only; NOT execution-verified", string("start"), string("end"))?;
    } else {
        writeln!(out,"Function {}..{}; {} indexed instructions; {} rendered; {} CFG; {} unsupported; {} decode failures; {} caller functions; NOT execution-verified",
            string("start"),string("end"),report["indexed_instruction_count"],report["native_lowered_instructions"],
            report["control_requires_cfg_instructions"],report["unsupported_instructions"],report["decode_failures"],report["direct_caller_count"])?;
    }
    for (field,label) in [("direct_callers","Callers"),("direct_callees","Callees")]{
        if let Some(rows)=report[field].as_array(){
            let addresses=rows.iter().take(16).filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
            let total=if field=="direct_callers"{report["direct_caller_count"].as_u64().unwrap_or(rows.len() as u64)}
                else{rows.len() as u64};
            writeln!(out,"{label}: {addresses}{}",if total>16{" ... (sample)"}else{""})?;
        }
    }
    if let Some(previous)=report.get("previous_dispatch_evidence"){
        let instruction=&previous["instruction"];
        let mnemonic=instruction["mnemonic"].as_str().unwrap_or("undecoded");
        let operands=instruction["operands"].as_str().unwrap_or("");
        writeln!(out,"Previous dispatch: {}; indexed owner: {}; {}",
            previous["address"].as_str().unwrap_or("?"),previous["indexed_owner"].as_str().unwrap_or("unknown"),
            format!("{mnemonic} {operands}").trim_end())?;
    }
    writeln!(out,"CFG: {} basic blocks; {} indirect sites",count("basic_blocks"),count("indirect_sites"))?;
    if let Some(sites)=report["indirect_sites"].as_array(){
        let mut groups=std::collections::BTreeMap::<Vec<&str>,Vec<&str>>::new();
        for site in sites{
            let targets=site["resolved_targets"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            groups.entry(targets).or_default().push(site["address"].as_str().unwrap_or("?"));
        }
        // Group repeated destinations, retaining unresolved sites first.
        for (targets,addresses) in groups.iter().take(16){
            let sources=addresses.iter().take(8).copied().collect::<Vec<_>>().join(", ");
            let shown=targets.iter().take(16).copied().collect::<Vec<_>>().join(", ");
            writeln!(out,"Indirect {sources}{}: {}{}",if addresses.len()>8{" ... (see packet)"}else{""},
                if targets.is_empty(){"unresolved"}else{&shown},if targets.len()>16{" ... (see packet)"}else{""})?;
        }
        if groups.len()>16{writeln!(out,"{} more indirect target groups in packet",groups.len()-16)?;}
    }
    if let Some(forms)=report["unsupported_forms"].as_object(){
        let mut forms:Vec<_>=forms.iter().collect();
        forms.sort_by(|(a,ac),(b,bc)|bc.as_u64().unwrap_or(0).cmp(&ac.as_u64().unwrap_or(0)).then_with(||a.cmp(b)));
        if !forms.is_empty(){
            let shown=forms.iter().take(12).map(|(name,count)|format!("{name}: {count}")).collect::<Vec<_>>().join("; ");
            writeln!(out,"Unsupported forms: {shown}{}",if forms.len()>12{" ... (see packet)"}else{""})?;
        }
    }
    let rows=report["instructions"].as_array().map(Vec::as_slice).unwrap_or_default();
    // Prefer complete small functions. For large ones retain the prefix
    // and reserve the remaining space for unresolved/control-flow sites.
    let focus=report["focus_addresses"].as_array().map(Vec::as_slice).unwrap_or_default();
    let mut selected:Vec<_>=(0..rows.len()).filter(|&i|focus.contains(&rows[i]["address"])).take(limit).collect();
    let prefix=if rows.len()<=limit{rows.len()}else{limit.div_ceil(2)};
    for i in 0..prefix{
        if selected.len()==limit{break;}
        if !selected.contains(&i){selected.push(i);}
    }
    // Unsupported/decode failures outrank ordinary CFG instructions.
    let remaining=limit.saturating_sub(selected.len());
    let additional:Vec<_>=(0..rows.len()).filter(|i|!selected.contains(i)&&
        (rows[*i]["translation_status"]=="unsupported"||rows[*i]["status"]=="decode_failure")).take(remaining).collect();
    selected.extend(additional);
    // Include nearby instructions when a runtime address is inside a large function.
    for i in 0..rows.len(){
        if !focus.contains(&rows[i]["address"]){continue;}
        for neighbor in i.saturating_sub(3)..(i+4).min(rows.len()){
            if selected.len()==limit{break;}
            if !selected.contains(&neighbor){selected.push(neighbor);}
        }
        if selected.len()==limit{break;}
    }
    let remaining=limit.saturating_sub(selected.len());
    let additional:Vec<_>=(0..rows.len()).filter(|i|!selected.contains(i)&&
        rows[*i]["translation_status"]=="control_requires_cfg"&&rows[*i]["status"]!="decode_failure").take(remaining).collect();
    selected.extend(additional);
    selected.sort_unstable();
    if selected.len()<limit{
        let mut tail=0;
        while selected.len()<limit&&tail<rows.len(){
            if selected.binary_search(&tail).is_err(){
                let position=selected.partition_point(|&i|i<tail);
                selected.insert(position,tail);
            }
            tail+=1;
        }
    }
    for &i in &selected{
        let row=&rows[i];
        let status=match row["translation_status"].as_str(){
            Some("unsupported")=>" [unsupported]",
            Some("control_requires_cfg")=>" [cfg]",
            _ if row["status"]=="decode_failure"=>" [decode failure]",
            _=>"",
        };
        writeln!(out,"{} {} {} {}{}",row["address"].as_str().unwrap_or("?"),
            row["bytes"].as_str().unwrap_or(""),row["mnemonic"].as_str().unwrap_or(""),
            row["operands"].as_str().unwrap_or(""),status)?;
    }
    if selected.len()<rows.len(){writeln!(out,"{} instructions omitted; full disassembly in packet",rows.len()-selected.len())?;}
    Ok(())
}

// Select a bounded batch from the persisted ranking, not from copied console text.
fn worklist_roots(report:&Value,index:&oldframe_tools::coverage::Index,limit:usize)->Result<(Vec<u64>,Vec<u64>,Vec<(u64,u64)>),String>{
    if limit==0{return Err("worklist limit must be positive".into());}
    if report["executable_sha256"]!=index.executable_sha256{return Err("worklist belongs to a different executable".into());}
    let indexed:BTreeSet<_>=index.function_starts().collect();
    let mut selected=Vec::with_capacity(limit.min(indexed.len()));
    let mut missing=Vec::new();
    let mut interior=Vec::new();
    let mut seen=BTreeSet::new();
    let mut owners=BTreeSet::new();
    let observed=observed_addresses(report);
    // Resolve interior runtime addresses to their indexed owner before
    // prioritizing its direct dependencies. Reuse the owner lookup below.
    let observed_entry=observed.first().copied().filter(|_|report["observed_blocker"]["kind"]=="untranslated_address");
    let observed_owner=match observed_entry{
        Some(pc) if indexed.contains(&pc)=>Some(pc),
        Some(pc)=>index.instruction_owner(pc)?,
        None=>None,
    };
    let dependencies=observed_owner.and_then(|pc|index.direct_callees(pc)).unwrap_or_default();
    let dependencies=dependencies.iter().copied().filter(|pc|indexed.contains(pc)).map(|pc|(Ok(pc),false));
    let candidates=report["candidates"].as_array().ok_or("missing worklist candidates")?;
    let ranked=candidates.iter().map(|row|{
        (row["address"].as_str().ok_or_else(||"missing candidate address".to_owned())
            .and_then(oldframe_tools::discovery_frontier::address),false)
    });
    let mut exact_count=0;
    for (root,runtime) in observed.into_iter().map(|pc|(Ok(pc),true)).chain(dependencies).chain(ranked){
        let full=selected.len()+exact_count==limit;
        if full&&!runtime{break;}
        let root=root?;
        if !seen.insert(root){continue;}
        let owner=if Some(root)==observed_entry{observed_owner}
            else if indexed.contains(&root){Some(root)}else{index.instruction_owner(root)?};
        if let Some(owner)=owner{
            if !owners.contains(&owner){
                if full{continue;}
                owners.insert(owner);
                selected.push(owner);
            }
            if root!=owner{interior.push((root,owner));}
        }else if !full{
            missing.push(root);
            if runtime{exact_count+=1;}
        }
    }
    Ok((selected,missing,interior))
}

fn observed_addresses(report:&Value)->Vec<u64>{
    let blocker=&report["observed_blocker"];
    let fields:&[&str]=match blocker["kind"].as_str(){
        Some("untranslated_address")=>&["address"],
        Some("indirect_call"|"indirect_jump")=>&["address","target"],
        _=>&[],
    };
    let mut addresses=Vec::with_capacity(fields.len());
    for field in fields{
        if let Some(pc)=blocker[*field].as_str().and_then(|value|oldframe_tools::discovery_frontier::address(value).ok()){
            if !addresses.contains(&pc){addresses.push(pc);}
        }
    }
    addresses
}

fn observed_unowned(report:&Value,missing:&[u64])->Vec<u64>{
    observed_addresses(report).into_iter().filter(|pc|missing.contains(pc)).collect()
}

fn attach_observation(packet:&mut Value,worklist:&Value,interior:&[(u64,u64)]){
    let Some(root)=packet["start"].as_str().and_then(|value|oldframe_tools::discovery_frontier::address(value).ok()) else{return;};
    if observed_addresses(worklist).into_iter().any(|pc|pc==root||
        interior.iter().any(|&(address,owner)|address==pc&&owner==root)){
        packet["observed_blocker"]=worklist["observed_blocker"].clone();
    }
}

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("usage: oldframe-startup-index INSTALLATION [--analysis-index PATH] [--output PATH] [--function ADDRESS]")?);
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut output=oldframe_tools::logging::native_path("target/startup-index.json");
    let mut failures=None;
    let mut worklist=None;
    let mut worklist_limit=3;
    let mut functions=Vec::new();
    let mut interior=Vec::new();
    let mut packet=false;
    let mut compact=false;
    let mut agent_text=false;
    while let Some(flag)=args.next(){
        if flag=="--packet"{packet=true;continue;}
        if flag=="--compact"{compact=true;continue;}
        if flag=="--agent-text"{agent_text=true;compact=true;packet=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--analysis-index")=>index=value.into(),Some("--output")=>output=value.into(),
            Some("--rank-failures")=>failures=Some(PathBuf::from(value)),
            Some("--worklist")=>worklist=Some(PathBuf::from(value)),
            Some("--worklist-limit")=>worklist_limit=value.to_str().ok_or("invalid worklist limit")?.parse::<usize>()?,
            Some("--function"|"--functions")=>{
                let value=value.to_str().ok_or("invalid function address")?;
                for address in value.split(','){
                    let address=address.trim();
                    functions.push(if let Some(hex)=address.strip_prefix("0x").or_else(||address.strip_prefix("0X")){
                        u64::from_str_radix(hex,16)?
                    }else{address.parse()?});
                }
            }
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    if (!functions.is_empty()&&(failures.is_some()||worklist.is_some()))||(failures.is_some()&&worklist.is_some()){
        return Err("--function, --worklist and --rank-failures are mutually exclusive".into());
    }
    if packet&&functions.is_empty()&&worklist.is_none(){return Err("--packet requires --function ADDRESS or --worklist PATH".into());}
    if compact&&!packet{return Err("--compact requires --packet".into());}
    let index_path=index;
    let (image,index,index_digest) = if worklist.is_some() {
        let (image,index,digest) = oldframe_tools::load_inputs_with_digest(&installation,&index_path)?;
        (image,index,Some(digest))
    } else {
        let (image,index) = load_inputs(&installation,&index_path)?;
        (image,index,None)
    };
    let mut unowned = Vec::new();
    let mut observation_worklist=None;
    if worklist.is_none() && !functions.is_empty() {
        let requested = serde_json::json!({"executable_sha256":index.executable_sha256,
            "candidates":functions.iter().map(|pc| serde_json::json!({"address":format!("{pc:#x}")})).collect::<Vec<_>>()});
        let (roots, missing, resolved) = worklist_roots(&requested, &index, functions.len())?;
        functions = roots;
        interior = resolved;
        unowned = missing;
        for &(pc,owner) in &interior { println!("Interior address {pc:#010x}: indexed function {owner:#010x}"); }
    }
    if let Some(path)=worklist{
        let report:Value=serde_json::from_slice(&fs::read(path)?)?;
        let expected=report["analysis_index_sha256"].as_str()
            .or_else(||report["observed_blocker"]["analysis_index_sha256"].as_str())
            .ok_or("worklist lacks index identity; refresh production worklist")?;
        if index_digest.as_deref() != Some(expected) {
            return Err("worklist index changed; refresh production worklist".into());
        }
        if report["executable_sha256"]!=index.executable_sha256{return Err("worklist belongs to a different executable".into());}
        if report["observed_blocker"]["kind"]=="host_import"{
            let slot=oldframe_tools::discovery_frontier::address(report["observed_blocker"]["address"].as_str().ok_or("missing import slot")?)?;
            let dispatch=report["observed_blocker"]["dispatch"].as_str().map(oldframe_tools::discovery_frontier::address).transpose()?;
            let mut packet=startup_index::import_evidence_with_dispatch(&image,&index,slot,dispatch)?;
            packet["observed_blocker"]=report["observed_blocker"].clone();
            if let Some(pc)=dispatch{
                println!("Observed import dispatch: {pc:#010x}; indexed owner: {}",packet["observed_dispatch_owner"].as_str().unwrap_or("unknown"));
                if let Some(instruction)=packet.get("observed_dispatch_instruction"){
                    println!("Import instruction: {} {} {} {}",instruction["address"].as_str().unwrap_or("?"),
                        instruction["bytes"].as_str().unwrap_or(""),instruction["mnemonic"].as_str().unwrap_or(""),
                        instruction["operands"].as_str().unwrap_or(""));
                }
            }
            write_report(&output,&packet)?;
            let name=packet["pe_import"]["name"].as_str().or_else(||packet["production_contract"]["name"].as_str()).or_else(||packet["fixture_contract"]["name"].as_str()).unwrap_or("unknown");
            let policy_sites=packet["policy_indirect_sites"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>();
            let dll=packet["pe_import"]["dll"].as_str().unwrap_or_else(||
                if !policy_sites.is_empty(){"indirect import contract; not a PE IAT slot"}else{"not identified in PE imports"});
            println!("Production import evidence: {slot:#010x} {name} ({dll}); {} indexed caller functions",packet["indexed_caller_count"]);
            if !policy_sites.is_empty(){
                println!("Policy indirect sites: {}; {}",policy_sites.len(),policy_sites.join(", "));
            }
            if !packet["production_contract"].is_null(){
                println!("Production ABI: {} arguments; cdecl: {}",packet["production_contract"]["argument_count"],packet["production_contract"]["cdecl"]);
            }
            if !packet["fixture_contract"].is_null(){
                println!("Fixture ABI: {} arguments; cdecl: {}",packet["fixture_contract"]["argument_count"],packet["fixture_contract"]["cdecl"]);
            }
            if !packet["pe_import"].is_null(){
                println!("PE import: delay-load {}; ordinal {}",packet["pe_import"]["delay"],packet["pe_import"]["ordinal"]);
            }
            let sites=packet["indexed_indirect_sites"].as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>();
            let total=packet["indexed_indirect_site_count"].as_u64().unwrap_or(sites.len() as u64);
            if !sites.is_empty(){
                println!("Indexed indirect sites: {total}; {}{}",sites.join(", "),
                    if total>sites.len() as u64{" ... (sample)"}else{""});
            }
            return Ok(());
        }
        let (roots,missing,resolved)=worklist_roots(&report,&index,worklist_limit)?;
        interior=resolved;
        for &(pc,owner) in &interior{println!("Interior candidate {pc:#010x}: indexed function {owner:#010x}");}
        // An observed untranslated address outranks speculative indexed candidates.
        // Include bounded disassembly even when IDA did not assign a function.
        unowned=observed_unowned(&report,&missing);
        observation_worklist=report.get("observed_blocker").filter(|row|row.is_object())
            .map(|row|serde_json::json!({"observed_blocker":row}));
        functions=roots;
        println!("Saved worklist: {} indexed candidates; {} observed runtime addresses, {} unowned (ranking may predate local edits)",
            functions.len(),observed_addresses(&report).len(),unowned.len());
        if functions.is_empty()&&unowned.is_empty(){return Err("no inspectable candidates in saved worklist".into());}
        packet=true;
        compact=true;
        agent_text=true;
    }
    if !functions.is_empty() || !unowned.is_empty() {
        let mut reports=if compact{startup_index::compact_function_batch(&image,&index,&functions)?}
            else{startup_index::function_batch(&image,&index,&functions,packet)?};
        for report in &mut reports{
            if packet{
                let root=report["start"].as_str().and_then(|value|oldframe_tools::discovery_frontier::address(value).ok());
                let focus:Vec<_>=interior.iter().filter(|(_,owner)|Some(*owner)==root)
                    .map(|(pc,_)|format!("{pc:#010x}")).collect();
                if !focus.is_empty(){report["focus_addresses"]=serde_json::json!(focus);}
                if !agent_text{
                    println!("Function {}: {} indexed instructions; {} rendered; {} CFG; {} unsupported; {} decode failures; {} caller functions",
                        report["start"],report["indexed_instruction_count"],report["native_lowered_instructions"],
                        report["control_requires_cfg_instructions"],report["unsupported_instructions"],report["decode_failures"],
                        report["direct_caller_count"].as_u64().unwrap_or_else(||report["direct_callers"].as_array().map_or(0,|rows|rows.len() as u64)));
                }
            }
        }
        for pc in &unowned{println!("Unowned address {pc:#010x}: bounded disassembly only");}
        let mut exact=startup_index::exact_address_batch(&image,&unowned)?;
        exact.append(&mut reports);
        let mut reports=exact;
        if let Some(worklist)=&observation_worklist{
            let previous=worklist["observed_blocker"]["previous_dispatch"].as_str()
                .map(oldframe_tools::discovery_frontier::address).transpose()?;
            let predecessor=if let Some(pc)=previous{
                let exact=startup_index::exact_address_batch(&image,&[pc])?;
                Some(serde_json::json!({"address":format!("{pc:#010x}"),
                    "indexed_owner":index.instruction_owner(pc)?.map(|root|format!("{root:#010x}")),
                    "instruction":exact.first().and_then(|row|row["instructions"].get(0))}))
            }else{None};
            for packet in &mut reports{
                attach_observation(packet,worklist,&interior);
                if packet["observed_blocker"].is_object(){
                    if let Some(evidence)=&predecessor{packet["previous_dispatch_evidence"]=evidence.clone();}
                }
            }
        }
        let report=if reports.len()==1{reports.pop().unwrap()}else{serde_json::Value::Array(reports)};
        write_report(&output,&report)?;
        if agent_text{
            let stdout=std::io::stdout();
            let mut out=stdout.lock();
            if let Some(rows)=report.as_array(){
                for row in rows{print_agent_packet(row,128,&mut out)?;}
            }else{print_agent_packet(&report,128,&mut out)?;}
        }
        println!("Function evidence: {}",oldframe_tools::logging::path_text(&output));
        return Ok(());
    }
    let report=if let Some(path)=failures{
        let failures:serde_json::Value=serde_json::from_slice(&fs::read(path)?)?;
        startup_index::rank_unsupported(&index,failures.as_array().ok_or("failures must be an array")?)?
    }else{startup_index::metadata(&image,&index)?};
    write_report(&output,&report)?;
    Ok(())
}

fn main(){if let Err(error)=run(){oldframe_tools::logging::error(error);std::process::exit(1);}}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;
    #[test]
    fn worklist_batch_preserves_priority_and_skips_unindexed_targets(){
        let index:oldframe_tools::coverage::Index=serde_json::from_value(json!({"executable_sha256":"same","functions":[
            {"start":16,"instruction_count":1,"instruction_deltas":"","basic_blocks":[]},
            {"start":32,"instruction_count":1,"instruction_deltas":"","basic_blocks":[]}]})).unwrap();
        let mut report=json!({"executable_sha256":"same","candidates":[{"address":"0xff"},{"address":"0x20"},
            {"address":"0x20"},{"address":"0x10"}]});
        assert_eq!(worklist_roots(&report,&index,1).unwrap(),(vec![32],vec![255],vec![]));
        assert!(observed_unowned(&report,&[255]).is_empty());
        report["observed_blocker"]=json!({"address":"0xff","kind":"untranslated_address"});
        assert_eq!(observed_unowned(&report,&[255]),vec![255]);
        assert!(observed_unowned(&report,&[16]).is_empty());
        report["observed_blocker"]["kind"]=json!("host_import");
        assert!(observed_unowned(&report,&[255]).is_empty());
        assert_eq!(worklist_roots(&report,&index,2).unwrap(),(vec![32,16],vec![255],vec![]));
        let interior_index:oldframe_tools::coverage::Index=serde_json::from_value(json!({"executable_sha256":"same","functions":[
            {"start":16,"end":24,"instruction_count":3,"instruction_deltas":"AAQG","basic_blocks":[]}
        ]})).unwrap();
        let interior=json!({"executable_sha256":"same","candidates":[{"address":"0x12"},{"address":"0x13"},{"address":"0x10"}]});
        assert_eq!(worklist_roots(&interior,&interior_index,2).unwrap(),(vec![16],vec![19],vec![(18,16)]));
        assert!(worklist_roots(&report,&index,0).is_err());
        report["executable_sha256"]=json!("other");
        assert!(worklist_roots(&report,&index,2).is_err());
    }

    #[test]
    fn observed_direct_dependencies_precede_unrelated_ranked_functions(){
        let index:oldframe_tools::coverage::Index=serde_json::from_value(json!({"executable_sha256":"same","functions":[
            {"start":16,"instruction_deltas":"","basic_blocks":[],"direct_callees":[32,48,255,32]},
            {"start":32,"instruction_deltas":"","basic_blocks":[]},
            {"start":48,"instruction_deltas":"","basic_blocks":[]},
            {"start":64,"instruction_deltas":"","basic_blocks":[]}
        ]})).unwrap();
        let report=json!({"executable_sha256":"same","candidates":[{"address":"0x40"}],
            "observed_blocker":{"kind":"untranslated_address","address":"0x10"}});
        assert_eq!(worklist_roots(&report,&index,3).unwrap().0,vec![16,32,48]);
        assert_eq!(worklist_roots(&report,&index,4).unwrap().0,vec![16,32,48,64]);
    }

    #[test]
    fn observed_interior_address_prioritizes_owners_direct_dependencies(){
        let index:oldframe_tools::coverage::Index=serde_json::from_value(json!({"executable_sha256":"same","functions":[
            {"start":16,"end":24,"instruction_count":3,"instruction_deltas":"AAQG","basic_blocks":[],"direct_callees":[32]},
            {"start":32,"instruction_deltas":"","basic_blocks":[]},
            {"start":64,"instruction_deltas":"","basic_blocks":[]}
        ]})).unwrap();
        let report=json!({"executable_sha256":"same","candidates":[{"address":"0x40"}],
            "observed_blocker":{"kind":"untranslated_address","address":"0x12"}});
        assert_eq!(worklist_roots(&report,&index,2).unwrap(),(vec![16,32],vec![],vec![(18,16)]));
    }

    #[test]
    fn observed_indirect_target_precedes_unrelated_ranked_functions(){
        let index:oldframe_tools::coverage::Index=serde_json::from_value(json!({"executable_sha256":"same","functions":[
            {"start":16,"instruction_deltas":"","basic_blocks":[]},
            {"start":32,"instruction_deltas":"","basic_blocks":[]},
            {"start":48,"instruction_deltas":"","basic_blocks":[]}
        ]})).unwrap();
        let mut report=json!({"executable_sha256":"same","candidates":[{"address":"0x10"},{"address":"0x20"}],
            "observed_blocker":{"kind":"indirect_call","address":"0x20","target":"0x30"}});
        assert_eq!(worklist_roots(&report,&index,2).unwrap().0,vec![32,48]);
        assert_eq!(worklist_roots(&report,&index,1).unwrap().0,vec![32]);
        report["observed_blocker"]["target"]=json!("0xff");
        let (roots,missing,_)=worklist_roots(&report,&index,2).unwrap();
        assert_eq!(roots,vec![32]);
        assert_eq!(observed_unowned(&report,&missing),vec![255]);
        report["observed_blocker"]["address"]=json!("0xfe");
        let (roots,missing,_)=worklist_roots(&report,&index,1).unwrap();
        assert!(roots.is_empty());
        assert_eq!(observed_unowned(&report,&missing),vec![254]);
        let (roots,missing,_)=worklist_roots(&report,&index,2).unwrap();
        assert!(roots.is_empty());
        assert_eq!(observed_unowned(&report,&missing),vec![254,255]);
    }

    #[test]
    fn observed_addresses_in_one_function_keep_both_focus_locations(){
        let index:oldframe_tools::coverage::Index=serde_json::from_value(json!({"executable_sha256":"same","functions":[
            {"start":16,"end":24,"instruction_count":3,"instruction_deltas":"AAQG","basic_blocks":[]}
        ]})).unwrap();
        let report=json!({"executable_sha256":"same","candidates":[],
            "observed_blocker":{"kind":"indirect_call","address":"0x12","target":"0x15"}});
        assert_eq!(worklist_roots(&report,&index,1).unwrap(),(vec![16],vec![],vec![(18,16),(21,16)]));
    }

    #[test]
    fn runtime_context_is_attached_to_related_packets_only(){
        let worklist=json!({"observed_blocker":{"kind":"indirect_call","address":"0x12","target":"0x30",
            "details":"0x12: target 0x30","log_sha256":"fixture"}});
        let mut owner=json!({"start":"0x10"});
        let mut target=json!({"start":"0x30"});
        let mut unrelated=json!({"start":"0x20"});
        for packet in [&mut owner,&mut target,&mut unrelated]{
            attach_observation(packet,&worklist,&[(0x12,0x10)]);
        }
        assert_eq!(owner["observed_blocker"],worklist["observed_blocker"]);
        assert_eq!(target["observed_blocker"],worklist["observed_blocker"]);
        assert!(unrelated["observed_blocker"].is_null());
    }

    #[test]
    fn repeated_indirect_destinations_are_grouped_without_losing_unresolved_sites(){
        let report=json!({"start":"0x10","end":"0x30","indirect_sites":[
            {"address":"0x10","resolved_targets":["0x40"]},{"address":"0x20","resolved_targets":["0x40"]},
            {"address":"0x18","resolved_targets":[]}],"instructions":[]});
        let mut output=Vec::new();
        print_agent_packet(&report,4,&mut output).unwrap();
        let output=String::from_utf8(output).unwrap();
        assert!(output.contains("Indirect 0x18: unresolved"));
        assert!(output.contains("Indirect 0x10, 0x20: 0x40"));
        assert_eq!(output.matches("Indirect ").count(),2);
    }

    #[test]
    fn bounded_packet_retains_unresolved_sites_and_full_count(){
        let instructions:Vec<_>=(0..20).map(|i|json!({"address":format!("{i:#x}"),"bytes":"90",
            "mnemonic":"nop","operands":"","translation_status":if i==19{"unsupported"}else if i>=2{"control_requires_cfg"}else{"rendered_unverified"}})).collect();
        let report=json!({"start":"0x0","end":"0x14","indexed_instruction_count":20,
            "native_lowered_instructions":2,"control_requires_cfg_instructions":17,"unsupported_instructions":1,
            "decode_failures":0,"direct_caller_count":0,"instructions":instructions});
        let mut output=Vec::new();
        print_agent_packet(&report,4,&mut output).unwrap();
        let output=String::from_utf8(output).unwrap();
        assert!(output.contains("0x13 90 nop  [unsupported]"));
        assert!(output.contains("16 instructions omitted"));
        let mut focused=report.clone();
        focused["focus_addresses"]=json!(["0x12"]);
        let mut focus_output=Vec::new();
        print_agent_packet(&focused,4,&mut focus_output).unwrap();
        let focus_output=String::from_utf8(focus_output).unwrap();
        assert!(focus_output.contains("0x12 90 nop"));
        assert!(focus_output.contains("0x13 90 nop  [unsupported]"));
        assert!(output.contains("; 20 indexed instructions; 2 rendered; 17 CFG; 1 unsupported; 0 decode failures; 0 caller functions; NOT execution-verified"));
        let mut single=Vec::new();
        print_agent_packet(&focused,1,&mut single).unwrap();
        let single=String::from_utf8(single).unwrap();
        assert!(single.contains("0x12 90 nop"));
        assert!(single.contains("19 instructions omitted"));
        assert!(!single.contains("0x0 90 nop"));
        assert_eq!(report["instructions"].as_array().unwrap().len(),20);
    }
}
