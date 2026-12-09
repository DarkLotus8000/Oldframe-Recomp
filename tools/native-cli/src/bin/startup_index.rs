use oldframe_tools::{load_inputs,startup_index,write_report};
use serde_json::Value;
use std::{env,fs,io::Write,path::PathBuf};

fn print_agent_packet(report:&Value,limit:usize,mut out:impl Write)->std::io::Result<()>{
    let string=|key:&str|report[key].as_str().unwrap_or("?");
    let count=|key:&str|report[key].as_array().map_or(0,Vec::len);
    writeln!(out,"Function {}..{} | {} instructions | {} native lowered | {} caller functions | NOT execution-verified",
        string("start"),string("end"),report["indexed_instruction_count"],report["native_lowered_instructions"],
        report["direct_caller_count"])?;
    for (field,label) in [("direct_callers","Callers"),("direct_callees","Callees")]{
        if let Some(rows)=report[field].as_array(){
            let addresses=rows.iter().take(16).filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
            let total=if field=="direct_callers"{report["direct_caller_count"].as_u64().unwrap_or(rows.len() as u64)}
                else{rows.len() as u64};
            writeln!(out,"{label}: {addresses}{}",if total>16{" ... (sample)"}else{""})?;
        }
    }
    writeln!(out,"CFG: {} basic blocks, {} indirect sites",count("basic_blocks"),count("indirect_sites"))?;
    if let Some(sites)=report["indirect_sites"].as_array(){
        for site in sites.iter().take(16){
            let targets=site["resolved_targets"].as_array().map(Vec::as_slice).unwrap_or_default();
            let shown=targets.iter().take(16).filter_map(Value::as_str).collect::<Vec<_>>().join(", ");
            writeln!(out,"Indirect {}: {}{}",site["address"].as_str().unwrap_or("?"),
                if targets.is_empty(){"unresolved"}else{&shown},if targets.len()>16{" ... (see packet)"}else{""})?;
        }
        if sites.len()>16{writeln!(out,"{} more indirect sites in packet",sites.len()-16)?;}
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
    let prefix=if rows.len()<=limit{rows.len()}else{limit.div_ceil(2)};
    let mut selected:Vec<_>=(0..prefix).collect();
    selected.extend((prefix..rows.len()).filter(|&i|matches!(rows[i]["translation_status"].as_str(),
        Some("unsupported"|"control_requires_cfg"))||rows[i]["status"]=="decode_failure").take(limit-prefix));
    if selected.len()<limit{
        let mut tail=prefix;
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

fn run()->Result<(),Box<dyn std::error::Error>>{
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("usage: oldframe-startup-index INSTALLATION [--analysis-index PATH] [--output PATH] [--function ADDRESS]")?);
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut output=oldframe_tools::logging::native_path("target/startup-index.json");
    let mut failures=None;
    let mut functions=Vec::new();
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
    if !functions.is_empty() && failures.is_some(){return Err("--function and --rank-failures are mutually exclusive".into());}
    if packet&&functions.is_empty(){return Err("--packet requires --function ADDRESS".into());}
    if compact&&!packet{return Err("--compact requires --packet".into());}
    let (image,index)=load_inputs(&installation,&index)?;
    if !functions.is_empty(){
        let mut reports=startup_index::function_batch(&image,&index,&functions,packet)?;
        for report in &mut reports{
            if packet{
                if !agent_text{
                    println!("Function {}: {} indexed instructions, {} native lowered, {} caller functions",
                        report["start"],report["indexed_instruction_count"],report["native_lowered_instructions"],report["direct_callers"].as_array().unwrap().len());
                }
                if compact{startup_index::compact_packet(report);}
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
    fn bounded_packet_retains_unresolved_sites_and_full_count(){
        let instructions:Vec<_>=(0..20).map(|i|json!({"address":format!("{i:#x}"),"bytes":"90",
            "mnemonic":"nop","operands":"","translation_status":if i==19{"unsupported"}else{"rendered_unverified"}})).collect();
        let report=json!({"start":"0x0","end":"0x14","indexed_instruction_count":20,
            "native_lowered_instructions":19,"direct_caller_count":0,"instructions":instructions});
        let mut output=Vec::new();
        print_agent_packet(&report,4,&mut output).unwrap();
        let output=String::from_utf8(output).unwrap();
        assert!(output.contains("0x13 90 nop  [unsupported]"));
        assert!(output.contains("16 instructions omitted"));
        assert!(output.contains("NOT execution-verified"));
        assert_eq!(report["instructions"].as_array().unwrap().len(),20);
    }
}
