//! Executable-wide semantic census using shared native lowering and fallback admission.
use crate::{coverage::{address,decode},executable_gaps::Decoder,native_lower,pe::{self,FileMappings},
    semantic::{self,OperandKind}};
use serde_json::{json,Map,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},sync::atomic::{AtomicUsize,Ordering},thread};

type Result<T> = std::result::Result<T,String>;
type Counts = BTreeMap<String,u64>;

fn digest(data:&[u8]) -> String {format!("{:x}",Sha256::digest(data))}
fn content(value:&Value) -> String {digest(value.to_string().as_bytes())}

fn serialize_content(value: &Value, buffer: &mut Vec<u8>) {
    buffer.clear();
    serde_json::to_writer(&mut *buffer, value).expect("JSON value serialization");
}

fn content_buffered(value: &Value, buffer: &mut Vec<u8>) -> String {
    serialize_content(value, buffer);
    digest(buffer)
}

fn content_matches(value: &Value, expected: &Value, buffer: &mut Vec<u8>) -> bool {
    let Some(expected) = expected.as_str().filter(|hash| hash.len() == 64) else { return false; };
    serialize_content(value, buffer);
    crate::report_cache::digest_matches(buffer, expected)
}

pub(crate) fn current_function_entry(row: &Value, function: &Value, buffer: &mut Vec<u8>) -> bool {
    content_matches(function, &row["content_sha256"], buffer) &&
        current_entry_buffered(row, function, row["content_sha256"].as_str().unwrap(), buffer)
}
fn number(row:&Value,key:&str) -> u64 {row[key].as_u64().unwrap_or_default()}
fn inc(counts:&mut Counts,key:&str,count:u64) {
    if let Some(value)=counts.get_mut(key){*value+=count;}
    else{counts.insert(key.to_owned(),count);}
}
fn merge(counts:&mut Counts,value:&Value) {
    for (name,count) in value.as_object().into_iter().flatten() {inc(counts,name,count.as_u64().unwrap_or_default());}
}
fn n(counts:&Counts,key:&str) -> u64 {counts.get(key).copied().unwrap_or_default()}
fn add_field(row:&mut Value,key:&str,count:u64) {row[key]=json!(number(row,key)+count);}

fn reference(refs:&mut BTreeMap<u64,Value>,slot:u64,pc:u64,call:bool,jump:bool) {
    let row=refs.entry(slot).or_insert_with(||json!({"references":0,"calls":0,"jumps":0,"sample":pc}));
    add_field(row,"references",1);
    add_field(row,"calls",u64::from(call));
    add_field(row,"jumps",u64::from(jump));
}

fn classify(function:&Value,mapped:&FileMappings<'_>,imports:&[u32],decoder:&mut Decoder) -> Result<Value> {
    let root=function["start"].as_u64().ok_or("missing function start")?;
    let expected=number(function,"instruction_count");
    let addresses=decode(function["instruction_deltas"].as_str().ok_or("missing instruction deltas")?,root)?;
    let mut kinds=Vec::with_capacity(addresses.len());
    let mut blockers=Vec::with_capacity(addresses.len());
    let mut forms=Vec::<String>::new();
    let mut unsupported=Counts::new();
    let mut unresolved=Counts::new();
    let mut samples=BTreeMap::<String,u64>::new();
    let mut refs=BTreeMap::<u64,Value>::new();
    let mut thunk=None;
    let (mut decoded,mut supported,mut native)=(0u64,0u64,0u64);
    for &pc in &addresses {
        let body=mapped.address_bytes(pc);
        let mut kind=native_lower::lower(body,pc,imports).map_or(0,|row|row.kind);
        let mut blocker=0;
        if kind!=0 {
            decoded+=1;
            native+=1;
            match kind {
                7|8 => inc(&mut unresolved,if kind==7 {"call reg:4"} else {"jmp reg:4"},1),
                5|6 => {
                    let slot=u64::from(u32::from_le_bytes(body.get(2..6).ok_or("truncated import reference")?.try_into().unwrap()));
                    reference(&mut refs,slot,pc,kind==5,kind==6);
                    if kind==6 && expected==1 && pc==root {thunk=Some(slot);}
                    supported+=1;
                }
                _ => supported+=1,
            }
        } else {
            let failure=match decoder.decode_detail(body,pc)? {
                None=>Some("decode-failure".to_owned()),
                Some(instruction)=>{
                    decoded+=1;
                    let op=instruction.mnemonic.as_str();
                    let slots:BTreeSet<_>=instruction.operands.iter().filter_map(|operand| {
                        if let OperandKind::Memory{segment,base,index,disp,..}=&operand.kind {
                            let slot=*disp as u32;
                            if segment.is_empty() && base.is_empty() && index.is_empty() && imports.binary_search(&slot).is_ok() {
                                return Some(u64::from(slot));
                            }
                        }
                        None
                    }).collect();
                    for &slot in &slots {
                        reference(&mut refs,slot,pc,op=="call",op=="jmp");
                        if expected==1 && pc==root && op=="jmp" {thunk=Some(slot);}
                    }
                    let one=instruction.operands.len()==1;
                    let immediate=one && matches!(instruction.operands[0].kind,OperandKind::Immediate(_));
                    let transfer=matches!(op,"call"|"jmp");
                    if semantic::control(op)&&instruction.prefix.contains(&0x66){Some(instruction.form())}
                    else if matches!(op,"int3"|"ret") || (transfer && one && !slots.is_empty()) || (semantic::control(op) && immediate) {
                        supported+=1;
                        kind=if op=="int3" {3} else {1};
                        None
                    } else if transfer && one && !immediate {
                        inc(&mut unresolved,&instruction.form(),1);
                        kind=7;
                        None
                    } else if semantic::supported(&instruction) {
                        supported+=1;
                        kind=1;
                        None
                    } else {Some(instruction.form())}
                }
            };
            if let Some(form)=failure {
                inc(&mut unsupported,&form,1);
                samples.entry(form.clone()).or_insert(pc);
                let i=if let Some(i)=forms.iter().position(|v|v==&form) {i}
                    else {forms.push(form);forms.len()-1};
                blocker=(i+1) as u32;
            }
        }
        kinds.push(kind);
        blockers.push(blocker);
    }
    let mut statuses=Vec::new();
    let mut blocks=Counts::new();
    let mut unlockable=Counts::new();
    for row in function["basic_blocks"].as_array().ok_or("missing basic blocks")? {
        let start=address(root,row[0].as_i64().ok_or("missing block start")?)?;
        let end=address(root,row[1].as_i64().ok_or("missing block end")?)?;
        let first=addresses.partition_point(|&pc|pc<start);
        let last=first+addresses[first..].partition_point(|&pc|pc<end);
        let (status,blocker)=native_lower::block_status(&kinds[first..last],&blockers[first..last]);
        let name=native_lower::BLOCK_NAMES[status as usize];
        statuses.push(name);
        inc(&mut blocks,name,1);
        if blocker!=0 {inc(&mut unlockable,&forms[blocker as usize-1],1);}
    }
    Ok(json!({"start":root,"expected":expected,"decoded":decoded,"supported":supported,"native_lowered":native,
        "decode_failures":expected as i64-decoded as i64,"basic_blocks":blocks,"block_statuses":statuses,
        "unsupported":unsupported,"unsupported_samples":samples,"import_refs":refs,"import_thunk":thunk,
        "unlockable_blocks":unlockable,"unresolved_control":unresolved}))
}

fn inventory(mut imports:BTreeMap<u64,Value>,functions:&[Value],results:&[&Value]) -> Result<Vec<Value>> {
    for (&slot,row) in &mut imports {
        row["slot"]=json!(format!("{slot:#010x}"));
        for field in ["references","calls","jumps","thunk_references"] {row[field]=json!(0);}
        row["sample_addresses"]=json!([]);
    }
    let mut thunks=BTreeMap::new();
    for result in results {
        if let Some(slot)=result["import_thunk"].as_u64() {thunks.insert(number(result,"start"),slot);}
        for (slot,reference) in result["import_refs"].as_object().ok_or("missing import refs")? {
            let slot=slot.parse::<u64>().map_err(|e|e.to_string())?;
            let row=imports.get_mut(&slot).ok_or("reference to unknown import slot")?;
            for field in ["references","calls","jumps"] {add_field(row,field,number(reference,field));}
            let sample=json!(format!("{:#010x}",number(reference,"sample")));
            let samples=row["sample_addresses"].as_array_mut().unwrap();
            if samples.len()<3 && !samples.contains(&sample) {samples.push(sample);}
        }
    }
    for function in functions {
        let root=number(function,"start");
        for site in function["call_sites"].as_array().into_iter().flatten() {
            let mut slots=BTreeSet::new();
            for delta in site[1].as_array().ok_or("invalid call targets")? {
                let target=address(root,delta.as_i64().ok_or("invalid call target")?)?;
                if let Some(&slot)=thunks.get(&target) {slots.insert(slot);}
            }
            for slot in slots {add_field(imports.get_mut(&slot).ok_or("unknown thunk slot")?,"thunk_references",1);}
        }
    }
    let fixtures:Vec<(u64,String,u64,bool)>=serde_json::from_slice(include_bytes!("../../fixture_imports.json")).map_err(|e|e.to_string())?;
    for row in imports.values_mut() {row["fixture_binding"]=json!("missing");}
    for (slot,name,slots,cdecl) in fixtures {
        if let Some(row)=imports.get_mut(&slot) {
            row["fixture_binding"]=json!(if row["name"]==name {"present"} else {"name_mismatch"});
            row["fixture_name"]=json!(name);
            row["fixture_stack_slots"]=json!(slots);
            row["fixture_convention"]=json!(if cdecl {"cdecl"} else {"callee_cleanup"});
        }
    }
    let mut result:Vec<_>=imports.into_values().collect();
    result.sort_by_key(|row| (std::cmp::Reverse(number(row,"calls")+number(row,"jumps")+number(row,"thunk_references")),
        std::cmp::Reverse(number(row,"references")),row["slot"].as_str().unwrap().to_owned()));
    Ok(result)
}

fn summarize(index:&Value,functions:&[Value],results:&[&Value],imports:BTreeMap<u64,Value>,import_error:Option<String>,hits:usize) -> Result<Value> {
    let (mut forms,mut form_functions,mut potential,mut unlock_functions,mut unlock_blocks,mut unresolved,mut blocks)=
        (Counts::new(),Counts::new(),Counts::new(),Counts::new(),Counts::new(),Counts::new(),Counts::new());
    let mut samples=BTreeMap::<String,Vec<u64>>::new();
    let (mut decoded,mut supported,mut native,mut complete,mut decode_failures)=(0u64,0u64,0u64,0usize,0i64);
    for row in results {
        decoded+=number(row,"decoded");
        supported+=number(row,"supported");
        native+=number(row,"native_lowered");
        complete+=usize::from(row["decoded"]==row["supported"]&&row["supported"]==row["expected"]);
        decode_failures+=row["decode_failures"].as_i64().unwrap_or_default();
        merge(&mut forms,&row["unsupported"]);
        merge(&mut unresolved,&row["unresolved_control"]);
        merge(&mut unlock_blocks,&row["unlockable_blocks"]);
        merge(&mut blocks,&row["basic_blocks"]);
        for (form,pc) in row["unsupported_samples"].as_object().ok_or("missing blocker samples")? {
            let values=samples.entry(form.clone()).or_default();
            let pc=pc.as_u64().ok_or("invalid sample")?;
            if values.len()<3 && !values.contains(&pc) {values.push(pc);}
        }
        let unsupported=row["unsupported"].as_object().ok_or("missing unsupported counts")?;
        if unsupported.len()==1 && row["unresolved_control"].as_object().is_some_and(Map::is_empty) && row["decode_failures"]==0 {
            inc(&mut unlock_functions,unsupported.keys().next().unwrap(),1);
        }
        for form in unsupported.keys() {
            inc(&mut form_functions,form,1);
            inc(&mut potential,form,number(row,"expected"));
        }
    }
    let mut ranked:Vec<_>=forms.keys().collect();
    ranked.sort_by(|a,b|(std::cmp::Reverse(n(&unlock_blocks,a)),std::cmp::Reverse(n(&unlock_functions,a)),std::cmp::Reverse(n(&forms,a)),a)
        .cmp(&(std::cmp::Reverse(n(&unlock_blocks,b)),std::cmp::Reverse(n(&unlock_functions,b)),std::cmp::Reverse(n(&forms,b)),b)));
    let unsupported:Vec<_>=ranked.into_iter().map(|form|json!({"form":form,"instances":forms[form],
        "blocked_functions":form_functions[form],"potential_function_instructions":potential[form],
        "unlockable_functions":n(&unlock_functions,form),"unlockable_blocks":n(&unlock_blocks,form),
        "sample_addresses":samples[form].iter().map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>()})).collect();
    let mut unresolved_forms:Vec<_>=unresolved.iter().collect();
    unresolved_forms.sort_by(|a,b|b.1.cmp(a.1).then(a.0.cmp(b.0)));
    Ok(json!({"executable_sha256":index["executable_sha256"],"recognized_functions":functions.len(),
        "recognized_instruction_instances":index["recognized_function_instructions"],
        "decoded_instruction_instances":decoded,"translator_supported_instruction_instances":supported,
        "rust_fast_path_instruction_instances":native,"execution_verified_instructions":null,
        "pe_import_error":import_error,"pe_imports":inventory(imports,functions,results)?,
        "fully_supported_functions":complete,
        "recognized_basic_blocks":blocks.values().sum::<u64>(),"fully_supported_basic_blocks":n(&blocks,"fully_supported"),
        "supported_blocks_with_unresolved_exit":n(&blocks,"supported_with_unresolved_exit"),
        "translated_trap_blocks":n(&blocks,"translated_trap"),"blocked_basic_blocks":n(&blocks,"blocked"),
        "decode_failures":decode_failures,
        "cache_hits":hits,"cache_misses":functions.len()-hits,"unresolved_indirect_control_transfers":unresolved.values().sum::<u64>(),
        "unresolved_indirect_forms":unresolved_forms.into_iter().map(|(form,count)|json!({"form":form,"instances":count})).collect::<Vec<_>>(),
        "unsupported_forms":unsupported}))
}

pub fn translator_digest() -> String {
    static DIGEST:std::sync::OnceLock<String>=std::sync::OnceLock::new();
    DIGEST.get_or_init(||content(&json!([include_str!("bulk_translation.rs"),include_str!("semantic.rs"),include_str!("fallback_lower.rs"),include_str!("executable_gaps.rs"),
        include_str!("coverage.rs"),include_str!("pe.rs"),include_str!("../../native_lower.rs"),
        include_str!("../../fixture_imports.json"),include_str!("../Cargo.toml"),include_str!("../Cargo.lock")]))).clone()
}

fn current_entry_buffered(row: &Value, function: &Value, hash: &str, buffer: &mut Vec<u8>) -> bool {
    row["content_sha256"] == hash &&
        row["result"]["block_statuses"].as_array().zip(function["basic_blocks"].as_array())
            .is_some_and(|(statuses, blocks)| statuses.len() == blocks.len()) &&
        content_matches(&row["result"], &row["result_sha256"], buffer)
}

pub fn cache_current(index:&Value,cache:&Value)->bool{
    if cache["executable_sha256"]!=index["executable_sha256"] ||
        cache["translator_sha256"]!=translator_digest(){return false;}
    let Some(functions)=index["functions"].as_array()else{return false;};
    let Some(rows)=cache["functions"].as_object()else{return false;};
    if rows.len()!=functions.len(){return false;}
    if functions.is_empty(){return true;}
    let workers=crate::available_workers().clamp(1, functions.len());
    thread::scope(|scope|{
        let handles: Vec<_> = functions.chunks(functions.len().div_ceil(workers)).map(|batch| scope.spawn(move || {
            let mut buffer = Vec::new();
            batch.iter().all(|function| function["start"].as_u64().and_then(|root| rows.get(&root.to_string()))
                .is_some_and(|row| current_function_entry(row, function, &mut buffer)))
        })).collect();
        let mut valid=true;
        for handle in handles{valid &= handle.join().unwrap_or(false);}
        valid
    })
}

pub fn census(image:&[u8],index:&Value,previous:&Value,workers:usize) -> Result<(Value,Value)> {
    let sha=digest(image);
    if index["executable_sha256"]!=sha {return Err("analysis index belongs to a different executable".into());}
    let mapped=FileMappings::new(image)?;
    let (imports,import_error)=match pe::imports(image) {
        Ok(imports)=>(imports,None),
        Err(error)=>(BTreeMap::new(),Some(error)),
    };
    let slots:Vec<_>=imports.keys().map(|&slot|slot as u32).collect();
    let translator=translator_digest();
    let previous=if previous["executable_sha256"]==sha && previous["translator_sha256"]==translator {
        previous["functions"].as_object()
    } else {None};
    let functions=index["functions"].as_array().ok_or("missing functions")?;
    let mut entries=Map::new();
    let mut tasks=Vec::new();
    let mut hits=0;
    // Hash and validate the index rows in parallel as well as translating
    // misses. Each worker retains its own JSON scratch allocation.
    let batches:Vec<_>=functions.chunks(128).enumerate().collect();
    let prepared=crate::ir_generation_cache::parallel_map_with_state(&batches,workers,Vec::new,
        |buffer,(batch,functions)|{
            let mut rows=Vec::with_capacity(functions.len());
            for (offset,function) in functions.iter().enumerate(){
                let root=function["start"].as_u64().ok_or("missing function start")?.to_string();
                let hash=content_buffered(function,buffer);
                let cached=previous.and_then(|rows|rows.get(&root))
                    .filter(|row|current_entry_buffered(row,function,&hash,buffer));
                rows.push((*batch*128+offset,root,hash,cached.cloned()));
            }
            Ok(rows)
        })?;
    for (i,root,hash,cached) in prepared.into_iter().flatten(){
        if let Some(row)=cached{
            entries.insert(root,row);
            hits+=1;
        }else{tasks.push((i,root,hash));}
    }
    let cursor=AtomicUsize::new(0);
    let rows=thread::scope(|scope| {
        let mut handles=Vec::new();
        for _ in 0..workers.max(1).min(tasks.len()) {
            let (cursor,tasks,mapped,slots)=(&cursor,&tasks,&mapped,&slots);
            handles.push(scope.spawn(move || -> Result<Vec<(String,Value)>> {
                let mut decoder=Decoder::with_details()?;
                let mut rows=Vec::new();
                let mut buffer = Vec::new();
                loop {
                    let i=cursor.fetch_add(1,Ordering::Relaxed);
                    let Some((i,root,hash))=tasks.get(i) else {break;};
                    let result=classify(&functions[*i],mapped,slots,&mut decoder)?;
                    let result_hash = content_buffered(&result, &mut buffer);
                    rows.push((root.clone(),json!({"content_sha256":hash,"result_sha256":result_hash,"result":result})));
                }
                Ok(rows)
            }));
        }
        let mut rows=Vec::new();
        for handle in handles {rows.extend(handle.join().map_err(|_|"semantic census worker panicked")??);}
        Ok::<_,String>(rows)
    })?;
    entries.extend(rows);
    // Aggregate in index order, independent of which entries were cached.
    let results:Vec<_>=functions.iter().map(|function|&entries[&number(function,"start").to_string()]["result"]).collect();
    let report=summarize(index,functions,&results,imports,import_error,hits)?;
    Ok((report,json!({"executable_sha256":sha,"translator_sha256":translator,"functions":entries})))
}

pub fn compare_cache(expected:&Value,actual:&Value) -> Result<()> {
    if expected["executable_sha256"]!=actual["executable_sha256"] {return Err("cache executable mismatch".into());}
    let a=expected["functions"].as_object().ok_or("missing reference cache functions")?;
    let b=actual["functions"].as_object().ok_or("missing Rust cache functions")?;
    if a.len()!=b.len() {return Err(format!("cache function count mismatch: {} vs {}",a.len(),b.len()));}
    let mut mismatches=0;
    for (root,row) in a {
        let other=b.get(root).ok_or_else(||format!("missing function {root}"))?;
        if row["result"]!=other["result"] {
            mismatches+=1;
            if mismatches<=5 {
                let a=row["result"].as_object().ok_or("invalid reference result")?;
                let b=other["result"].as_object().ok_or("invalid Rust result")?;
                for field in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
                    if a.get(field)!=b.get(field) {eprintln!("function {:#x} {field}: reference {}, Rust {}",
                        root.parse::<u64>().unwrap_or_default(),a.get(field).unwrap_or(&Value::Null),b.get(field).unwrap_or(&Value::Null));}
                }
            }
        }
    }
    if mismatches!=0 {return Err(format!("{mismatches} per-function semantic results differ"));}
    Ok(())
}

pub fn comparable(mut report:Value) -> Result<Value> {
    let map=report.as_object_mut().ok_or("invalid census report")?;
    for field in ["cache_hits","cache_misses","elapsed_seconds","instructions_per_second","analysis_index_sha256","translator_sha256"] {map.remove(field);}
    // Counter ties reflect the reference's insertion order, not semantic evidence.
    if let Some(rows)=report["unresolved_indirect_forms"].as_array_mut() {
        rows.sort_by_key(|row|row["form"].as_str().unwrap_or_default().to_owned());
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reusable_function_hash_buffer_validates_both_exact_digests() {
        let function = json!({"start":1,"basic_blocks":[[0,1,[]]]});
        let result = json!({"block_statuses":["fully_supported"]});
        let mut row = json!({"content_sha256":content(&function),"result_sha256":content(&result),"result":result});
        let mut buffer = Vec::new();
        assert!(current_function_entry(&row, &function, &mut buffer));
        row["result"]["block_statuses"][0] = json!("blocked");
        assert!(!current_function_entry(&row, &function, &mut buffer));
        row["result"]["block_statuses"][0] = json!("fully_supported");
        row["content_sha256"] = json!("invalid");
        assert!(!current_function_entry(&row, &function, &mut buffer));
    }

    #[test]
    fn buffered_content_hash_preserves_exact_cache_identity() {
        let mut buffer = Vec::new();
        for value in [json!({"nested":[1,true,null,{"text":"a\nb\\c"}]}),
            json!(["short"]), json!({"float":1.25,"negative":-7}), Value::Null] {
            assert_eq!(content_buffered(&value, &mut buffer), content(&value));
        }
    }

    #[test]
    fn classifies_import_thunks_and_preserves_unsupported_forms() {
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x208].copy_from_slice(&[0xff,0x25,0x20,0x10,0x40,0,0x0f,0xa2]);
        let mapped=FileMappings::new(&image).unwrap();
        let mut decoder=Decoder::with_details().unwrap();
        let function=json!({"start":0x401000,"instruction_count":1,"instruction_deltas":"AA==","basic_blocks":[[0,6,[]]]});
        let row=classify(&function,&mapped,&[0x401020],&mut decoder).unwrap();
        assert_eq!(row["import_thunk"],0x401020);
        assert_eq!(row["import_refs"]["4198432"]["jumps"],1);
        assert_eq!(row["supported"],1);
        let function=json!({"start":0x401006,"instruction_count":1,"instruction_deltas":"AA==","basic_blocks":[[0,2,[]]]});
        let row=classify(&function,&mapped,&[],&mut decoder).unwrap();
        assert_eq!(row["unsupported"],json!({"cpuid":1}));
        assert_eq!(row["block_statuses"],json!(["blocked"]));
    }

    #[test]
    fn cache_reuse_preserves_report_and_function_results() {
        let mut image=crate::pe::tests::fixture();
        image[0x200]=0xc3;
        let index=json!({"executable_sha256":digest(&image),"recognized_function_instructions":1,"functions":[
            {"start":0x401000,"instruction_count":1,"instruction_deltas":"AA==","basic_blocks":[[0,1,[]]]}
        ]});
        let (report,cache)=census(&image,&index,&Value::Null,1).unwrap();
        let (again,reused)=census(&image,&index,&cache,2).unwrap();
        assert!(cache_current(&index,&cache));
        let mut changed=index.clone();
        changed["functions"][0]["name"]=json!("changed");
        assert!(!cache_current(&changed,&cache));
        let mut damaged=cache.clone();
        let root=index["functions"][0]["start"].as_u64().unwrap().to_string();
        damaged["functions"][&root]["result"]["block_statuses"]=json!(null);
        assert!(!cache_current(&index,&damaged));
        let mut changed_result=cache.clone();
        changed_result["functions"][&root]["result"]["supported"]=json!(0);
        assert!(!cache_current(&index,&changed_result));
        let (repaired,_)=census(&image,&index,&damaged,1).unwrap();
        assert_eq!(repaired["cache_misses"],1);
        assert_eq!(report["cache_misses"],1);
        assert_eq!(again["cache_hits"],1);
        assert_eq!(comparable(report).unwrap(),comparable(again).unwrap());
        compare_cache(&cache,&reused).unwrap();
    }
}
