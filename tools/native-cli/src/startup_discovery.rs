//! Reachable startup discovery, preserving explicit boundaries and conservative call admission.
use crate::{executable_gaps::Decoder,pe::FileMappings,semantic::{self,Instruction,OperandKind}};
use serde::Deserialize;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::collections::{BTreeMap,BTreeSet};

type Result<T>=std::result::Result<T,String>;
type Addresses=BTreeSet<u64>;

#[derive(Deserialize)]
pub struct Config {
    executable_sha256:String,
    entry:u64,
    #[serde(default)]
    observed_entries:Addresses,
    ranges:Vec<[u64;2]>,
    stops:Addresses,
    imports:Addresses,
    limit:usize,
    byte_limit:u64,
    indirect_targets:BTreeMap<u64,Vec<u64>>,
    indirect_imports:Addresses,
    auto_function_roots:Vec<u64>,
    returning_targets:Addresses,
    function_ends:BTreeMap<u64,u64>,
    #[serde(default)]
    indexed_fragments:BTreeMap<u64,Addresses>,
    automatic_ends:BTreeMap<u64,u64>,
    returning_call_sites:Addresses,
    special_boundaries:Addresses,
}

impl Config{
    pub(crate) fn set_observed_entries(&mut self,entries:Addresses){self.observed_entries=entries;}
    pub(crate) fn set_indexed_fragments(&mut self,fragments:BTreeMap<u64,Addresses>){self.indexed_fragments=fragments;}
}

fn branch(op:&str)->bool{
    semantic::control(op)&&!matches!(op,"ret"|"int3")
}

fn immediate(insn:&Instruction)->Option<u64>{
    match insn.operands.first()?.kind{
        OperandKind::Immediate(v)=>Some(u64::from(v as u32)),
        _=>None,
    }
}

// Absolute PE32 memory addresses wrap at 32 bits even on an AMD64 host.
pub(crate) fn absolute_import_slot(insn:&Instruction)->Option<u64>{
    let [operand]=insn.operands.as_slice() else{return None;};
    if insn.address_size!=4||operand.size!=4{return None;}
    match &operand.kind{
        OperandKind::Memory{base,index,segment,disp,..} if base.is_empty()&&index.is_empty()&&segment.is_empty()=>
            Some(u64::from(*disp as u32)),
        _=>None,
    }
}

fn absolute_import(insn:&Instruction,imports:&Addresses)->bool{
    absolute_import_slot(insn).is_some_and(|slot|imports.contains(&slot))
}

fn validate(insn:&Instruction,pc:u64)->Result<()>{
    semantic::translate(insn,pc).map(|_|()).ok_or_else(||format!("unsupported instruction {} at {pc:#x}",insn.mnemonic))
}

fn decode(mapped:&FileMappings<'_>,decoder:&mut Decoder,pc:u64,limit:usize,context:&str)->Result<Instruction>{
    let bytes=mapped.address_bytes(pc);
    let insn=decoder.decode_detail(&bytes[..bytes.len().min(limit)],pc)?.ok_or_else(||format!("incomplete instruction {context}at {pc:#x}"))?;
    if semantic::control(&insn.mnemonic)&&insn.prefix.contains(&0x66){return Err(format!("unsupported operand-size override on {} at {pc:#x}",insn.mnemonic));}
    Ok(insn)
}

// An instruction's decoding and non-control lowering depend only on immutable executable bytes.
fn scope(mapped:&FileMappings<'_>,decoder:&mut Decoder,cache:&mut BTreeMap<u64,Instruction>,config:&Config,root:u64,resolved:&Addresses)->Result<(Addresses,Addresses)>{
    let mut pending=vec![root];
    let(mut addresses,mut calls)=(Addresses::new(),Addresses::new());
    let end=root.checked_add(config.byte_limit).ok_or("automatic scope overflow")?;
    // Indexed direct and indirect branches must use the same local extent.
    // Nearby external targets stay dependencies instead of poisoning this scan.
    let local_end=config.function_ends.get(&root).copied().unwrap_or(end).min(end);
    let fragments=config.indexed_fragments.get(&root);
    let fragment=|pc|fragments.is_some_and(|pcs|pcs.contains(&pc));
    let local=|pc|(root<=pc&&pc<local_end)||fragment(pc);
    // Runtime-observed entries can be reached after a still-bounded callee.
    // Resume only inside an explicitly known function extent, never a scan budget.
    if let Some(&function_end)=config.function_ends.get(&root).or_else(||config.automatic_ends.get(&root)){
        let local_end=function_end.min(end);
        if root<local_end{pending.extend(config.observed_entries.range(root..local_end).copied());}
    }
    if let Some(fragments)=fragments{
        pending.extend(config.observed_entries.intersection(fragments).copied());
    }
    while let Some(pc)=pending.pop(){
        if config.stops.contains(&pc)||config.automatic_ends.get(&root)==Some(&pc)||!addresses.insert(pc){continue;}
        if (pc<root||pc>=end)&&!fragment(pc){return Err(format!("automatic function scope escaped {root:#x} at {pc:#x}"));}
        let insn=match cache.entry(pc){
            std::collections::btree_map::Entry::Occupied(entry)=>entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry)=>{
                if mapped.address_bytes(pc).is_empty(){return Err(format!("automatic function scope reached unmapped address {pc:#x}"));}
                let insn=decode(mapped,decoder,pc,15,&format!("in automatic function {root:#x} "))?;
                if !semantic::control(&insn.mnemonic){validate(&insn,pc)?;}
                entry.insert(insn)
            }
        };
        let op=insn.mnemonic.as_str();
        let following=pc+insn.size as u64;
        // Exact fragment membership must not turn an unindexed gap into
        // an implicitly admitted region through sequential fallthrough.
        let follow=|pending:&mut Vec<u64>,calls:&mut Addresses|{
            if fragment(pc)&&!local(following){
                if !resolved.contains(&following){calls.insert(following);}
            }else{pending.push(following);}
        };
        if matches!(op,"ret"|"int3"){continue;}
        if !branch(op){
            follow(&mut pending,&mut calls);
            continue;
        }
        let Some(target)=immediate(insn) else{
            // Confirmed absolute IAT calls return; tail jumps terminate this
            // guest scope and transfer to the same host import contract.
            if matches!(op,"call"|"jmp")&&absolute_import(insn,&config.imports){
                if op=="call"{follow(&mut pending,&mut calls);}
                continue;
            }
            if matches!(op,"call"|"jmp")&&config.indirect_imports.contains(&pc)&&
                matches!(insn.operands.first().map(|o|&o.kind),Some(OperandKind::Register(_))){
                if op=="call"{follow(&mut pending,&mut calls);}
                continue;
            }
            if matches!(op,"call"|"jmp")&&insn.address_size==4&&insn.operands.first().and_then(semantic::value).is_some(){
                if let Some(targets)=config.indirect_targets.get(&pc).filter(|targets|!targets.is_empty()){
                    if op=="call"{
                        // A single possible returning target makes the call
                        // continuation reachable; unresolved alternatives
                        // remain separate dependencies and runtime boundaries.
                        if targets.iter().any(|target|resolved.contains(target)||config.returning_targets.contains(target)){
                            follow(&mut pending,&mut calls);
                        }
                        calls.extend(targets.iter().copied().filter(|target|!resolved.contains(target)));
                    }else{
                        // Indexed switch targets inside this function are CFG
                        // edges; external targets remain explicit boundaries.
                        for &target in targets{
                            if resolved.contains(&target){continue;}
                            if local(target){pending.push(target);}
                            else{calls.insert(target);}
                        }
                    }
                    continue;
                }
            }
            return Err(format!("unresolved {op} in automatic function {root:#x} at {pc:#x}: {}",insn.operands_text));
        };
        if op=="call"{
            if config.function_ends.contains_key(&root)&&local(target){pending.push(target);follow(&mut pending,&mut calls);}
            else{
                if resolved.contains(&target)||config.returning_targets.contains(&target){follow(&mut pending,&mut calls);}
                if !resolved.contains(&target){
                    calls.insert(target);
                    if config.returning_call_sites.contains(&pc)&&!config.returning_targets.contains(&target){follow(&mut pending,&mut calls);}
                }
            }
        }else if op=="jmp"&&resolved.contains(&target){
        }else if local(target)||(root<=target&&target<end&&config.automatic_ends.get(&root)==Some(&target)){
            pending.push(target);
            if op!="jmp"{follow(&mut pending,&mut calls);}
        }else{
            if !resolved.contains(&target){calls.insert(target);}
            if op!="jmp"{follow(&mut pending,&mut calls);}
        }
    }
    Ok((addresses,calls))
}

pub(crate) fn signed_branches(decoded:&BTreeMap<u64,Instruction>)->Result<()>{
    let by_end:BTreeMap<_,_>=decoded.iter().map(|(&pc,insn)|(pc+insn.size as u64,pc)).collect();
    let targets:Addresses=decoded.values().filter(|insn|semantic::control(&insn.mnemonic)&&insn.mnemonic!="ret")
        .filter_map(immediate).collect();
    for (&pc,insn) in decoded{
        let op=insn.mnemonic.as_str();
        if !matches!(op,"jge"|"jl"|"jns"){continue;}
        let mut previous=by_end.get(&pc);
        while let Some(&address)=previous{
            let previous_op=decoded[&address].mnemonic.as_str();
            if !matches!(previous_op,"mov"|"lea")&&crate::startup_emit::condition(previous_op).is_none(){break;}
            if targets.contains(&address){previous=None;break;}
            previous=by_end.get(&address);
        }
        let valid=previous.is_some_and(|address|{
            let producer=decoded[address].mnemonic.as_str();
            if op=="jns"{matches!(producer,"test"|"or"|"inc"|"dec")}else{matches!(producer,"cmp"|"test"|"or")}
        });
        if !valid||targets.contains(&pc){return Err(format!("unsupported signed flag producer at {pc:#x}"));}
    }
    Ok(())
}

fn overlap(decoded:&BTreeMap<u64,Instruction>,pc:u64,size:usize)->Option<u64>{
    if let Some((&previous,insn))=decoded.range(..pc).next_back(){
        if pc-previous<insn.size as u64{return Some(previous);}
    }
    decoded.range(pc..pc+size as u64).next().map(|(&start,_)|start)
}

pub fn discover(image:&[u8],config:&Config)->Result<Value>{
    let digest=format!("{:x}",Sha256::digest(image));
    let mapped=FileMappings::new(image)?;
    discover_mapped(&mapped,&digest,config)
}

// The integrated generator hashes the immutable executable and maps it once.
// Standalone callers still use discover(), which checks the actual bytes.
pub(crate) fn discover_mapped(mapped:&FileMappings<'_>,digest:&str,config:&Config)->Result<Value>{
    if digest!=config.executable_sha256{return Err("discovery configuration belongs to a different executable".into());}
    let mut decoder=Decoder::with_details()?;
    let mut decoded_cache=BTreeMap::new();
    let mut resolved:Addresses=config.imports.union(&config.stops).copied().collect();
    resolved.extend(&config.special_boundaries);
    let mut incomplete:Addresses=config.auto_function_roots.iter().copied().collect();
    let mut failed=BTreeMap::new();
    let(mut scans,mut passes)=(0,0);
    loop{
        passes+=1;
        let mut completed=Addresses::new();
        for &root in &incomplete{
            match scope(mapped,&mut decoder,&mut decoded_cache,config,root,&resolved){
                Ok((_,boundaries))=>{
                    scans+=1;
                    if boundaries.is_empty(){completed.insert(root);}
                }
                Err(error)=>{failed.insert(root,error);}
            }
        }
        let new:Addresses=completed.difference(&resolved).copied().collect();
        if new.is_empty(){break;}
        resolved.extend(&new);
        incomplete.retain(|root|!new.contains(root)&&!failed.contains_key(root));
    }
    let(mut automatic,mut boundaries)=(Addresses::new(),Addresses::new());
    for &root in &config.auto_function_roots{
        if failed.contains_key(&root){continue;}
        match scope(mapped,&mut decoder,&mut decoded_cache,config,root,&resolved){
            Ok((addresses,calls))=>{
                scans+=1;
                automatic.extend(addresses);
                boundaries.extend(calls);
            }
            Err(error)=>{failed.insert(root,error);}
        }
    }
    boundaries.extend(failed.keys());
    boundaries.retain(|pc|!automatic.contains(pc)&&(failed.contains_key(pc)||!config.ranges.iter().any(|&[lo,hi]|lo<=*pc&&*pc<hi)));
    let stops:Addresses=config.stops.union(&boundaries).copied().collect();
    // An observed runtime branch may originate in a fixture-discovered
    // caller whose production reachability is still bounded upstream.
    // Seed only explicit observed entries admitted by the same scope scan.
    for &pc in &config.observed_entries{
        if stops.contains(&pc)||!(automatic.contains(&pc)||config.ranges.iter().any(|&[lo,hi]|lo<=pc&&pc<hi)){
            return Err(format!("observed production entry {pc:#x} is outside admitted discovery scope; automatic scan errors: {:?}",failed.iter().filter(|(root,_)|**root<=pc&&pc.saturating_sub(**root)<config.byte_limit).collect::<Vec<_>>()));
        }
    }
    let mut pending:Vec<_>=config.observed_entries.iter().copied().chain([config.entry]).collect();
    let mut decoded=BTreeMap::<u64,Instruction>::new();
    while let Some(pc)=pending.pop(){
        if stops.contains(&pc)||decoded.contains_key(&pc){continue;}
        if decoded.len()>=config.limit{return Err(format!("discovery budget exceeded at {pc:#x}"));}
        let end=config.ranges.iter().find_map(|&[lo,hi]|(lo<=pc&&pc<hi).then_some(hi))
            .or_else(||automatic.contains(&pc).then_some(pc+15))
            .ok_or_else(||format!("unresolved control-flow target {pc:#x} outside startup scope"))?;
        if mapped.address_bytes(pc).is_empty(){return Err(format!("unmapped instruction at {pc:#x}"));}
        let limit=(end-pc).min(15) as usize;
        let cached=decoded_cache.remove(&pc).filter(|insn|insn.size<=limit);
        let already_validated=cached.is_some();
        let insn=if let Some(cached)=cached{cached}else{decode(mapped,&mut decoder,pc,limit,"")?};
        // Previously accepted instructions are disjoint. Only the adjacent
        // intervals can overlap; no per-byte ownership map is necessary.
        if let Some(previous)=overlap(&decoded,pc,insn.size){
            return Err(format!("overlapping instruction at {pc:#x} with {previous:#x}"));
        }
        let op=insn.mnemonic.as_str();
        let following=pc+insn.size as u64;
        if !matches!(op,"ret"|"int3"){
            if branch(op){
                if let Some(target)=immediate(&insn){
                    if !((matches!(op,"call"|"jmp")&&config.imports.contains(&target))||
                        (op=="call"&&config.special_boundaries.contains(&target))){pending.push(target);}
                }else if (matches!(op,"call"|"jmp")&&absolute_import(&insn,&config.imports))||
                    (matches!(op,"call"|"jmp")&&config.indirect_imports.contains(&pc)&&
                        matches!(insn.operands.first().map(|o|&o.kind),Some(OperandKind::Register(_)))){
                }else if let Some(targets)=config.indirect_targets.get(&pc).filter(|targets|
                    matches!(op,"call"|"jmp")&&!targets.is_empty()&&insn.address_size==4&&
                    insn.operands.first().and_then(semantic::value).is_some()){
                    pending.extend(targets.iter().copied().filter(|target|!config.imports.contains(target)));
                }else{return Err(format!("unresolved {op} at {pc:#x}: {}",insn.operands_text));}
                if op!="jmp"&&!(op=="call"&&automatic.contains(&pc)&&!automatic.contains(&following)){pending.push(following);}
            }else{
                if !already_validated{validate(&insn,pc)?;}
                pending.push(following);
            }
        }
        decoded.insert(pc,insn);
    }
    signed_branches(&decoded)?;
    let naive=config.auto_function_roots.len()*(passes+1);
    let roots:Addresses=config.auto_function_roots.iter().copied().collect();
    let addresses:Vec<_>=decoded.keys().copied().collect();
    Ok(json!({"addresses":addresses,"report":{
        "discovered_instructions":decoded.len(),"translated_instructions":decoded.len(),"execution_verified_instructions":null,
        "automatic_function_roots":config.auto_function_roots.len(),"completed_automatic_functions":roots.intersection(&resolved).count(),
        "automatic_scope_scans":scans,"automatic_dependency_passes":passes,"naive_scope_scans":naive,"avoided_scope_scans":naive-scans,
        "unresolved_direct_targets":boundaries.iter().map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>(),
        "automatic_scan_errors":failed.iter().map(|(root,error)|json!({"root":format!("{root:#010x}"),"error":error})).collect::<Vec<_>>(),
        "explicit_stop_addresses":stops.difference(&boundaries).map(|pc|format!("{pc:#010x}")).collect::<Vec<_>>()
    }}))
}

#[cfg(test)]
mod tests{
    use super::*;
    fn fixture(code:&[u8])->(Vec<u8>,Config){
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x200+code.len()].copy_from_slice(code);
        let config=serde_json::from_value(json!({"executable_sha256":format!("{:x}",Sha256::digest(&image)),
            "entry":0x401000,"ranges":[[0x401000,0x401000+code.len()]],"stops":[],"imports":[],"limit":100,
            "byte_limit":0x100,"indirect_targets":{},"indirect_imports":[],"auto_function_roots":[],"returning_targets":[],
            "function_ends":{},"automatic_ends":{},"returning_call_sites":[],"special_boundaries":[]})).unwrap();
        (image,config)
    }

    #[test]
    fn automatic_scope_respects_exact_noncontiguous_fragments(){
        let mut code=vec![0x90;0x22];
        code[..2].copy_from_slice(&[0xeb,0x1e]); // jmp to separate fragment
        code[0x20..].copy_from_slice(&[0x40,0xc3]); // inc eax; ret
        let(image,mut config)=fixture(&code);
        let root=0x401000;
        config.ranges=vec![[root,root+2]];
        config.byte_limit=0x10;
        config.auto_function_roots.push(root);
        config.function_ends.insert(root,root+2);
        let before=discover(&image,&config).unwrap();
        assert_eq!(before["addresses"],json!([root]));
        config.set_indexed_fragments(BTreeMap::from([(root,Addresses::from([root+0x20,root+0x21]))]));
        let complete=discover(&image,&config).unwrap();
        assert_eq!(complete["addresses"],json!([root,root+0x20,root+0x21]));
        assert_eq!(complete["report"]["unresolved_direct_targets"],json!([]));
        config.indexed_fragments.get_mut(&root).unwrap().remove(&(root+0x21));
        let bounded=discover(&image,&config).unwrap();
        assert_eq!(bounded["addresses"],json!([root,root+0x20]));
        assert_eq!(bounded["report"]["unresolved_direct_targets"],json!(["0x00401021"]));
    }

    #[test]
    fn resuming_a_fixture_branch_discovers_original_instructions(){
        // TEST EAX,EAX; JE quoted branch; RET; NOP; MOV EAX,7; RET.
        let(image,mut config)=fixture(&[0x85,0xc0,0x74,2,0xc3,0x90,0xb8,7,0,0,0,0xc3]);
        config.stops.insert(0x401006);
        let fixture=discover(&image,&config).unwrap();
        assert_eq!(fixture["addresses"],json!([0x401000,0x401002,0x401004]));
        config.stops.remove(&0x401006);
        let production=discover(&image,&config).unwrap();
        assert_eq!(production["addresses"],json!([0x401000,0x401002,0x401004,0x401006,0x40100b]));
        assert!(production["report"]["execution_verified_instructions"].is_null());
    }

    #[test]
    fn production_string_search_discovers_all_original_local_branches(){
        // Original 0xf17780 relative control flow, relocated into the test PE.
        // The separate one-byte-search helper remains an explicit boundary.
        let code=[
            0x8b, 0x4c, 0x24, 0x08, 0x57, 0x53, 0x56, 0x8a, 0x11, 0x8b, 0x7c, 0x24,
            0x10, 0x84, 0xd2, 0x74, 0x6f, 0x8a, 0x71, 0x01, 0x84, 0xf6, 0x74, 0x55,
            0x8b, 0xf7, 0x8b, 0x4c, 0x24, 0x14, 0x8a, 0x07, 0x83, 0xc6, 0x01, 0x3a,
            0xc2, 0x74, 0x17, 0x84, 0xc0, 0x74, 0x0d, 0x8a, 0x06, 0x83, 0xc6, 0x01,
            0x3a, 0xc2, 0x74, 0x0a, 0x84, 0xc0, 0x75, 0xf3, 0x5e, 0x5b, 0x5f, 0x33,
            0xc0, 0xc3, 0x8a, 0x06, 0x83, 0xc6, 0x01, 0x3a, 0xc6, 0x75, 0xe9, 0x8d,
            0x7e, 0xff, 0x8a, 0x61, 0x02, 0x84, 0xe4, 0x74, 0x28, 0x8a, 0x06, 0x83,
            0xc6, 0x02, 0x3a, 0xc4, 0x75, 0xbe, 0x8a, 0x41, 0x03, 0x84, 0xc0, 0x74,
            0x18, 0x8a, 0x66, 0xff, 0x83, 0xc1, 0x02, 0x3a, 0xc4, 0x74, 0xdf, 0xeb,
            0xab, 0x33, 0xc0, 0x5e, 0x5b, 0x5f, 0x8a, 0xc2, 0xe9, 0xdd, 0x12, 0x00,
            0x00, 0x8d, 0x47, 0xff, 0x5e, 0x5b, 0x5f, 0xc3, 0x8b, 0xc7, 0x5e, 0x5b,
            0x5f, 0xc3,
        ];
        let(image,mut config)=fixture(&code);
        let root=0x401000;
        let variants=[root+0x27,root+0x47,root+0x79,root+0x80];
        config.stops.extend(variants);
        config.stops.insert(root+0x1356);
        config.auto_function_roots.push(root);
        let fixture=discover(&image,&config).unwrap();
        for pc in variants{
            assert!(!fixture["addresses"].as_array().unwrap().contains(&json!(pc)));
            config.stops.remove(&pc);
        }
        let production=discover(&image,&config).unwrap();
        assert_eq!(production["addresses"].as_array().unwrap().len(),66);
        for pc in variants{
            assert!(production["addresses"].as_array().unwrap().contains(&json!(pc)));
        }
        assert!(production["report"]["execution_verified_instructions"].is_null());
        let mapped=FileMappings::new(&image).unwrap();
        assert_eq!(production,discover_mapped(&mapped,&config.executable_sha256,&config).unwrap());
        assert!(discover_mapped(&mapped,"different image",&config).is_err());
    }

    #[test]
    fn automatic_scope_accepts_only_confirmed_absolute_import_calls(){
        // CALL DWORD PTR [0x402000]; RET.
        let(image,mut config)=fixture(&[0xff,0x15,0x00,0x20,0x40,0x00,0xc3]);
        let root=0x401000;
        let mapped=FileMappings::new(&image).unwrap();
        let mut decoder=Decoder::with_details().unwrap();
        let mut cache=BTreeMap::new();
        assert!(scope(&mapped,&mut decoder,&mut cache,&config,root,&Addresses::new()).is_err());
        config.imports.insert(0x402000);
        let (addresses,calls)=scope(&mapped,&mut decoder,&mut cache,&config,root,&config.imports).unwrap();
        assert_eq!(addresses,Addresses::from([root,root+6]));
        assert!(calls.is_empty());
        config.auto_function_roots.push(root);
        let report=discover(&image,&config).unwrap();
        assert_eq!(report["addresses"],json!([root,root+6]));
        assert_eq!(report["report"]["completed_automatic_functions"],1);
        // JMP DWORD PTR [0x402000] is an import tail call with no fallthrough.
        let(image,mut config)=fixture(&[0xff,0x25,0x00,0x20,0x40,0x00,0xcc]);
        config.imports.insert(0x402000);
        config.auto_function_roots.push(root);
        let report=discover(&image,&config).unwrap();
        assert_eq!(report["addresses"],json!([root]));
    }

    #[test]
    fn observed_entry_is_emitted_even_when_entry_graph_does_not_reach_it(){
        // Entry returns immediately; the indexed secondary scope is valid,
        // but only the explicit observed entry makes it reachable.
        let (image,mut config)=fixture(&[0xc3,0x90,0x90,0x90,0x40,0xc3]);
        config.ranges=vec![[0x401000,0x401001]];
        config.auto_function_roots=vec![0x401004];
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000]));
        config.observed_entries.insert(0x401004);
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000,0x401004,0x401005]));
        config.stops.insert(0x401004);
        assert!(discover(&image,&config).unwrap_err().contains("outside admitted discovery scope"));
    }

    #[test]
    fn observed_continuation_can_resume_inside_a_known_function_extent(){
        // Independent entry, then CALL an unresolved helper before the observed RET.
        let (image,mut config)=fixture(&[0xc3,0x90,0x90,0x90,0xe8,0xf7,0x0f,0,0,0xc3]);
        let root=0x401004;
        let continuation=root+5;
        config.ranges=vec![[0x401000,0x401001]];
        config.auto_function_roots=vec![root];
        config.observed_entries.insert(continuation);
        assert!(discover(&image,&config).unwrap_err().contains("outside admitted discovery scope"));
        config.automatic_ends.insert(root,continuation);
        assert!(discover(&image,&config).is_err());
        config.automatic_ends.insert(root,continuation+1);
        let report=discover(&image,&config).unwrap();
        assert_eq!(report["addresses"],json!([0x401000,continuation]));
        assert_eq!(report["report"]["unresolved_direct_targets"],json!(["0x00402000"]));
        assert_eq!(report["report"]["completed_automatic_functions"],0);
        config.stops.insert(continuation);
        assert!(discover(&image,&config).is_err());
    }

    #[test]
    fn scope_cache_reuses_decoded_instructions_without_caching_boundaries(){
        // CALL 0x401006, RET, RET. Returning dependency becomes available between passes.
        let(image,mut config)=fixture(&[0xe8,1,0,0,0,0xc3,0xc3]);
        config.function_ends.insert(0x401000,0x401006);
        let mapped=FileMappings::new(&image).unwrap();
        let mut decoder=Decoder::with_details().unwrap();
        let mut cache=BTreeMap::new();
        let (first,blocked)=scope(&mapped,&mut decoder,&mut cache,&config,0x401000,&Addresses::new()).unwrap();
        assert_eq!(first,Addresses::from([0x401000]));
        assert_eq!(blocked,Addresses::from([0x401006]));
        assert_eq!(cache.len(),1);
        let (second,blocked)=scope(&mapped,&mut decoder,&mut cache,&config,0x401000,&Addresses::from([0x401006])).unwrap();
        assert_eq!(second,Addresses::from([0x401000,0x401005]));
        assert!(blocked.is_empty());
        assert_eq!(cache.len(),2);
    }

    #[test]
    fn interval_overlap_matches_byte_ownership(){
        let mut decoder=Decoder::with_details().unwrap();
        let mut decoded=BTreeMap::new();
        for start in [0x401000,0x401007,0x401010]{
            let insn=decoder.decode_detail(&[0xb8,1,0,0,0],start).unwrap().unwrap();
            decoded.insert(start,insn);
        }
        let occupied:BTreeMap<_,_>=decoded.iter().flat_map(|(&pc,insn)|
            (pc..pc+insn.size as u64).map(move|byte|(byte,pc))).collect();
        for pc in 0x400ff0..0x401020{
            for size in 1..=15{
                let previous=(pc..pc+size as u64).find_map(|byte|occupied.get(&byte).copied());
                assert_eq!(overlap(&decoded,pc,size),previous);
            }
        }
    }

    #[test]
    fn breakpoint_has_no_fallthrough(){
        let(image,config)=fixture(&[0xcc,0x0f,0x0b]);
        let result=discover(&image,&config).unwrap();
        assert_eq!(result["addresses"],json!([0x401000]));
    }

    #[test]
    fn branch_discovery_rejects_overlap_and_unsupported_flags(){
        let(image,config)=fixture(&[0x75,1,0xb8,0,0,0,0,0xc3]);
        assert!(discover(&image,&config).unwrap_err().contains("overlapping"));
        let(image,config)=fixture(&[0x83,0xc0,1,0x7c,0,0xc3]);
        assert!(discover(&image,&config).unwrap_err().contains("signed flag producer"));
        let(image,config)=fixture(&[0x83,0xf8,0x24,0x7c,0,0xc3]);
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000,0x401003,0x401005]));
        let(image,config)=fixture(&[0x85,0xd2,0x7f,2,0x7c,0,0xc3]);
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000,0x401002,0x401004,0x401006]));
        let(image,config)=fixture(&[0x0b,0xc0,0x7d,0,0xc3]);
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000,0x401002,0x401004]));
    }

    #[test]
    fn incomplete_child_blocks_only_its_caller(){
        let mut code=vec![0x90;0x30];
        code[..6].copy_from_slice(&[0xe8,0x0b,0,0,0,0xc3]);
        code[0x10..0x16].copy_from_slice(&[0xe8,0xeb,0x0f,0,0,0xc3]);
        let(image,mut config)=fixture(&code);
        config.ranges=vec![[0x401000,0x40100a]];
        config.auto_function_roots=vec![0x401000,0x401010];
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000,0x401010]));
        config.returning_targets.insert(0x401010);
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000,0x401005,0x401010]));
    }

    #[test]
    fn indexed_returning_indirect_targets_preserve_call_fallthrough(){
        let(image,mut config)=fixture(&[0xff,0x54,0x24,4,0xc3]);
        config.indirect_targets.insert(0x401000,vec![0x402000,0x403000]);
        config.returning_targets.extend([0x402000,0x403000]);
        let mapped=FileMappings::new(&image).unwrap();
        let(addresses,boundaries)=scope(&mapped,&mut Decoder::with_details().unwrap(),&mut BTreeMap::new(),
            &config,0x401000,&Addresses::new()).unwrap();
        assert_eq!(addresses,Addresses::from([0x401000,0x401004]));
        assert_eq!(boundaries,Addresses::from([0x402000,0x403000]));
        config.returning_targets.remove(&0x403000);
        let (mixed,unresolved)=scope(&mapped,&mut Decoder::with_details().unwrap(),&mut BTreeMap::new(),
            &config,0x401000,&Addresses::new()).unwrap();
        assert_eq!(mixed,addresses);
        assert_eq!(unresolved,boundaries);
        config.returning_targets.clear();
        let (none,unresolved)=scope(&mapped,&mut Decoder::with_details().unwrap(),&mut BTreeMap::new(),
            &config,0x401000,&Addresses::new()).unwrap();
        assert_eq!(none,Addresses::from([0x401000]));
        assert_eq!(unresolved,boundaries);
    }

    #[test]
    fn indexed_direct_branches_keep_nearby_external_targets_as_boundaries(){
        for (code,local_size,expected) in [
            ([0xeb,2,0xcc,0x90,0x0f,0xa2],2,json!([0x401000])),
            ([0x75,2,0xc3,0x90,0x0f,0xa2],3,json!([0x401000,0x401002])),
        ]{
            // The target is nearby but belongs outside the indexed extent.
            // Its unsupported instruction must not invalidate the local root.
            let (image,mut config)=fixture(&code);
            config.ranges=vec![[0x401000,0x401000+local_size]];
            config.function_ends.insert(0x401000,0x401000+local_size);
            config.auto_function_roots=vec![0x401000];
            let report=discover(&image,&config).unwrap();
            assert_eq!(report["addresses"],expected);
            assert_eq!(report["report"]["automatic_scan_errors"],json!([]));
            assert_eq!(report["report"]["unresolved_direct_targets"],json!(["0x00401004"]));
        }
    }

    #[test]
    fn absolute_import_slot_uses_guest_width_not_host_sign_extension(){
        let mut decoder=Decoder::with_details().unwrap();
        let mut call=decoder.decode_detail(&[0xff,0x15,0,0x10,0,0xf0],0x401000).unwrap().unwrap();
        let OperandKind::Memory{disp,..}=&mut call.operands[0].kind else{panic!("expected memory operand");};
        *disp=i64::from(0xf0001000u32 as i32);
        assert_eq!(absolute_import_slot(&call),Some(0xf0001000));
        let computed=decoder.decode_detail(&[0xff,0x90,0,0x10,0,0xf0],0x401000).unwrap().unwrap();
        assert_eq!(absolute_import_slot(&computed),None);
        let mut branch=decoder.decode_detail(&[0xe9,0,0,0,0],0x401000).unwrap().unwrap();
        branch.operands[0].kind=OperandKind::Immediate(i64::from(0xf0001000u32 as i32));
        assert_eq!(immediate(&branch),Some(0xf0001000));
    }

    #[test]
    fn indexed_indirect_jump_discovers_targets_without_fallthrough(){
        // JMP EAX, invalid fallthrough, RET, RET.
        let(image,mut config)=fixture(&[0xff,0xe0,0x0f,0x0b,0xc3,0xc3]);
        config.indirect_targets.insert(0x401000,vec![0x401004,0x401005]);
        config.auto_function_roots=vec![0x401000];
        config.function_ends.insert(0x401000,0x401006);
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000,0x401004,0x401005]));
        let mapped=FileMappings::new(&image).unwrap();
        config.indirect_targets.get_mut(&0x401000).unwrap().push(0x402000);
        let(addresses,boundaries)=scope(&mapped,&mut Decoder::with_details().unwrap(),&mut BTreeMap::new(),
            &config,0x401000,&Addresses::new()).unwrap();
        assert_eq!(addresses,Addresses::from([0x401000,0x401004,0x401005]));
        assert_eq!(boundaries,Addresses::from([0x402000]));
        config.indirect_targets.get_mut(&0x401000).unwrap().clear();
        config.auto_function_roots.clear();
        assert!(discover(&image,&config).is_err());
    }

    #[test]
    fn explicit_scope_and_stops_preserve_unresolved_edges(){
        let(image,mut config)=fixture(&[0xeb,0x7f]);
        assert!(discover(&image,&config).unwrap_err().contains("0x401081"));
        config.stops.insert(0x401081);
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000]));
        config.limit=0;
        assert!(discover(&image,&config).unwrap_err().contains("budget"));
    }

    #[test]
    fn local_calls_and_returning_edges_keep_boundaries_distinct(){
        let mut code=vec![0x90;0x20];
        code[..6].copy_from_slice(&[0xe8,0x0b,0,0,0,0xc3]);
        code[0x10]=0xc3;
        let(image,mut config)=fixture(&code);
        config.function_ends.insert(0x401000,0x401011);
        let mapped=FileMappings::new(&image).unwrap();
        let(mut addresses,mut boundaries)=scope(&mapped,&mut Decoder::with_details().unwrap(),&mut BTreeMap::new(),&config,0x401000,&Addresses::new()).unwrap();
        assert_eq!(addresses,Addresses::from([0x401000,0x401005,0x401010]));
        assert!(boundaries.is_empty());
        config.function_ends.clear();
        config.returning_call_sites.insert(0x401000);
        (addresses,boundaries)=scope(&mapped,&mut Decoder::with_details().unwrap(),&mut BTreeMap::new(),&config,0x401000,&Addresses::new()).unwrap();
        assert_eq!(addresses,Addresses::from([0x401000,0x401005]));
        assert_eq!(boundaries,Addresses::from([0x401010]));
    }

    #[test]
    fn reachability_and_explicit_boundaries(){
        let(image,config)=fixture(&[0xe8,3,0,0,0,0xeb,3,0xcc,0x31,0xc0,0xc3]);
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000,0x401005,0x401008,0x40100a]));
        let(image,config)=fixture(&[0x85,0xc0,0x8b,0x44,0x24,4,0x8d,0x4c,0x24,0,0x79,0,0xc3]);
        assert_eq!(discover(&image,&config).unwrap()["addresses"].as_array().unwrap().len(),5);
        let mut code=vec![0x90;0x30];
        code[..11].copy_from_slice(&[0xe8,0x1b,0,0,0,0xe8,6,0,0,0,0xc3]);
        code[0x10..0x16].copy_from_slice(&[0xe8,0x0b,0,0,0,0xc3]);
        code[0x20]=0xc3;
        let(image,mut config)=fixture(&code);
        config.ranges=vec![[0x401000,0x40100b],[0x401020,0x401021]];
        config.auto_function_roots=vec![0x401010];
        let result=discover(&image,&config).unwrap();
        assert!(result["addresses"].as_array().unwrap().contains(&json!(0x401020)));
        assert!(!result["addresses"].as_array().unwrap().contains(&json!(0x401015)));
        assert!(!result["report"]["unresolved_direct_targets"].as_array().unwrap().contains(&json!("0x00401020")));
        config.stops.insert(0x401020);
        assert!(!discover(&image,&config).unwrap()["addresses"].as_array().unwrap().contains(&json!(0x401020)));
    }

    #[test]
    fn failed_automatic_root_does_not_block_independent_root(){
        let mut code=vec![0x90;0x30];
        code[..10].copy_from_slice(&[0x85,0xc0,0x74,0x1c,0xe8,7,0,0,0,0xc3]);
        code[0x10..0x13].copy_from_slice(&[0x0f,0xa2,0xc3]);
        code[0x20..0x23].copy_from_slice(&[0x31,0xc0,0xc3]);
        let(image,mut config)=fixture(&code);
        config.ranges=vec![[0x401000,0x40100a]];
        config.auto_function_roots=vec![0x401010,0x401020];
        let report=discover(&image,&config).unwrap();
        let addresses=report["addresses"].as_array().unwrap();
        assert!(addresses.contains(&json!(0x401020)));
        assert!(!addresses.contains(&json!(0x401010)));
        assert_eq!(report["report"]["automatic_scan_errors"][0]["root"],"0x00401010");
        assert!(report["report"]["automatic_scan_errors"][0]["error"].as_str().unwrap().contains("unsupported instruction cpuid"));
        assert_eq!(report["report"]["translated_instructions"],addresses.len());
        assert!(report["report"]["execution_verified_instructions"].is_null());
    }

    #[test]
    fn tail_imports_and_invalid_instructions(){
        let(image,mut config)=fixture(&[0xe9,0xfb,0x0f,0,0]);
        config.ranges.clear();
        config.auto_function_roots=vec![0x401000];
        config.imports.insert(0x402000);
        assert_eq!(discover(&image,&config).unwrap()["addresses"],json!([0x401000]));
        for (code,message) in [(&[0x0f,0xa2][..],"unsupported instruction cpuid at 0x401000"),
            (&[0xff,0x15,0x78,0x56,0x34,0x12],"unresolved call at 0x401000"),
            (&[0xe8],"incomplete")]{
            let(image,config)=fixture(code);
            assert!(discover(&image,&config).unwrap_err().contains(message));
        }
    }

    #[test]
    fn conditional_exit_and_unresolved_call_keep_exact_scope(){
        let(image,mut config)=fixture(&[0x85,0xc0,0x74,7,0xe8,0xf7,0x0f,0,0,0x31,0xc0,0xc3]);
        let mapped=FileMappings::new(&image).unwrap();
        let(addresses,boundaries)=scope(&mapped,&mut Decoder::with_details().unwrap(),&mut BTreeMap::new(),&config,0x401000,&Addresses::new()).unwrap();
        assert_eq!(addresses,Addresses::from([0x401000,0x401002,0x401004,0x40100b]));
        assert_eq!(boundaries,Addresses::from([0x402000]));
        config.returning_targets.insert(0x402000);
        let(addresses,boundaries)=scope(&mapped,&mut Decoder::with_details().unwrap(),&mut BTreeMap::new(),&config,0x401000,&Addresses::new()).unwrap();
        assert!(addresses.contains(&0x401009));
        assert_eq!(boundaries,Addresses::from([0x402000]));
    }
}
