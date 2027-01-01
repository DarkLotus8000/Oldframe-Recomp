//! Emit the complete bounded startup dispatcher from decoded original instructions.
use crate::{executable_gaps::Decoder,pe::FileMappings,semantic::{self,Instruction,OperandKind}};
use serde::Deserialize;
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fmt::Write,fs,path::Path};

type Result<T>=std::result::Result<T,String>;
type Files=BTreeMap<String,Vec<u8>>;
const GENERATED:&str="// Generated locally by oldframe-startup-generate; do not edit.";
const COMPLETE:&str="m.stack = r.esp; m.frame = r.ebp; m.eax = r.eax; m.ecx = r.ecx; m.esi = r.esi; return Ok(());";

#[derive(Deserialize)]
pub struct Config{
    executable_sha256:String,
    addresses:BTreeSet<u64>,
    entry:u64,
    budget:usize,
    imports:BTreeMap<u64,usize>,
    fixture_imports:BTreeMap<u64,usize>,
    cdecl:BTreeSet<u64>,
    #[serde(default)]
    preserve_eax:BTreeSet<u64>,
    #[serde(default)]
    compare_ecx_memory:BTreeMap<u64,u64>,
    production_roots:BTreeSet<u64>,
    indirect_targets:BTreeMap<u64,Vec<u64>>,
    indirect_imports:BTreeMap<u64,u64>,
    indirect_expected:BTreeMap<u64,u64>,
    indirect_variants:BTreeMap<u64,Vec<(u64,u64)>>,
    u64_div:BTreeSet<u64>,
    x87_i64:BTreeSet<u64>,
}

impl Config{
    fn host_import(&self,target:u64)->bool{
        self.imports.contains_key(&target)&&!self.production_roots.contains(&target)
    }

    fn cleanup(&self,target:u64)->Result<usize>{
        let argc=self.imports.get(&target).or_else(||self.fixture_imports.get(&target))
            .ok_or_else(||format!("unknown startup import {target:#x}"))?;
        Ok(if self.cdecl.contains(&target){4}else{(argc+1)*4})
    }
}

pub(crate) fn condition(op:&str)->Option<&'static str>{
    Some(match op{
        "ja"=>"!r.carry && !r.zero","jae"=>"!r.carry","jb"=>"r.carry","jbe"=>"r.carry || r.zero",
        "je"=>"r.zero","jne"=>"!r.zero","jge"=>"r.sign == r.overflow","jg"=>"!r.zero && r.sign == r.overflow",
        "jl"=>"r.sign != r.overflow","jle"=>"r.zero || r.sign != r.overflow","jns"=>"!r.sign","js"=>"r.sign",
        "jnp"=>"!r.parity","jp"=>"r.parity",_=>return None,
    })
}

macro_rules! lines{
    ($($line:expr),* $(,)?)=>{vec![$($line.to_string()),*]};
}

fn push_return(following:u64)->Vec<String>{
    lines!["r.esp -= 4;",format!("m.write32(r.esp, {following:#x});")]
}

fn import_effects(config:&Config,slot:u64,expression:String)->Vec<String>{
    let mut body=lines![if config.preserve_eax.contains(&slot){format!("{expression};")}else{format!("r.eax = {expression};")}];
    if let Some(address)=config.compare_ecx_memory.get(&slot){
        body.extend(lines!["let lhs = r.ecx;",format!("let rhs = m.read32({address:#x});"),
            "let result = lhs.wrapping_sub(rhs);","r.carry = lhs < rhs;","r.zero = result == 0;",
            "r.parity = (result as u8).count_ones() & 1 == 0;","r.sign = result & 0x80000000 != 0;",
            "r.overflow = ((lhs ^ rhs) & (lhs ^ result) & 0x80000000) != 0;"]);
    }
    body
}

fn import_call(config:&Config,slot:u64,following:u64,cleanup:usize)->Vec<String>{
    let mut body=push_return(following);
    body.extend(import_effects(config,slot,format!("m.import({slot:#x}, r.esp + 4, r.ecx)?")));
    body.extend(lines![format!("r.esp += {cleanup};"),format!("pc = {following:#x};")]);
    body
}

fn lower(config:&Config,pc:u64,insn:&Instruction)->Result<Vec<String>>{
    let following=pc+insn.size as u64;
    let op=insn.mnemonic.as_str();
    if semantic::control(op)&&insn.prefix.contains(&0x66){return Err(format!("unsupported operand-size override on {op} at {pc:#x}"));}
    let arg=insn.operands.first();
    let immediate=arg.and_then(|arg|match arg.kind{
        OperandKind::Immediate(v)=>Some(if op=="ret"{u64::from(v as u16)}else{u64::from(v as u32)}),
        _=>None,
    });
    let register=arg.is_some_and(|arg|matches!(arg.kind,OperandKind::Register(_)));
    let absolute_slot=crate::startup_discovery::absolute_import_slot(insn);
    let operand=||arg.and_then(semantic::value).ok_or_else(||format!("unsupported target operand at {pc:#x}"));
    let indirect_slot=||config.indirect_imports.get(&pc).copied().ok_or_else(||format!("missing indirect import at {pc:#x}"));
    let body=match op{
        "call"=>{
            if let Some(target)=immediate{
                if target==0xf187a1{
                    lines!["let input = f64::from_bits(r.xmm0 as u64);","let output = input.sin().to_bits();",
                        "r.xmm0 = (r.xmm0 & (!0u128 << 64)) | u128::from(output);",format!("pc = {following:#x};")]
                }else if config.u64_div.contains(&target){
                    lines!["let dividend = m.read64(r.esp);","let divisor = m.read64(r.esp + 8);",
                        format!("if divisor == 0 {{ return Err(\"x86 divide by zero at {pc:#x}\".into()); }}"),
                        "let quotient = dividend / divisor;","r.eax = quotient as u32;","r.edx = (quotient >> 32) as u32;",
                        "r.esp += 16;",format!("pc = {following:#x};")]
                }else if config.x87_i64.contains(&target){
                    lines![format!("if !r.x87_st0.is_finite() || r.x87_st0 < i64::MIN as f64 || r.x87_st0 >= (i64::MAX as f64 + 1.0) {{ return Err(\"unsupported _ftol2 input at {pc:#x}\".into()); }}"),
                        "let value = r.x87_st0.trunc() as i64 as u64;","r.eax = value as u32;","r.edx = (value >> 32) as u32;",
                        "r.x87_st0 = r.x87_st1;","r.x87_st1 = 0.0;",format!("pc = {following:#x};")]
                }else if config.host_import(target){import_call(config,target,following,config.cleanup(target)?)}
                else{
                    let mut body=push_return(following);
                    body.push(format!("pc = {target:#x};"));
                    body
                }
            }else if let Some(slot)=absolute_slot.filter(|slot|config.imports.contains_key(slot)){
                import_call(config,slot,following,config.cleanup(slot)?)
            }else if let Some(targets)=config.indirect_targets.get(&pc){
                let mut body=lines![format!("let target = {};",operand()?)];
                body.extend(push_return(following));
                body.push("match target {".into());
                for &target in targets{
                    body.push(if config.host_import(target){
                        format!("{target:#x} => {{ {} r.esp += {}; pc = {following:#x}; }},",
                            import_effects(config,target,"m.import(target, r.esp + 4, r.ecx)?".into()).join(" "),config.cleanup(target)?)
                    }else{format!("{target:#x} => {{ pc = target; }},")});
                }
                body.extend(lines!["_ if target == stop => return Ok(Dispatch::Complete),",
                    format!("_ => return Err(format!(\"unresolved indirect call at {pc:#x}: target {{target:#x}}\")),"),
                    "}"]);
                body
            }else{
                if !register{return Err(format!("unresolved indirect call at {pc:#x}: {}",insn.operands_text));}
                let slot=indirect_slot()?;
                if let Some(variants)=config.indirect_variants.get(&pc).filter(|v|!v.is_empty()){
                    let mut body=lines![format!("let target = {};",operand()?)];
                    body.extend(push_return(following));
                    body.push("match target {".into());
                    for &(expected,variant_slot) in variants{
                        body.push(format!("{expected:#x} => {{ {} r.esp += {}; pc = {following:#x}; }},",
                            import_effects(config,variant_slot,format!("m.import({variant_slot:#x}, r.esp + 4, r.ecx)?")).join(" "),config.cleanup(variant_slot)?));
                    }
                    body.extend(lines![format!("_ => return Err(format!(\"unresolved indirect call at {pc:#x}: target {{target:#x}}\")),"),"}"]);
                    body
                }else{
                    let mut body=Vec::new();
                    let expected=config.indirect_expected.get(&pc).copied().unwrap_or(slot);
                    body.push(format!("if {} != {expected:#x} {{ return Err(format!(\"unresolved indirect call at {pc:#x}\")); }}",operand()?));
                    // This matches the legacy register-call path's explicit stdcall contract.
                    let argc=config.imports.get(&slot).ok_or("missing register import contract")?;
                    body.extend(import_call(config,slot,following,(argc+1)*4));
                    body
                }
            }
        }
        "repne scasb" if insn.address_size==4=>lines!["if r.ecx != 0 {","    let lhs = r.eax as u8;","    let rhs = m.read8(r.edi) as u8;",
            "    let (result, carry) = lhs.overflowing_sub(rhs);","    r.carry = carry;","    r.zero = result == 0;",
            "    r.parity = result.count_ones() & 1 == 0;","    r.sign = result & 0x80 != 0;",
            "    r.overflow = ((lhs ^ rhs) & (lhs ^ result) & 0x80) != 0;",
            "    r.edi = if r.direction { r.edi.wrapping_sub(1) } else { r.edi.wrapping_add(1) };",
            "    r.ecx -= 1;",format!("    if r.ecx == 0 || r.zero {{ pc = {following:#x}; }}"),
            format!("}} else {{ pc = {following:#x}; }}")],
        "rep stosd" if insn.address_size==4=>lines!["if r.ecx != 0 {","    m.write32(r.edi, r.eax);",
            "    r.edi = if r.direction { r.edi.wrapping_sub(4) } else { r.edi.wrapping_add(4) };","    r.ecx -= 1;","}",
            format!("if r.ecx == 0 {{ pc = {following:#x}; }}")],
        "rep movsd" if insn.address_size==4=>lines!["if r.ecx != 0 {","    let value = m.read32(r.esi);","    m.write32(r.edi, value);",
            "    if r.direction {","        r.esi = r.esi.wrapping_sub(4);","        r.edi = r.edi.wrapping_sub(4);",
            "    } else {","        r.esi = r.esi.wrapping_add(4);","        r.edi = r.edi.wrapping_add(4);","    }","    r.ecx -= 1;","}",
            format!("if r.ecx == 0 {{ pc = {following:#x}; }}")],
        "ret"=>lines!["pc = m.read32(r.esp);",format!("r.esp += {};",4+immediate.unwrap_or_default())],
        "int3"=>lines![format!("return Err(\"guest breakpoint at {pc:#x}\".into());")],
        "jmp"=>{
            if let Some(target)=absolute_slot.filter(|slot|config.host_import(*slot)){
                let mut body=import_effects(config,target,format!("m.import({target:#x}, r.esp + 4, r.ecx)?"));
                body.extend(lines!["pc = m.read32(r.esp);",format!("r.esp += {};",config.cleanup(target)?)]);
                return Ok(body);
            }
            if immediate.is_none(){
                if let Some(targets)=config.indirect_targets.get(&pc).filter(|targets|
                    !targets.is_empty()&&!config.indirect_imports.contains_key(&pc)){
                    let mut body=lines![format!("let target = {};",operand()?),"match target {"];
                    for &target in targets{
                        body.push(if config.host_import(target){
                            format!("{target:#x} => {{ {} pc = m.read32(r.esp); r.esp += {}; }},",
                                import_effects(config,target,"m.import(target, r.esp + 4, r.ecx)?".into()).join(" "),config.cleanup(target)?)
                        }else{format!("{target:#x} => {{ pc = target; }},")});
                    }
                    body.extend(lines![format!("_ => return Err(format!(\"unresolved indirect jump at {pc:#x}: target {{target:#x}}\")),"),"}"]);
                    return Ok(body);
                }
            }
            let mut body=Vec::new();
            let target=if let Some(target)=immediate{target}else{
                if !register{return Err(format!("unresolved indirect jump at {pc:#x}: {}",insn.operands_text));}
                let target=indirect_slot()?;
                let expected=config.indirect_expected.get(&pc).copied().unwrap_or(target);
                body.push(format!("if {} != {expected:#x} {{ return Err(format!(\"unresolved indirect jump at {pc:#x}\")); }}",operand()?));
                target
            };
            if config.host_import(target){
                body.extend(import_effects(config,target,format!("m.import({target:#x}, r.esp + 4, r.ecx)?")));
                body.extend(lines!["pc = m.read32(r.esp);",format!("r.esp += {};",config.cleanup(target)?)]);
            }else{body.push(format!("pc = {target:#x};"));}
            body
        }
        _=>{
            if let Some(condition)=condition(op){
                let target=immediate.ok_or("conditional branch lacks immediate target")?;
                lines![format!("pc = if {condition} {{ {target:#x} }} else {{ {following:#x} }};")]
            }else{
                let mut body=semantic::translate(insn,pc).ok_or_else(||format!("unsupported instruction {op} at {pc:#x}"))?;
                body.push(format!("pc = {following:#x};"));
                body
            }
        }
    };
    Ok(body)
}

fn finish(lines:Vec<String>)->Vec<u8>{(lines.join("\n")+"\n").into_bytes()}

/// Require the independently discovered production and fixture scopes to form the exact emission inventory.
pub fn use_discovery(config:&mut Config,production:&serde_json::Value,fixture:&serde_json::Value)->Result<()>{
    let mut addresses=BTreeSet::new();
    for report in [production,fixture]{
        let rows=report["addresses"].as_array().ok_or("missing native discovery addresses")?;
        for address in rows{addresses.insert(address.as_u64().ok_or("invalid discovered address")?);}
    }
    if addresses!=config.addresses{
        return Err(format!("discovery/emission scope mismatch: {} missing, {} unexpected",
            config.addresses.difference(&addresses).count(),addresses.difference(&config.addresses).count()));
    }
    config.addresses=addresses;
    Ok(())
}

pub fn render(image:&[u8],config:&Config)->Result<Files>{
    render_with_workers(image,config,crate::available_workers())
}

fn render_chunk(mapped:&FileMappings<'_>,config:&Config,decoder:&mut Decoder,addresses:&[u64])->Result<Vec<u8>>{
    let mut body=lines![GENERATED,"use super::{Dispatch, Memory, Registers};","#[allow(unused_variables)]",
        "pub(super) fn execute(r: &mut Registers, m: &mut Memory, next_pc: &mut u32, stop: u32) -> Result<Dispatch, String> {",
        "let mut pc = *next_pc;","match pc {"];
    for &pc in addresses{
        let insn=decoder.decode_detail(mapped.address_bytes(pc),pc)?.ok_or_else(||format!("cannot decode startup address {pc:#x}"))?;
        body.push(format!("{pc:#x} => {{ // {} {}",insn.mnemonic,insn.operands_text));
        body.extend(lower(config,pc,&insn)?);
        body.push("},".into());
    }
    body.extend(lines!["_ => return Ok(Dispatch::Miss),","}","*next_pc = pc;","Ok(Dispatch::Continue)","}"]);
    Ok(finish(body))
}

fn render_with_workers(image:&[u8],config:&Config,workers:usize)->Result<Files>{
    let digest=format!("{:x}",Sha256::digest(image));
    let mapped=FileMappings::new(image)?;
    render_mapped(&mapped,&digest,config,workers)
}

pub(crate) fn render_mapped(mapped:&FileMappings<'_>,digest:&str,config:&Config,workers:usize)->Result<Files>{
    if digest!=config.executable_sha256{return Err("emission configuration belongs to a different executable".into());}
    let mut buckets=BTreeMap::<u64,Vec<u64>>::new();
    for &pc in &config.addresses{buckets.entry(pc>>14).or_default().push(pc);}
    let mut files=Files::new();
    let mut main=lines![GENERATED,"use super::Memory;","use crate::guest::CpuState as Registers;"];
    for bucket in buckets.keys(){main.push(format!("#[path = \"startup_lifted/chunk_{bucket:06x}.rs\"] mod chunk_{bucket:06x};"));}
    main.extend(lines!["// Bounded startup x87 model: only the verified ST0/ST1 operations are admitted;",
        "// discovery must reject any instruction requiring a deeper or fuller x87 stack.",
        "enum Dispatch { Miss, Continue, Complete }",
        format!("pub(super) fn run(m: &mut Memory, stop: u32) -> Result<(), String> {{ run_from(m, {:#x}, stop) }}",config.entry),
        "pub(super) fn run_from(m: &mut Memory, start: u32, stop: u32) -> Result<(), String> {",
        "let mut r = Registers { esp: 0x20000, ..Default::default() };",
        "run_state(m, start, stop, &mut r)","}",
        "pub(super) fn run_state(m: &mut Memory, start: u32, stop: u32, r: &mut Registers) -> Result<(), String> {",
        "let mut pc = start;",
        format!("for _ in 0..{} {{",config.budget),
        "if pc == 0x401140 && m.dirty_baseline.as_ref().is_some_and(Vec::is_empty) { m.dirty_baseline = Some(m.bytes.clone()); }",
        format!("if pc == stop {{ {COMPLETE} }}")]);
    main.extend(lines!["let dispatch = dispatch_one(m, r, &mut pc, stop)?;",
        "match dispatch {","Dispatch::Continue => {},",
        format!("Dispatch::Complete => {{ {COMPLETE} }},"),
        "Dispatch::Miss => return Err(format!(\"unresolved startup address {pc:#x}\")),","}",
        "} Err(format!(\"startup execution budget exceeded at {pc:#x}\"))","}"]);
    main.extend(lines!["// Execute one original dispatch with a caller-owned PC and CPU state.",
        "#[allow(dead_code)]",
        "pub(super) fn step_state(m: &mut Memory, pc: &mut u32, stop: u32, r: &mut Registers) -> Result<bool, String> {",
        "m.observe_dispatch_state(*pc, r);",
        "if *pc == 0x401140 && m.dirty_baseline.as_ref().is_some_and(Vec::is_empty) { m.dirty_baseline = Some(m.bytes.clone()); }",
        "if *pc != stop {",
        "match dispatch_one(m, r, pc, stop)? {",
        "Dispatch::Continue => return Ok(false),",
        "Dispatch::Complete => *pc = stop,",
        "Dispatch::Miss => return Err(format!(\"unresolved startup address {:#x}\", *pc)),",
        "}","}",
        "m.stack = r.esp; m.frame = r.ebp; m.eax = r.eax; m.ecx = r.ecx; m.esi = r.esi;",
        "Ok(true)","}",
        "fn dispatch_one(m: &mut Memory, r: &mut Registers, next_pc: &mut u32, stop: u32) -> Result<Dispatch, String> {",
        "let pc = *next_pc;"]);
    for &target in &config.production_roots{
        if config.imports.contains_key(&target)||config.fixture_imports.contains_key(&target){
            main.push(format!("if !m.production && pc == {target:#x} {{ {} *next_pc = m.read32(r.esp); r.esp += {}; return Ok(Dispatch::Continue); }}",
                import_effects(config,target,"m.import(pc, r.esp + 4, r.ecx)?".into()).join(" "),config.cleanup(target)?));
        }
    }
    main.push("match pc >> 14 {".into());
    for bucket in buckets.keys(){
        main.push(format!("{bucket:#x} => chunk_{bucket:06x}::execute(r, m, next_pc, stop),"));
    }
    // Chunks are independent; each worker owns its Capstone decoder.
    let mut tasks:Vec<_>=buckets.into_iter().collect();
    // Start the largest chunks first so small chunks fill the remaining slots.
    tasks.sort_by_key(|(_,addresses)|std::cmp::Reverse(addresses.len()));
    if !tasks.is_empty(){
        let workers=workers.max(1).min(tasks.len());
        let next=std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope|->Result<()>{
            let handles:Vec<_>=(0..workers).map(|_|{
                let (tasks,next)=(&tasks,&next);
                scope.spawn(move||->Result<Files>{
                    let mut decoder=Decoder::with_details()?;
                    let mut chunks=Files::new();
                    loop{
                        let i=next.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
                        let Some((bucket,addresses))=tasks.get(i)else{break;};
                        chunks.insert(format!("startup_lifted/chunk_{bucket:06x}.rs"),
                            render_chunk(mapped,config,&mut decoder,addresses)?);
                    }
                    Ok(chunks)
                })
            }).collect();
            for handle in handles{
                files.extend(handle.join().map_err(|_|"startup emission worker panicked")??);
            }
            Ok(())
        })?;
    }
    main.extend(lines!["_ => Ok(Dispatch::Miss),","}","}"]);
    let mut header=String::from("pub(super) const PE_HEADERS: &[u8] = &[");
    for (i,b) in mapped.headers().iter().enumerate(){if i!=0{header.push(',');}write!(header,"{b}").unwrap();}
    header.push_str("];");
    main.push(header);
    main.push(format!("#[cfg(oldframe_native_remill)]\npub(super) const EXECUTABLE_SHA256: &str = {digest:?};"));
    main.push(format!("pub(super) const IMPORT_SLOTS: &[u32] = &[{}];",config.imports.keys().map(|slot|format!("{slot:#x}")).collect::<Vec<_>>().join(",")));
    main.extend(lines!["pub(super) const IMAGE_DATA: &[u8] = include_bytes!(\"startup_data.bin\");",
        "pub(super) const DATA_RANGES: &[(u32, usize, usize)] = &["]);
    let mut data=Vec::new();
    for section in mapped.sections()?{
        if section.executable||section.size==0{continue;}
        if section.body.len()!=section.size{return Err(format!("truncated startup data section at {:#x}",section.start));}
        main.push(format!("({:#x}, {}, {}),",section.start,data.len(),section.size));
        data.extend_from_slice(section.body);
    }
    let executable_sections=mapped.sections()?.into_iter().filter(|section|section.executable).collect::<Vec<_>>();
    let mut literal_tables=BTreeMap::new();
    let mut decoder=Decoder::with_details()?;
    for (&pc,targets) in &config.indirect_targets{
        if !config.addresses.contains(&pc){continue;}
        let Some(insn)=decoder.decode_detail(mapped.address_bytes(pc),pc)? else{continue;};
        if !matches!(insn.mnemonic.as_str(),"call"|"jmp")||insn.address_size!=4{continue;}
        for operand in &insn.operands{
            let OperandKind::Memory{segment,base,index,scale,disp}=&operand.kind else{continue;};
            if operand.size!=4||!segment.is_empty()||!base.is_empty()||index.is_empty()||*scale!=4||*disp<0{continue;}
            let start=*disp as u64;
            let length=targets.len().checked_mul(4).ok_or("literal target table size overflow")?;
            if !executable_sections.iter().any(|section|section.start<=start&&start+length as u64<=section.start+section.size as u64){continue;}
            let body=mapped.exact_body(start,start+length as u64)
                .ok_or_else(||format!("truncated executable literal target table at {start:#x}"))?;
            let target_set=targets.iter().copied().collect::<BTreeSet<_>>();
            if !body.chunks_exact(4).all(|word|target_set.contains(&u64::from(u32::from_le_bytes(word.try_into().unwrap())))){
                return Err(format!("executable literal target table at {start:#x} contains an unadmitted target"));
            }
            literal_tables.insert(start,body.to_vec());
        }
    }
    for (start,body) in literal_tables{
        main.push(format!("({start:#x}, {}, {}),",data.len(),body.len()));
        data.extend_from_slice(&body);
    }
    main.push("];".into());
    files.insert("startup_lifted.rs".into(),finish(main));
    files.insert("startup_data.bin".into(),data);
    Ok(files)
}

/// Add observation only at the dispatcher boundary; historical emission parity is checked before this step.
pub fn instrument_dispatch(files:&mut Files)->Result<()>{
    let main=files.get_mut("startup_lifted.rs").ok_or("missing startup dispatcher")?;
    let text=std::str::from_utf8(main).map_err(|e|e.to_string())?;
    let marker="if pc == 0x401140 &&";
    if text.matches(marker).count()!=1{return Err("unexpected startup dispatcher observation point".into());}
    *main=text.replacen(marker,&format!("m.observe_dispatch_state(pc, &r);\n{marker}"),1).into_bytes();
    Ok(())
}

/// Keep historical emission parity separate from production-only runtime
/// optimizations, just as with dispatch observation.
pub fn instrument_production(files:&mut Files,image:&[u8],config:&Config)->Result<()>{
    let mapped=FileMappings::new(image)?;
    instrument_production_mapped(files,&mapped,config)
}

pub(crate) fn instrument_production_mapped(files:&mut Files,mapped:&FileMappings<'_>,config:&Config)->Result<()>{
    let main=files.get_mut("startup_lifted.rs").ok_or("missing startup dispatcher")?;
    let text=std::str::from_utf8(main).map_err(|error|error.to_string())?;
    let original=format!("for _ in 0..{} {{",config.budget);
    let loop_text=format!("let budget = if m.production {{ super::production_startup_budget({})? }} else {{ {} }};\nlet mut remaining = budget;\nlet mut checkpoints = Vec::new();\nlet mut next_checkpoint = 1048576;\nwhile remaining != 0 {{\nif m.production && budget - remaining >= next_checkpoint {{\ncheckpoints.push((budget - remaining, pc, r.eax, r.ecx, r.esp));\nnext_checkpoint = budget - remaining + 1048576;\n}}\nremaining -= 1;",config.budget,config.budget);
    let original_error="} Err(format!(\"startup execution budget exceeded at {pc:#x}\"))";
    let expanded_error="} if m.production {\nfor (steps, site, eax, ecx, esp) in checkpoints { eprintln!(\"Production checkpoint: {steps} dispatches; pc={site:#010x} eax={eax:#010x} ecx={ecx:#010x} esp={esp:#010x}\"); }\nif let Some(stack) = m.bytes.get(r.esp as usize..) {\nlet words = stack.chunks_exact(4).take(8).map(|word| format!(\"{:#010x}\", u32::from_le_bytes(word.try_into().unwrap()))).collect::<Vec<_>>();\neprintln!(\"Production stack: {}\", words.join(\" \"));\n}\n} Err(format!(\"startup execution budget exceeded at {pc:#x} after {budget} dispatches; eax={:#010x} ebx={:#010x} ecx={:#010x} edx={:#010x} esi={:#010x} edi={:#010x} esp={:#010x} ebp={:#010x}\", r.eax,r.ebx,r.ecx,r.edx,r.esi,r.edi,r.esp,r.ebp))";
    let dispatch="let dispatch = dispatch_one(m, r, &mut pc, stop)?;";
    if text.matches(&original).count()!=1||text.matches(original_error).count()!=1||text.matches(dispatch).count()!=1{
        return Err("unexpected production dispatcher structure".into());
    }
    let mut text=text.replacen(&original,&loop_text,1).replacen(original_error,expanded_error,1);
    // Exact bytes and discovered instruction boundaries are required.
    if [0xe14261,0xe14263,0xe14265,0xe14268,0xe1426a,0xe1426c].iter().all(|pc|config.addresses.contains(pc)) &&
        mapped.exact_body(0xe14261,0xe1426c)==Some(&[0x8b,0x32,0x89,0x30,0x83,0xc0,0x04,0x3b,0xc1,0x75,0xf5][..]){
        let shortcut="if m.production && pc == 0xe14261 && !(0xe14261..0xe1426c).contains(&stop) {\nif let Some(steps) = m.repeat_dword_fill(&mut *r, remaining + 1) {\nremaining -= steps - 1;\npc = 0xe1426c;\ncontinue;\n}\n}\n";
        text=text.replacen(dispatch,&format!("{shortcut}{dispatch}"),1);
    }
    let comparison="\
#[cfg(oldframe_native_remill)]\n\
if m.production {\n\
    if let Some(native) = super::remill_native::execute(pc, stop, remaining + 1, r, EXECUTABLE_SHA256)? {\n\
        let start = pc;\n\
        for i in 0..native.steps {\n\
            if i != 0 { m.observe_dispatch_state(pc, r); }\n\
            if !matches!(dispatch_one(m, r, &mut pc, stop)?, Dispatch::Continue) {\n\
                return Err(format!(\"native Remill block {start:#x} lacks complete Rust dispatch coverage\"));\n\
            }\n\
        }\n\
        native.verify(pc, r)?;\n\
        m.production_native_blocks += 1;\n\
        remaining -= native.steps - 1;\n\
        continue;\n\
    }\n\
}\n";
    text=text.replacen(dispatch,&format!("{comparison}{dispatch}"),1);
    *main=text.into_bytes();
    Ok(())
}

pub fn write_files(output:&Path,files:&Files)->std::io::Result<usize>{
    let mut changed=0;
    for (name,data) in files{
        let path=output.join(name);
        if crate::file_matches(&path,data){continue;}
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path,data)?;
        changed+=1;
    }
    let chunks=output.join("startup_lifted");
    if chunks.is_dir(){
        for entry in fs::read_dir(chunks)?{
            let entry=entry?;
            let name=entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("chunk_")&&name.ends_with(".rs")&&!files.contains_key(&format!("startup_lifted/{name}")){
                fs::remove_file(entry.path())?;
            }
        }
    }
    Ok(changed)
}

fn mismatch(name:&str,original:&[u8],data:&[u8])->String{
    let offset=original.iter().zip(data).position(|(a,b)|a!=b).unwrap_or(original.len().min(data.len()));
    let line=original[..offset].iter().filter(|&&b|b==b'\n').count()+1;
    let mut message=format!("startup emission mismatch: {name}, byte {offset}, line {line}");
    if name.ends_with(".rs"){
        for (label,bytes) in [("Reference",original),("Rust",data)]{
            let text=String::from_utf8_lossy(bytes);
            let lines:Vec<_>=text.lines().collect();
            let index=line.saturating_sub(1).min(lines.len());
            let start=(0..index).rev().find(|&i|lines[i].contains("=> { // ")).unwrap_or(index.saturating_sub(2));
            message.push_str(&format!("\n{label}:"));
            for (i,text) in lines.iter().enumerate().take((index+3).min(lines.len())).skip(start.max(index.saturating_sub(12))){
                message.push_str(&format!("\n  {}: {text}",i+1));
            }
        }
    }else{
        message.push_str(&format!(" (Reference {} bytes, Rust {} bytes)",original.len(),data.len()));
    }
    message
}

pub fn compare_files(reference:&Path,files:&Files)->Result<()>{
    let mut mismatches=Vec::new();
    let mut count=0;
    for (name,data) in files{
        let original=fs::read(reference.join(name)).map_err(|e|format!("{name}: {e}"))?;
        if original.as_slice()!=data.as_slice()&&!(name.ends_with(".rs")&&crate::generated_source_matches(&original,data)){
            count+=1;
            if mismatches.len()<8{mismatches.push(mismatch(name,&original,data));}
        }
    }
    if count!=0{
        return Err(format!("{} generated file(s) differ:\n{}",count,mismatches.join("\n\n")));
    }
    for entry in fs::read_dir(reference.join("startup_lifted")).map_err(|e|e.to_string())?{
        let name=entry.map_err(|e|e.to_string())?.file_name().to_string_lossy().into_owned();
        if name.starts_with("chunk_")&&name.ends_with(".rs")&&!files.contains_key(&format!("startup_lifted/{name}")){
            return Err(format!("missing generated chunk: {name}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn mismatch_shows_both_instruction_bodies(){
        let text=mismatch("chunk.rs",b"0x401000 => { // mov eax, 1\nr.eax = 1;\n},\n",b"0x401000 => { // mov eax, 1\nr.eax = 2;\n},\n");
        assert!(text.contains("line 2"));
        assert!(text.contains("Reference:"));
        assert!(text.contains("Rust:"));
        assert!(text.contains("r.eax = 1;"));
        assert!(text.contains("r.eax = 2;"));
    }

    #[test]
    fn exact_fixture_import_and_native_chunk_rendering(){
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x206].copy_from_slice(&[0xe8,0xfb,0x0f,0,0,0xc3]);
        image[0x19c..0x1a0].copy_from_slice(&0x20000000u32.to_le_bytes());
        let mut config:Config=serde_json::from_value(serde_json::json!({"executable_sha256":format!("{:x}",Sha256::digest(&image)),
            "addresses":[0x401000,0x401005],"entry":0x401000,"budget":100,"imports":{"4202496":2},
            "fixture_imports":{"4202752":0},"cdecl":[4202496],"production_roots":[4202752],
            "indirect_targets":{},"indirect_imports":{},"indirect_expected":{},"indirect_variants":{},
            "u64_div":[],"x87_i64":[]})).unwrap();
        assert!(use_discovery(&mut config,&serde_json::json!({"addresses":[0x401000]}),&serde_json::json!({"addresses":[]})).is_err());
        use_discovery(&mut config,&serde_json::json!({"addresses":[0x401000]}),&serde_json::json!({"addresses":[0x401005]})).unwrap();
        let files=render(&image,&config).unwrap();
        assert_eq!(files,render_with_workers(&image,&config,1).unwrap());
        let main=std::str::from_utf8(&files["startup_lifted.rs"]).unwrap();
        assert!(main.contains("if !m.production && pc == 0x402100"));
        assert!(main.contains("pub(super) fn step_state("));
        assert!(main.contains("dispatch_one(m, r, pc, stop)?"));
        assert!(main.contains("chunk_000100::execute(r, m, next_pc, stop)"));
        let chunk=std::str::from_utf8(&files["startup_lifted/chunk_000100.rs"]).unwrap();
        assert!(chunk.contains("r.eax = m.import(0x402000, r.esp + 4, r.ecx)?;\nr.esp += 4;"));
        assert!(files["startup_data.bin"].is_empty());
        let mut instrumented=files.clone();
        instrument_production(&mut instrumented,&image,&config).unwrap();
        let main=std::str::from_utf8(&instrumented["startup_lifted.rs"]).unwrap();
        assert!(main.contains("super::production_startup_budget(100)"));
        assert!(main.contains("after {budget} dispatches"));
        assert!(main.contains("Production checkpoint:"));
        assert!(main.contains("Production stack:"));
        assert!(main.contains("take(8)"));
        assert!(!main.contains("repeat_dword_fill"));
        assert_eq!(files["startup_lifted/chunk_000100.rs"],instrumented["startup_lifted/chunk_000100.rs"]);
        // Extend the executable section to cover a second dispatcher bucket.
        image.resize(0x4200,0);
        image[0x188..0x18c].copy_from_slice(&0x4000u32.to_le_bytes());
        image[0x3200]=0xc3;
        config.executable_sha256=format!("{:x}",Sha256::digest(&image));
        config.addresses.insert(0x404000);
        let serial=render_with_workers(&image,&config,1).unwrap();
        assert!(serial.contains_key("startup_lifted/chunk_000101.rs"));
        assert_eq!(serial,render_with_workers(&image,&config,4).unwrap());
        let mut decoder=Decoder::with_details().unwrap();
        config.preserve_eax.insert(0x402000);
        config.compare_ecx_memory.insert(0x402000,0x403000);
        let call=decoder.decode_detail(&[0xe8,0xfb,0x0f,0,0],0x401000).unwrap().unwrap();
        let body=lower(&config,0x401000,&call).unwrap().join("\n");
        assert!(body.contains("m.import(0x402000, r.esp + 4, r.ecx)?;"));
        assert!(!body.contains("r.eax = m.import"));
        assert!(body.contains("let rhs = m.read32(0x403000);"));
        assert!(body.contains("r.overflow = ((lhs ^ rhs) & (lhs ^ result) & 0x80000000) != 0;"));
        config.imports.insert(0x10a7128,1);
        config.indirect_targets.insert(0x41d075,vec![0x10a7128]);
        let call = decoder.decode_detail(&[0xff,0x15,0x28,0x71,0x0a,0x01],0x41d075).unwrap().unwrap();
        let body = lower(&config,0x41d075,&call).unwrap().join("\n");
        assert!(body.contains("m.import(0x10a7128, r.esp + 4, r.ecx)?"));
        assert!(body.contains("r.esp += 8;"));
        assert!(body.contains("pc = 0x41d07b;"));
        assert!(!body.contains("unresolved indirect call"));
        let tail=decoder.decode_detail(&[0xff,0x25,0,0x20,0x40,0],0x401000).unwrap().unwrap();
        let body=lower(&config,0x401000,&tail).unwrap().join("\n");
        assert!(body.contains("m.import(0x402000, r.esp + 4, r.ecx)?;"));
        assert!(body.contains("pc = m.read32(r.esp);"));
        assert!(body.contains("r.esp += 4;"));
        assert!(!body.contains("r.esp -= 4"));
        assert!(!body.contains("r.eax = m.import"));
        config.indirect_targets.insert(0x401000,vec![0x401005,0x402000]);
        let jump=decoder.decode_detail(&[0xff,0xe0],0x401000).unwrap().unwrap();
        let body=lower(&config,0x401000,&jump).unwrap().join("\n");
        assert!(body.contains("let target = r.eax;"));
        assert!(body.contains("0x401005 => { pc = target; }"));
        assert!(body.contains("0x402000 => { m.import(target"));
        assert!(body.contains("let rhs = m.read32(0x403000);"));
        assert!(!body.contains("r.eax = m.import"));
        assert!(body.contains("unresolved indirect jump at 0x401000: target"));
        assert!(!body.contains("r.esp -= 4"));
        for bytes in [&[0xff,0xd0][..],&[0xe9,0xfb,0x0f,0,0][..]]{
            let insn=decoder.decode_detail(bytes,0x401000).unwrap().unwrap();
            let code=lower(&config,0x401000,&insn).unwrap().join("\n");
            assert!(code.contains("m.import("));
            assert!(code.contains("let rhs = m.read32(0x403000);"));
            assert!(!code.contains("r.eax = m.import"));
        }
        config.indirect_targets.remove(&0x401000);
        config.indirect_imports.insert(0x401000,0x402000);
        config.indirect_variants.insert(0x401000,vec![(0x402000,0x402000)]);
        let call=decoder.decode_detail(&[0xff,0xd0],0x401000).unwrap().unwrap();
        let body=lower(&config,0x401000,&call).unwrap().join("\n");
        assert!(body.contains("let rhs = m.read32(0x403000);"));
        assert!(!body.contains("r.eax = m.import"));
        config.preserve_eax.remove(&0x402000);
        config.compare_ecx_memory.remove(&0x402000);
        let body=lower(&config,0x401000,&call).unwrap().join("\n");
        assert!(body.contains("r.eax = m.import"));
        assert!(!body.contains("let rhs = m.read32(0x403000);"));
        for bytes in [&[0xf2,0xae][..],&[0xf3,0xab][..]]{
            let insn=decoder.decode_detail(bytes,0x401000).unwrap().unwrap();
            let code=lower(&config,0x401000,&insn).unwrap().join("\n");
            assert!(code.contains("r.ecx -= 1;"));
            assert!(code.contains("pc = 0x401002;"));
            assert!(!code.contains("while "));
            assert!(!code.contains("for _"));
        }
    }

    #[test]
    fn absolute_guest_import_slots_and_computed_branches_remain_distinct(){
        let mut decoder=Decoder::with_details().unwrap();
        let config:Config=serde_json::from_value(serde_json::json!({"executable_sha256":"fixture",
            "addresses":[],"entry":0x401000,"budget":100,"imports":{"4026535936":1,"4202496":2},
            "fixture_imports":{},"cdecl":[],"production_roots":[],"indirect_targets":{},"indirect_imports":{},
            "indirect_expected":{},"indirect_variants":{},"u64_div":[],"x87_i64":[]})).unwrap();
        for opcode in [0x15,0x25]{
            let mut insn=decoder.decode_detail(&[0xff,opcode,0,0x10,0,0xf0],0x401000).unwrap().unwrap();
            let OperandKind::Memory{disp,..}=&mut insn.operands[0].kind else{panic!("expected memory operand");};
            *disp=i64::from(0xf0001000u32 as i32);
            let body=lower(&config,0x401000,&insn).unwrap().join("\n");
            assert!(body.contains("m.import(0xf0001000, r.esp + 4, r.ecx)?"));
            assert!(!body.contains("ffffffff"));
        }
        // A displacement coinciding with an IAT slot is not an absolute import.
        let insn=decoder.decode_detail(&[0xff,0x90,0,0x20,0x40,0],0x401000).unwrap().unwrap();
        assert!(lower(&config,0x401000,&insn).unwrap_err().contains("unresolved indirect call"));
        let mut jump=decoder.decode_detail(&[0xe9,0,0,0,0],0x401000).unwrap().unwrap();
        jump.operands[0].kind=OperandKind::Immediate(i64::from(0xf0002000u32 as i32));
        assert_eq!(lower(&config,0x401000,&jump).unwrap(),vec!["pc = 0xf0002000;"]);
    }

    #[test]
    fn unchanged_generated_files_keep_mtime_and_stale_chunks_are_removed(){
        let output=crate::test_scratch("oldframe-startup-write-test");

        let mut files=Files::from([("startup_lifted/chunk_000100.rs".to_owned(),b"first\n".to_vec())]);
        assert_eq!(write_files(&output,&files).unwrap(),1);
        let file=output.join("startup_lifted/chunk_000100.rs");
        let timestamp=fs::metadata(&file).unwrap().modified().unwrap();
        assert_eq!(write_files(&output,&files).unwrap(),0);
        assert_eq!(fs::metadata(&file).unwrap().modified().unwrap(),timestamp);
        files.insert("startup_lifted/chunk_000100.rs".to_owned(),b"second\n".to_vec());
        assert_eq!(write_files(&output,&files).unwrap(),1);
        assert_eq!(fs::read(&file).unwrap(),b"second\n");
        files.clear();
        write_files(&output,&files).unwrap();
        assert!(!file.exists());

    }
}
