//! Select bounded bridge candidates using original bytes, exact IR and audited COFF objects.
use crate::{executable_gaps::Decoder,ir_probe::{gpr,REGISTERS,XMM_REGISTERS},pe::FileMappings,
    remill_link_dependencies::{guest_address,category},semantic::{self,Instruction,OperandKind},
    winapi_abi::library_name};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const SYNTHETIC:u64=0x401000;
const CALL:u64=0x402000;
const CALLEE:u64=0x403000;
const MISSING:&str="___remill_missing_block";
const RESERVED:[u64;3]=[SYNTHETIC,CALL,CALLEE];

fn digest(bytes:&[u8])->String {format!("{:x}",Sha256::digest(bytes))}
fn hex(bytes:&[u8])->String {bytes.iter().map(|b|format!("{b:02x}")).collect()}
fn number(v:&Value,key:&str)->u64 {v[key].as_u64().unwrap()}
fn bounds(v:&Value)->(u64,u64) {(number(v,"start"),number(v,"end"))}
fn names(v:&Value)->BTreeSet<&str> {v.as_array().unwrap().iter().map(|v|v.as_str().unwrap()).collect()}
fn compiled(v:&Value)->bool {matches!(v["status"].as_str(),Some("compiled"|"reused"))}
pub(crate) fn helpers(name:&str)->bool {
    if matches!(name,MISSING|"___remill_undefined_8"|"__fltused"){return true;}
    for prefix in ["___remill_read_memory_","___remill_write_memory_"]{
        if let Some(width)=name.strip_prefix(prefix){return matches!(width,"8"|"16"|"32"|"64"|"f32");}
    }
    name.strip_prefix("___remill_flag_computation_").is_some_and(|v|matches!(v,"carry"|"overflow"|"sign"|"zero"))
}
fn sse(op:&str)->bool {
    matches!(op,"movaps"|"movups"|"movapd"|"movupd"|"movdqa"|"movdqu"|"movd"|"movq"|
        "movss"|"movsd"|"movlpd"|"movhpd"|"movlps"|"movhps"|"movhlps"|"movlhps"|
        "xorps"|"xorpd"|"pxor"|"andps"|"andpd"|"pand"|"andnps"|"andnpd"|"pandn"|
        "orps"|"orpd"|"por"|"shufps"|"shufpd"|"pshufd"|"pshuflw"|"pshufhw"|
        "unpcklps"|"unpckhps"|"unpcklpd"|"unpckhpd"|"punpcklbw"|"punpckhbw"|
        "punpcklwd"|"punpckhwd"|"punpckldq"|"punpckhdq"|"punpcklqdq"|"punpckhqdq"|
        "movmskps"|"movmskpd"|"pmovmskb")
}
fn register_name(name:&str)->bool {gpr(name)||XMM_REGISTERS.contains(&name)}
fn has_xmm(insn:&Instruction)->bool {
    insn.operands.iter().any(|arg|matches!(&arg.kind,OperandKind::Register(name) if XMM_REGISTERS.contains(&name.as_str())))
}
fn register_instruction(insn:&Instruction)->bool {
    let op=insn.mnemonic.as_str();
    if insn.address_size!=4 || !(sse(op)||matches!(op,"mov"|"movzx"|"movsx"|"lea"|"not"|"xchg"|"bswap"|"nop")) {return false;}
    if op=="bswap" && insn.operands.first().is_none_or(|v|v.size!=4){return false;}
    if sse(op)&&!has_xmm(insn){return false;}
    insn.operands.iter().all(|arg|match &arg.kind {
        OperandKind::Register(name)=>register_name(name),
        OperandKind::Immediate(_)=>true,
        OperandKind::Memory{segment,..}=>matches!(op,"lea"|"nop")&&segment.is_empty(),
        _=>false,
    })
}

struct Decoded {pc:u64,instruction:Instruction,writes:Vec<String>}

fn decode_all(decoder:&mut Decoder,body:&[u8],start:u64)->Result<Option<Vec<Decoded>>> {
    if body.is_empty(){return Ok(None);}
    let mut offset=0;
    let mut rows=Vec::new();
    while offset<body.len(){
        let pc=start+offset as u64;
        let Some(instruction)=decoder.decode_detail(&body[offset..],pc)? else{return Ok(None);};
        offset+=instruction.size;
        let writes=decoder.written_registers()?;
        rows.push(Decoded{pc,instruction,writes});
    }
    Ok(Some(rows))
}

fn register_only(rows:&[Decoded])->bool {rows.iter().all(|row|register_instruction(&row.instruction))}

// Additional independently auditable original blocks for native-host
// migration. These operations have defined arithmetic flags (INC/DEC retain
// CF); exclude logical/shift/multiply forms with undefined flag results.
fn arithmetic_opcode(insn:&Instruction)->bool{
    insn.address_size==4 && matches!(insn.mnemonic.as_str(),"add"|"adc"|"sub"|"sbb"|"cmp"|"inc"|"dec"|"neg")
}

fn register_arithmetic(insn:&Instruction)->bool{
    arithmetic_opcode(insn) &&
        !insn.operands.is_empty() &&
        insn.operands.iter().all(|arg|matches!(arg.size,1|2|4)&&match &arg.kind{
            OperandKind::Register(name)=>gpr(name),
            OperandKind::Immediate(_)=>true,
            _=>false,
        })
}

fn expanded_register_only(rows:&[Decoded])->bool{
    rows.iter().any(|row|register_arithmetic(&row.instruction))&&
        rows.iter().all(|row|register_instruction(&row.instruction)||register_arithmetic(&row.instruction))
}

fn bounded_memory(rows:&[Decoded])->Option<Value> {
    if rows.len()!=1 {return None;}
    let insn=&rows[0].instruction;
    let op=insn.mnemonic.as_str();
    if insn.address_size!=4 || !(op=="mov"||sse(op)) || sse(op)&&!has_xmm(insn){return None;}
    single_memory_operand(insn)
}

fn full_gpr(name:&str)->Option<&'static str>{
    Some(match name{
        "eax"|"ax"|"al"|"ah"=>"eax","ecx"|"cx"|"cl"|"ch"=>"ecx",
        "edx"|"dx"|"dl"|"dh"=>"edx","ebx"|"bx"|"bl"|"bh"=>"ebx",
        "esp"|"sp"=>"esp","ebp"|"bp"=>"ebp","esi"|"si"=>"esi","edi"|"di"=>"edi",
        _=>return None,
    })
}

fn scalar_memory_operand(insn:&Instruction)->Option<Value>{
    if !(arithmetic_opcode(insn)||insn.mnemonic=="mov"&&insn.address_size==4)||
        !insn.operands.iter().all(|arg|matches!(arg.size,1|2|4)&&match &arg.kind{
            OperandKind::Register(name)=>gpr(name),
            OperandKind::Immediate(_)|OperandKind::Memory{..}=>true,
            _=>false,
        }){return None;}
    single_memory_operand(insn)
}

fn single_memory_operand(insn:&Instruction)->Option<Value>{
    let op=insn.mnemonic.as_str();
    let mut result=None;
    for arg in &insn.operands{
        match &arg.kind{
            OperandKind::Register(name) if register_name(name)=>{},
            OperandKind::Immediate(_)=>{},
            OperandKind::Memory{segment,base,index,disp,..} if segment.is_empty()&&index.is_empty()
                && REGISTERS.contains(&base.as_str())&&matches!(arg.size,1|2|4|8|16)&&result.is_none()=>{
                result=Some(json!({"base":base,"disp":disp,"aligned":sse(op)}));
            }
            _=>return None,
        }
    }
    result
}

fn native_leaf(root:u64,blocks:&[Value],body:&[u8],rows:&[Decoded])->Option<Value>{
    if blocks.len()!=1||body.is_empty()||body.len()>64{return None;}
    let block=&blocks[0];
    let ir=block[4].as_array()?;
    if block[0]!=root||block[1]!=root+body.len() as u64||block[2]!="fully_supported"||
        !block[3].as_array()?.is_empty()||ir.is_empty()||rows.len()!=ir.len(){return None;}
    let last=rows.last()?;
    let cleanup=ir.last()?[2][1].as_u64()?;
    if ir.last()?[2][0]!="ret"||last.instruction.mnemonic!="ret"||cleanup>32||cleanup%4!=0||
        !matches!(body[(last.pc-root) as usize],0xc2|0xc3){return None;}
    let mut lines=Vec::new();
    let mut memory=Value::Null;
    for (i,(row,ir)) in rows.iter().zip(ir).enumerate(){
        let insn=&row.instruction;
        if ir[0]!=row.pc||ir[1]!=insn.size{return None;}
        if i+1==rows.len(){
            let pop=match insn.operands.first().map(|v|&v.kind){None=>0,Some(OperandKind::Immediate(v))=>*v as u64,_=>return None};
            if pop!=cleanup{return None;}
            break;
        }
        let op=insn.mnemonic.as_str();
        if insn.address_size!=4||ir[2][0]!="rust"||!matches!(op,"mov"|"movzx"|"movsx"|"lea"|"not"|"nop"|"cdq"){return None;}
        if insn.operands.iter().any(|arg|matches!(&arg.kind,OperandKind::Register(name) if !gpr(name)))||
            row.writes.iter().any(|name|matches!(name.as_str(),"esp"|"sp"|"esi"|"si"|"edi"|"di")){return None;}
        for (position,arg) in insn.operands.iter().enumerate(){
            let OperandKind::Memory{segment,base,index,disp,..}=&arg.kind else{continue;};
            if op=="lea"{continue;}
            if rows.len()!=2||position!=1||!matches!(arg.size,1|2|4)||!segment.is_empty()||!index.is_empty()||
                !REGISTERS.contains(&base.as_str())||base=="esp"&&!(0..=96).contains(disp){return None;}
            memory=json!({"base":base,"disp":disp});
        }
        let lowered=semantic::translate(insn,row.pc)?;
        if &ir[2].as_array()?[1..]!=lowered.iter().map(|s|json!(s)).collect::<Vec<_>>().as_slice(){return None;}
        for line in &lowered{
            if ["m.write","m.fs_base","return "].iter().any(|token|line.contains(token)){return None;}
            // Match the reference's r.<field> check without a regex dependency.
            for field in line.split("r.").skip(1).map(|s|s.split(|c:char|!(c.is_ascii_alphanumeric()||c=='_')).next().unwrap()){
                if !REGISTERS.contains(&field){return None;}
            }
        }
        lines.extend(lowered);
    }
    Some(json!({"start":root,"body":hex(body),"lines":lines,"cleanup":cleanup,"memory":memory}))
}

fn original_call(rows:&[Decoded],leaf:&Value)->Option<u64>{
    let mut stack=0i64;
    let mut return_pc=None;
    let mut written=BTreeSet::<String>::new();
    for row in rows{
        let insn=&row.instruction;
        let op=insn.mnemonic.as_str();
        let args=&insn.operands;
        if insn.address_size!=4||insn.prefix.contains(&0x66)&&matches!(op,"call"|"push"|"pop"){return None;}
        if op=="call"{
            if return_pc.is_some()||args.len()!=1||insn.size!=5||
                !matches!(args[0].kind,OperandKind::Immediate(v) if v as u64==number(leaf,"start")){return None;}
            let mem=&leaf["memory"];
            if let Some(base)=mem["base"].as_str(){
                if base!="esp"&&written.contains(base){return None;}
                if base=="esp"&&!(-48..=112).contains(&(stack-4+mem["disp"].as_i64()?)){return None;}
            }
            if !(-48..=112).contains(&(stack-4)){return None;}
            return_pc=Some(row.pc+insn.size as u64);
            stack+=leaf["cleanup"].as_i64()?;
            continue;
        }
        if matches!(op,"push"|"pop"){
            if args.len()!=1||args[0].size!=4{return None;}
            match &args[0].kind{
                OperandKind::Register(name) if REGISTERS.contains(&name.as_str())=>{
                    if op=="pop"{
                        if matches!(name.as_str(),"esp"|"esi"){return None;}
                        written.insert(name.clone());
                    }
                }
                OperandKind::Immediate(_) if op=="push"=>{},
                _=>return None,
            }
            let offset=if op=="push"{stack-4}else{stack};
            if !(-48..=112).contains(&offset){return None;}
            stack+=if op=="push"{-4}else{4};
            continue;
        }
        if !register_instruction(insn){return None;}
        for name in &row.writes{
            if matches!(name.as_str(),"esp"|"sp"|"esi"|"si"){return None;}
            for full in REGISTERS{
                if name.as_str()==full||name.as_str()==&full[1..]||matches!(full,"eax"|"ebx"|"ecx"|"edx")&&
                    (name==&format!("{}l",&full[1..2])||name==&format!("{}h",&full[1..2])){
                    written.insert(full.to_owned());
                }
            }
        }
    }
    return_pc
}

fn straight_call(rows:&[Decoded],leaf:&Value)->Option<u64>{
    let mut return_pc=None;
    for row in rows{
        let insn=&row.instruction;
        let op=insn.mnemonic.as_str();
        if insn.address_size!=4||matches!(op,"ret"|"retf"|"iret"|"loop"|"loope"|"loopne")||op.starts_with('j'){return None;}
        if op=="call"{
            if return_pc.is_some()||insn.operands.len()!=1||insn.size!=5||
                !matches!(insn.operands[0].kind,OperandKind::Immediate(v) if v as u64==number(leaf,"start")){return None;}
            return_pc=Some(row.pc+insn.size as u64);
        }
        for arg in &insn.operands{
            if let OperandKind::Memory{segment,base,index,disp,..}=&arg.kind{
                if op!="lea"&&(!segment.is_empty()||!index.is_empty()||!REGISTERS.contains(&base.as_str())||!(-96..=96).contains(disp)){return None;}
            }
        }
    }
    return_pc
}

fn flag_mask(rows:&[Decoded])->u32{
    if rows.iter().any(|row|matches!(row.instruction.mnemonic.as_str(),"mul"|"imul")){0xc01}else{0xcd5}
}

fn shard_leaves(mapped:&FileMappings<'_>,ir:&Path,manifest:&Value,shard:&str,addresses:&BTreeSet<u64>,
    decoder:&mut Decoder)->Result<Vec<Value>>{
    let Some(meta)=manifest["shard_inputs"].get(shard) else{return Ok(Vec::new());};
    let functions=crate::ir_shards::read_selected::<Vec<Value>>(&ir.join(shard),meta,addresses)?;
    let mut leaves=Vec::new();
    for (root,blocks) in functions{
        if blocks.len()!=1||blocks[0][0]!=root{continue;}
        let end=blocks[0][1].as_u64().ok_or("missing native block end")?;
        if end<=root||end-root>64{continue;}
        let Some(body)=mapped.exact_body(root,end) else{continue;};
        let Some(rows)=decode_all(decoder,body,root)? else{continue;};
        if let Some(leaf)=native_leaf(root,&blocks,body,&rows){leaves.push(leaf);}
    }
    Ok(leaves)
}

fn leaves(mapped:&FileMappings<'_>,objects:&[Value],ir:&Path,manifest:&Value,decoder:&mut Decoder)->Result<Vec<Value>>{
    let symbols=|field:&str|->BTreeSet<&str>{
        objects.iter().filter(|row|compiled(row)).flat_map(|row|
            row[field].as_array().unwrap().iter().map(|value|value.as_str().unwrap())).collect()
    };
    let defined=symbols("defined_symbols");
    let undefined=symbols("undefined_symbols");
    let mut wanted=BTreeMap::<String,BTreeSet<u64>>::new();
    // Decode each distinct undefined symbol once instead of once per referencing object.
    for &symbol in undefined.difference(&defined){
        if !symbol.starts_with("_sub_"){continue;}
        if let Some(pc)=guest_address(symbol).filter(|pc|!RESERVED.contains(pc)){
            wanted.entry(format!("shard_{:04x}.json",pc>>16)).or_default().insert(pc);
        }
    }
    let wanted:Vec<_>=wanted.into_iter().collect();
    let workers=crate::available_workers().min(wanted.len());
    let mut leaves=Vec::new();
    if workers<=1{
        for (shard,addresses) in &wanted{
            leaves.extend(shard_leaves(mapped,ir,manifest,shard,addresses,decoder)?);
        }
    }else{
        use std::sync::atomic::{AtomicUsize,Ordering};
        let cursor=AtomicUsize::new(0);
        std::thread::scope(|scope|->Result<()>{
            let handles:Vec<_>=(0..workers).map(|_|{
                let (cursor,wanted)=(&cursor,&wanted);
                scope.spawn(move||->std::result::Result<Vec<Value>,String>{
                    let mut decoder=Decoder::with_details().map_err(|error|error.to_string())?;
                    let mut rows=Vec::new();
                    loop{
                        let index=cursor.fetch_add(1,Ordering::Relaxed);
                        let Some((shard,addresses))=wanted.get(index)else{break;};
                        rows.extend(shard_leaves(mapped,ir,manifest,shard,addresses,&mut decoder)
                            .map_err(|error|error.to_string())?);
                    }
                    Ok(rows)
                })
            }).collect();
            for handle in handles{leaves.extend(handle.join().map_err(|_|"bridge leaf worker panicked")??);}
            Ok(())
        })?;
    }
    leaves.sort_by_key(|row|(row["lines"].as_array().unwrap().is_empty(),number(row,"start")));
    Ok(leaves)
}

/// Validate exactly one indexed leaf, independently of the current Remill dependency shortlist.
pub fn select_leaf(image:&[u8],ir:&Path,root:u64)->Result<Value>{
    if RESERVED.contains(&root){return Err("leaf collides with reserved synthetic probe address".into());}
    let manifest:Value=serde_json::from_slice(&fs::read(ir.join("manifest.json"))?)?;
    crate::translation_ir::validate_manifest(&manifest,&digest(image))?;
    let name=format!("shard_{:04x}.json",root>>16);
    let meta=manifest["shard_inputs"].get(&name).ok_or("no IR shard for requested leaf")?;
    let functions=crate::ir_shards::read_selected::<Vec<Value>>(&ir.join(&name),meta,&BTreeSet::from([root]))?;
    let (_,blocks)=functions.first().ok_or("requested address is not a generated function entry")?;
    if blocks.len()!=1||blocks[0][0]!=root{return Err("requested function is not a single-entry leaf".into());}
    let end=blocks[0][1].as_u64().ok_or("missing native block end")?;
    if end<=root||end-root>64{return Err("requested function is outside the bounded leaf size".into());}
    let mapped=FileMappings::new(image)?;
    let body=mapped.exact_body(root,end).ok_or("requested leaf is not mapped")?;
    let rows=decode_all(&mut Decoder::with_details()?,body,root)?.ok_or("requested leaf cannot be fully decoded")?;
    let leaf=native_leaf(root,blocks,body,&rows).ok_or("requested leaf does not meet the bounded native ABI and memory contract")?;
    Ok(json!({"existing":[],"eligible_native_leaves":[leaf],"native_leaves":[leaf],"original_callers":[],
        "original_caller_selection":{}}))
}

fn artifact(row:&Value,proof:&Value,object_dir:&Path,bitcode_dir:&Path)->Result<(String,String)>{
    let object=object_dir.join(row["object"].as_str().ok_or("missing object")?);
    let bitcode=bitcode_dir.join(proof["bitcode"].as_str().ok_or("missing bitcode")?);
    let mut buffer=[0;65536];
    if !row["object_sha256"].as_str().is_some_and(|hash|
        crate::report_cache::file_digest_matches_buffered(&object,hash,&mut buffer))||
        !proof["artifact_sha256"].as_str().is_some_and(|hash|
            crate::report_cache::file_digest_matches_buffered(&bitcode,hash,&mut buffer)){
        return Err("selected compiled or audited artifact changed".into());
    }
    Ok((library_name(&object),library_name(&bitcode)))
}

/// Select bounded, exact original register-arithmetic prefixes independently
/// of the Remill frontier (which prioritizes unsupported instruction blocks).
/// Each prefix begins at an indexed basic-block start and has no control-flow
/// or data-memory operations. Lift and compare it as its own fallthrough test.
#[derive(Clone,Copy,PartialEq,Eq)]
enum PrefixKind{Arithmetic,MemoryMove,MemoryArithmetic,CompleteRegisterBlock,CompleteMemoryBlock}

pub fn select_original_prefixes(image:&[u8],index:&crate::coverage::Index,selection:&Value,limit:usize)->Result<Vec<Value>>{
    select_prefixes(image,index,selection,limit,PrefixKind::Arithmetic,None)
}

pub fn select_original_memory_prefixes(image:&[u8],index:&crate::coverage::Index,selection:&Value,limit:usize)->Result<Vec<Value>>{
    select_prefixes(image,index,selection,limit,PrefixKind::MemoryMove,None)
}

pub fn select_original_memory_arithmetic_prefixes(image:&[u8],index:&crate::coverage::Index,selection:&Value,limit:usize)->Result<Vec<Value>>{
    select_prefixes(image,index,selection,limit,PrefixKind::MemoryArithmetic,None)
}

pub fn select_original_register_blocks(image:&[u8],index:&crate::coverage::Index,selection:&Value,limit:usize)->Result<Vec<Value>>{
    select_prefixes(image,index,selection,limit,PrefixKind::CompleteRegisterBlock,None)
}

pub fn select_production_register_blocks(image:&[u8],index:&crate::coverage::Index,selection:&Value,limit:usize,addresses:&BTreeSet<u64>)->Result<Vec<Value>>{
    select_prefixes(image,index,selection,limit,PrefixKind::CompleteRegisterBlock,Some(addresses))
}

pub fn select_original_memory_blocks(image:&[u8],index:&crate::coverage::Index,selection:&Value,limit:usize)->Result<Vec<Value>>{
    select_prefixes(image,index,selection,limit,PrefixKind::CompleteMemoryBlock,None)
}

fn select_prefixes(image:&[u8],index:&crate::coverage::Index,selection:&Value,limit:usize,kind:PrefixKind,production:Option<&BTreeSet<u64>>)->Result<Vec<Value>>{
    let complete_memory=kind==PrefixKind::CompleteMemoryBlock;
    let complete=kind==PrefixKind::CompleteRegisterBlock||complete_memory;
    let memory=matches!(kind,PrefixKind::MemoryMove|PrefixKind::MemoryArithmetic);
    if index.executable_sha256!=digest(image){return Err("prefix index belongs to a different executable".into());}
    if limit==0{return Ok(Vec::new());}
    let mapped=FileMappings::new(image)?;
    let mut decoder=Decoder::with_details()?;
    let mut reserved=BTreeSet::from(RESERVED);
    for field in ["existing","original_callers","eligible_native_leaves","original_prefixes"]{
        for row in selection[field].as_array().into_iter().flatten(){
            reserved.insert(number(row,"start"));
        }
    }
    let mut functions:Vec<_>=index.functions.iter().collect();
    functions.sort_unstable_by_key(|function|function.start);
    let mut bodies=BTreeSet::new();
    let mut forms=BTreeSet::new();
    let mut selected=Vec::new();
    for function in functions{
        let mut indexed=None;
        for (lo,hi,successors) in &function.basic_blocks{
            let (lo,hi)=(*lo,*hi);
            if complete&&(successors.as_slice()!=[hi]||hi-lo>128){continue;}
            let start=crate::coverage::address(function.start,lo)?;
            let end=crate::coverage::address(function.start,hi)?;
            if start<function.start||end>function.end||start>=end||reserved.contains(&start){continue;}
            let mut pc=start;
            let mut pcs=Vec::new();
            let mut signatures=Vec::new();
            let mut memory_operand:Option<Value>=None;
            let mut written=BTreeSet::new();
            for _ in 0..if complete{32}else if memory{1}else{4}{
                if pc>=end{break;}
                let bytes=mapped.address_bytes(pc);
                let Some(insn)=decoder.decode_detail(&bytes[..bytes.len().min(15)],pc)? else{break;};
                if insn.size==0||pc+insn.size as u64>end{break;}
                if complete_memory{
                    if let Some(operand)=scalar_memory_operand(&insn){
                        let base=operand["base"].as_str().unwrap();
                        let disp=operand["disp"].as_i64().unwrap();
                        // The probe seeds one initial base. Each memory access
                        // must use that same, still-unmodified register and a
                        // displacement within the 256-byte comparison arena.
                        if written.contains(base){break;}
                        if let Some(first)=&memory_operand{
                            if first["base"]!=operand["base"]||
                                disp.abs_diff(first["disp"].as_i64().unwrap())>32{break;}
                        }else{memory_operand=Some(operand);}
                    }else if !(register_arithmetic(&insn)||register_instruction(&insn)&&!has_xmm(&insn)){break;}
                    for name in decoder.written_registers()?{
                        if let Some(full)=full_gpr(&name){written.insert(full);}
                    }
                }else if memory{
                    // One bounded original MOV or packed SSE move. The probe
                    // already rebases its one effective address into the guest
                    // test buffer, without changing instruction bytes.
                    if kind==PrefixKind::MemoryArithmetic{
                        if !arithmetic_opcode(&insn)||!insn.operands.iter().all(|arg|
                            matches!(arg.size,1|2|4)&&match &arg.kind{
                                OperandKind::Register(name)=>gpr(name),
                                OperandKind::Immediate(_)|OperandKind::Memory{..}=>true,
                                _=>false,
                            }){break;}
                        memory_operand=single_memory_operand(&insn);
                    }else{
                        if !matches!(insn.mnemonic.as_str(),"mov"|"movdqa"|"movdqu"|"movaps"|"movups"|"movapd"|"movupd"){break;}
                        let row=Decoded{pc,instruction:insn.clone(),writes:Vec::new()};
                        memory_operand=bounded_memory(&[row]);
                    }
                    let Some(operand)=memory_operand.as_mut()else{break;};
                    operand["aligned"]=json!(matches!(insn.mnemonic.as_str(),"movdqa"|"movaps"|"movapd"));
                }else if !(register_arithmetic(&insn)||register_instruction(&insn)&&!has_xmm(&insn)){break;}
                if complete||memory||register_arithmetic(&insn){
                    signatures.push(insn.form());
                }
                pcs.push(pc);
                pc+=insn.size as u64;
            }
            if complete&&(pc!=end||pcs.len()<2)||complete_memory&&memory_operand.is_none(){continue;}
            if production.is_some_and(|addresses|!pcs.iter().all(|pc|addresses.contains(pc))||!addresses.contains(&end)){continue;}
            if signatures.is_empty()||!complete&&signatures.iter().all(|form|forms.contains(form)){continue;}
            let Some(body)=mapped.exact_body(start,pc)else{continue;};
            if bodies.contains(body){continue;}
            if indexed.is_none(){indexed=Some(crate::coverage::decode(&function.instruction_deltas,function.start)?);}
            let addresses=indexed.as_ref().unwrap();
            if !pcs.iter().all(|pc|addresses.contains(pc)){continue;}
            if complete&&addresses.iter().copied().filter(|&address|start<=address&&address<end).ne(pcs.iter().copied()){continue;}
            let name=format!("sub_{start:x}");
            let mut row=json!({"kind":"original_prefix","start":start,"end":pc,"name":name,
                "body":hex(body),"indexed_owner":function.start,"instruction_addresses":pcs});
            if complete{row["complete_indexed_block"]=json!(true);}
            if memory||complete_memory{
                row["memory_operand"]=json!(memory_operand);
                row["memory_forms"]=json!(signatures);
                if kind==PrefixKind::MemoryArithmetic{row["memory_arithmetic"]=json!(true);}
            }else{
                row["arithmetic_forms"]=json!(signatures);
            }
            selected.push(row);
            forms.extend(signatures);
            bodies.insert(body);
            reserved.insert(start);
            if selected.len()==limit{return Ok(selected);}
        }
    }
    Ok(selected)
}

pub struct Inputs<'a>{
    pub image:&'a [u8],pub objects:&'a Value,pub audit:&'a Value,pub object_dir:&'a Path,
    pub bitcode_dir:&'a Path,pub ir:&'a Path,pub limit:usize,pub native_leaves:usize,pub original_callers:usize,
}

pub fn select(input:Inputs<'_>)->Result<Value>{
    select_with_register_arithmetic(input,false)
}

pub fn select_with_register_arithmetic(input:Inputs<'_>,expand:bool)->Result<Value>{
    let Inputs{image,objects,audit,object_dir,bitcode_dir,ir,limit,native_leaves,original_callers}=input;
    let sha=digest(image);
    if objects["executable_sha256"]!=sha||audit["executable_sha256"]!=sha{return Err("reports belong to a different executable".into());}
    let manifest:Value=serde_json::from_slice(&fs::read(ir.join("manifest.json"))?)?;
    crate::translation_ir::validate_manifest(&manifest,&sha)?;
    let mapped=FileMappings::new(image)?;
    let mut decoder=Decoder::with_details()?;
    let entries=objects["entries"].as_array().ok_or("missing object entries")?;
    let evidence:BTreeMap<_,_>=audit["entries"].as_array().ok_or("missing audit entries")?.iter().map(|row|(bounds(row),row)).collect();
    let mut ordered:Vec<_>=entries.iter().filter(|row|compiled(row)&&row["object_format"]=="COFF-x86").collect();
    ordered.sort_by_key(|row|{let(start,end)=bounds(row);(end.saturating_sub(start),start)});
    let mut existing=Vec::new();
    let mut existing_counts=BTreeMap::<&str,usize>::new();
    let mut note=|reason:&'static str|*existing_counts.entry(reason).or_default()+=1;
    let mut definitions=BTreeSet::from(["_sub_403000".to_owned()]);
    let mut addresses=BTreeSet::from(RESERVED);
    let mut bodies=BTreeSet::new();
    for &row in &ordered{
        let(start,end)=bounds(row);
        // Reject impossible sizes before allocating symbol sets or decoding.
        if end.saturating_sub(start)>128{note("remaining_exceed_byte_limit");break;}
        note("considered");
        let name=format!("sub_{start:x}");
        let symbols=names(&row["defined_symbols"]);
        let undefined=names(&row["undefined_symbols"]);
        if !symbols.contains(format!("_{name}").as_str()){note("entry_symbol_missing");continue;}
        if !undefined.contains(MISSING){note("no_fallthrough_helper");continue;}
        if !undefined.iter().all(|s|helpers(s)){note("unsupported_runtime_dependencies");continue;}
        if addresses.contains(&start)||symbols.iter().any(|s|definitions.contains(*s)){note("symbol_collision");continue;}
        let Some(body)=mapped.exact_body(start,end) else{note("unmapped_body");continue;};
        if bodies.contains(body)||body.len()>128{note("duplicate_or_oversized_body");continue;}
        let Some(rows)=decode_all(&mut decoder,body,start)? else{note("decode_incomplete");continue;};
        let memory=bounded_memory(&rows);
        let basic=register_only(&rows)&&undefined.iter().all(|s|matches!(*s,MISSING|"__fltused"));
        let arithmetic=expand&&expanded_register_only(&rows)&&undefined.iter().all(|s|
            matches!(*s,MISSING|"__fltused")||s.starts_with("___remill_flag_computation_")&&helpers(s));
        if memory.is_none()&&!basic&&!arithmetic{note("outside_bounded_instruction_model");continue;}
        let Some(proof)=evidence.get(&(start,end)).filter(|proof|proof["llvm_status"]=="verified") else{note("not_audited");continue;};
        note("selected");
        let (object,bitcode)=artifact(row,proof,object_dir,bitcode_dir)?;
        existing.push(json!({"kind":"existing","start":start,"end":end,"name":name,"body":hex(body),
            "object":object,"bitcode":bitcode,"memory_operand":memory,"defined_symbols":symbols}));
        definitions.extend(symbols.into_iter().map(str::to_owned));
        addresses.insert(start);
        bodies.insert(body);
        if limit!=0&&existing.len()==limit{break;}
    }
    let eligible=if native_leaves!=0||original_callers!=0{leaves(&mapped,entries,ir,&manifest,&mut decoder)?}else{vec![]};
    let by_address:BTreeMap<_,_>=eligible.iter().map(|leaf|(number(leaf,"start"),leaf)).collect();
    for &pc in by_address.keys(){
        definitions.insert(format!("_sub_{pc:x}"));
        addresses.insert(pc);
    }
    let mut originals=Vec::new();
    let mut counts=BTreeMap::<String,usize>::new();
    let mut inc=|s:&str|*counts.entry(s.to_owned()).or_default()+=1;
    if original_callers!=0{
        for &row in &ordered{
            let(start,end)=bounds(row);
            let undefined=names(&row["undefined_symbols"]);
            let guests:Vec<_>=undefined.iter().filter_map(|s|guest_address(s).map(|pc|(*s,pc))).collect();
            let Some((_,pc))=guests.iter().find(|(_,pc)|by_address.contains_key(pc)) else{continue;};
            inc("references_eligible_leaf");
            if guests.len()!=1{inc("multiple_guest_targets");continue;}
            let leaf=by_address[pc];
            let unsupported:Vec<_>=undefined.iter().filter(|s|guest_address(s).is_none()&&!helpers(s)).collect();
            if !unsupported.is_empty(){
                inc("unsupported_runtime_dependencies");
                for symbol in unsupported{inc(&format!("runtime:{}",category(symbol)));}
                continue;
            }
            if !undefined.contains(MISSING){inc("no_fallthrough_helper");continue;}
            let name=format!("sub_{start:x}");
            let symbols=names(&row["defined_symbols"]);
            if !symbols.contains(format!("_{name}").as_str())||addresses.contains(&start)||symbols.iter().any(|s|definitions.contains(*s)){
                inc("symbol_collision");continue;
            }
            let leaf_end=*pc+leaf["body"].as_str().unwrap().len() as u64/2;
            if start<leaf_end&&*pc<end{inc("overlapping_caller_and_callee");continue;}
            let decoded=if let Some(body)=mapped.exact_body(start,end).filter(|b|b.len()<=128){
                decode_all(&mut decoder,body,start)?.map(|rows|(body,rows))
            }else{None};
            let Some((body,rows))=decoded else{inc("outside_bounded_caller_model");continue;};
            let Some(return_pc)=original_call(&rows,leaf).or_else(||straight_call(&rows,leaf)) else{inc("outside_bounded_caller_model");continue;};
            let Some(proof)=evidence.get(&(start,end)).filter(|proof|proof["llvm_status"]=="verified") else{inc("not_audited");continue;};
            let (object,bitcode)=artifact(row,proof,object_dir,bitcode_dir)?;
            originals.push(json!({"kind":"original_leaf_call","start":start,"end":end,"name":name,"body":hex(body),
                "object":object,"bitcode":bitcode,"leaf":leaf,"return_pc":return_pc,"flags_mask":flag_mask(&rows)}));
            definitions.extend(symbols.into_iter().map(str::to_owned));
            addresses.insert(start);
            if originals.len()==original_callers{break;}
        }
    }
    Ok(json!({"existing":existing,"eligible_native_leaves":eligible,"native_leaves":&eligible[..native_leaves.min(eligible.len())],
        "original_callers":originals,"original_caller_selection":counts,"existing_selection":existing_counts}))
}

#[cfg(test)]
mod tests{
    use super::*;
    fn rows(body:&[u8],start:u64)->Vec<Decoded>{
        decode_all(&mut Decoder::with_details().unwrap(),body,start).unwrap().unwrap()
    }

    #[test]
    fn bounded_register_and_memory_admission(){
        assert!(register_only(&rows(&[0x0f,0xc8,0x91,0x8d,0x44,0x08,0x04],0x401000)));
        assert!(!register_only(&rows(&[0x8b,0x00],0x401000)));
        assert!(expanded_register_only(&rows(&[0x01,0xc8,0x83,0xd0,0x01,0x48],0x401000)));
        assert!(!register_only(&rows(&[0x01,0xc8],0x401000)));
        assert!(!expanded_register_only(&rows(&[0x01,0x08],0x401000)));
        assert!(!expanded_register_only(&rows(&[0x01,0xc8,0x31,0xc0],0x401000)));
        assert!(!expanded_register_only(&rows(&[0x01,0xc8,0xd1,0xe0],0x401000)));
        assert!(!expanded_register_only(&rows(&[0x01,0xc8,0xc3],0x401000)));
        assert!(!register_only(&rows(&[0x0f,0x58,0xc1],0x401000)));
        assert_eq!(bounded_memory(&rows(&[0x8b,0x43,4],0x401000)),Some(json!({"base":"ebx","disp":4,"aligned":false})));
        assert_eq!(bounded_memory(&rows(&[0x0f,0x28,0x00],0x401000)),Some(json!({"base":"eax","disp":0,"aligned":true})));
        assert!(bounded_memory(&rows(&[0x64,0x8b,0x00],0x401000)).is_none());
        for body in [&[0xa1,0,0x10,0,0][..],&[0x8b,0x04,0x8b],&[0x8b,0,0x90]] {
            assert!(bounded_memory(&rows(body,0x401000)).is_none());
        }
        assert!(register_only(&rows(&[0x0f,0x57,0xc1,0xf3,0x0f,0x10,0xd0],0x401000)));
        assert!(!register_only(&rows(&[0x0f,0xef,0xc1],0x401000)));
        assert!(!register_only(&rows(&[0xc3],0x401000)));
        assert!(decode_all(&mut Decoder::with_details().unwrap(),&[0x0f],0x401000).unwrap().is_none());
    }

    #[test]
    fn complete_register_block_requires_exact_fallthrough_and_all_indexed_instructions(){
        let mut image=crate::pe::tests::fixture();
        image[0x220..0x227].copy_from_slice(&[0x01,0xc8,0x83,0xd0,0x01,0x48,0xc3]);
        let make_index=|deltas:&str,blocks:Value|serde_json::from_value::<crate::coverage::Index>(json!({
            "executable_sha256":digest(&image),"functions":[{
                "start":0x401020,"end":0x401027,"instruction_deltas":deltas,"basic_blocks":blocks
            }]
        })).unwrap();
        let index=make_index("AAQGAg==",json!([[0,6,[6]],[6,7,[]]]));
        let found=select_original_register_blocks(&image,&index,&json!({}),4).unwrap();
        assert_eq!(found.len(),1);
        assert_eq!(found[0]["body"],"01c883d00148");
        assert_eq!(found[0]["end"],0x401026);
        assert_eq!(found[0]["complete_indexed_block"],true);
        let addresses=BTreeSet::from([0x401020,0x401022,0x401025,0x401026]);
        assert_eq!(select_production_register_blocks(&image,&index,&json!({}),4,&addresses).unwrap().len(),1);
        let mut incomplete=addresses;incomplete.remove(&0x401025);
        assert!(select_production_register_blocks(&image,&index,&json!({}),4,&incomplete).unwrap().is_empty());
        assert!(select_original_register_blocks(&image,&make_index("AAQGAg==",json!([[0,7,[]]])),&json!({}),4).unwrap().is_empty());
        assert!(select_original_register_blocks(&image,&make_index("AAQ=",json!([[0,6,[6]],[6,7,[]]])),&json!({}),4).unwrap().is_empty());
        assert!(select_original_register_blocks(&image,&make_index("AAQGAg==",json!([[0,6,[5]],[6,7,[]]])),&json!({}),4).unwrap().is_empty());
        assert!(select_original_register_blocks(&image,&index,&json!({"original_prefixes":found}),4).unwrap().is_empty());
    }

    #[test]
    fn complete_memory_block_requires_stable_bounded_scalar_base(){
        let mut image=crate::pe::tests::fixture();
        // ADD [ECX+4], EAX; ADD EAX, 1; DEC EAX; RET.
        image[0x220..0x228].copy_from_slice(&[0x01,0x41,0x04,0x83,0xc0,0x01,0x48,0xc3]);
        let make_index=|image:&[u8]|serde_json::from_value::<crate::coverage::Index>(json!({
            "executable_sha256":digest(image),"functions":[{
                "start":0x401020,"end":0x401028,"instruction_deltas":"AAYGAg==",
                "basic_blocks":[[0,7,[7]],[7,8,[]]]
            }]
        })).unwrap();
        let found=select_original_memory_blocks(&image,&make_index(&image),&json!({}),4).unwrap();
        assert_eq!(found.len(),1);
        assert_eq!(found[0]["body"],"01410483c00148");
        assert_eq!(found[0]["complete_indexed_block"],true);
        assert_eq!(found[0]["memory_operand"]["base"],"ecx");
        assert_eq!(found[0]["memory_operand"]["disp"],4);
        // A second scalar access with a stable base and bounded offset is valid.
        image[0x223..0x226].copy_from_slice(&[0x8b,0x41,0x08]);
        let found=select_original_memory_blocks(&image,&make_index(&image),&json!({}),4).unwrap();
        assert_eq!(found.len(),1);
        assert_eq!(found[0]["body"],"0141048b410848");
        // A distant displacement or different base cannot use that arena.
        image[0x225]=0x70;
        assert!(select_original_memory_blocks(&image,&make_index(&image),&json!({}),4).unwrap().is_empty());
        image[0x224]=0x42;image[0x225]=8;
        assert!(select_original_memory_blocks(&image,&make_index(&image),&json!({}),4).unwrap().is_empty());
        image[0x224]=0x41;
        // A preceding register instruction can leave the base unchanged.
        image[0x220..0x223].copy_from_slice(&[0x83,0xc0,0x01]);
        assert_eq!(select_original_memory_blocks(&image,&make_index(&image),&json!({}),4).unwrap().len(),1);
        // Any partial or full write to ECX before the access is rejected.
        image[0x220..0x223].copy_from_slice(&[0x80,0xc1,0x01]);
        assert!(select_original_memory_blocks(&image,&make_index(&image),&json!({}),4).unwrap().is_empty());
        image[0x220..0x223].copy_from_slice(&[0x83,0xc1,0x01]);
        assert!(select_original_memory_blocks(&image,&make_index(&image),&json!({}),4).unwrap().is_empty());
    }

    #[test]
    fn original_memory_arithmetic_requires_one_bounded_operand(){
        let mut image=crate::pe::tests::fixture();
        // ADD [ECX+4], EAX, then RET.
        image[0x220..0x224].copy_from_slice(&[0x01,0x41,0x04,0xc3]);
        let index:crate::coverage::Index=serde_json::from_value(json!({
            "executable_sha256":digest(&image),"functions":[{
                "start":0x401020,"end":0x401024,"instruction_deltas":"AAY=",
                "basic_blocks":[[0,4,[]]]
            }]
        })).unwrap();
        let found=select_original_memory_arithmetic_prefixes(&image,&index,&json!({}),4).unwrap();
        assert_eq!(found.len(),1);
        assert_eq!(found[0]["body"],"014104");
        assert_eq!(found[0]["memory_operand"]["base"],"ecx");
        assert_eq!(found[0]["memory_operand"]["disp"],4);
        assert_eq!(found[0]["memory_arithmetic"],true);
        assert!(select_original_memory_prefixes(&image,&index,&json!({}),4).unwrap().is_empty());
    }

    #[test]
    fn packed_double_memory_prefixes_distinguish_aligned_and_unaligned_moves(){
        let mut image=crate::pe::tests::fixture();
        // MOVAPD xmm0,[eax]; MOVUPD [eax],xmm0 in separate generic blocks.
        image[0x220..0x224].copy_from_slice(&[0x66,0x0f,0x28,0x00]);
        image[0x230..0x234].copy_from_slice(&[0x66,0x0f,0x11,0x00]);
        let index:crate::coverage::Index=serde_json::from_value(json!({
            "executable_sha256":digest(&image),"functions":[
                {"start":0x401020,"end":0x401024,"instruction_deltas":"AA==","basic_blocks":[[0,4,[]]]},
                {"start":0x401030,"end":0x401034,"instruction_deltas":"AA==","basic_blocks":[[0,4,[]]]}
            ]
        })).unwrap();
        let found=select_original_memory_prefixes(&image,&index,&json!({}),4).unwrap();
        assert_eq!(found.len(),2);
        assert_eq!(found[0]["body"],"660f2800");
        assert_eq!(found[0]["memory_operand"]["aligned"],true);
        assert_eq!(found[1]["body"],"660f1100");
        assert_eq!(found[1]["memory_operand"]["aligned"],false);
    }

    #[test]
    fn original_memory_prefix_selection_reuses_bounded_operand_model(){
        let mut image=crate::pe::tests::fixture();
        image[0x220..0x225].copy_from_slice(&[0x8b,0x41,0x04,0x90,0xc3]);
        let index:crate::coverage::Index=serde_json::from_value(json!({
            "executable_sha256":digest(&image),"functions":[{
                "start":0x401020,"end":0x401025,"instruction_deltas":"AAYCAg==",
                "basic_blocks":[[0,5,[]]]
            }]
        })).unwrap();
        let found=select_original_memory_prefixes(&image,&index,&json!({}),4).unwrap();
        assert_eq!(found.len(),1);
        assert_eq!(found[0]["body"],"8b4104");
        assert_eq!(found[0]["memory_operand"]["base"],"ecx");
        assert_eq!(found[0]["memory_operand"]["disp"],4);
        assert_eq!(found[0]["memory_forms"],json!(["mov reg:4,mem:4"]));
        assert!(select_original_memory_prefixes(&image,&index,&json!({"original_prefixes":found}),4).unwrap().is_empty());
    }

    #[test]
    fn original_prefix_selection_requires_exact_indexed_instruction_boundaries(){
        let mut image=crate::pe::tests::fixture();
        image[0x220..0x227].copy_from_slice(&[0x01,0xc8,0x83,0xd0,0x01,0x48,0xc3]);
        let make_index=|deltas:&str|serde_json::from_value::<crate::coverage::Index>(json!({
            "executable_sha256":digest(&image),"functions":[{
                "start":0x401020,"end":0x401027,"instruction_deltas":deltas,
                "basic_blocks":[[0,7,[]]]
            }]
        })).unwrap();
        let selection=json!({});
        let found=select_original_prefixes(&image,&make_index("AAQGAg=="),&selection,4).unwrap();
        assert_eq!(found.len(),1);
        assert_eq!(found[0]["body"],"01c883d00148");
        assert_eq!(found[0]["instruction_addresses"],json!([0x401020,0x401022,0x401025]));
        assert!(select_original_prefixes(&image,&make_index("AAQ="),&selection,4).unwrap().is_empty());
        let occupied=json!({"existing":[{"start":0x401020}]});
        assert!(select_original_prefixes(&image,&make_index("AAQGAg=="),&occupied,4).unwrap().is_empty());
    }

    #[test]
    fn leaf_requires_original_generated_semantics(){
        let pc=0x501000;
        let body=[0x8b,0x41,4,0xc2,4,0];
        let decoded=rows(&body,pc);
        let mut blocks=vec![json!([pc,pc+6,"fully_supported",[],[[pc,3,["rust","r.eax = m.read32(r.ecx.wrapping_add(0x4u32));"]],[pc+3,3,["ret",4]]]])];
        let leaf=native_leaf(pc,&blocks,&body,&decoded).unwrap();
        assert_eq!(leaf["cleanup"],4);
        assert_eq!(leaf["memory"],json!({"base":"ecx","disp":4}));
        blocks[0][4][0][2][1]=json!("r.eax = 0;");
        assert!(native_leaf(pc,&blocks,&body,&decoded).is_none());
    }

    #[test]
    fn callers_preserve_bounded_stack_and_exact_target(){
        let root=0x501000u64;
        let target=0x502000u64;
        let leaf=json!({"start":target,"cleanup":4,"memory":{"base":"ecx","disp":0}});
        let build=|prefix:&[u8],suffix:&[u8]|{
            let mut body=prefix.to_vec();
            body.push(0xe8);
            body.extend(((target-root-prefix.len() as u64-5) as i32).to_le_bytes());
            body.extend(suffix);
            rows(&body,root)
        };
        assert_eq!(original_call(&build(&[0x50],&[0x90]),&leaf),Some(root+6));
        assert!(original_call(&build(&[0x59],&[]),&leaf).is_none());
        assert!(original_call(&build(&[0x50;13],&[]),&leaf).is_none());
        assert!(original_call(&build(&[],&[0xc3]),&leaf).is_none());
        let arithmetic=build(&[0x8b,0x43,4],&[0xf7,0x21,0xd1,0xea]);
        assert_eq!(straight_call(&arithmetic,&leaf),Some(root+8));
        assert_eq!(flag_mask(&arithmetic),0xc01);
        assert!(straight_call(&build(&[],&[0x75,0]),&leaf).is_none());
    }
}
