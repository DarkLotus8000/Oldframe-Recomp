//! Select exact, bounded original instructions from verified IR shard contents.
use crate::{executable_gaps::Decoder,pe::FileMappings,semantic::{Instruction,OperandKind}};
use serde::{Deserialize,Deserializer,Serialize};
use serde::de::{IgnoredAny,SeqAccess,Visitor};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,HashMap},fs,path::Path};

type Result<T> = std::result::Result<T,Box<dyn std::error::Error>>;

pub const REGISTERS:[&str;8]=["eax","ecx","edx","ebx","esp","ebp","esi","edi"];
pub const XMM_REGISTERS:[&str;8]=["xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7"];
pub const FLAGS:[(&str,u32);6]=[("carry",1),("parity",4),("zero",0x40),("sign",0x80),("direction",0x400),("overflow",0x800)];
pub const MODELED_FLAGS:u32=0xcc5;
pub const MEMORY_BASE:u32=0x20800;
pub const MEMORY_SIZE:usize=256;

fn integer(op:&str)->bool {
    matches!(op,"mov"|"movzx"|"movsx"|"not"|"xchg"|"cbw"|"cwde"|"cwd"|"cdq"|"clc"|"stc"|"cmc"|"bswap"|"cld"|"std"|"nop"|"add"|"sub"|"cmp"|
        "inc"|"dec"|"neg"|"adc"|"sbb"|"and"|"or"|"xor"|"test"|"imul"|"mul"|"seto"|"setno"|"setb"|"setae"|"sete"|"setne"|"setbe"|"seta"|"sets"|"setns"|
        "setp"|"setnp"|"setl"|"setge"|"setle"|"setg"|
        "cmovo"|"cmovno"|"cmovb"|"cmovae"|"cmove"|"cmovne"|"cmovbe"|"cmova"|
        "cmovs"|"cmovns"|"cmovp"|"cmovnp"|"cmovl"|"cmovge"|"cmovle"|"cmovg"|"bsf"|"bsr"|"popcnt"|"lzcnt"|"tzcnt"|"movbe"|"crc32"|"movnti"|"andn"|"bextr"|"bzhi"|"blsi"|"blsmsk"|"blsr"|"rorx"|"shlx"|"shrx"|"sarx"|"pdep"|"pext"|"mulx"|"adcx"|"adox"|"bt"|"bts"|"btr"|"btc"|"xadd"|"cmpxchg"|"cmpxchg8b"|"pause")
}
pub(crate) fn shift(op:&str)->bool {matches!(op,"shl"|"shr"|"sar"|"shld"|"shrd"|"rol"|"ror"|"rcl"|"rcr")}
fn stack(op:&str)->bool {matches!(op,"push"|"pop"|"leave")}
fn vector(op:&str)->bool {
    matches!(op,"movaps"|"movups"|"movapd"|"movupd"|"movdqa"|"movdqu"|"lddqu"|"movntdqa"|"movntps"|"movntpd"|"movntdq"|"movq"|"movss"|"movsd"|"movlpd"|"movhpd"|"movlps"|"movhps"|"movhlps"|"movlhps"|"movddup"|"movsldup"|"movshdup"|"psignb"|"psignw"|"psignd"|"phaddw"|"phaddd"|"phaddsw"|"phsubw"|"phsubd"|"phsubsw"|"pmaddubsw"|"pmulhrsw"|"pabsb"|"pabsw"|"pabsd"|"pshufb"|"palignr"|"pxor"|"xorps"|"xorpd"|"andps"|"andpd"|"pand"|"orps"|"orpd"|"por"|"andnps"|"andnpd"|"pandn"|
        "paddb"|"paddw"|"paddd"|"paddq"|"psubb"|"psubw"|"psubd"|"psubq"|
        "paddsb"|"paddsw"|"paddusb"|"paddusw"|"psubsb"|"psubsw"|"psubusb"|"psubusw"|
        "pminub"|"pmaxub"|"pminsw"|"pmaxsw"|"pminsb"|"pmaxsb"|"pminsd"|"pmaxsd"|
        "pminuw"|"pmaxuw"|"pminud"|"pmaxud"|"pavgb"|"pavgw"|"pmullw"|"pmulld"|"pmulhw"|"pmulhuw"|"pmuldq"|
        "pmuludq"|"pmaddwd"|"packsswb"|"packssdw"|"packuswb"|"packusdw"|"psadbw"|"mpsadbw"|"pclmulqdq"|"pclmullqlqdq"|"pclmulhqlqdq"|"pclmullqhqdq"|"pclmulhqhqdq"|"pinsrw"|"pextrw"|"pinsrb"|"pinsrd"|"pextrb"|"pextrd"|"extractps"|"insertps"|
        "pcmpeqb"|"pcmpeqw"|"pcmpeqd"|"pcmpeqq"|"pcmpgtb"|"pcmpgtw"|"pcmpgtd"|"pcmpgtq"|"movd"|"pmovmskb"|
        "psllw"|"pslld"|"psllq"|"psrlw"|"psrld"|"psrlq"|"psraw"|"psrad"|"pslldq"|"psrldq"|
        "pshufd"|"pshuflw"|"pshufhw"|"punpcklbw"|"punpcklwd"|"punpckldq"|"punpcklqdq"|
        "punpckhbw"|"punpckhwd"|"punpckhdq"|"punpckhqdq"|"movmskps"|"movmskpd"|
        "pmovsxbw"|"pmovsxbd"|"pmovsxbq"|"pmovsxwd"|"pmovsxwq"|"pmovsxdq"|
        "pmovzxbw"|"pmovzxbd"|"pmovzxbq"|"pmovzxwd"|"pmovzxwq"|"pmovzxdq"|
        "ptest"|"phminposuw"|"pblendvb"|"blendvps"|"blendvpd"|
        "pblendw"|"blendps"|"blendpd"|"shufps"|"shufpd"|"unpcklps"|"unpckhps"|"unpcklpd"|"unpckhpd")
}
pub(crate) fn gpr(name:&str)->bool {
    REGISTERS.contains(&name) || matches!(name,"ax"|"cx"|"dx"|"bx"|"sp"|"bp"|"si"|"di"|"al"|"cl"|"dl"|"bl"|"ah"|"ch"|"dh"|"bh")
}

pub fn is_simd(group:&str)->bool{matches!(group,"sse"|"sse-float")}
pub fn valid_group(group:&str)->bool {GROUPS.contains(&group)}
pub fn has_memory(group:&str)->bool {matches!(group,"memory"|"stack"|"strings")||is_simd(group)}

fn memory_operand(insn:&Instruction,simd:bool)->Option<Value> {
    let mut operands=insn.operands.iter().filter(|arg|matches!(arg.kind,OperandKind::Memory{..}));
    let operand=operands.next();
    if operands.next().is_some(){return None;}
    let stack=stack(&insn.mnemonic);
    if stack {
        if insn.address_size!=4 || insn.operands.iter().any(|arg|!matches!(arg.size,1|2|4)) {return None;}
    } else if operand.is_none() && !simd {return None;}
    let Some(operand)=operand else{return Some(json!({"stack":stack}));};
    if !(if simd {matches!(operand.size,4|8|16)||(operand.size==2&&matches!(insn.mnemonic.as_str(),"pinsrw"|"pextrw"|"pmovsxbq"|"pmovzxbq"))||(operand.size==1&&matches!(insn.mnemonic.as_str(),"pinsrb"|"pextrb"))} else {matches!(operand.size,1|2|4)||(operand.size==8&&insn.mnemonic=="cmpxchg8b")}) {return None;}
    let OperandKind::Memory{segment,base,index,scale,disp}=&operand.kind else {return None;};
    if !segment.is_empty() || (base.is_empty() && index.is_empty()) || insn.address_size!=4 {return None;}
    if [base,index].iter().any(|name|!name.is_empty() && !REGISTERS.contains(&name.as_str())) {return None;}
    if simd && (base.is_empty() || base==index) {return None;}
    if stack && (index=="esp" || (base=="esp" && (!index.is_empty() || disp.unsigned_abs()>32))) {return None;}
    Some(json!({"base":(!base.is_empty()).then_some(base),"index":(!index.is_empty()).then_some(index),
        "scale":scale,"disp":disp,"stack":stack,"aligned":simd}))
}

fn shift_count(insn:&Instruction)->Option<Value> {
    match &insn.operands.last()?.kind {
        OperandKind::Immediate(v)=>Some(json!(v&31)),
        OperandKind::Register(name) if name=="cl"=>Some(json!("cl")),
        _=>None,
    }
}

fn hex(body:&[u8])->String {
    use std::fmt::Write;
    let mut result=String::with_capacity(body.len()*2);
    for byte in body {write!(result,"{byte:02x}").unwrap();}
    result
}

fn candidate_metadata(insn:&Instruction,body:&[u8],group:&str)->Option<Value> {
    let op=insn.mnemonic.as_str();
    if group=="strings"{
        let canonical=match op{
            "repne scasb"=>body==[0xf2,0xae],
            "rep stosd"=>body==[0xf3,0xab],
            "rep movsd"=>body==[0xf3,0xa5],
            "stosd"=>body==[0xab],
            "lodsb"=>body==[0xac],
            "lodsw"=>body==[0x66,0xad],
            "lodsd"=>body==[0xad],
            "rep lodsb"=>body==[0xf3,0xac],
            "rep lodsw"=>matches!(body,[0xf3,0x66,0xad]|[0x66,0xf3,0xad]),
            "rep lodsd"=>body==[0xf3,0xad],
            "stosb"=>body==[0xaa],
            "stosw"=>body==[0x66,0xab],
            "rep stosb"=>body==[0xf3,0xaa],
            "rep stosw"=>matches!(body,[0xf3,0x66,0xab]|[0x66,0xf3,0xab]),
            "movsb"=>body==[0xa4],
            "movsw"=>body==[0x66,0xa5],
            "movsd"=>body==[0xa5],
            "rep movsb"=>body==[0xf3,0xa4],
            "rep movsw"=>matches!(body,[0xf3,0x66,0xa5]|[0x66,0xf3,0xa5]),
            _=>{
                let (prefix,name)=if let Some(name)=op.strip_prefix("repne "){(Some(0xf2),name)}
                    else if let Some(name)=op.strip_prefix("repe ").or_else(||op.strip_prefix("rep ")){(Some(0xf3),name)}
                    else{(None,op)};
                let encoding=match name{
                    "cmpsb"=>Some((0xa6,false)),"cmpsw"=>Some((0xa7,true)),"cmpsd"=>Some((0xa7,false)),
                    "scasb"=>Some((0xae,false)),"scasw"=>Some((0xaf,true)),"scasd"=>Some((0xaf,false)),_=>None,
                };
                encoding.is_some_and(|(opcode,word)|match(prefix,word){
                    (None,false)=>body==[opcode],
                    (None,true)=>body==[0x66,opcode],
                    (Some(p),false)=>body==[p,opcode],
                    (Some(p),true)=>body==[p,0x66,opcode]||body==[0x66,p,opcode],
                })
            },
        };
        if !canonical||insn.address_size!=4{return None;}
        return Some(json!({"memory":{},"form":op,"bounded_string":true}));
    }
    let simd=is_simd(group);
    let memory=has_memory(group);
    let comparison = crate::semantic::float_comparison(op);
    if !match group {
        "integer"=>integer(op),"shifts"=>shift(op),"memory"=>integer(op)||shift(op)||stack(op)||op=="lea",
        "stack"=>stack(op),"sse"=>vector(op),
        "sse-float"=>(matches!(op,"addss"|"subss"|"mulss"|"divss"|"addps"|"subps"|"mulps"|"divps"|"sqrtss"|"sqrtps"|"minss"|"maxss"|"minps"|"maxps"|"minsd"|"maxsd"|"minpd"|"maxpd"|"comiss"|"ucomiss"|"addsd"|"subsd"|"mulsd"|"divsd"|"addpd"|"subpd"|"mulpd"|"divpd"|"sqrtsd"|"sqrtpd"|"comisd"|"ucomisd"|
            "cvtsi2ss"|"cvtsi2sd"|"cvtss2sd"|"cvtsd2ss"|"cvtps2pd"|"cvtpd2ps"|"cvtdq2ps"|"cvtdq2pd"|"addsubps"|"addsubpd"|"haddps"|"haddpd"|"hsubps"|"hsubpd"|
            "cvttss2si"|"cvttsd2si"|"cvtss2si"|"cvtsd2si"|"cvttps2dq"|"cvtps2dq"|"cvttpd2dq"|"cvtpd2dq"|"roundps"|"roundpd"|"roundss"|"roundsd"|"dpps"|"dppd") || comparison.is_some())&&
            insn.operands.iter().all(|arg| match &arg.kind {
                OperandKind::Register(name) => XMM_REGISTERS.contains(&name.as_str()) ||
                    matches!(op, "cvtsi2ss"|"cvtsi2sd"|"cvttss2si"|"cvttsd2si"|"cvtss2si"|"cvtsd2si") && gpr(name),
                OperandKind::Immediate(control) => comparison.is_some() || matches!(op, "dpps"|"dppd") || op.starts_with("round") && *control & 4 == 0,
                _ => false,
            }),_=>false,
    } {return None;}
    use std::fmt::Write;
    let mut has_xmm=false;
    let mut form=String::with_capacity(op.len()+24);
    form.push_str(op);
    form.push(' ');
    for (index,operand) in insn.operands.iter().enumerate() {
        let kind=match &operand.kind {
            OperandKind::Register(name)=>{
                if !gpr(name) && !(simd && XMM_REGISTERS.contains(&name.as_str())) {return None;}
                has_xmm|=XMM_REGISTERS.contains(&name.as_str());
                "reg"
            }
            OperandKind::Immediate(_)=>"imm",
            OperandKind::Memory{..} if memory=>"mem",
            _=>return None,
        };
        if index!=0{form.push(',');}
        write!(form,"{kind}{}",u16::from(operand.size)*8).unwrap();
    }
    if simd && !has_xmm {return None;}
    let mut row=json!({});
    if memory {
        let spec=memory_operand(insn,simd)?;
        let base=spec["base"].as_str();
        let index=spec["index"].as_str();
        form.push_str(match (base,index) {
            (Some(_),Some(_))=>" base+index",(Some(_),None)=>" base",(None,Some(_))=>" index",_=>" implicit",
        });
        if stack(op) && insn.prefix.contains(&0x66){form.push_str(" operand16");}
        if op=="pop" && insn.operands_text=="esp" {form.push_str(" esp");}
        if spec["stack"]==true && base==Some("esp") {form.push_str(" esp-base");}
        if matches!(op,"bt"|"bts"|"btr"|"btc"){
            if let OperandKind::Register(register)=&insn.operands.get(1)?.kind{
                let bits=insn.operands.first()?.size*8;
                let full=if bits==16{match register.as_str(){
                    "ax"=>"eax","cx"=>"ecx","dx"=>"edx","bx"=>"ebx","sp"=>"esp","bp"=>"ebp","si"=>"esi","di"=>"edi",_=>return None,
                }}else{register.as_str()};
                // Changing the bit index must not move the base address.
                if base==Some(full)||index==Some(full)||full=="esp"{return None;}
                row["bit_index_register"]=json!(full);
                row["bit_index_bits"]=json!(bits);
            }
        }
        row["memory"]=spec;
        if op=="cmpxchg"{row["memory_operand_bytes"]=json!(insn.operands.first()?.size);}
        if simd {row["sse"]=json!(true);}
        if group == "sse-float" {
            if matches!(op, "cvtdq2ps"|"cvtdq2pd") {
                row["packed_integer_edges"] = json!(true);
            } else {
                row["finite_float_vectors"] = json!(true);
            }
            if op.starts_with("min") || op.starts_with("max") || comparison.is_some() {
                row["float_minmax_edges"] = json!(true);
            }
            if matches!(op, "cvttss2si"|"cvttsd2si"|"cvtss2si"|"cvtsd2si"|"cvttps2dq"|"cvtps2dq"|"cvttpd2dq"|"cvtpd2dq") {
                row["float_to_integer_edges"] = json!(true);
            }
            if matches!(op, "cvtsd2ss"|"cvtpd2ps"|"cvttsd2si"|"cvtsd2si"|"cvttpd2dq"|"cvtpd2dq") ||
                (op.ends_with("sd") || op.ends_with("pd")) &&
                !matches!(op, "cvtss2sd"|"cvtps2pd"|"cvtdq2pd") {
                row["finite_double_vectors"] = json!(true);
            }
        }
    }
    if matches!(op,"bsf"|"bsr"){
        let destination=insn.operands.first()?;
        let OperandKind::Register(name)=&destination.kind else{return None;};
        let register=match name.as_str(){
            "ax"=>"eax","cx"=>"ecx","dx"=>"edx","bx"=>"ebx","sp"=>"esp","bp"=>"ebp","si"=>"esi","di"=>"edi",
            full if REGISTERS.contains(&full)=>full,_=>return None,
        };
        if !matches!(destination.size,2|4){return None;}
        row["scan_destination"]=json!(register);
        row["operand_bits"]=json!(destination.size*8);
    }
    if matches!(op,"psignb"|"psignw"|"psignd"|"phaddw"|"phaddd"|"phaddsw"|"phsubw"|"phsubd"|"phsubsw"|"pmaddubsw"|"pmulhrsw"|"pabsb"|"pabsw"|"pabsd"|"pshufb"|"paddsb"|"paddsw"|"paddusb"|"paddusw"|"psubsb"|"psubsw"|"psubusb"|"psubusw"|
        "pminub"|"pmaxub"|"pminsw"|"pmaxsw"|"pminsb"|"pmaxsb"|"pminsd"|"pmaxsd"|
        "pminuw"|"pmaxuw"|"pminud"|"pmaxud"|"pavgb"|"pavgw"|"pmullw"|"pmulld"|"pmulhw"|"pmulhuw"|"pmuldq"|
        "pmuludq"|"pmaddwd"|"packsswb"|"packssdw"|"packuswb"|"packusdw"|"pcmpeqq"|"pcmpgtq"|"ptest"|"phminposuw"|"pblendvb"|"blendvps"|"blendvpd"|
        "pmovsxbw"|"pmovsxbd"|"pmovsxbq"|"pmovsxwd"|"pmovsxwq"|"pmovsxdq"|
        "pmovzxbw"|"pmovzxbd"|"pmovzxbq"|"pmovzxwd"|"pmovzxwq"|"pmovzxdq"){
        row["packed_integer_edges"]=json!(true);
    }
    if matches!(op,"psllw"|"pslld"|"psllq"|"psrlw"|"psrld"|"psrlq"|"psraw"|"psrad"){
        let width=match op.as_bytes().last()?{b'w'=>16,b'd'=>32,_=>64};
        match &insn.operands.get(1)?.kind{
            OperandKind::Register(name) if XMM_REGISTERS.contains(&name.as_str())=>{
                row["packed_shift_count_register"]=json!(name);
                row["packed_shift_lane_bits"]=json!(width);
            }
            OperandKind::Immediate(count)=>{
                let count=*count as u8;
                form.push_str(if count==0{" count=0"}else if count==1{" count=1"}
                    else if count<width{" count=in-range"}else{" count=oversized"});
            }
            _=>{}
        }
    }
    if matches!(op, "phaddw"|"phaddd"|"phaddsw"|"phsubw"|"phsubd"|"phsubsw"|"haddps"|"haddpd"|"hsubps"|"hsubpd") &&
        matches!(insn.operands.as_slice(),
            [lhs, rhs] if matches!((&lhs.kind, &rhs.kind),
                (OperandKind::Register(a), OperandKind::Register(b)) if a == b)) {
        form.push_str(" alias");
    }
    if matches!(op, "pinsrb"|"pinsrd"|"pextrb"|"pextrd"|"extractps"|"insertps") {
        let OperandKind::Immediate(control) = &insn.operands.get(2)?.kind else { return None; };
        let control = *control as u8;
        let mask = match op { "pinsrb"|"pextrb" => 15, _ => 3 };
        if op == "insertps" {
            form.push_str(match control & 15 { 0 => " zero=none", 15 => " zero=all", _ => " zero=partial" });
        } else {
            form.push_str(match control & mask { 0 => " lane=first", lane if lane == mask => " lane=last", _ => " lane=middle" });
        }
    }
    if let Some((_, _, alias)) = comparison {
        row["float_comparison_edges"] = json!(true);
        let predicate = if let Some(operand) = insn.operands.get(2) {
            let OperandKind::Immediate(value) = operand.kind else { return None; };
            value as u8 & 7
        } else { alias? };
        write!(form, " predicate={predicate}").unwrap();
    }
    if matches!(op, "dpps"|"dppd") {
        let OperandKind::Immediate(control) = &insn.operands.get(2)?.kind else { return None; };
        let mask = if op == "dpps" { 15 } else { 3 };
        let input = (*control >> 4) & mask;
        let output = *control & mask;
        for (name, value) in [("input", input), ("output", output)] {
            write!(form, " {name}={}", if value == 0 { "none" } else if value == mask { "all" } else { "partial" }).unwrap();
        }
    }
    if op.starts_with("round") {
        let OperandKind::Immediate(control) = &insn.operands.get(2)?.kind else { return None; };
        if *control & 4 != 0 { return None; }
        write!(form, " rounding={}", *control & 3).unwrap();
        row["float_to_integer_edges"] = json!(true);
    }
    if op.starts_with("pclmul") {
        let control=*body.last()? & 0x11;
        write!(form," lanes={}:{}",control&1,(control>>4)&1).unwrap();
        row["packed_integer_edges"]=json!(true);
    }
    if op == "mpsadbw" {
        let OperandKind::Immediate(control) = &insn.operands.get(2)?.kind else { return None; };
        write!(form, " window={}", *control & 7).unwrap();
        row["packed_integer_edges"] = json!(true);
    }
    if matches!(op, "pblendw"|"blendps"|"blendpd") {
        let OperandKind::Immediate(control) = &insn.operands.get(2)?.kind else { return None; };
        let mask = match op { "pblendw" => 255, "blendps" => 15, _ => 3 };
        let control = *control as u8 & mask;
        form.push_str(if control == 0 { " mask=none" } else if control == mask { " mask=all" } else { " mask=mixed" });
    }
    if op=="palignr"{
        let OperandKind::Immediate(count)=&insn.operands.get(2)?.kind else{return None;};
        form.push_str(match *count as u8{0=>" count=0",1..=15=>" count=1-15",16=>" count=16",17..=31=>" count=17-31",_=>" count=32+"});
    }
    if op=="rorx" {
        let OperandKind::Immediate(count)=&insn.operands.get(2)?.kind else{return None;};
        write!(form," count={}",count&31).unwrap();
    }
    if shift(op) {
        let size=insn.operands.first()?.size;
        if size!=4 && !(matches!(op,"shl"|"shr"|"sar"|"rol"|"ror"|"rcl"|"rcr") && matches!(size,1|2)) {return None;}
        if size!=4&&matches!(op,"shl"|"shr"){row["operand_bits"]=json!(size*8);}
        let count=shift_count(insn)?;
        form.push_str(" count=");
        form.push_str(if count=="cl" {"cl"} else if count==0 {"0"} else if count==1 {"1"} else {"2-31"});
        row["shift_count"]=count;
    }
    row["form"]=json!(form);
    Some(row)
}

fn complete_candidate(mut row:Value,insn:&Instruction,address:u64,body:&[u8],lines:&[impl Serialize])->Value{
    row["address"]=json!(address);
    row["bytes"]=json!(hex(body));
    row["mnemonic"]=json!(insn.mnemonic);
    row["operands"]=json!(insn.operands_text);
    row["lines"]=json!(lines);
    row
}

pub(crate) fn candidate(insn:&Instruction,address:u64,body:&[u8],lines:&[Value],group:&str)->Option<Value>{
    Some(complete_candidate(candidate_metadata(insn,body,group)?,insn,address,body,lines))
}

pub const GROUPS:[&str;7]=["integer","shifts","memory","stack","sse","sse-float","strings"];

pub fn checked_manifest(image:&[u8],ir:&Path,index:&Path)->Result<Value>{
    let manifest:Value=serde_json::from_slice(&fs::read(ir.join("manifest.json"))?)?;
    crate::translation_ir::validate_manifest(&manifest,&format!("{:x}",Sha256::digest(image)))?;
    crate::translation_ir::validate_index_identity(&manifest,index)?;
    Ok(manifest)
}

fn shard_path(ir: &Path, name: &str) -> Result<std::path::PathBuf> {
    if name.len() <= 11 || !name.starts_with("shard_") || !name.ends_with(".json") ||
        !name[6..name.len()-5].chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(format!("invalid IR shard name: {name}").into());
    }
    Ok(ir.join(name))
}

fn shard_bytes(ir: &Path, name: &str, metadata: &Value) -> Result<Vec<u8>> {
    let bytes = fs::read(shard_path(ir, name)?)?;
    if !metadata["sha256"].as_str().is_some_and(|expected|
        crate::report_cache::digest_matches(&bytes, expected)) {
        return Err(format!("IR shard content mismatch: {name}").into());
    }
    Ok(bytes)
}

fn verify_shard(ir: &Path, name: &str, metadata: &Value,buffer:&mut [u8;65536]) -> Result<()> {
    // A cached inventory needs only the shard's content identity, not a
    // potentially large allocation for the entire serialized shard.
    let path = shard_path(ir, name)?;
    if !metadata["sha256"].as_str().is_some_and(|expected|
        crate::report_cache::file_digest_matches_buffered(&path, expected,buffer)) {
        return Err(format!("IR shard content mismatch: {name}").into());
    }
    Ok(())
}

// Only native Rust operations are eligible. Skip other operation payloads at parse time.
enum ProbeOperation{
    Rust(Vec<String>),
    Other,
}

// Operation tags are strings. Compare them directly without allocating a
// serde_json::Value (or an owned String) for every instruction in the image.
struct OperationTag(bool);

impl<'de> Deserialize<'de> for OperationTag{
    fn deserialize<D:Deserializer<'de>>(d:D)->std::result::Result<Self,D::Error>{
        struct TagVisitor;
        impl<'de> Visitor<'de> for TagVisitor{
            type Value=OperationTag;
            fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("IR operation tag")}
            fn visit_str<E:serde::de::Error>(self,tag:&str)->std::result::Result<OperationTag,E>{Ok(OperationTag(tag=="rust"))}
        }
        d.deserialize_str(TagVisitor)
    }
}

impl<'de> Deserialize<'de> for ProbeOperation{
    fn deserialize<D:Deserializer<'de>>(d:D)->std::result::Result<Self,D::Error>{
        struct OperationVisitor;
        impl<'de> Visitor<'de> for OperationVisitor{
            type Value=ProbeOperation;
            fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("IR operation array")}
            fn visit_seq<A:SeqAccess<'de>>(self,mut seq:A)->std::result::Result<ProbeOperation,A::Error>{
                if seq.next_element::<OperationTag>()?.is_some_and(|tag|tag.0){
                    let mut lines=Vec::new();
                    while let Some(line)=seq.next_element::<String>()?{lines.push(line);}
                    Ok(ProbeOperation::Rust(lines))
                }else{
                    while seq.next_element::<IgnoredAny>()?.is_some(){}
                    Ok(ProbeOperation::Other)
                }
            }
        }
        d.deserialize_seq(OperationVisitor)
    }
}

#[derive(Default)]
struct Selection{
    forms:BTreeMap<String,usize>,
    cases:Vec<Value>,
}

// Bit 0 means the emitted operation uses XMM state, bit 1 memory.
fn active_operation_classes(states: &BTreeMap<&str, Selection>, limit: usize) -> [bool; 4] {
    std::array::from_fn(|class| states.iter().any(|(&group, state)|
        state.cases.len() < limit && (class & 1 == 0 || is_simd(group)) &&
        (class & 2 == 0 || has_memory(group))))
}

// When only strings are requested, their exact admitted encodings use
// a single scalar opcode after optional repeat and operand-size prefixes.
// This filter is deliberately broader than candidate_metadata.
fn possible_string_bytes(body:&[u8])->bool{
    let opcode=body.iter().copied().find(|byte|!matches!(byte,0x66|0xf2|0xf3));
    body.len()<=3&&opcode.is_some_and(|byte|matches!(byte,0xa4..=0xa7|0xaa..=0xaf))
}

fn select_groups(image:&[u8],ir:&Path,manifest:&Value,limit:usize,per_form:usize,groups:&[&str])->Result<BTreeMap<String,Vec<Value>>>{
    if groups.is_empty()||groups.iter().any(|group|!valid_group(group))||limit==0||per_form==0{return Err("invalid probe selection options".into());}
    let mapped=FileMappings::new(image)?;
    let mut decoder=Decoder::with_details()?;
    let shards=manifest["shard_inputs"].as_object().ok_or("missing IR shard inventory")?;
    let mut examined=HashMap::new();
    let mut states:BTreeMap<_,Selection>=groups.iter().map(|&group|(group,Selection::default())).collect();
    let mut active = active_operation_classes(&states, limit);
    let mut strings_only=groups==["strings"];
    // Parse and hash a bounded window of shards in parallel. Process their
    // decoded rows in manifest order so the selected cases remain deterministic.
    type InstructionRow=(u64,u64,ProbeOperation);
    type BlockRow=(IgnoredAny,IgnoredAny,IgnoredAny,IgnoredAny,Vec<InstructionRow>);
    type FunctionRow=(IgnoredAny,IgnoredAny,Vec<BlockRow>);
    let rows: Vec<_> = shards.iter().collect();
    let workers = crate::available_workers().clamp(1, 4);
    for (batch_index,batch) in rows.chunks(workers).enumerate() {
        if !active[0]{
            // Once all quotas are filled, hash the remaining shards in one
            // worker pool instead of spawning a pool for each small window.
            crate::ir_generation_cache::parallel_map_with_state(&rows[batch_index*workers..],
                crate::ir_generation_cache::artifact_io_workers(workers),||[0;65536],|buffer,(name,metadata)|
                    verify_shard(ir,name,metadata,buffer).map_err(|error|error.to_string()))?;
            break;
        }
        let parsed = crate::ir_generation_cache::parallel_map_with_state(batch, workers, Vec::new,|buffer,(name, metadata)| {
            crate::report_cache::read_artifact_bytes(&shard_path(ir,name).map_err(|error|error.to_string())?,buffer)
                .map_err(|error|error.to_string())?;
            if !metadata["sha256"].as_str().is_some_and(|expected|crate::report_cache::digest_matches(buffer,expected)){
                return Err(format!("IR shard content mismatch: {name}"));
            }
            serde_json::from_slice::<Vec<FunctionRow>>(buffer).map_err(|error|error.to_string())
        })?;
        'functions: for (_,_,blocks) in parsed.into_iter().flatten(){
            if !active[0] { break; }
            for (_,_,_,_,instructions) in blocks{
                for (address,size,operation) in instructions{
                    if !active[0] { break 'functions; }
                    let ProbeOperation::Rust(lines)=operation else{continue;};
                    if size==0||size>15{continue;}
                    let Some(end)=address.checked_add(size)else{continue;};
                    let Some(body)=mapped.exact_body(address,end)else{continue;};
                    if strings_only&&!possible_string_bytes(body){continue;}
                    let (mut xmm,mut x87,mut memory)=(false,false,false);
                    for line in &lines {
                        if line.contains("x87_") { x87 = true; break; }
                        xmm = xmm || line.contains("xmm");
                        memory = memory || line.contains("m.");
                        if !active[usize::from(xmm) | (usize::from(memory) << 1)] { break; }
                    }
                    if x87 || !active[usize::from(xmm) | (usize::from(memory) << 1)] { continue; }
                    // Exact string-vector equality replaces redundant JSON encoding of every candidate.
                    let std::collections::hash_map::Entry::Vacant(entry)=examined.entry((body,lines))else{continue;};
                    let key=entry.key();
                    if let Some(insn)=decoder.decode_detail(body,address)?.filter(|insn|insn.size as u64==size){
                        let mut filled = false;
                        for (&group,state) in &mut states{
                            if state.cases.len()>=limit||(xmm&&!is_simd(group))||(memory&&!has_memory(group)){continue;}
                            let Some(row)=candidate_metadata(&insn,body,group)else{continue;};
                            let count=state.forms.entry(row["form"].as_str().ok_or("missing form")?.to_owned()).or_default();
                            if *count>=per_form{continue;}
                            *count+=1;
                            state.cases.push(complete_candidate(row,&insn,address,body,&key.1));
                            filled |= state.cases.len() == limit;
                        }
                        if filled {
                            active = active_operation_classes(&states, limit);
                            strings_only=states.iter().all(|(&group,state)|group=="strings"||state.cases.len()>=limit);
                        }
                    }
                    entry.insert(());
                }
            }
        }
    }
    Ok(states.into_iter().map(|(group,state)|(group.to_owned(),state.cases)).collect())
}

pub fn select_cases(image:&[u8],ir:&Path,limit:usize,per_form:usize,group:&str)->Result<Vec<Value>>{
    let manifest:Value=serde_json::from_slice(&fs::read(ir.join("manifest.json"))?)?;
    crate::translation_ir::validate_manifest(&manifest,&format!("{:x}",Sha256::digest(image)))?;
    select_groups(image,ir,&manifest,limit,per_form,&[group])?.remove(group).ok_or("missing probe selection".into())
}

// Selection depends on ordered shard contents, not on generator bookkeeping keys.
fn selection_inventory(shards:&serde_json::Map<String,Value>)->Vec<(&str,&Value)>{
    shards.iter().map(|(name,row)|(name.as_str(),&row["sha256"])).collect()
}

fn validate_shards(ir:&Path,shards:&serde_json::Map<String,Value>,workers:usize)->Result<()>{
    let rows:Vec<_>=shards.iter().collect();
    // Large shards vary considerably in size. Workers take the next file
    // as soon as they finish, using the entire assigned pool when useful.
    crate::ir_generation_cache::parallel_map_with_state(&rows,crate::ir_generation_cache::artifact_io_workers(workers),||[0;65536],|buffer,(name,metadata)|
        verify_shard(ir,name,metadata,buffer).map_err(|error|error.to_string()))?;
    Ok(())
}

pub fn cached_groups(image:&[u8],ir:&Path,index:&Path,limit:usize,per_form:usize,groups:&[&str],cache:&Path,reuse:bool)->Result<(BTreeMap<String,Vec<Value>>,bool)>{
    if groups.is_empty()||groups.iter().any(|group|!valid_group(group))||limit==0||per_form==0{return Err("invalid probe selection options".into());}
    let manifest=checked_manifest(image,ir,index)?;
    let shards=manifest["shard_inputs"].as_object().ok_or("missing IR shard inventory")?;
    let key=format!("{:x}",Sha256::digest(serde_json::to_vec(&json!([
        manifest["executable_sha256"],manifest["analysis_index_sha256"],selection_inventory(shards),limit,per_form,groups,
        format!("{:x}",Sha256::digest(include_bytes!("ir_probe.rs"))),
        format!("{:x}",Sha256::digest(include_bytes!("../Cargo.lock")))
    ]))?));
    if reuse{
        if let Ok(bytes)=fs::read(cache){
            if let Ok(mut previous)=serde_json::from_slice::<Value>(&bytes){
                if previous["key"]==key && previous["cases_sha256"]==hex(&crate::report_cache::json_digest(&previous["cases"])?){
                    let payload=previous.as_object_mut().and_then(|row|row.remove("cases")).unwrap_or_default();
                    if let Ok(cases)=serde_json::from_value::<BTreeMap<String,Vec<Value>>>(payload){
                        if cases.len()==groups.len()&&groups.iter().all(|group|cases.get(*group).is_some_and(|rows|!rows.is_empty()&&rows.len()<=limit)){
                            validate_shards(ir,shards,crate::available_workers())?;
                            return Ok((cases,true));
                        }
                    }
                }
            }
        }
    }
    let cases=select_groups(image,ir,&manifest,limit,per_form,groups)?;
    crate::write_report(cache,&json!({"key":key,"cases_sha256":hex(&crate::report_cache::json_digest(&cases)?),"cases":cases}))?;
    Ok((cases,false))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn classify(body:&[u8],group:&str)->Option<Value> {
        let mut decoder=Decoder::with_details().unwrap();
        let instruction=decoder.decode_detail(body,0x401000).unwrap()?;
        candidate(&instruction,0x401000,body,&[],group)
    }

    #[test]
    fn string_opcode_prefilter_keeps_all_scalar_transfer_and_comparison_forms(){
        for opcode in [0xa4,0xa5,0xa6,0xa7,0xaa,0xab,0xac,0xad,0xae,0xaf]{
            assert!(possible_string_bytes(&[opcode]));
            assert!(possible_string_bytes(&[0x66,opcode]));
            assert!(possible_string_bytes(&[0xf2,0x66,opcode]));
            assert!(possible_string_bytes(&[0x66,0xf3,opcode]));
        }
        assert!(!possible_string_bytes(&[0xf2,0x0f,0x10,0xc0]));
        assert!(!possible_string_bytes(&[0x0f,0xa5,0xc0]));
        assert!(!possible_string_bytes(&[]));
    }

    #[test]
    fn active_operation_classes_shrink_only_when_groups_fill() {
        let mut states = BTreeMap::from([("integer", Selection::default()),
            ("memory", Selection::default()), ("sse", Selection::default())]);
        assert_eq!(active_operation_classes(&states, 1), [true; 4]);
        states.get_mut("sse").unwrap().cases.push(Value::Null);
        assert_eq!(active_operation_classes(&states, 1), [true, false, true, false]);
        states.get_mut("memory").unwrap().cases.push(Value::Null);
        assert_eq!(active_operation_classes(&states, 1), [true, false, false, false]);
        states.get_mut("integer").unwrap().cases.push(Value::Null);
        assert_eq!(active_operation_classes(&states, 1), [false; 4]);
    }

    #[test]
    fn probe_operation_keeps_exact_strings_and_skips_other_payloads(){
        let native:ProbeOperation=serde_json::from_str(r#"["rust","r.eax = 0;","m.write32(1, 2);"]"#).unwrap();
        let ProbeOperation::Rust(lines)=native else{panic!("missing Rust operation");};
        assert_eq!(lines,["r.eax = 0;","m.write32(1, 2);"]);
        assert!(matches!(serde_json::from_str::<ProbeOperation>(r#"["call",123,{"unused":[1,2]}]"#).unwrap(),ProbeOperation::Other));
        assert!(serde_json::from_str::<ProbeOperation>(r#"["rust",1]"#).is_err());
    }

    #[test]
    fn shard_validation_uses_full_pool_and_checks_every_file(){
        let root=crate::test_scratch("ir-probe-parallel-shards");
        let mut shards=serde_json::Map::new();
        for i in 0..25{
            let name=format!("shard_{i:04x}.json");
            let body=vec![b'x';i+1];
            fs::write(root.join(&name),&body).unwrap();
            shards.insert(name,json!({"sha256":format!("{:x}",Sha256::digest(&body))}));
        }
        assert!(validate_shards(&root,&shards,1).is_ok());
        assert!(validate_shards(&root,&shards,12).is_ok());
        fs::write(root.join("shard_0018.json"),b"changed").unwrap();
        assert!(validate_shards(&root,&shards,12).is_err());
        fs::remove_file(root.join("shard_0018.json")).unwrap();
        assert!(validate_shards(&root,&shards,12).is_err());
    }

    #[test]
    fn selection_inventory_tracks_shard_contents_not_regeneration_keys(){
        let a=json!({"shard_0040.json":{"key":"before","sha256":"same"}});
        let b=json!({"shard_0040.json":{"key":"after","sha256":"same"}});
        let c=json!({"shard_0040.json":{"key":"after","sha256":"different"}});
        assert_eq!(selection_inventory(a.as_object().unwrap()),selection_inventory(b.as_object().unwrap()));
        assert_ne!(selection_inventory(a.as_object().unwrap()),selection_inventory(c.as_object().unwrap()));
    }

    #[test]
    fn bounded_memory_selection_matches_reference() {
        let row=classify(&[0x8b,0x44,0x8b,0xf0],"memory").unwrap();
        assert_eq!(row["form"],"mov reg32,mem32 base+index");
        assert_eq!(row["memory"],json!({"base":"ebx","index":"ecx","scale":4,"disp":-16,"stack":false,"aligned":false}));
        assert!(classify(&[0x64,0x8b,0x00],"memory").is_none());
        assert!(classify(&[0xa1,0,0x10,0x40,0],"memory").is_none());
        assert_eq!(classify(&[0x66,0x50],"stack").unwrap()["form"],"push reg16 implicit operand16");
        assert_eq!(classify(&[0x5c],"stack").unwrap()["form"],"pop reg32 implicit esp");
        assert_eq!(classify(&[0x0f,0x28,0xc1],"sse").unwrap()["memory"],json!({"stack":false}));
        assert!(classify(&[0x0f,0x28,0x04,0x00],"sse").is_none());
    }

    #[test]
    fn word_memory_pinsrw_and_half_vector_moves_are_admitted(){
        let row=classify(&[0x66,0x0f,0xc4,0x03,3],"sse").unwrap();
        // Capstone operand-size metadata for immediates can vary by decoder version.
        assert!(row["form"].as_str().unwrap().starts_with("pinsrw reg128,mem16,imm"));
        assert_eq!(row["memory"]["base"],"ebx");
        assert!(classify(&[0x0f,0xc4,0x03,3],"sse").is_none());
        for body in [&[0x0f,0x12,0xc1][..],&[0x0f,0x16,0xc1],&[0x0f,0x12,0x03],&[0x0f,0x17,0x03],&[0x66,0x0f,0x16,0x03],&[0x66,0x0f,0xc6,0xc1,3]]{
            assert!(classify(body,"sse").is_some(),"{body:02x?}");
        }
    }

    #[test]
    fn streaming_shard_verification_rejects_modified_and_invalid_files() {
        let directory = crate::test_scratch("streaming-probe-shard");
        let name = "shard_ab.json";
        let body = b"fixture shard";
        fs::write(directory.join(name), body).unwrap();
        let metadata = json!({"sha256":format!("{:x}", Sha256::digest(body))});
        assert!(verify_shard(&directory, name, &metadata,&mut [0;65536]).is_ok());
        assert_eq!(shard_bytes(&directory, name, &metadata).unwrap(), body);
        fs::write(directory.join(name), b"changed shard").unwrap();
        assert!(verify_shard(&directory, name, &metadata,&mut [0;65536]).is_err());
        assert!(verify_shard(&directory, "../shard_ab.json", &metadata,&mut [0;65536]).is_err());
    }

    #[test]
    fn float_comparison_forms_distinguish_every_predicate() {
        for prefix in [None, Some(0x66), Some(0xf3), Some(0xf2)] {
            for predicate in 0..8 {
                let mut body: Vec<u8> = prefix.into_iter().collect();
                body.extend([0x0f, 0xc2, 0xc1, predicate]);
                let row = classify(&body, "sse-float").unwrap();
                assert!(row["form"].as_str().unwrap().ends_with(&format!("predicate={predicate}")));
                assert_eq!(row["finite_double_vectors"] == true, matches!(prefix, Some(0x66|0xf2)));
            }
        }
    }

    #[test]
    fn dot_product_forms_cover_input_and_output_masks() {
        for opcode in [0x40, 0x41] {
            for (control, suffix) in [(0, "input=none output=none"),
                (0xff, "input=all output=all"), (0x51, "input=partial output=partial"),
                (0xf0, "input=all output=none"), (0x0f, "input=none output=all")] {
                let row = classify(&[0x66, 0x0f, 0x3a, opcode, 0xc1, control], "sse-float").unwrap();
                assert!(row["form"].as_str().unwrap().ends_with(suffix));
                assert_eq!(row["finite_double_vectors"] == true, opcode == 0x41);
            }
        }
    }

    #[test]
    fn rounding_forms_distinguish_all_explicit_modes() {
        for opcode in 0x08..=0x0b {
            for mode in 0..4 {
                let row = classify(&[0x66, 0x0f, 0x3a, opcode, 0xc1, mode], "sse-float").unwrap();
                assert!(row["form"].as_str().unwrap().ends_with(&format!("rounding={mode}")));
                assert_eq!(row["finite_double_vectors"] == true, opcode & 1 == 1);
                assert_eq!(row["float_to_integer_edges"], true);
                assert!(classify(&[0x66, 0x0f, 0x3a, opcode, 0xc1, mode | 4], "sse-float").is_none());
            }
        }
    }

    #[test]
    fn horizontal_float_forms_preserve_precision_and_alias_classification() {
        for prefix in [0xf2, 0x66] {
            for opcode in [0x7c, 0x7d] {
                let distinct = classify(&[prefix, 0x0f, opcode, 0xc1], "sse-float").unwrap();
                let alias = classify(&[prefix, 0x0f, opcode, 0xc0], "sse-float").unwrap();
                assert_eq!(distinct["finite_double_vectors"] == true, prefix == 0x66);
                assert_eq!(alias["finite_double_vectors"] == true, prefix == 0x66);
                assert!(alias["form"].as_str().unwrap().ends_with(" alias"));
                assert!(!distinct["form"].as_str().unwrap().ends_with(" alias"));
            }
        }
    }

    #[test]
    fn packed_sad_windows_and_streaming_memory_forms_are_admitted() {
        for control in 0..8 {
            for modrm in [0xc1, 0xc0, 0x03] {
                let row = classify(&[0x66, 0x0f, 0x3a, 0x42, modrm, control], "sse").unwrap();
                assert!(row["form"].as_str().unwrap().ends_with(&format!("window={control}")));
            }
        }
        for body in [&[0xf2, 0x0f, 0xf0, 0x03][..], &[0x66, 0x0f, 0x38, 0x2a, 0x03],
            &[0x0f, 0x2b, 0x03], &[0x66, 0x0f, 0x2b, 0x03], &[0x66, 0x0f, 0xe7, 0x03]] {
            assert!(classify(body, "sse").is_some());
        }
    }

    #[test]
    fn variable_blends_and_bit_tests_are_bounded() {
        for opcode in [0x10, 0x14, 0x15, 0x17, 0x41] {
            for modrm in [0xc1, 0xc8, 0xc0, 0x03] {
                let row = classify(&[0x66, 0x0f, 0x38, opcode, modrm], "sse").unwrap();
                assert_eq!(row["packed_integer_edges"], true);
            }
        }
    }

    #[test]
    fn lane_insertion_extraction_admits_narrow_memory() {
        for opcode in [0x14, 0x15, 0x16, 0x17, 0x20, 0x21, 0x22] {
            for modrm in [0xc1, 0xc0, 0x03] {
                assert!(classify(&[0x66, 0x0f, 0x3a, opcode, modrm, 0xff], "sse").is_some());
            }
        }
        let row = classify(&[0x66, 0x0f, 0x3a, 0x14, 0x03, 0xff], "sse").unwrap();
        assert!(row["form"].as_str().unwrap().contains("mem8"));
        assert!(row["form"].as_str().unwrap().ends_with("lane=last"));
    }

    #[test]
    fn widening_forms_admit_exact_bounded_memory_operands() {
        for base in [0x20, 0x30] {
            for offset in 0..6 {
                let opcode = base + offset;
                let row = classify(&[0x66, 0x0f, 0x38, opcode, 0x03], "sse").unwrap();
                assert_eq!(row["packed_integer_edges"], true);
                assert!(classify(&[0x66, 0x0f, 0x38, opcode, 0xc0], "sse").is_some());
            }
        }
        let row = classify(&[0x66, 0x0f, 0x38, 0x22, 0x03], "sse").unwrap();
        assert!(row["form"].as_str().unwrap().contains("mem16"));
    }

    #[test]
    fn blend_masks_distinguish_empty_full_and_partial_selections() {
        for (opcode, mask) in [(0x0c, 15), (0x0d, 3), (0x0e, 255)] {
            for (control, suffix) in [(0, "mask=none"), (mask, "mask=all"), (1, "mask=mixed")] {
                let row = classify(&[0x66, 0x0f, 0x3a, opcode, 0xc1, control], "sse").unwrap();
                assert!(row["form"].as_str().unwrap().ends_with(suffix));
            }
        }
        let alias = classify(&[0x66, 0x0f, 0x38, 1, 0xc0], "sse").unwrap();
        assert!(alias["form"].as_str().unwrap().ends_with(" alias"));
    }

    #[test]
    fn horizontal_packed_forms_receive_edge_vectors(){
        for opcode in 1..=11{
            let row=classify(&[0x66,0x0f,0x38,opcode,0xc1],"sse").unwrap();
            assert_eq!(row["packed_integer_edges"],true);
            assert!(classify(&[0x66,0x0f,0x38,opcode,0x03],"sse").is_some());
            assert!(classify(&[0x0f,0x38,opcode,0xc1],"sse").is_none());
        }
    }

    #[test]
    fn packed_alignment_preserves_immediate_boundaries(){
        for (count,label) in [(0,"count=0"),(15,"count=1-15"),(16,"count=16"),(31,"count=17-31"),(32,"count=32+"),(255,"count=32+")]{
            let row=classify(&[0x66,0x0f,0x3a,0x0f,0xc1,count],"sse").unwrap();
            assert!(row["form"].as_str().unwrap().ends_with(label));
        }
        assert!(classify(&[0x66,0x0f,0x38,0x1c,0x03],"sse").is_some());
        assert!(classify(&[0x0f,0x38,0x1c,0xc1],"sse").is_none());
    }

    #[test]
    fn arithmetic_sse_uses_a_separate_bounded_vector_group(){
        for (body, double, integer) in [
            (&[0xf3, 0x0f, 0x2a, 0xc1][..], false, false),
            (&[0xf2, 0x0f, 0x2a, 0xc1], true, false),
            (&[0xf3, 0x0f, 0x5a, 0xc1], false, false),
            (&[0xf2, 0x0f, 0x5a, 0xc1], true, false),
            (&[0x0f, 0x5a, 0xc1], false, false),
            (&[0x66, 0x0f, 0x5a, 0xc1], true, false),
            (&[0x0f, 0x5b, 0xc1], false, true),
            (&[0xf3, 0x0f, 0xe6, 0xc1], false, true),
        ] {
            let row = classify(body, "sse-float").unwrap();
            assert_eq!(row["finite_double_vectors"] == true, double, "{body:02x?}");
            assert_eq!(row["packed_integer_edges"] == true, integer, "{body:02x?}");
        }
        let double = classify(&[0xf2, 0x0f, 0x58, 0xc1], "sse-float").unwrap();
        assert_eq!(double["finite_double_vectors"], true);
        let row=classify(&[0xf3,0x0f,0x58,0xc1],"sse-float").unwrap();
        assert_eq!(row["finite_float_vectors"],true);
        assert!(classify(&[0xf3,0x0f,0x58,0x01],"sse-float").is_none());
        assert!(classify(&[0xf3,0x0f,0x58,0xc1],"sse").is_none());
    }

    #[test]
    fn shift_count_classes_and_operand_widths() {
        let packed=classify(&[0x66,0x0f,0xf1,0xc1],"sse").unwrap();
        assert_eq!(packed["packed_shift_count_register"],"xmm1");
        assert_eq!(packed["packed_shift_lane_bits"],16);
        let small=classify(&[0x66,0x0f,0x71,0xf0,15],"sse").unwrap();
        let large=classify(&[0x66,0x0f,0x71,0xf0,16],"sse").unwrap();
        assert_ne!(small["form"],large["form"]);
        for opcode in [0xc0,0xc8,0xd0,0xd8]{
            assert!(classify(&[0xd2,opcode],"shifts").is_some());
            assert!(classify(&[0x66,0xd3,opcode],"shifts").is_some());
        }
        for opcode in [0xc0,0xc1,0xb0,0xb1]{
            assert!(classify(&[0x0f,opcode,0xc3],"integer").is_some());
        }
        assert!(classify(&[0x0f,0xba,0x2b,0xff],"memory").is_some());
        assert_eq!(classify(&[0xd3,0xe0],"shifts").unwrap()["shift_count"],"cl");
        assert_eq!(classify(&[0xc1,0xe0,0x20],"shifts").unwrap()["form"],"shl reg32,imm8 count=0");
        assert_eq!(classify(&[0x66,0xd1,0xe0],"shifts").unwrap()["operand_bits"],16);
        assert_eq!(classify(&[0xd2,0xe4],"shifts").unwrap()["operand_bits"],8);
        assert_eq!(classify(&[0x0f,0xa5,0xd8],"shifts").unwrap()["shift_count"],"cl");
        let scan=classify(&[0x66,0x0f,0xbc,0xc3],"integer").unwrap();
        assert_eq!(scan["scan_destination"],"eax");
        assert_eq!(scan["operand_bits"],16);
        assert_eq!(classify(&[0x66,0xd1,0xf8],"shifts").unwrap()["shift_count"],1);
        assert_eq!(classify(&[0xd1,0xd8],"shifts").unwrap()["shift_count"],1);
        for opcode in 0x40..=0x4f{
            assert!(classify(&[0x0f,opcode,0xc3],"integer").is_some());
            assert!(classify(&[0x66,0x0f,opcode,0xc3],"integer").is_some());
            assert!(classify(&[0x0f,opcode,0x03],"memory").is_some());
        }
        for opcode in 0x90..=0x9f{
            assert!(classify(&[0x0f,opcode,0xc0],"integer").is_some());
            assert!(classify(&[0x0f,opcode,0x03],"memory").is_some());
        }
        for body in [&[0xf6,0xe4][..],&[0x66,0xf7,0xe2],&[0xf7,0xe2]]{
            assert!(classify(body,"integer").is_some());
        }
    }
}
