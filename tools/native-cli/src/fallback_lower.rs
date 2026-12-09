//! Text-compatible native fallback lowering.
use super::{Instruction,Operand,OperandKind};

macro_rules! lines {
    ($($line:expr),* $(,)?) => {vec![$($line.to_string()),*]};
}

fn memory(operand:&Operand) -> Option<String> {effective_address(operand,true)}

fn effective_address(operand:&Operand,include_segment:bool) -> Option<String> {
    let OperandKind::Memory{segment,base,index,scale,disp}=&operand.kind else {return None;};
    let mut parts=Vec::new();
    if include_segment && !segment.is_empty() {
        if segment!="fs" {return None;}
        parts.push("m.fs_base".to_owned());
    }
    if !base.is_empty() {if register(base)?.1!=32{return None;}parts.push(format!("r.{base}"));}
    if !index.is_empty() {
        if register(index)?.1!=32{return None;}
        parts.push(if *scale==1 {format!("r.{index}")} else {format!("r.{index}.wrapping_mul({scale})")});
    }
    if *disp!=0 || parts.is_empty() {parts.push(format!("{:#x}u32",*disp as u32));}
    let mut parts=parts.into_iter();
    let mut result=parts.next()?;
    for part in parts {result.push_str(&format!(".wrapping_add({part})"));}
    Some(result)
}

fn register(name:&str) -> Option<(&'static str,u8)> {
    Some(match name {
        "eax"=>("eax",32),"ebx"=>("ebx",32),"ecx"=>("ecx",32),"edx"=>("edx",32),
        "esp"=>("esp",32),"ebp"=>("ebp",32),"esi"=>("esi",32),"edi"=>("edi",32),
        "al"=>("eax",8),"bl"=>("ebx",8),"cl"=>("ecx",8),"dl"=>("edx",8),
        "ah"=>("eax",9),"bh"=>("ebx",9),"ch"=>("ecx",9),"dh"=>("edx",9),
        "ax"=>("eax",16),"bx"=>("ebx",16),"cx"=>("ecx",16),"dx"=>("edx",16),
        "sp"=>("esp",16),"bp"=>("ebp",16),"si"=>("esi",16),"di"=>("edi",16),
        _=>return None,
    })
}

pub(crate) fn value(operand:&Operand) -> Option<String> {
    match &operand.kind {
        OperandKind::Immediate(v)=>Some(format!("{:#x}",*v as u32)),
        OperandKind::Register(name)=>{
            let (full,bits)=register(name)?;
            Some(match bits {
                8=>format!("u32::from(r.{full} as u8)"),
                9=>format!("u32::from((r.{full} >> 8) as u8)"),
                16=>format!("u32::from(r.{full} as u16)"),
                _=>format!("r.{full}"),
            })
        }
        OperandKind::Memory{..} if matches!(operand.size,1|2|4)=>Some(format!("m.read{}({})",operand.size*8,memory(operand)?)),
        _=>None,
    }
}

// A direct cast of an unsuffixed hexadecimal literal infers the target's
// signed type before the cast. Preserve the guest's unsigned immediate bits
// explicitly when that literal would overflow the signed destination.
fn signed_value(operand:&Operand,bits:u32)->Option<String>{
    let value=value(operand)?;
    if operand.immediate().is_some_and(|immediate|u64::from(immediate as u32)>=(1u64<<(bits-1))){
        Some(format!("{value}u32"))
    }else{Some(value)}
}

fn store(operand:&Operand,expr:&str) -> Option<String> {
    match &operand.kind {
        OperandKind::Register(name)=>{
            let (full,bits)=register(name)?;
            let full=format!("r.{full}");
            Some(match bits {
                8 if expr=="0"=>format!("{full} &= !0xff;"),
                8=>format!("{full} = ({full} & !0xff) | (({expr}) & 0xff);"),
                9=>format!("{full} = ({full} & !0xff00) | ((({expr}) & 0xff) << 8);"),
                16=>format!("{full} = ({full} & !0xffff) | (({expr}) & 0xffff);"),
                _=>format!("{full} = {expr};"),
            })
        }
        OperandKind::Memory{..} if matches!(operand.size,1|2|4)=>Some(format!("m.write{}({}, {expr});",operand.size*8,memory(operand)?)),
        _=>None,
    }
}

fn flags(op:&str,lhs:&str,count:Option<i64>) -> Vec<String> {
    let overflow=match op {
        "sar"=>"false".to_owned(),
        "shr"=>format!("({lhs} & 0x80000000) != 0"),
        _=>format!("(({lhs} ^ result) & 0x80000000) != 0"),
    };
    let mut result=lines!["r.zero = result == 0;","r.parity = (result as u8).count_ones() & 1 == 0;",
        "r.sign = (result & 0x80000000) != 0;"];
    if count==Some(1) {result.push(format!("r.overflow = {overflow};"));}
    else if count.is_none() {result.push(format!("if count == 1 {{ r.overflow = {overflow}; }}"));}
    result
}

fn float_source(operand:&Operand,bits:u32) -> Option<String> {
    if let Some(reg)=operand.register() {
        Some(if bits==128 {format!("r.{reg}")} else {format!("r.{reg} as u{bits}")})
    } else {Some(format!("m.read{bits}({})",memory(operand)?))}
}

// Capstone can expose legacy CMP* immediates as named predicate aliases.
pub(crate) fn float_comparison(op: &str) -> Option<(u32, bool, Option<u8>)> {
    let name = op.strip_prefix("cmp")?;
    let (predicate, suffix) = name.split_at_checked(name.len().checked_sub(2)?)?;
    let (width, scalar) = match suffix {
        "ps" => (32, false), "pd" => (64, false),
        "ss" => (32, true), "sd" => (64, true), _ => return None,
    };
    let predicate = match predicate {
        "" => None, "eq" => Some(0), "lt" => Some(1), "le" => Some(2),
        "unord" => Some(3), "neq" => Some(4), "nlt" => Some(5),
        "nle" => Some(6), "ord" => Some(7), _ => return None,
    };
    Some((width, scalar, predicate))
}

fn arithmetic_operator(op:&str) -> &'static str {
    match op {
        "addss"|"addps"|"addsd"|"addpd" => "+",
        "subss"|"subps"|"subsd"|"subpd" => "-",
        "divss"|"divps"|"divsd"|"divpd" => "/",
        _ => "*",
    }
}

// Bounded scalar string transfers. Keep the existing dword REP lowering
// unchanged so established startup fixtures retain their generated text.
fn string_transfer(insn:&Instruction)->Option<Vec<String>>{
    let (repeat,op)=insn.mnemonic.strip_prefix("rep ").map_or((false,insn.mnemonic.as_str()),|op|(true,op));
    let (kind,width)=match op{
        "lodsb"=>("load",1),"lodsw"=>("load",2),"lodsd"=>("load",4),
        "stosb"=>("store",1),"stosw"=>("store",2),
        "movsb"=>("move",1),"movsw"=>("move",2),"movsd" if !repeat=>("move",4),
        _=>return None,
    };
    if insn.address_size!=4||insn.prefix[1]!=0||
        insn.size!=1+usize::from(repeat)+usize::from(width==2){return None;}
    let bits=width*8;
    let mut body=match kind{
        "load"=>match width{
            1=>lines!["r.eax = (r.eax & !0xff) | m.read8(r.esi);"],
            2=>lines!["r.eax = (r.eax & !0xffff) | m.read16(r.esi);"],
            _=>lines!["r.eax = m.read32(r.esi);"],
        },
        "store"=>lines![format!("m.write{bits}(r.edi, r.eax);")],
        _=>lines![format!("let value = m.read{bits}(r.esi);"),format!("m.write{bits}(r.edi, value);")],
    };
    for reg in ["esi","edi"]{
        if (reg=="esi"&&kind!="store")||(reg=="edi"&&kind!="load"){
            body.push(format!("r.{reg} = if r.direction {{ r.{reg}.wrapping_sub({width}) }} else {{ r.{reg}.wrapping_add({width}) }};"));
        }
    }
    if repeat{
        let mut rows=lines!["while r.ecx != 0 {"];
        rows.extend(body.into_iter().map(|line|format!("    {line}")));
        rows.extend(lines!["    r.ecx = r.ecx.wrapping_sub(1);","}"]);
        Some(rows)
    }else{Some(body)}
}

fn string_compare(insn:&Instruction)->Option<Vec<String>>{
    let (repeat,op)=if let Some(op)=insn.mnemonic.strip_prefix("repne "){(2,op)}
        else if let Some(op)=insn.mnemonic.strip_prefix("repe ").or_else(||insn.mnemonic.strip_prefix("rep ")){(1,op)}
        else{(0,insn.mnemonic.as_str())};
    // Preserve the established fixture lowering for this encoding.
    if insn.mnemonic=="repne scasb"{return None;}
    let (compare,width)=match op{
        "cmpsb"=>(true,1),"cmpsw"=>(true,2),"cmpsd"=>(true,4),
        "scasb"=>(false,1),"scasw"=>(false,2),"scasd"=>(false,4),_=>return None,
    };
    if insn.address_size!=4||insn.prefix[1]!=0||
        insn.size!=1+usize::from(repeat!=0)+usize::from(width==2){return None;}
    let bits=width*8;
    let lhs=if compare{format!("m.read{bits}(r.esi)")}else{"r.eax".into()};
    let mut body=lines![format!("let lhs = {lhs} as u{bits};"),
        format!("let rhs = m.read{bits}(r.edi) as u{bits};"),
        "let (result, carry) = lhs.overflowing_sub(rhs);",
        "r.carry = carry;","r.zero = result == 0;",
        "r.parity = (result as u8).count_ones() & 1 == 0;",
        format!("r.sign = result & (1u{bits} << {}) != 0;",bits-1),
        format!("r.overflow = ((lhs ^ rhs) & (lhs ^ result) & (1u{bits} << {})) != 0;",bits-1)];
    for reg in ["esi","edi"]{
        if reg=="edi"||compare{
            body.push(format!("r.{reg} = if r.direction {{ r.{reg}.wrapping_sub({width}) }} else {{ r.{reg}.wrapping_add({width}) }};"));
        }
    }
    if repeat==0{return Some(body);}
    let mut rows=lines!["while r.ecx != 0 {"];
    rows.extend(body.into_iter().map(|line|format!("    {line}")));
    rows.extend(lines!["    r.ecx = r.ecx.wrapping_sub(1);",
        if repeat==1{"    if !r.zero { break; }"}else{"    if r.zero { break; }"},"}"]);
    Some(rows)
}

pub(crate) fn translate(insn:&Instruction,pc:u64) -> Option<Vec<String>> {
    if let Some(rows)=string_transfer(insn).or_else(||string_compare(insn)){return Some(rows);}
    if insn.address_size!=4 && insn.operands.iter().any(Operand::memory){return None;}
    let op=insn.mnemonic.as_str();
    if insn.address_size!=4 && matches!(op,"repne scasb"|"rep stosd"|"rep movsd"|"stosd"){return None;}
    let args=&insn.operands;
    let arg=|i:usize|args.get(i);
    let reg=|i:usize|arg(i).and_then(Operand::register);
    let imm=|i:usize|arg(i).and_then(Operand::immediate);
    let mem=|i:usize|arg(i).is_some_and(Operand::memory);
    let xmm=|i:usize|arg(i).is_some_and(Operand::xmm);
    let size=|i:usize|arg(i).map_or(0,|a|a.size);
    let v=|i:usize|value(arg(i)?);
    let m=|i:usize|memory(arg(i)?);
    let s=|i:usize,expr:&str|store(arg(i)?,expr);
    let f=|i:usize,bits:u32|float_source(arg(i)?,bits);
    let one=args.len()==1;
    let two=args.len()==2;
    let all_xmm=||args.iter().all(Operand::xmm);
    let result=match op {
        "andn"|"bextr"|"bzhi" if args.len()==3 && reg(0).is_some() && size(0)==4 &&
            size(1)==4 && size(2)==4 => {
            let mut rows = lines![format!("let lhs = {};",v(1)?),format!("let rhs = {};",v(2)?)];
            match op {
                "andn" => rows.extend(lines!["let result = !lhs & rhs;", "r.carry = false;"]),
                "bextr" => rows.extend(lines!["let start = rhs & 255;",
                    "let length = ((rhs >> 8) & 255).min(32u32.saturating_sub(start));",
                    "let result = if length == 0 { 0 } else { (lhs >> start) & (u32::MAX >> (32 - length)) };",
                    "r.carry = false;"]),
                _ => rows.extend(lines!["let index = rhs & 255;",
                    "let result = if index >= 32 { lhs } else { lhs & ((1u32 << index) - 1) };",
                    "r.carry = index >= 32;"]),
            }
            rows.extend(lines!["r.zero = result == 0;", "r.overflow = false;"]);
            if op!="bextr" { rows.push("r.sign = (result & 0x80000000) != 0;".into()); }
            rows.push(s(0,"result")?);
            rows
        }
        "blsi"|"blsmsk"|"blsr" if two && reg(0).is_some() && size(0)==4 && size(1)==4 => {
            let operation = match op { "blsi"=>"value & value.wrapping_neg()",
                "blsmsk"=>"value ^ value.wrapping_sub(1)", _=>"value & value.wrapping_sub(1)" };
            lines![format!("let value = {};",v(1)?),format!("let result = {operation};"),
                if op=="blsi" { "r.carry = value != 0;" } else { "r.carry = value == 0;" },
                "r.zero = result == 0;", "r.overflow = false;", "r.sign = (result & 0x80000000) != 0;",
                s(0,"result")?]
        }
        "rorx"|"shlx"|"shrx"|"sarx" if args.len()==3 && reg(0).is_some() &&
            size(0)==4 && size(1)==4 => {
            let count = if op=="rorx" { format!("{}",imm(2)? as u32 & 31) }
                else if reg(2).is_some() && size(2)==4 { format!("({}) & 31",v(2)?) }
                else { return None; };
            let value=v(1)?;
            let result=match op {
                "rorx"=>format!("({value}).rotate_right({count})"),
                "shlx"=>format!("({value}) << ({count})"),
                "shrx"=>format!("({value}) >> ({count})"),
                _=>format!("(({value} as i32) >> ({count})) as u32"),
            };
            lines![s(0,&result)?]
        }
        "mulx" if args.len()==3 && reg(0).is_some() && reg(1).is_some() &&
            size(0)==4 && size(1)==4 && size(2)==4 => {
            // MULX reads implicit EDX and its explicit source before either
            // destination changes. When destinations alias, the high half wins.
            lines![format!("let product = u64::from(r.edx) * u64::from({});",v(2)?),
                s(1,"product as u32")?,s(0,"(product >> 32) as u32")?]
        }
        "adcx"|"adox" if two && reg(0).is_some() && size(0)==4 && size(1)==4 => {
            // Independent carry chains: only CF (ADCX) or OF (ADOX) changes.
            let flag=if op=="adcx"{"carry"}else{"overflow"};
            lines![format!("let sum = u64::from({}) + u64::from({}) + u64::from(r.{flag});",v(0)?,v(1)?),
                format!("r.{flag} = sum >> 32 != 0;"),s(0,"sum as u32")?]
        }
        "pdep"|"pext" if args.len()==3 && reg(0).is_some() && reg(1).is_some() &&
            size(0)==4 && size(1)==4 && size(2)==4 => {
            // Snapshot both inputs before the destination is modified. Walk
            // only selected mask bits, in ascending order; flags are unchanged.
            let (source_bit, destination_bit) = if op=="pdep" {
                ("packed_bit", "mask_bit")
            } else { ("mask_bit", "packed_bit") };
            lines![format!("let source = {};",v(1)?),
                format!("let mut mask = {};",v(2)?),
                "let mut result = 0u32;", "let mut packed_bit = 1u32;",
                "while mask != 0 {", "    let mask_bit = mask & mask.wrapping_neg();",
                format!("    if source & {source_bit} != 0 {{ result |= {destination_bit}; }}"),
                "    mask &= mask - 1;", "    packed_bit <<= 1;", "}",
                s(0,"result")?]
        }
        "crc32" if two && reg(0).is_some() && size(0)==4 && matches!(size(1),1|2|4) => {
            // CRC32C uses the reflected Castagnoli polynomial, no initial
            // complement or final XOR. Read the source before writing dest.
            lines![
                format!("let mut crc = {} ^ {};", v(0)?, v(1)?),
                format!("for _ in 0..{} {{", size(1)*8),
                "    crc = (crc >> 1) ^ (0x82f63b78u32 & 0u32.wrapping_sub(crc & 1));",
                "}",
                s(0, "crc")?
            ]
        }
        "movnti" if two && mem(0) && size(0)==4 && reg(1).is_some() && size(1)==4 =>
            lines![s(0, &v(1)?)?],
        "popcnt"|"lzcnt"|"tzcnt" if two && reg(0).is_some() && matches!(size(0),2|4) && size(0)==size(1) => {
            let width = size(0) * 8;
            let method = match op { "popcnt" => "count_ones", "lzcnt" => "leading_zeros", _ => "trailing_zeros" };
            let mut rows = lines![
                format!("let value = {} as u{width};", v(1)?),
                format!("let result = value.{method}();")
            ];
            if op == "popcnt" {
                rows.extend(lines!["r.zero = value == 0;", "r.carry = false;",
                    "r.overflow = false;", "r.sign = false;", "r.parity = false;"]);
            } else {
                // CF and ZF are defined; remaining arithmetic flags are not.
                rows.extend(lines!["r.carry = value == 0;", "r.zero = result == 0;"]);
            }
            rows.push(s(0, "result")?);
            rows
        }
        "movbe" if two && matches!(size(0),2|4) && size(0)==size(1) &&
            (reg(0).is_some() && mem(1) || mem(0) && reg(1).is_some()) => {
            let source = v(1)?;
            let swapped = if size(0)==2 { format!("u32::from(({source} as u16).swap_bytes())") }
                else { format!("({source}).swap_bytes()") };
            lines![s(0, &swapped)?]
        }
        "bsf"|"bsr" if two && reg(0).is_some() && matches!(size(0),2|4) && size(0)==size(1)=>{
            // The destination is architecturally undefined for a zero source.
            // Retaining its existing value is permitted; only ZF is defined.
            let index=if op=="bsf"{"value.trailing_zeros()"}else{"31 - value.leading_zeros()"};
            lines![format!("let value = {};",v(1)?),"r.zero = value == 0;",
                "if value != 0 {",s(0,index)?,"}"]
        }
        // These forms extend the existing bounded ST0/ST1 binary64 model.
        // They do not model arbitrary x87 stack depth or extended precision.
        "fld" if one && mem(0) && size(0)==4=>lines!["r.x87_st1 = r.x87_st0;",
            format!("r.x87_st0 = f64::from(f32::from_bits(m.read32({})));",m(0)?)],
        "fld1" if args.is_empty()=>lines!["r.x87_st1 = r.x87_st0;","r.x87_st0 = 1.0;"],
        "fsincos"=>lines!["let (sin, cos) = r.x87_st0.sin_cos();","r.x87_st0 = cos;","r.x87_st1 = sin;"],
        "fstp" if one && mem(0) && size(0)==4=>lines![format!("m.write32({}, (r.x87_st0 as f32).to_bits());",m(0)?),
            "r.x87_st0 = r.x87_st1;","r.x87_st1 = 0.0;"],
        "fstp" if one && mem(0) && size(0)==8=>lines![format!("m.write64({}, r.x87_st0.to_bits());",m(0)?),
            "r.x87_st0 = r.x87_st1;","r.x87_st1 = 0.0;"],
        "fild" if one && mem(0) && size(0)==8=>lines!["r.x87_st1 = r.x87_st0;",
            format!("r.x87_st0 = m.read64({}) as i64 as f64;",m(0)?)],
        "fchs"=>lines!["r.x87_st0 = -r.x87_st0;"],
        "fnclex"=>lines!["r.x87_exception_pending = false;"],
        "wait"=>lines![format!("if r.x87_exception_pending {{ return Err(\"pending x87 exception at {pc:#x}\".into()); }}")],
        "fldcw" if one && mem(0) && size(0)==2=>lines![format!("r.x87_control = m.read16({}) as u16;",m(0)?)],
        "fnstcw" if one && mem(0) && size(0)==2=>lines![format!("m.write16({}, u32::from(r.x87_control));",m(0)?)],
        "stmxcsr" if one && mem(0) && size(0)==4=>lines![format!("m.write32({}, r.mxcsr);",m(0)?)],
        "ldmxcsr" if one && mem(0) && size(0)==4=>lines![format!("let mxcsr = m.read32({});",m(0)?),
            format!("if mxcsr & 0xffff0000 != 0 {{ return Err(\"unsupported MXCSR reserved bits at {pc:#x}\".into()); }}"),
            "r.mxcsr = mxcsr;"],
        "faddp" if insn.operands_text=="st(1)"=>lines!["r.x87_st0 = r.x87_st1 + r.x87_st0;","r.x87_st1 = 0.0;"],
        "fdivrp" if insn.operands_text=="st(1)"=>lines!["r.x87_st0 = r.x87_st0 / r.x87_st1;","r.x87_st1 = 0.0;"],
        "fmul" if one && mem(0) && size(0)==4=>lines![format!("r.x87_st0 *= f64::from(f32::from_bits(m.read32({})));",m(0)?)],
        "fmul" if one && mem(0) && size(0)==8=>lines![format!("r.x87_st0 *= f64::from_bits(m.read64({}));",m(0)?)],
        "movddup" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==8)=>{
            let d=reg(0)?;
            lines![format!("let source = u128::from({});",f(1,64)?),format!("r.{d} = source | (source << 64);")]
        }
        "movsldup"|"movshdup" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let offset=if op=="movshdup"{32}else{0};
            lines![format!("let source = {};",f(1,128)?),
                format!("let low = (source >> {offset}) & 0xffffffff;"),
                format!("let high = (source >> {}) & 0xffffffff;",offset+64),
                format!("r.{d} = low | (low << 32) | (high << 64) | (high << 96);")]
        }
        "movss"|"movsd" if two && all_xmm()=>{
            let d=reg(0)?;
            let width=if op=="movss"{32}else{64};
            lines![format!("r.{d} = (r.{d} & (!0u128 << {width})) | u128::from(r.{} as u{width});",reg(1)?)]
        }
        "movsd" if two && xmm(0) && mem(1)&&size(1)==8=>lines![format!("r.{} = u128::from(m.read64({}));",reg(0)?,m(1)?)],
        "movsd" if two && mem(0)&&size(0)==8 && xmm(1)=>lines![format!("m.write64({}, r.{} as u64);",m(0)?,reg(1)?)],
        "movss" if two && xmm(0) && mem(1)=>lines![format!("r.{} = u128::from(m.read32({}));",reg(0)?,m(1)?)],
        "movss" if two && mem(0) && xmm(1)=>lines![format!("m.write32({}, r.{} as u32);",m(0)?,reg(1)?)],
        "movq" if two && xmm(0)=>lines![format!("r.{} = u128::from({});",reg(0)?,f(1,64)?)],
        "movq" if two && mem(0) && xmm(1)=>lines![format!("m.write64({}, r.{} as u64);",m(0)?,reg(1)?)],
        "movaps"|"movups"|"movapd"|"movupd"|"movdqa"|"movdqu" if two && all_xmm()=>{
            if reg(0)==reg(1){lines!["// register move to itself"]}else{lines![format!("r.{} = r.{};",reg(0)?,reg(1)?)]}
        }
        "movaps"|"movups"|"movapd"|"movupd"|"movdqa"|"movdqu"|"lddqu"|"movntdqa" if two && xmm(0) && mem(1)&&size(1)==16=>
            lines![format!("r.{} = m.read128({});",reg(0)?,m(1)?)],
        "movaps"|"movups"|"movapd"|"movupd"|"movdqa"|"movdqu"|"movntps"|"movntpd"|"movntdq" if two && mem(0)&&size(0)==16 && xmm(1)=>
            lines![format!("m.write128({}, r.{});",m(0)?,reg(1)?)],
        "xorps"|"xorpd"|"pxor" if two && xmm(0) && reg(0)==reg(1)=>lines![format!("r.{} = 0;",reg(0)?)],
        "xorps" if two && xmm(0) && mem(1)=>lines![format!("r.{} ^= m.read128({});",reg(0)?,m(1)?)],
        "cvttss2si"|"cvttsd2si"|"cvtss2si"|"cvtsd2si"
            if two && reg(0).is_some_and(|name| register(name).is_some_and(|(_, bits)| bits == 32)) => {
            let width = if op.contains("sd") { 64 } else { 32 };
            if !xmm(1) && !(mem(1) && u32::from(size(1)) * 8 == width) { return None; }
            let rounding = if op.starts_with("cvtt") { "trunc" } else { "round_ties_even" };
            lines![
                format!("let value = f{width}::from_bits({}) as f64;", f(1, width)?),
                format!("let rounded = value.{rounding}();"),
                "let result = if (-2147483648.0..2147483648.0).contains(&rounded) { rounded as i32 as u32 } else { 0x80000000u32 };",
                s(0, "result")?
            ]
        }
        "cvttps2dq"|"cvtps2dq"|"cvttpd2dq"|"cvtpd2dq"
            if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let width = if op.contains("pd") { 64 } else { 32 };
            let rounding = if op.starts_with("cvtt") { "trunc" } else { "round_ties_even" };
            lines![
                format!("let source = {};", f(1, 128)?),
                "let mut result = 0u128;",
                format!("for lane in 0..{} {{", 128 / width),
                format!("    let value = f{width}::from_bits((source >> (lane * {width})) as u{width}) as f64;"),
                format!("    let rounded = value.{rounding}();"),
                "    let integer = if (-2147483648.0..2147483648.0).contains(&rounded) { rounded as i32 as u32 } else { 0x80000000u32 };",
                "    result |= u128::from(integer) << (lane * 32);",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "cvtsi2ss"|"cvtsi2sd" if two && xmm(0) && size(1) == 4 => {
            let d = reg(0)?;
            let width = if op == "cvtsi2ss" { 32 } else { 64 };
            lines![
                format!("let value = ({} as i32 as f{width}).to_bits();", v(1)?),
                format!("r.{d} = (r.{d} & (!0u128 << {width})) | u128::from(value);")
            ]
        }
        "mulsd" if two && xmm(0) && mem(1)=>{
            let d=reg(0)?;
            lines![format!("let lhs = f64::from_bits(r.{d} as u64);"),format!("let rhs = f64::from_bits(m.read64({}));",m(1)?),
                "let result = (lhs * rhs).to_bits();",format!("r.{d} = (r.{d} & (!0u128 << 64)) | u128::from(result);")]
        }
        "cvtpd2ps" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => lines![
            format!("let source = {};", f(1, 128)?),
            "let low = (f64::from_bits(source as u64) as f32).to_bits();",
            "let high = (f64::from_bits((source >> 64) as u64) as f32).to_bits();",
            format!("r.{} = u128::from(low) | (u128::from(high) << 32);", reg(0)?)
        ],
        "cvtps2pd"|"cvtdq2pd" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 8) => {
            let d = reg(0)?;
            let convert = if op == "cvtps2pd" { "f32::from_bits(bits) as f64" } else { "bits as i32 as f64" };
            lines![
                format!("let source = {};", f(1, 64)?),
                "let mut result = 0u128;",
                "for lane in 0..2 {",
                "    let bits = (source >> (lane * 32)) as u32;",
                format!("    let value = ({convert}).to_bits();"),
                "    result |= u128::from(value) << (lane * 64);",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "cvtdq2ps" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            lines![
                format!("let source = {};", f(1, 128)?),
                "let mut result = 0u128;",
                "for lane in 0..4 {",
                "    let value = ((source >> (lane * 32)) as i32 as f32).to_bits();",
                "    result |= u128::from(value) << (lane * 32);",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "movlpd"|"movlps" if two && xmm(0) && mem(1)&&size(1)==8=>{
            let d=reg(0)?;
            lines![format!("r.{d} = (r.{d} & (!0u128 << 64)) | u128::from(m.read64({}));",m(1)?)]
        }
        "movlpd"|"movlps" if two && mem(0)&&size(0)==8 && xmm(1)=>lines![format!("m.write64({}, r.{} as u64);",m(0)?,reg(1)?)],
        "movhpd"|"movhps" if two && xmm(0) && mem(1)&&size(1)==8=>{
            let d=reg(0)?;
            lines![format!("r.{d} = (r.{d} & 0xffffffffffffffff) | (u128::from(m.read64({})) << 64);",m(1)?)]
        }
        "movhpd"|"movhps" if two && mem(0)&&size(0)==8 && xmm(1)=>lines![format!("m.write64({}, (r.{} >> 64) as u64);",m(0)?,reg(1)?)],
        "movhlps"|"movlhps" if two && all_xmm()=>{
            let d=reg(0)?;
            let source=reg(1)?;
            if op=="movhlps"{lines![format!("r.{d} = (r.{d} & (!0u128 << 64)) | (r.{source} >> 64);")]}
            else{lines![format!("r.{d} = (r.{d} & 0xffffffffffffffff) | (r.{source} << 64);")]}
        }
        "minss"|"maxss"|"minsd"|"maxsd" if two && xmm(0) => {
            let d = reg(0)?;
            let width = if op.ends_with("sd") { 64 } else { 32 };
            if !xmm(1) && !(mem(1) && u32::from(size(1)) * 8 == width) { return None; }
            let compare = if op.starts_with("min") { "<" } else { ">" };
            // SSE returns the second operand on equality or unordered input.
            lines![
                format!("let lhs = r.{d} as u{width};"),
                format!("let rhs = {};", f(1, width)?),
                format!("let result = if f{width}::from_bits(lhs) {compare} f{width}::from_bits(rhs) {{ lhs }} else {{ rhs }};"),
                format!("r.{d} = (r.{d} & (!0u128 << {width})) | u128::from(result);")
            ]
        }
        "minps"|"maxps"|"minpd"|"maxpd" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let width = if op.ends_with("pd") { 64 } else { 32 };
            let compare = if op.starts_with("min") { "<" } else { ">" };
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};", f(1, 128)?),
                "let mut result = 0u128;",
                format!("for lane in 0..{} {{", 128 / width),
                format!("    let shift = lane * {width};"),
                format!("    let lhs = (destination >> shift) as u{width};"),
                format!("    let rhs = (source >> shift) as u{width};"),
                format!("    let value = if f{width}::from_bits(lhs) {compare} f{width}::from_bits(rhs) {{ lhs }} else {{ rhs }};"),
                "    result |= u128::from(value) << shift;",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "addsd"|"subsd"|"divsd"|"mulsd" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 8) => {
            let d = reg(0)?;
            let operator = arithmetic_operator(op);
            lines![
                format!("let lhs = f64::from_bits(r.{d} as u64);"),
                format!("let rhs = f64::from_bits({});", f(1, 64)?),
                format!("let result = (lhs {operator} rhs).to_bits();"),
                format!("r.{d} = (r.{d} & (!0u128 << 64)) | u128::from(result);")
            ]
        }
        "addpd"|"subpd"|"divpd"|"mulpd" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let operator = arithmetic_operator(op);
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};", f(1, 128)?),
                "let mut result = 0u128;",
                "for lane in 0..2 {",
                "    let shift = lane * 64;",
                "    let lhs = f64::from_bits((destination >> shift) as u64);",
                "    let rhs = f64::from_bits((source >> shift) as u64);",
                format!("    result |= u128::from((lhs {operator} rhs).to_bits()) << shift;"),
                "}",
                format!("r.{d} = result;")
            ]
        }
        "addss"|"subss"|"divss"|"mulss" if two && xmm(0)=>{
            let d=reg(0)?;
            let operator=arithmetic_operator(op);
            lines![format!("let lhs = f32::from_bits(r.{d} as u32);"),format!("let rhs = f32::from_bits({});",f(1,32)?),
                format!("let result = (lhs {operator} rhs).to_bits();"),
                format!("r.{d} = (r.{d} & (!0u128 << 32)) | u128::from(result);")]
        }
        "unpcklps" if two && all_xmm()=>{
            let d=reg(0)?;
            lines![format!("let destination = r.{d};"),format!("let source = r.{};",reg(1)?),
                format!("r.{d} = (destination & 0xffffffff) | ((source & 0xffffffff) << 32) | (((destination >> 32) & 0xffffffff) << 64) | (((source >> 32) & 0xffffffff) << 96);")]
        }
        "shufpd" if args.len()==3 && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let control=imm(2)? as u8;
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                format!("r.{d} = ((destination >> {}) & 0xffffffffffffffff) | (((source >> {}) & 0xffffffffffffffff) << 64);",u32::from(control&1)*64,u32::from((control>>1)&1)*64)]
        }
        "shufps" if args.len()==3 && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let control=imm(2)?;
            let lane=|i:u32|((control>>i)&3)*32;
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                format!("r.{d} = ((destination >> {}) & 0xffffffff) | (((destination >> {}) & 0xffffffff) << 32) | (((source >> {}) & 0xffffffff) << 64) | (((source >> {}) & 0xffffffff) << 96);",lane(0),lane(2),lane(4),lane(6))]
        }
        _ if float_comparison(op).is_some() && xmm(0) => {
            let (width, scalar, alias) = float_comparison(op)?;
            let predicate = if args.len() == 3 { imm(2)? as u8 & 7 }
                else if two { alias? } else { return None; };
            let source_bits = if scalar { width } else { 128 };
            if !xmm(1) && !(mem(1) && u32::from(size(1)) * 8 == source_bits) { return None; }
            let d = reg(0)?;
            let compare = match predicate {
                0 => "lhs == rhs", 1 => "lhs < rhs", 2 => "lhs <= rhs",
                3 => "lhs.is_nan() || rhs.is_nan()", 4 => "lhs != rhs",
                5 => "lhs >= rhs || lhs.is_nan() || rhs.is_nan()",
                6 => "lhs > rhs || lhs.is_nan() || rhs.is_nan()",
                _ => "!lhs.is_nan() && !rhs.is_nan()",
            };
            let initial = if scalar { format!("destination & (!0u128 << {width})") } else { "0u128".into() };
            lines![
                format!("let destination = r.{d};"),
                format!("let source = u128::from({});", f(1, source_bits)?),
                format!("let mut result = {initial};"),
                format!("for lane in 0..{} {{", if scalar { 1 } else { 128 / width }),
                format!("    let shift = lane * {width};"),
                format!("    let lhs = f{width}::from_bits((destination >> shift) as u{width});"),
                format!("    let rhs = f{width}::from_bits((source >> shift) as u{width});"),
                format!("    if {compare} {{ result |= u128::from(u{width}::MAX) << shift; }}"),
                "}",
                format!("r.{d} = result;")
            ]
        }
        "dpps"|"dppd" if args.len() == 3 && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let width = if op == "dpps" { 32 } else { 64 };
            let lanes = 128 / width;
            let control = imm(2)? as u8;
            let mut rows = lines![
                format!("let destination = r.{d};"),
                format!("let source = {};", f(1, 128)?)
            ];
            // Disabled input lanes contribute positive zero. Preserve the
            // specified pairwise reduction, rather than a left-fold or FMA.
            for lane in 0..lanes {
                let shift = lane * width;
                rows.push(if control & (1 << (lane + 4)) != 0 {
                    format!("let p{lane} = f{width}::from_bits((destination >> {shift}) as u{width}) * f{width}::from_bits((source >> {shift}) as u{width});")
                } else {
                    format!("let p{lane} = 0.0f{width};")
                });
            }
            rows.push(if width == 32 {
                "let sum = ((p0 + p1) + (p2 + p3)).to_bits();".to_owned()
            } else {
                "let sum = (p0 + p1).to_bits();".to_owned()
            });
            rows.push("let mut result = 0u128;".to_owned());
            for lane in 0..lanes {
                if control & (1 << lane) != 0 {
                    rows.push(format!("result |= u128::from(sum) << {};", lane * width));
                }
            }
            rows.push(format!("r.{d} = result;"));
            rows
        }
        "roundps"|"roundpd"|"roundss"|"roundsd" if args.len() == 3 && xmm(0) => {
            let d = reg(0)?;
            let width = if op.ends_with("pd") || op.ends_with("sd") { 64 } else { 32 };
            let scalar = op.ends_with("ss") || op.ends_with("sd");
            let control = imm(2)? as u8;
            // Bit 2 selects the guest MXCSR rounding mode, which is not yet
            // modeled. Admit only explicit rounding directions.
            if control & 4 != 0 { return None; }
            let rounding = match control & 3 {
                0 => "round_ties_even",
                1 => "floor",
                2 => "ceil",
                _ => "trunc",
            };
            let source_bits = if scalar { width } else { 128 };
            if !xmm(1) && !(mem(1) && u32::from(size(1)) * 8 == source_bits) { return None; }
            if scalar {
                lines![
                    format!("let value = f{width}::from_bits({});", f(1, width)?),
                    format!("let result = value.{rounding}().to_bits();"),
                    format!("r.{d} = (r.{d} & (!0u128 << {width})) | u128::from(result);")
                ]
            } else {
                lines![
                    format!("let source = {};", f(1, 128)?),
                    "let mut result = 0u128;",
                    format!("for lane in 0..{} {{", 128 / width),
                    format!("    let shift = lane * {width};"),
                    format!("    let value = f{width}::from_bits((source >> shift) as u{width});"),
                    format!("    result |= u128::from(value.{rounding}().to_bits()) << shift;"),
                    "}",
                    format!("r.{d} = result;")
                ]
            }
        }
        "haddps"|"haddpd"|"hsubps"|"hsubpd" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let width = if op.ends_with("pd") { 64 } else { 32 };
            let operator = if op.starts_with("hadd") { "+" } else { "-" };
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};", f(1, 128)?),
                "let mut result = 0u128;",
                "for (half, input) in [destination, source].iter().copied().enumerate() {",
                format!("    for pair in 0..{} {{", 64 / width),
                format!("        let shift = pair * {};", width * 2),
                format!("        let lhs = f{width}::from_bits((input >> shift) as u{width});"),
                format!("        let rhs = f{width}::from_bits((input >> (shift + {width})) as u{width});"),
                format!("        result |= u128::from((lhs {operator} rhs).to_bits()) << (half * 64 + pair * {width});"),
                "    }",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "addsubps"|"addsubpd" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let width = if op == "addsubps" { 32 } else { 64 };
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};", f(1, 128)?),
                "let mut result = 0u128;",
                format!("for lane in 0..{} {{", 128 / width),
                format!("    let shift = lane * {width};"),
                format!("    let lhs = f{width}::from_bits((destination >> shift) as u{width});"),
                format!("    let rhs = f{width}::from_bits((source >> shift) as u{width});"),
                "    let value = if lane & 1 == 0 { lhs - rhs } else { lhs + rhs };",
                "    result |= u128::from(value.to_bits()) << shift;",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "addps"|"divps"|"mulps"|"subps" if two && xmm(0)=>{
            let d=reg(0)?;
            let operator=arithmetic_operator(op);
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),"let mut result = 0u128;",
                "for lane in 0..4 {","    let shift = lane * 32;","    let lhs = f32::from_bits((destination >> shift) as u32);",
                "    let rhs = f32::from_bits((source >> shift) as u32);",format!("    result |= u128::from((lhs {operator} rhs).to_bits()) << shift;"),
                "}",format!("r.{d} = result;")]
        }
        "andps" if two && xmm(0)=>lines![format!("r.{} &= {};",reg(0)?,f(1,128)?)],
        "andpd"|"pand"|"orps"|"orpd"|"por"|"xorps"|"xorpd"|"pxor"|
        "andnps"|"andnpd"|"pandn" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let source=f(1,128)?;
            let expr=match op{
                "andpd"|"pand"=>format!("r.{d} & {source}"),
                "orps"|"orpd"|"por"=>format!("r.{d} | {source}"),
                "xorps"|"xorpd"|"pxor"=>format!("r.{d} ^ {source}"),
                _=>format!("!r.{d} & {source}"),
            };
            lines![format!("r.{d} = {expr};")]
        }
        "paddb"|"paddw"|"paddd"|"paddq"|"psubb"|"psubw"|"psubd"|"psubq"
            if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let width=match op.as_bytes().last()?{b'b'=>8,b'w'=>16,b'd'=>32,_=>64};
            let method=if op.starts_with("padd"){"wrapping_add"}else{"wrapping_sub"};
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;",format!("for lane in 0..{} {{",128/width),
                format!("    let shift = lane * {width};"),
                format!("    let lhs = (destination >> shift) as u{width};"),
                format!("    let rhs = (source >> shift) as u{width};"),
                format!("    result |= u128::from(lhs.{method}(rhs)) << shift;"),"}",
                format!("r.{d} = result;")]
        }
        "paddsb"|"paddsw"|"paddusb"|"paddusw"|"psubsb"|"psubsw"|"psubusb"|"psubusw"|
        "pminub"|"pmaxub"|"pminsw"|"pmaxsw"|"pminsb"|"pmaxsb"|"pminsd"|"pmaxsd"|
        "pminuw"|"pmaxuw"|"pminud"|"pmaxud"|"pavgb"|"pavgw"|"pmullw"|"pmulld"|"pmulhw"|"pmulhuw"
            if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let width = match op.as_bytes().last()? { b'b' => 8, b'd' => 32, _ => 16 };
            let signed = matches!(op, "paddsb"|"paddsw"|"psubsb"|"psubsw"|"pminsw"|"pmaxsw"|
                "pminsb"|"pmaxsb"|"pminsd"|"pmaxsd"|"pmulhw");
            let ty=if signed{"i"}else{"u"};
            let operation=match op{
                "paddsb"|"paddsw"|"paddusb"|"paddusw"=>"lhs.saturating_add(rhs)",
                "psubsb"|"psubsw"|"psubusb"|"psubusw"=>"lhs.saturating_sub(rhs)",
                "pminub"|"pminsw"|"pminsb"|"pminsd"|"pminuw"|"pminud" => "lhs.min(rhs)",
                "pmaxub"|"pmaxsw"|"pmaxsb"|"pmaxsd"|"pmaxuw"|"pmaxud" => "lhs.max(rhs)",
                "pavgb"|"pavgw"=>"((u32::from(lhs) + u32::from(rhs) + 1) >> 1)",
                "pmullw"|"pmulld" => "lhs.wrapping_mul(rhs)",
                "pmulhw"=>"((i32::from(lhs) * i32::from(rhs)) >> 16)",
                "pmulhuw"=>"((u32::from(lhs) * u32::from(rhs)) >> 16)",
                _=>return None,
            };
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;",format!("for lane in 0..{} {{",128/width),
                format!("    let shift = lane * {width};"),
                format!("    let lhs = (destination >> shift) as {ty}{width};"),
                format!("    let rhs = (source >> shift) as {ty}{width};"),
                format!("    result |= u128::from({operation} as u{width}) << shift;"),"}",
                format!("r.{d} = result;")]
        }
        "pclmulqdq"|"pclmullqlqdq"|"pclmulhqlqdq"|"pclmullqhqdq"|"pclmulhqhqdq"
            if xmm(0) && (xmm(1) || mem(1) && size(1)==16) => {
            let control = if args.len()==3 { imm(2)? as u8 } else if two {
                match op {
                    "pclmullqlqdq"=>0, "pclmulhqlqdq"=>1,
                    "pclmullqhqdq"=>16, "pclmulhqhqdq"=>17, _=>return None,
                }
            } else { return None; };
            let d=reg(0)?;
            let lhs=(control & 1)*64;
            let rhs=((control >> 4)&1)*64;
            lines![
                format!("let lhs = (r.{d} >> {lhs}) as u64;"),
                format!("let rhs = ({} >> {rhs}) as u64;", f(1,128)?),
                "let mut result = 0u128;",
                "let mut remaining = rhs;",
                "while remaining != 0 {",
                "    result ^= u128::from(lhs) << remaining.trailing_zeros();",
                "    remaining &= remaining - 1;",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "mpsadbw" if args.len() == 3 && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let control = imm(2)? as u8;
            let source_offset = (control & 3) * 4;
            let destination_offset = ((control >> 2) & 1) * 4;
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};", f(1,128)?),
                "let mut result = 0u128;",
                "for lane in 0..8 {",
                "    let mut sum = 0u16;",
                "    for byte in 0..4 {",
                format!("        let lhs = (destination >> (({destination_offset} + lane + byte) * 8)) as u8;"),
                format!("        let rhs = (source >> (({source_offset} + byte) * 8)) as u8;"),
                "        sum += u16::from(lhs.abs_diff(rhs));",
                "    }",
                "    result |= u128::from(sum) << (lane * 16);",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "psadbw" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;","for half in 0..2 {","    let mut sum = 0u64;",
                "    for lane in 0..8 {","        let shift = half * 64 + lane * 8;",
                "        sum += u64::from(((destination >> shift) as u8).abs_diff((source >> shift) as u8));","    }",
                "    result |= u128::from(sum) << (half * 64);","}",format!("r.{d} = result;")]
        }
        "pinsrb"|"pinsrd" if args.len() == 3 && xmm(0) => {
            let d = reg(0)?;
            let width = if op == "pinsrb" { 8 } else { 32 };
            if !(reg(1).is_some_and(|name| register(name).is_some_and(|(_, bits)| bits == 32)) ||
                mem(1) && u32::from(size(1)) * 8 == width) {
                return None;
            }
            let shift = (u32::from(imm(2)? as u8) & (128 / width - 1)) * width;
            let mask = (1u128 << width) - 1;
            lines![
                format!("r.{d} = (r.{d} & {:#x}u128) | ((u128::from({}) & {mask:#x}u128) << {shift});",
                    !(mask << shift), v(1)?)
            ]
        }
        "pextrb"|"pextrd"|"extractps" if args.len() == 3 && xmm(1) => {
            let width = if op == "pextrb" { 8 } else { 32 };
            if !(reg(0).is_some_and(|name| register(name).is_some_and(|(_, bits)| bits == 32)) ||
                mem(0) && u32::from(size(0)) * 8 == width) {
                return None;
            }
            let shift = (u32::from(imm(2)? as u8) & (128 / width - 1)) * width;
            let mask = (1u128 << width) - 1;
            lines![s(0, &format!("((r.{} >> {shift}) & {mask:#x}u128) as u32", reg(1)?))?]
        }
        "insertps" if args.len() == 3 && xmm(0) && (xmm(1) || mem(1) && size(1) == 4) => {
            let d = reg(0)?;
            let control = imm(2)? as u8;
            let shift = u32::from((control >> 4) & 3) * 32;
            let source = if xmm(1) {
                format!("(r.{} >> {}) as u32", reg(1)?, u32::from(control >> 6) * 32)
            } else {
                f(1, 32)?
            };
            let mut mask = !0u128;
            for lane in 0..4 {
                if control & (1 << lane) != 0 {
                    mask &= !(0xffffffffu128 << (lane * 32));
                }
            }
            lines![
                format!("let source = u128::from({source});"),
                format!("r.{d} = ((r.{d} & {:#x}u128) | (source << {shift})) & {mask:#x}u128;",
                    !(0xffffffffu128 << shift))
            ]
        }
        "pinsrw" if args.len()==3 && xmm(0) && imm(2).is_some() && (reg(1).is_some_and(|name|register(name).is_some_and(|(_,bits)|bits==32))||mem(1)&&size(1)==2)=>{
            let d=reg(0)?;
            let shift=(imm(2)? as u8&7)*16;
            lines![format!("r.{d} = (r.{d} & !(0xffffu128 << {shift})) | (u128::from({} & 0xffff) << {shift});",v(1)?)]
        }
        "pextrw" if args.len() == 3 && mem(0) && size(0) == 2 && xmm(1) => {
            let shift = (imm(2)? as u8 & 7) * 16;
            lines![s(0, &format!("((r.{} >> {shift}) & 0xffff) as u32", reg(1)?))?]
        }
        "pextrw" if args.len()==3 && reg(0).is_some()&&size(0)==4&&xmm(1)&&imm(2).is_some()=>{
            let shift=(imm(2)? as u8&7)*16;
            lines![s(0,&format!("((r.{} >> {shift}) & 0xffff) as u32",reg(1)?))?]
        }
        "pmuldq" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};", f(1,128)?),
                "let low = i64::from(destination as i32) * i64::from(source as i32);",
                "let high = i64::from((destination >> 64) as i32) * i64::from((source >> 64) as i32);",
                format!("r.{d} = u128::from(low as u64) | (u128::from(high as u64) << 64);")
            ]
        }
        "pmuludq" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                "let low = u64::from(destination as u32) * u64::from(source as u32);",
                "let high = u64::from((destination >> 64) as u32) * u64::from((source >> 64) as u32);",
                format!("r.{d} = u128::from(low) | (u128::from(high) << 64);")]
        }
        "pmaddwd" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;","for lane in 0..4 {","    let shift = lane * 32;",
                "    let lhs = i32::from((destination >> shift) as i16) * i32::from((source >> shift) as i16);",
                "    let rhs = i32::from((destination >> (shift + 16)) as i16) * i32::from((source >> (shift + 16)) as i16);",
                "    result |= u128::from(lhs.wrapping_add(rhs) as u32) << shift;","}",
                format!("r.{d} = result;")]
        }
        "packsswb"|"packssdw"|"packuswb"|"packusdw" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let width = if matches!(op, "packssdw"|"packusdw") { 16 } else { 8 };
            let (low, high) = match op {
                "packuswb" => (0, 255),
                "packusdw" => (0, 65535),
                "packsswb" => (-128, 127),
                _ => (-32768, 32767),
            };
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;","for (half, input) in [destination, source].iter().copied().enumerate() {",
                format!("    for lane in 0..{} {{",64/width),
                format!("        let value = (input >> (lane * {})) as i{};",width*2,width*2),
                format!("        let value = value.clamp({low}, {high}) as u{width};"),
                format!("        result |= u128::from(value) << (half * 64 + lane * {width});"),"    }","}",
                format!("r.{d} = result;")]
        }
        "pcmpeqb"|"pcmpeqw"|"pcmpeqd"|"pcmpeqq"|"pcmpgtb"|"pcmpgtw"|"pcmpgtd"|"pcmpgtq"
            if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let width = match op.as_bytes().last()? { b'b' => 8, b'w' => 16, b'd' => 32, _ => 64 };
            let (ty,operator)=if op.starts_with("pcmpeq"){("u","==")}else{("i",">")};
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;",format!("for lane in 0..{} {{",128/width),
                format!("    let shift = lane * {width};"),
                format!("    let lhs = (destination >> shift) as {ty}{width};"),
                format!("    let rhs = (source >> shift) as {ty}{width};"),
                format!("    if lhs {operator} rhs {{ result |= u128::from(u{width}::MAX) << shift; }}"),"}",
                format!("r.{d} = result;")]
        }
        "pmovsxbw"|"pmovsxbd"|"pmovsxbq"|"pmovsxwd"|"pmovsxwq"|"pmovsxdq"|
        "pmovzxbw"|"pmovzxbd"|"pmovzxbq"|"pmovzxwd"|"pmovzxwq"|"pmovzxdq"
            if two && xmm(0) => {
            let d = reg(0)?;
            let (from, to) = match &op[6..] {
                "bw" => (8, 16),
                "bd" => (8, 32),
                "bq" => (8, 64),
                "wd" => (16, 32),
                "wq" => (16, 64),
                "dq" => (32, 64),
                _ => return None,
            };
            let bits = 128 / to * from;
            if !xmm(1) && !(mem(1) && u32::from(size(1)) * 8 == bits) {
                return None;
            }
            let source = if xmm(1) {
                format!("r.{}", reg(1)?)
            } else {
                format!("u128::from(m.read{bits}({}))", m(1)?)
            };
            let ty = if op.starts_with("pmovsx") { "i" } else { "u" };
            lines![
                format!("let source = {source};"),
                "let mut result = 0u128;",
                format!("for lane in 0..{} {{", 128 / to),
                format!("    let value = (source >> (lane * {from})) as {ty}{from};"),
                format!("    result |= u128::from(value as u{to}) << (lane * {to});"),
                "}",
                format!("r.{d} = result;")
            ]
        }
        "ptest" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            lines![
                format!("let source = {};", f(1, 128)?),
                format!("r.zero = r.{d} & source == 0;"),
                format!("r.carry = !r.{d} & source == 0;"),
                "r.overflow = false;",
                "r.sign = false;",
                "r.parity = false;"
            ]
        }
        "phminposuw" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            lines![
                format!("let source = {};", f(1, 128)?),
                "let mut minimum = source as u16;",
                "let mut index = 0u128;",
                "for lane in 1..8 {",
                "    let value = (source >> (lane * 16)) as u16;",
                "    if value < minimum {",
                "        minimum = value;",
                "        index = lane as u128;",
                "    }",
                "}",
                format!("r.{d} = u128::from(minimum) | (index << 16);")
            ]
        }
        "pblendvb"|"blendvps"|"blendvpd" if (two || args.len() == 3 && reg(2) == Some("xmm0")) &&
            xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let width = match op { "pblendvb" => 8, "blendvps" => 32, _ => 64 };
            lines![
                format!("let source = {};", f(1, 128)?),
                "let control = r.xmm0;",
                "let mut mask = 0u128;",
                format!("for lane in 0..{} {{", 128 / width),
                format!("    let shift = lane * {width};"),
                format!("    if (control >> (shift + {})) & 1 != 0 {{", width - 1),
                format!("        mask |= {:#x}u128 << shift;", (1u128 << width) - 1),
                "    }",
                "}",
                format!("r.{d} = (r.{d} & !mask) | (source & mask);")
            ]
        }
        "pblendw"|"blendps"|"blendpd" if args.len() == 3 && xmm(0) &&
            (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let width = match op { "pblendw" => 16, "blendps" => 32, _ => 64 };
            let control = imm(2)? as u8;
            let mut mask = 0u128;
            for lane in 0..128 / width {
                if control & (1 << lane) != 0 {
                    mask |= ((1u128 << width) - 1) << (lane * width);
                }
            }
            lines![
                format!("let source = {};", f(1, 128)?),
                format!("r.{d} = (r.{d} & {:#x}u128) | (source & {mask:#x}u128);", !mask)
            ]
        }
        "psllw"|"pslld"|"psllq"|"psrlw"|"psrld"|"psrlq"|"psraw"|"psrad"
            if two && xmm(0) && (imm(1).is_some()||xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let width=match op.as_bytes().last()?{b'w'=>16,b'd'=>32,_=>64};
            let count=if let Some(count)=imm(1){format!("{}u64",count as u8)}else{format!("({}) as u64",f(1,128)?)};
            let arithmetic=op.starts_with("psra");
            let direction=if op.starts_with("psll"){"<<"}else{">>"};
            let expr=if arithmetic{
                format!("((value as i{width}) >> count.min({}) as u32) as u{width}",width-1)
            }else{
                format!("if count >= {width} {{ 0 }} else {{ value {direction} count as u32 }}")
            };
            lines![format!("let count = {count};"),format!("let source = r.{d};"),
                "let mut result = 0u128;",format!("for lane in 0..{} {{",128/width),
                format!("    let shift = lane * {width};"),format!("    let value = (source >> shift) as u{width};"),
                format!("    let value = {expr};"),"    result |= u128::from(value) << shift;","}",
                format!("r.{d} = result;")]
        }
        "pslldq"|"psrldq" if two && xmm(0) && imm(1).is_some()=>{
            let d=reg(0)?;
            let bytes=imm(1)? as u8;
            let direction=if op=="pslldq"{"<<"}else{">>"};
            if bytes>=16{lines![format!("r.{d} = 0;")]}
            else{lines![format!("r.{d} = r.{d} {direction} {};",u32::from(bytes)*8)]}
        }
        "psignb"|"psignw"|"psignd" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d = reg(0)?;
            let width = match op.as_bytes().last()? { b'b' => 8, b'w' => 16, _ => 32 };
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;",
                format!("for lane in 0..{} {{",128/width),
                format!("    let shift = lane * {width};"),
                format!("    let value = (destination >> shift) as i{width};"),
                format!("    let sign = (source >> shift) as i{width};"),
                "    let value = if sign < 0 { value.wrapping_neg() } else if sign == 0 { 0 } else { value };",
                format!("    result |= u128::from(value as u{width}) << shift;"),
                "}",
                format!("r.{d} = result;")
            ]
        }
        "phaddw"|"phaddd"|"phaddsw"|"phsubw"|"phsubd"|"phsubsw"
            if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d = reg(0)?;
            let width=if op.ends_with('d'){32}else{16};
            let method=match op{"phaddsw"=>"saturating_add","phsubsw"=>"saturating_sub",
                _ if op.starts_with("phadd")=>"wrapping_add",_=>"wrapping_sub"};
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;",
                "for (half, input) in [destination, source].iter().copied().enumerate() {",
                format!("    for lane in 0..{} {{",64/width),
                format!("        let shift = lane * {};",width*2),
                format!("        let lhs = (input >> shift) as i{width};"),
                format!("        let rhs = (input >> (shift + {width})) as i{width};"),
                format!("        result |= u128::from(lhs.{method}(rhs) as u{width}) << (half * 64 + lane * {width});"),
                "    }",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "pmaddubsw" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d = reg(0)?;
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;",
                "for lane in 0..8 {",
                "    let shift = lane * 16;",
                "    let lhs = i32::from((destination >> shift) as u8) * i32::from((source >> shift) as i8);",
                "    let rhs = i32::from((destination >> (shift + 8)) as u8) * i32::from((source >> (shift + 8)) as i8);",
                "    result |= u128::from((lhs + rhs).clamp(-32768, 32767) as u16) << shift;",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "pmulhrsw" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d = reg(0)?;
            lines![
                format!("let destination = r.{d};"),
                format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;",
                "for lane in 0..8 {",
                "    let shift = lane * 16;",
                "    let product = i32::from((destination >> shift) as i16) * i32::from((source >> shift) as i16);",
                "    result |= u128::from(((product + 0x4000) >> 15) as u16) << shift;",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "pabsb"|"pabsw"|"pabsd" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d = reg(0)?;
            let width = match op.as_bytes().last()? { b'b' => 8, b'w' => 16, _ => 32 };
            lines![
                format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;",
                format!("for lane in 0..{} {{",128/width),
                format!("    let shift = lane * {width};"),
                format!("    result |= u128::from(((source >> shift) as i{width}).unsigned_abs()) << shift;"),
                "}",
                format!("r.{d} = result;")
            ]
        }
        "pshufb" if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d = reg(0)?;
            lines![
                format!("let destination = r.{d};"),
                format!("let control = {};",f(1,128)?),
                "let mut result = 0u128;",
                "for lane in 0..16 {",
                "    let index = (control >> (lane * 8)) as u8;",
                "    if index & 0x80 == 0 {",
                "        let byte = (destination >> (u32::from(index & 15) * 8)) & 255;",
                "        result |= byte << (lane * 8);",
                "    }",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "palignr" if args.len()==3 && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d = reg(0)?;
            let count=u32::from(imm(2)? as u8);
            let mut rows=lines![format!("let source = {};",f(1,128)?)];
            match count{
                0=>rows.push(format!("r.{d} = source;")),
                1..=15=>rows.push(format!("r.{d} = (source >> {}) | (r.{d} << {});",count*8,128-count*8)),
                16=>{},
                17..=31=>rows.push(format!("r.{d} >>= {};",(count-16)*8)),
                _=>rows.push(format!("r.{d} = 0;")),
            }
            rows
        }
        "pshufd"|"pshuflw"|"pshufhw" if args.len()==3 && xmm(0) && imm(2).is_some() &&
            (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let control=imm(2)? as u8;
            let (width,offset,preserved)=match op{
                "pshufd"=>(32,0,"0u128"),
                "pshuflw"=>(16,0,"source & (!0u128 << 64)"),
                _=>(16,64,"source & 0xffffffffffffffff"),
            };
            let mask=(1u128<<width)-1;
            let mut rows=lines![format!("let source = {};",f(1,128)?),format!("let mut result = {preserved};")];
            for lane in 0..4{
                let from=offset+u32::from((control>>(lane*2))&3)*width;
                let to=offset+lane*width;
                rows.push(format!("result |= ((source >> {from}) & {mask:#x}) << {to};"));
            }
            rows.push(format!("r.{d} = result;"));
            rows
        }
        "punpcklbw"|"punpcklwd"|"punpckldq"|"punpcklqdq"|
        "punpckhbw"|"punpckhwd"|"punpckhdq"|"punpckhqdq"|
        "unpckhps"|"unpcklpd"|"unpckhpd"|"unpcklps"
            if two && xmm(0) && (xmm(1)||mem(1)&&size(1)==16)=>{
            let d=reg(0)?;
            let width=match op{
                "punpcklbw"|"punpckhbw"=>8,"punpcklwd"|"punpckhwd"=>16,
                "punpckldq"|"punpckhdq"|"unpcklps"|"unpckhps"=>32,_=>64,
            };
            let offset=if op.starts_with("punpckh")||op.starts_with("unpckh"){64}else{0};
            let mask=(1u128<<width)-1;
            lines![format!("let destination = r.{d};"),format!("let source = {};",f(1,128)?),
                "let mut result = 0u128;",format!("for lane in 0..{} {{",64/width),
                format!("    let from = {offset} + lane * {width};"),format!("    let to = lane * {};",width*2),
                format!("    result |= ((destination >> from) & {mask:#x}) << to;"),
                format!("    result |= ((source >> from) & {mask:#x}) << (to + {width});"),"}",
                format!("r.{d} = result;")]
        }
        "movmskps"|"movmskpd" if two && size(0)==4 && xmm(1)=>{
            let width=if op=="movmskps"{32}else{64};
            lines![format!("let source = r.{};",reg(1)?),"let mut result = 0u32;",
                format!("for lane in 0..{} {{",128/width),
                format!("    result |= (((source >> (lane * {width} + {})) & 1) as u32) << lane;",width-1),
                "}",s(0,"result")?]
        }
        "movd" if two && xmm(0) && size(1)==4=>lines![format!("r.{} = u128::from({});",reg(0)?,v(1)?)],
        "movd" if two && xmm(1) && size(0)==4=>lines![s(0,&format!("r.{} as u32",reg(1)?))?],
        "pmovmskb" if two && size(0)==4 && xmm(1)=>{
            lines![format!("let source = r.{};",reg(1)?),"let mut result = 0u32;",
                "for lane in 0..16 {","    result |= (((source >> (lane * 8 + 7)) & 1) as u32) << lane;","}",s(0,"result")?]
        }
        "sqrtsd" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 8) => {
            let d = reg(0)?;
            lines![
                format!("let result = f64::from_bits({}).sqrt().to_bits();", f(1, 64)?),
                format!("r.{d} = (r.{d} & (!0u128 << 64)) | u128::from(result);")
            ]
        }
        "sqrtpd"|"sqrtps" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 16) => {
            let d = reg(0)?;
            let width = if op == "sqrtpd" { 64 } else { 32 };
            lines![
                format!("let source = {};", f(1, 128)?),
                "let mut result = 0u128;",
                format!("for lane in 0..{} {{", 128 / width),
                format!("    let shift = lane * {width};"),
                format!("    let value = f{width}::from_bits((source >> shift) as u{width});"),
                "    result |= u128::from(value.sqrt().to_bits()) << shift;",
                "}",
                format!("r.{d} = result;")
            ]
        }
        "sqrtss" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 4) => {
            let d=reg(0)?;
            lines![format!("let result = f32::from_bits({}).sqrt().to_bits();",f(1,32)?),
                format!("r.{d} = (r.{d} & (!0u128 << 32)) | u128::from(result);")]
        }
        "cld"=>lines!["r.direction = false;"],
        "std"=>lines!["r.direction = true;"],
        "repne scasb"=>lines!["while r.ecx != 0 {","    let lhs = r.eax as u8;","    let rhs = m.read8(r.edi) as u8;",
            "    let (result, carry) = lhs.overflowing_sub(rhs);","    r.carry = carry;","    r.zero = result == 0;",
            "    r.parity = result.count_ones() & 1 == 0;","    r.sign = result & 0x80 != 0;",
            "    r.overflow = ((lhs ^ rhs) & (lhs ^ result) & 0x80) != 0;",
            "    r.edi = if r.direction { r.edi.wrapping_sub(1) } else { r.edi.wrapping_add(1) };",
            "    r.ecx = r.ecx.wrapping_sub(1);","    if r.zero { break; }","}"],
        "rep stosd"=>lines!["let count = r.ecx;","for _ in 0..count {","    m.write32(r.edi, r.eax);",
            "    r.edi = if r.direction { r.edi.wrapping_sub(4) } else { r.edi.wrapping_add(4) };","}","r.ecx = 0;"],
        "int3"=>lines![format!("return Err(\"guest breakpoint at {pc:#x}\".into());")],
        "rep movsd"=>lines!["let count = r.ecx;","for _ in 0..count {","    let value = m.read32(r.esi);",
            "    m.write32(r.edi, value);","    if r.direction {","        r.esi = r.esi.wrapping_sub(4);",
            "        r.edi = r.edi.wrapping_sub(4);","    } else {","        r.esi = r.esi.wrapping_add(4);",
            "        r.edi = r.edi.wrapping_add(4);","    }","}","r.ecx = 0;"],
        "stosd"=>lines!["m.write32(r.edi, r.eax);","if r.direction {","    r.edi = r.edi.wrapping_sub(4);",
            "} else {","    r.edi = r.edi.wrapping_add(4);","}"],
        "cvtsd2ss"|"cvtss2sd" if two && xmm(0) => {
            let d = reg(0)?;
            let (from, to) = if op == "cvtsd2ss" { (64, 32) } else { (32, 64) };
            if !xmm(1) && !(mem(1) && u32::from(size(1)) * 8 == from) { return None; }
            lines![
                format!("let value = f{from}::from_bits({}) as f{to};", f(1, from)?),
                format!("r.{d} = (r.{d} & (!0u128 << {to})) | u128::from(value.to_bits());")
            ]
        }
        "comisd"|"ucomisd" if two && xmm(0) && (xmm(1) || mem(1) && size(1) == 8) => {
            lines![
                format!("let lhs = f64::from_bits(r.{} as u64);", reg(0)?),
                format!("let rhs = f64::from_bits({});", f(1, 64)?),
                "let unordered = lhs.is_nan() || rhs.is_nan();",
                "r.carry = unordered || lhs < rhs;",
                "r.zero = unordered || lhs == rhs;",
                "r.parity = unordered;",
                "r.overflow = false;",
                "r.sign = false;"
            ]
        }
        "comiss"|"ucomiss" if two=>{
            if !xmm(0) {return None;}
            lines![format!("let lhs = f32::from_bits(r.{} as u32);",reg(0)?),format!("let rhs = f32::from_bits({} as u32);",f(1,32)?),
                "let unordered = lhs.is_nan() || rhs.is_nan();","r.carry = unordered || lhs < rhs;",
                "r.zero = unordered || lhs == rhs;","r.parity = unordered;","r.overflow = false;","r.sign = false;"]
        }
        "div" if one && size(0)==4=>lines![format!("let divisor = u64::from({});",v(0)?),
            "let dividend = (u64::from(r.edx) << 32) | u64::from(r.eax);",
            format!("let quotient = dividend.checked_div(divisor).ok_or(\"x86 divide by zero at {pc:#x}\")?;"),
            format!("if quotient > u32::MAX as u64 {{ return Err(\"x86 divide overflow at {pc:#x}\".into()); }}"),
            "r.eax = quotient as u32;","r.edx = (dividend % divisor) as u32;"],
        "imul" if matches!(args.len(),2|3) && size(0)==4=>{
            let first=args.len()-2;
            lines![format!("let product = i64::from({} as i32) * i64::from({} as i32);",signed_value(arg(first)?,32)?,signed_value(arg(first+1)?,32)?),
                "let result = product as u32;","r.overflow = product != i64::from(result as i32);","r.carry = r.overflow;",s(0,"result")?]
        }
        "imul" if one && size(0)==4=>lines![format!("let product = i64::from(r.eax as i32) * i64::from({} as i32);",v(0)?),
            "let bits = product as u64;","r.eax = bits as u32;","r.edx = (bits >> 32) as u32;",
            "r.overflow = product != i64::from(r.eax as i32);","r.carry = r.overflow;"],
        _=>return basic(insn),
    };
    Some(result)
}

pub(crate) fn basic(insn:&Instruction) -> Option<Vec<String>> {
    if insn.address_size!=4 && insn.operands.iter().any(Operand::memory){return None;}
    let op=insn.mnemonic.as_str();
    let args=&insn.operands;
    let arg=|i:usize|args.get(i);
    let reg=|i:usize|arg(i).and_then(Operand::register);
    let imm=|i:usize|arg(i).and_then(Operand::immediate);
    let v=|i:usize|value(arg(i)?);
    let s=|i:usize,expr:&str|store(arg(i)?,expr);
    let m=|i:usize|memory(arg(i)?);
    let bits=||u32::from(arg(0).map_or(0,|a|a.size))*8;
    let two=args.len()==2;
    let result=match op {
        "mov" if two && reg(0).is_some() && reg(0)==reg(1)=>vec![],
        "not"=>lines![s(0,&format!("!{}",v(0)?))?],
        "leave" if insn.prefix.contains(&0x66)=>lines!["r.esp = r.ebp;","let popped = m.read16(r.esp);",
            "r.esp = r.esp.wrapping_add(2);","r.ebp = (r.ebp & !0xffff) | popped;"],
        "leave"=>lines!["r.esp = r.ebp;","r.ebp = m.read32(r.esp);","r.esp += 4;"],
        "cbw"=>lines!["r.eax = (r.eax & !0xffff) | u32::from(r.eax as u8 as i8 as i16 as u16);"],
        "cwde"=>lines!["r.eax = r.eax as i16 as i32 as u32;"],
        "cwd"=>lines!["r.edx = (r.edx & !0xffff) | if r.eax & 0x8000 != 0 { 0xffff } else { 0 };"],
        "cdq"=>lines!["r.edx = if r.eax & 0x80000000 != 0 { u32::MAX } else { 0 };"],
        "clc"=>lines!["r.carry = false;"],
        "stc"=>lines!["r.carry = true;"],
        "cmc"=>lines!["r.carry = !r.carry;"],
        "bswap" if args.len()==1 && bits()==32 && reg(0).is_some()=>lines![s(0,&format!("{}.swap_bytes()",v(0)?))?],
        "bt"|"bts"|"btr"|"btc" if two && matches!(bits(),16|32) &&
            arg(0)?.memory() && reg(1).is_some() && arg(0)?.size==arg(1)?.size &&
            !insn.prefix.contains(&0xf0)=>{
            // Register offsets select a signed bit within a memory bit string.
            let width=bits();
            let shift=if width==16{4}else{5};
            let index=if width==16{format!("{} as i16 as i32",v(1)?)}else{format!("{} as i32",v(1)?)};
            let mut rows=lines![format!("let bit_index = {index};"),
                format!("let address = ({}).wrapping_add(((bit_index >> {shift}) * {}) as u32);",m(0)?,width/8),
                format!("let value = m.read{width}(address);"),
                format!("let mask = 1u32 << (bit_index as u32 & {});",width-1),
                "r.carry = value & mask != 0;"];
            if op!="bt"{
                let expr=match op{"bts"=>"value | mask","btr"=>"value & !mask","btc"=>"value ^ mask",_=>return None};
                rows.push(format!("m.write{width}(address, {expr});"));
            }
            rows
        }
        "bt"|"bts"|"btr"|"btc" if two && matches!(bits(),16|32) &&
            (imm(1).is_some()&&(reg(0).is_some()||arg(0)?.memory()&&!insn.prefix.contains(&0xf0))||
                reg(0).is_some()&&reg(1).is_some()&&arg(0)?.size==arg(1)?.size)=>{
            // Immediate memory bit indices wrap within the addressed operand.
            // LOCK remains unsupported.
            let mut rows=lines![format!("let value = {};",v(0)?),
                format!("let mask = 1u32 << ({} & {});",v(1)?,bits()-1),"r.carry = value & mask != 0;"];
            if op!="bt"{
                let expr=match op{"bts"=>"value | mask","btr"=>"value & !mask","btc"=>"value ^ mask",_=>return None};
                rows.push(s(0,expr)?);
            }
            rows
        }
        "fnclex"=>lines!["r.x87_exception_pending = false;"],
        "pause"=>vec![],
        "xchg" if two && reg(0).is_some() && reg(1).is_some() && arg(0)?.size==arg(1)?.size && matches!(arg(0)?.size,1|2|4)=>
            lines![format!("let xchg_left = {};",v(0)?),format!("let xchg_right = {};",v(1)?),
                s(0,"xchg_right")?,s(1,"xchg_left")?],
        "mov"|"movzx"=>lines![s(0,&v(1)?)?],
        "movsx"=>lines![s(0,&format!("({} as {}) as i32 as u32",v(1)?,if arg(1)?.size==1 {"i8"} else {"i16"}))?],
        "movq"|"movlpd"|"movsd" if two && reg(0)==Some("xmm0")=>{
            let loaded=format!("u128::from(m.read64({}))",m(1)?);
            let loaded=if op=="movlpd" {format!("(r.xmm0 & (!0u128 << 64)) | {loaded}")} else {loaded};
            lines![format!("r.xmm0 = {loaded};")]
        }
        "movq"|"movlpd"|"movsd" if two && reg(1)==Some("xmm0")=>lines![format!("m.write64({}, r.xmm0 as u64);",m(0)?)],
        "movss" if two && reg(0)==Some("xmm0")=>lines![format!("r.xmm0 = m.read32({}) as _;",m(1)?)],
        "movss" if two && reg(1)==Some("xmm0")=>lines![format!("m.write32({}, r.xmm0 as u32);",m(0)?)],
        "mulss" if reg(0)==Some("xmm0")=>lines![format!("let product = f32::from_bits(r.xmm0 as u32) * f32::from_bits(m.read32({}));",m(1)?),
            "r.xmm0 = (r.xmm0 & (!0u128 << 32)) | u128::from(product.to_bits());"],
        "pxor"|"xorpd"|"xorps" if args.iter().all(|arg|arg.register()==Some("xmm0"))=>lines!["r.xmm0 = 0;"],
        "shufps" if args.len()==3 && imm(2)==Some(0) && reg(0)==Some("xmm0") && reg(1)==Some("xmm0")=>
            lines!["let lane = r.xmm0 as u32 as u128;","r.xmm0 = lane | (lane << 32) | (lane << 64) | (lane << 96);"],
        "lea"=>{
            if let OperandKind::Memory{base,index,disp,..}=&arg(1)?.kind {
                if reg(0)==Some(base.as_str()) && index.is_empty() && *disp==0 {return Some(vec![]);}
            }
            lines![s(0,&effective_address(arg(1)?,false)?)?]
        }
        "push"|"pop"=>{
            let width=if insn.prefix.contains(&0x66){16}else{32};
            if !matches!(arg(0)?.size,1|2|4){return None;}
            let bytes=width/8;
            if op=="push"{
                lines![format!("let pushed = {};",v(0)?),format!("r.esp = r.esp.wrapping_sub({bytes});"),
                    format!("m.write{width}(r.esp, pushed);")]
            }else{
                lines![format!("let popped = m.read{width}(r.esp);"),format!("r.esp = r.esp.wrapping_add({bytes});"),s(0,"popped")?]
            }
        }
        "cmovo"|"cmovno"|"cmovb"|"cmovae"|"cmove"|"cmovne"|"cmovbe"|"cmova"|
        "cmovs"|"cmovns"|"cmovp"|"cmovnp"|"cmovl"|"cmovge"|"cmovle"|"cmovg"
            if two && reg(0).is_some() && matches!(bits(),16|32) && arg(0)?.size==arg(1)?.size=>{
            let condition=match op{
                "cmovo"=>"r.overflow","cmovno"=>"!r.overflow",
                "cmovb"=>"r.carry","cmovae"=>"!r.carry",
                "cmove"=>"r.zero","cmovne"=>"!r.zero",
                "cmovbe"=>"r.carry || r.zero","cmova"=>"!r.carry && !r.zero",
                "cmovs"=>"r.sign","cmovns"=>"!r.sign",
                "cmovp"=>"r.parity","cmovnp"=>"!r.parity",
                "cmovl"=>"r.sign != r.overflow","cmovge"=>"r.sign == r.overflow",
                "cmovle"=>"r.zero || r.sign != r.overflow","cmovg"=>"!r.zero && r.sign == r.overflow",
                _=>return None,
            };
            // CMOV always reads a memory source, even if its condition is false.
            if arg(1)?.memory(){
                lines![format!("let source = {};",v(1)?),format!("if {condition} {{ {} }}",s(0,"source")?)]
            }else{
                lines![format!("if {condition} {{ {} }}",s(0,&v(1)?)?)]
            }
        }
        "seto"|"setno"|"setb"|"setae"|"sete"|"setne"|"setbe"|"seta"|"sets"|"setns"|
        "setp"|"setnp"|"setl"|"setge"|"setle"|"setg" if args.len()==1 && bits()==8=>lines![s(0,match op {
            "seto"=>"u32::from(r.overflow)","setno"=>"u32::from(!r.overflow)",
            "setb"=>"u32::from(r.carry)","setae"=>"u32::from(!r.carry)",
            "sete"=>"u32::from(r.zero)","setne"=>"u32::from(!r.zero)",
            "setbe"=>"u32::from(r.carry || r.zero)","seta"=>"u32::from(!r.carry && !r.zero)",
            "sets"=>"u32::from(r.sign)","setns"=>"u32::from(!r.sign)",
            "setp"=>"u32::from(r.parity)","setnp"=>"u32::from(!r.parity)",
            "setl"=>"u32::from(r.sign != r.overflow)","setge"=>"u32::from(r.sign == r.overflow)",
            "setle"=>"u32::from(r.zero || r.sign != r.overflow)",
            "setg"=>"u32::from(!r.zero && r.sign == r.overflow)",_=>return None})?],
        // Unsigned widening multiplication writes the implicit accumulator pair.
        // CF and OF are defined by the upper half; other arithmetic flags are undefined.
        "mul" if args.len()==1=>match bits(){
            8=>lines![format!("let product = u32::from(r.eax as u8) * u32::from({} as u8);",v(0)?),
                "r.eax = (r.eax & !0xffff) | product;","r.carry = product >> 8 != 0;","r.overflow = r.carry;"],
            16=>lines![format!("let product = u32::from(r.eax as u16) * u32::from({} as u16);",v(0)?),
                "r.eax = (r.eax & !0xffff) | (product & 0xffff);","r.edx = (r.edx & !0xffff) | (product >> 16);",
                "r.carry = product >> 16 != 0;","r.overflow = r.carry;"],
            32=>lines![format!("let product = u64::from(r.eax) * u64::from({});",v(0)?),
                "r.eax = product as u32;","r.edx = (product >> 32) as u32;",
                "r.carry = r.edx != 0;","r.overflow = r.carry;"],
            _=>return None,
        },
        "imul" if args.len()==1 && bits()==8=>lines![
            format!("let product = i16::from(r.eax as u8 as i8) * i16::from({} as u8 as i8);",v(0)?),
            "r.eax = (r.eax & !0xffff) | u32::from(product as u16);",
            "r.carry = product != i16::from(product as i8);","r.overflow = r.carry;"],
        "imul" if args.len()==1 && bits()==16=>lines![
            format!("let product = i32::from(r.eax as u16 as i16) * i32::from({} as u16 as i16);",v(0)?),
            "r.eax = (r.eax & !0xffff) | u32::from(product as u16);",
            "r.edx = (r.edx & !0xffff) | ((product as u32) >> 16);",
            "r.carry = product != i32::from(product as i16);","r.overflow = r.carry;"],
        "imul" if matches!(args.len(),2|3) && bits()==16 && reg(0).is_some()=>{
            let first=args.len()-2;
            lines![format!("let product = i32::from({} as i16) * i32::from({} as i16);",signed_value(arg(first)?,16)?,signed_value(arg(first+1)?,16)?),
                "let result = u32::from(product as u16);",
                "r.carry = product != i32::from(result as i16);","r.overflow = r.carry;",s(0,"result")?]
        }
        "inc"|"dec"=>{
            let lhs=v(0)?;
            let bits=bits();
            if !matches!(bits,8|16|32) {return None;}
            let mask=(1u64<<bits)-1;
            let sign=1u64<<(bits-1);
            let (method,overflow)=if op=="inc" {("wrapping_add",sign-1)} else {("wrapping_sub",sign)};
            lines![format!("let result = {lhs}.{method}(1) & {mask:#x};"),"r.zero = result == 0;",
                "r.parity = (result as u8).count_ones() & 1 == 0;",format!("r.sign = (result & {sign:#x}) != 0;"),
                format!("r.overflow = ({lhs} & {mask:#x}) == {overflow:#x};"),s(0,"result")?]
        }
        "cmpxchg8b" if args.len()==1 && arg(0)?.memory() && bits()==64 && !insn.prefix.contains(&0xf0)=>{
            // Non-LOCK form: snapshot the effective address before EAX/EDX
            // can change. Only ZF is defined by this instruction.
            lines![format!("let address = {};",m(0)?),
                "let old = m.read64(address);",
                "let expected = (u64::from(r.edx) << 32) | u64::from(r.eax);",
                "r.zero = old == expected;", "if r.zero {",
                "    m.write64(address, (u64::from(r.ecx) << 32) | u64::from(r.ebx));",
                "} else {", "    m.write64(address, old);",
                "    r.eax = old as u32;", "    r.edx = (old >> 32) as u32;", "}"]
        }
        "xadd"|"cmpxchg" if two && (reg(0).is_some()||arg(0)?.memory()) && reg(1).is_some() &&
            matches!(bits(),8|16|32) && arg(0)?.size==arg(1)?.size && !insn.prefix.contains(&0xf0)=>{
            let bits=bits();
            let memory=arg(0)?.memory();
            let operand=if memory{format!("m.read{bits}(address)")}else{v(0)?};
            let destination=|value:&str|if memory{Some(format!("m.write{bits}(address, {value});"))}else{s(0,value)};
            let width=format!("u{bits}");
            let sign=1u64<<(bits-1);
            let accumulator=match bits{8=>"u32::from(r.eax as u8)",16=>"u32::from(r.eax as u16)",_=>"r.eax"};
            let (lhs,rhs)=if op=="xadd"{(operand,v(1)?)}else{(accumulator.to_owned(),operand)};
            let method=if op=="xadd"{"overflowing_add"}else{"overflowing_sub"};
            let overflow=if op=="xadd"{"!(lhs ^ rhs)"}else{"(lhs ^ rhs)"};
            let mut rows=lines![format!("let lhs: u32 = {lhs};"),format!("let rhs: u32 = {rhs};"),
                format!("let (result, carry) = (lhs as {width}).{method}(rhs as {width});"),
                "let result = u32::from(result);","r.carry = carry;","r.zero = result == 0;",
                "r.parity = (result as u8).count_ones() & 1 == 0;",
                format!("r.sign = (result & {sign:#x}) != 0;"),
                format!("r.overflow = ({overflow} & (lhs ^ result) & {sign:#x}) != 0;")];
            if memory{rows.insert(0,format!("let address = {};",m(0)?));}
            if op=="xadd"{
                // Source first, destination last: identical registers and
                // disjoint byte halves of the same register both work.
                rows.extend(lines![s(1,"lhs")?,destination("result")?]);
            }else{
                let accumulator_store=match bits{
                    8=>"r.eax = (r.eax & !0xff) | rhs;",
                    16=>"r.eax = (r.eax & !0xffff) | rhs;",
                    _=>"r.eax = rhs;",
                };
                rows.extend(lines!["if r.zero {",destination(&v(1)?)?,"} else {"]);
                if memory{rows.push(destination("rhs")?);}
                rows.extend(lines![accumulator_store,"}"]);
            }
            rows
        }
        "add"|"sub"|"cmp"|"adc"|"sbb"|"neg"=>{
            let bits=bits();
            if !matches!(bits,8|16|32) {return None;}
            let width=format!("u{bits}");
            let (lhs,rhs)=if op=="neg" {("0".to_owned(),v(0)?)} else {(v(0)?,v(1)?)};
            let adding=matches!(op,"add"|"adc");
            let method=if adding {"overflowing_add"} else {"overflowing_sub"};
            let sign=1u64<<(bits-1);
            let mut rows=lines![format!("let lhs: u32 = {lhs};"),format!("let rhs: u32 = {rhs};"),
                format!("let (result, carry) = (lhs as {width}).{method}(rhs as {width});")];
            if matches!(op,"adc"|"sbb") {
                rows.extend(lines![format!("let (result, carry_in) = result.{method}({width}::from(r.carry));"),"r.carry = carry || carry_in;"]);
            } else {rows.push("r.carry = carry;".into());}
            let overflow=if adding {"!(lhs ^ rhs)"} else {"(lhs ^ rhs)"};
            rows.extend(lines!["let result = u32::from(result);","r.zero = result == 0;","r.parity = (result as u8).count_ones() & 1 == 0;",
                format!("r.sign = (result & {sign:#x}) != 0;"),format!("r.overflow = ({overflow} & (lhs ^ result) & {sign:#x}) != 0;")]);
            if op!="cmp" {rows.push(s(0,"result")?);}
            rows
        }
        "shrd"|"shld" if args.len()==3 && bits()==32 && imm(2).is_some()=>{
            let (lhs,rhs,count)=(v(0)?,v(1)?,imm(2)?&31);
            if count==0 {return Some(vec![]);}
            let (primary,secondary,carry)=if op=="shrd" {(">>","<<",count-1)} else {("<<",">>",32-count)};
            let mut rows=lines![format!("let result = ({lhs} {primary} {count}) | ({rhs} {secondary} {});",32-count),
                format!("r.carry = ({lhs} & {:#x}) != 0;",1u64<<carry)];
            rows.extend(flags(op,&lhs,Some(count)));
            rows.push(s(0,"result")?);
            rows
        }
        "shrd"|"shld" if args.len()==3 && bits()==32 && reg(2)==Some("cl")=>{
            let (lhs,rhs,count)=(v(0)?,v(1)?,v(2)?);
            let (primary,secondary,carry)=if op=="shrd" {(">>","<<","count - 1")} else {("<<",">>","32 - count")};
            let mut rows=lines![format!("let count = {count} & 31;"),"if count != 0 {",
                format!("let result = ({lhs} {primary} count) | ({rhs} {secondary} (32 - count));"),
                format!("r.carry = ({lhs} >> ({carry})) & 1 != 0;")];
            rows.extend(flags(op,&lhs,None));
            rows.extend(lines![s(0,"result")?,"}"]);
            rows
        }
        "and"|"or"|"xor"|"test" if two=>{
            let (lhs,rhs)=(v(0)?,v(1)?);
            let operator=match op {"or"=>"|","xor"=>"^",_=>"&"};
            if op=="xor" && lhs==rhs {return Some(lines!["r.carry = false;","r.zero = true;","r.parity = true;",
                "r.sign = false;","r.overflow = false;",s(0,"0")?]);}
            let expr=if lhs==rhs {lhs} else {format!("{lhs} {operator} {rhs}")};
            let bits=bits();
            if !matches!(bits,8|16|32) {return None;}
            let sign=1u64<<(bits-1);
            let mask=(1u64<<bits)-1;
            let mut rows=lines![format!("let result = ({expr}) & {mask:#x}u32;"),"r.carry = false;","r.zero = result == 0;",
                "r.parity = (result as u8).count_ones() & 1 == 0;",format!("r.sign = (result & {sign:#x}) != 0;"),"r.overflow = false;"];
            if op!="test" {rows.push(s(0,"result")?);}
            rows
        }
        "shl"|"shr" if two && matches!(bits(),8|16) && (imm(1).is_some()||reg(1)==Some("cl"))=>{
            let bits=bits();
            let mask=(1u32<<bits)-1;
            let sign=1u32<<(bits-1);
            let lhs=v(0)?;
            let carry=if op=="shl"{format!("(value >> ({bits} - count)) & 1 != 0")}
                else{"(value >> (count - 1)) & 1 != 0".into()};
            let result=if op=="shl"{format!("(value << count) & {mask:#x}")}else{"value >> count".into()};
            let overflow=if op=="shl"{format!("(result & {sign:#x} != 0) != r.carry")}
                else{format!("value & {sign:#x} != 0")};
            lines![format!("let count: u32 = {} & 31;",v(1)?),"if count != 0 {",
                format!("let value = {lhs};"),format!("r.carry = count <= {bits} && ({carry});"),
                format!("let result = {result};"),"r.zero = result == 0;",
                "r.parity = (result as u8).count_ones() & 1 == 0;",format!("r.sign = result & {sign:#x} != 0;"),
                format!("if count == 1 {{ r.overflow = {overflow}; }}"),s(0,"result")?,"}"]
        }
        "sar" if two && matches!(bits(),8|16) && (imm(1).is_some()||reg(1)==Some("cl"))=>{
            let bits=bits();
            let mask=(1u32<<bits)-1;
            let sign=1u32<<(bits-1);
            lines![format!("let count: u32 = {} & 31;",v(1)?),"if count != 0 {",format!("let signed = {} as i{bits} as i32;",v(0)?),
                "r.carry = ((signed >> (count - 1)) & 1) != 0;",
                format!("let result = ((signed >> count) as u32) & {mask:#x};"),
                "r.zero = result == 0;","r.parity = (result as u8).count_ones() & 1 == 0;",
                format!("r.sign = (result & {sign:#x}) != 0;"),
                "if count == 1 { r.overflow = false; }",s(0,"result")?,"}"]
        }
        "rol"|"ror" if two && matches!(bits(),8|16) && (imm(1).is_some()||reg(1)==Some("cl"))=>{
            let bits=bits();
            let sign=1u32<<(bits-1);
            let (method,carry,overflow)=if op=="rol"{
                ("rotate_left","result & 1 != 0".to_owned(),format!("(result & {sign:#x} != 0) != r.carry"))
            }else{
                ("rotate_right",format!("result & {sign:#x} != 0"),format!("((result ^ (result << 1)) & {sign:#x}) != 0"))
            };
            lines![format!("let count: u32 = {} & 31;",v(1)?),"if count != 0 {",
                format!("let result = u32::from(({} as u{bits}).{method}(count));",v(0)?),
                format!("r.carry = {carry};"),format!("if count == 1 {{ r.overflow = {overflow}; }}"),
                s(0,"result")?,"}"]
        }
        "rcl"|"rcr" if two && matches!(bits(),8|16) && (imm(1).is_some()||reg(1)==Some("cl"))=>{
            let bits=bits();
            let ring=bits+1;
            let sign=1u32<<(bits-1);
            let mask=(1u32<<bits)-1;
            let (primary,secondary,overflow)=if op=="rcl"{
                ("<<",">>",format!("(result & {sign:#x} != 0) != r.carry"))
            }else{
                (">>","<<",format!("((result ^ (result << 1)) & {sign:#x}) != 0"))
            };
            lines![format!("let count: u32 = {} & 31;",v(1)?),format!("let effective = count % {ring};"),
                "if effective != 0 {",format!("let value = {} | (u32::from(r.carry) << {bits});",v(0)?),
                format!("let rotated = (value {primary} effective) | (value {secondary} ({ring} - effective));"),
                format!("r.carry = (rotated >> {bits}) & 1 != 0;"),format!("let result = rotated & {mask:#x};"),
                format!("if count == 1 {{ r.overflow = {overflow}; }}"),s(0,"result")?,"}"]
        }
        "rol"|"ror" if two && bits()==32 && (imm(1).is_some()||reg(1)==Some("cl"))=>{
            let (method,carry,overflow)=if op=="rol"{
                ("rotate_left","result & 1 != 0","(result >> 31 != 0) != r.carry")
            }else{
                ("rotate_right","result >> 31 != 0","((result ^ (result << 1)) & 0x80000000) != 0")
            };
            lines![format!("let count: u32 = {} & 31;",v(1)?),"if count != 0 {",
                format!("let result = {}.{method}(count);",v(0)?),format!("r.carry = {carry};"),
                format!("if count == 1 {{ r.overflow = {overflow}; }}"),s(0,"result")?,"}"]
        }
        "rcl" if two && bits()==32 && (imm(1).is_some()||reg(1)==Some("cl"))=>{
            lines![format!("let count: u32 = {} & 31;",v(1)?),
                "if count != 0 {",format!("let value = u64::from({}) | (u64::from(r.carry) << 32);",v(0)?),
                "let rotated = (value << count) | (value >> (33 - count));",
                "r.carry = (rotated & 0x100000000) != 0;","let result = rotated as u32;",
                "if count == 1 { r.overflow = (result >> 31 != 0) != r.carry; }",
                s(0,"result")?,"}"]
        }
        "rcr" if two && bits()==32 && (imm(1).is_some()||reg(1)==Some("cl"))=>{
            lines![format!("let count: u32 = {} & 31;",v(1)?),
                "if count != 0 {",format!("let value = u64::from({}) | (u64::from(r.carry) << 32);",v(0)?),
                "let rotated = (value >> count) | (value << (33 - count));",
                "r.carry = (rotated & 0x100000000) != 0;","let result = rotated as u32;",
                "if count == 1 { r.overflow = ((result ^ (result << 1)) & 0x80000000) != 0; }",
                s(0,"result")?,"}"]
        }
        "shl"|"shr"|"sar" if two && bits()==32 && imm(1).is_some()=>{
            let lhs=v(0)?;
            let count=imm(1)?&31;
            if count==0 {return Some(vec![]);}
            let operator=if op=="shl" {"<<"} else {">>"};
            let carry_bit=if op=="shl" {32-count} else {count-1};
            let carry=if carry_bit==0 {lhs.clone()} else {format!("({lhs} >> {carry_bit})")};
            let result=if op=="sar" {format!("(({lhs} as i32) >> {count}) as u32")} else {format!("{lhs} {operator} {count}")};
            let mut rows=lines![format!("r.carry = ({carry} & 1) != 0;"),format!("let result = {result};")];
            rows.extend(flags(op,&lhs,Some(count)));
            rows.push(s(0,"result")?);
            rows
        }
        "shl"|"shr"|"sar" if two && bits()==32 && reg(1).is_some()=>{
            let lhs=v(0)?;
            let count=v(1)?;
            let result=if op=="sar" {format!("(({lhs} as i32) >> count) as u32")}
                else {format!("{lhs}.wrapping_{}(count)",if op=="shl" {"shl"} else {"shr"})};
            let carry=if op=="shl" {format!("({lhs} >> (32 - count))")} else {format!("({lhs} >> (count - 1))")};
            let mut rows=lines![format!("let count = {count} & 31;"),"if count != 0 {",format!("r.carry = ({carry} & 1) != 0;"),format!("let result = {result};")];
            rows.extend(flags(op,&lhs,None));
            rows.extend(lines![s(0,"result")?,"}"]);
            rows
        }
        "nop"|"prefetcht0"=>vec![],
        _=>return None,
    };
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executable_gaps::Decoder;

    fn lower(bytes:&[u8]) -> Option<Vec<String>> {
        let mut decoder=Decoder::with_details().unwrap();
        translate(&decoder.decode_detail(bytes,0x401000).unwrap()?,0x401000)
    }

    #[test]
    fn memory_exchange_operations_snapshot_address_before_register_writes(){
        for (prefix,opcode,bits) in [(None,0xc0,8),(Some(0x66),0xc1,16),(None,0xc1,32)]{
            let mut body=Vec::new();
            if let Some(prefix)=prefix{body.push(prefix);}
            body.extend([0x0f,opcode,0x1b]); // xadd [ebx], bl/bx/ebx
            let rows=lower(&body).unwrap();
            assert_eq!(rows[0],"let address = r.ebx;");
            assert_eq!(rows.last().unwrap(),&format!("m.write{bits}(address, result);"));
            let opcode_index=body.len()-2;
            body[opcode_index]=opcode-0x10;
            let rows=lower(&body).unwrap();
            assert!(rows.iter().any(|line|line==&format!("m.write{bits}(address, rhs);")));
        }
        assert!(lower(&[0xf0,0x0f,0xc1,0x1b]).is_none());
    }

    #[test]
    fn cmpxchg8b_snapshots_address_and_does_not_admit_lock(){
        let rows=lower(&[0x0f,0xc7,0x0c,0x90]).unwrap();
        assert_eq!(rows[0],"let address = r.eax.wrapping_add(r.edx.wrapping_mul(4));");
        assert!(rows.iter().any(|row|row.contains("m.write64(address, old)")));
        assert!(rows.iter().any(|row|row.contains("r.edx = (old >> 32) as u32")));
        assert!(lower(&[0xf0,0x0f,0xc7,0x0b]).is_none());
    }

    #[test]
    fn string_comparisons_preserve_count_direction_and_flag_width(){
        for opcode in [0xa6,0xa7,0xae,0xaf]{
            let rows=lower(&[opcode]).unwrap().join("\n");
            assert!(rows.contains("result as u8"));
            assert!(!rows.contains("r.ecx"));
            assert_eq!(rows.contains("r.esi.wrapping_sub"),opcode==0xa6||opcode==0xa7);
            let equal=lower(&[0xf3,opcode]).unwrap().join("\n");
            assert!(equal.contains("if !r.zero { break; }"));
            let unequal=lower(&[0xf2,opcode]).unwrap().join("\n");
            assert!(unequal.contains("if r.zero { break; }"));
        }
        assert!(lower(&[0x66,0xa7]).unwrap().join("\n").contains("1u16 << 15"));
        assert!(lower(&[0x64,0xa6]).is_none());
        assert!(lower(&[0x67,0xae]).is_none());
    }

    #[test]
    fn scalar_string_transfers_preserve_width_and_repeat_state(){
        for (opcode,width) in [(0xac,1),(0xad,4),(0xaa,1),(0xa4,1),(0xa5,4)]{
            let rows=lower(&[opcode]).unwrap().join("\n");
            assert!(rows.contains(&format!("wrapping_sub({width})")));
            assert!(!rows.contains("r.ecx"));
        }
        for opcode in [0xad,0xab,0xa5]{
            let rows=lower(&[0x66,opcode]).unwrap().join("\n");
            assert!(rows.contains("wrapping_sub(2)"));
            let repeated=lower(&[0xf3,0x66,opcode]).unwrap().join("\n");
            assert!(repeated.contains("while r.ecx != 0"));
        }
        assert!(lower(&[0xf3,0xac]).unwrap().join("\n").contains("r.ecx.wrapping_sub(1)"));
        assert!(lower(&[0x64,0xac]).is_none());
        assert!(lower(&[0x67,0xac]).is_none());
        assert!(lower(&[0xf2,0x0f,0x10,0xc1]).unwrap().join("\n").contains("xmm"));
    }

    #[test]
    fn bit_counts_and_big_endian_transfers_use_exact_operand_widths() {
        for (opcode, method) in [(0xb8,"count_ones"),(0xbd,"leading_zeros"),(0xbc,"trailing_zeros")] {
            for modrm in [0xc1,0xc0,0x03] {
                assert!(lower(&[0xf3,0x0f,opcode,modrm]).unwrap().join("\n").contains(&format!(".{method}()")));
                assert!(lower(&[0x66,0xf3,0x0f,opcode,modrm]).unwrap().join("\n").contains("as u16"));
            }
        }
        for opcode in [0xf0,0xf1] {
            assert!(lower(&[0x0f,0x38,opcode,0x03]).unwrap().join("\n").contains("swap_bytes()"));
            assert!(lower(&[0x66,0x0f,0x38,opcode,0x03]).unwrap().join("\n").contains("as u16"));
        }
    }

    #[test]
    fn operand_size_and_address_overrides_are_not_silently_mistranslated(){
        assert_eq!(lower(&[0x66,0x50]).unwrap(),lines!["let pushed = u32::from(r.eax as u16);","r.esp = r.esp.wrapping_sub(2);","m.write16(r.esp, pushed);"]);
        assert_eq!(lower(&[0x66,0x58]).unwrap(),lines!["let popped = m.read16(r.esp);","r.esp = r.esp.wrapping_add(2);","r.eax = (r.eax & !0xffff) | ((popped) & 0xffff);"]);
        assert!(lower(&[0x67,0x8b,0x00]).is_none());
        assert!(lower(&[0x66,0xc9]).unwrap().iter().any(|line|line.contains("read16")));
        let mut decoder=Decoder::with_details().unwrap();
        let insn=decoder.decode_detail(&[0xf3,0x0f,0x59,0x00],0x401000).unwrap().unwrap();
        assert!(basic(&insn).unwrap().last().unwrap().contains("!0u128 << 32"));
    }

    #[test]
    fn exact_fallback_text_for_segment_and_sse_operands() {
        assert_eq!(lower(&[0x64,0xa1,0,0,0,0]).unwrap(),lines!["r.eax = m.read32(m.fs_base);"]);
        assert_eq!(lower(&[0xd9,0x05,0x34,0x12,0,0]).unwrap(),lines!["r.x87_st1 = r.x87_st0;",
            "r.x87_st0 = f64::from(f32::from_bits(m.read32(0x1234u32)));"]);
        assert_eq!(lower(&[0xf3,0x0f,0x58,0xc1]).unwrap(),lines!["let lhs = f32::from_bits(r.xmm0 as u32);",
            "let rhs = f32::from_bits(r.xmm1 as u32);","let result = (lhs + rhs).to_bits();",
            "r.xmm0 = (r.xmm0 & (!0u128 << 32)) | u128::from(result);"]);
        assert!(lower(&[0x65,0xa1,0,0,0,0]).is_none());
    }

    #[test]
    fn comiss_preserves_reference_casts_for_memory_and_register_operands() {
        let memory=lower(&[0x0f,0x2f,0x44,0x24,0x14]).unwrap();
        assert_eq!(memory[0],"let lhs = f32::from_bits(r.xmm0 as u32);");
        assert_eq!(memory[1],"let rhs = f32::from_bits(m.read32(r.esp.wrapping_add(0x14u32)) as u32);");
        let register=lower(&[0x0f,0x2f,0xc1]).unwrap();
        assert_eq!(register[1],"let rhs = f32::from_bits(r.xmm1 as u32 as u32);");
        assert_eq!(memory[2..],register[2..]);
    }

    #[test]
    fn exact_fallback_text_for_narrow_store_and_scaled_address() {
        assert_eq!(lower(&[0xb4,0x23]).unwrap(),lines!["r.eax = (r.eax & !0xff00) | (((0x23) & 0xff) << 8);"]);
        assert_eq!(lower(&[0x8b,0x44,0x8b,0xf0]).unwrap(),
            lines!["r.eax = m.read32(r.ebx.wrapping_add(r.ecx.wrapping_mul(4)).wrapping_add(0xfffffff0u32));"]);
        let division=lower(&[0xf7,0xf1]).unwrap();
        assert_eq!(division[2],"let quotient = dividend.checked_div(divisor).ok_or(\"x86 divide by zero at 0x401000\")?;");
        assert!(lower(&[0x0f,0xa2]).is_none());
    }

    #[test]
    fn xchg_reads_both_registers_before_writing_either() {
        assert_eq!(lower(&[0x94]).unwrap(),lines!["let xchg_left = r.esp;","let xchg_right = r.eax;",
            "r.esp = xchg_right;","r.eax = xchg_left;"]);
        assert_eq!(lower(&[0x86,0xe0]).unwrap(),lines!["let xchg_left = u32::from(r.eax as u8);",
            "let xchg_right = u32::from((r.eax >> 8) as u8);","r.eax = (r.eax & !0xff) | ((xchg_right) & 0xff);",
            "r.eax = (r.eax & !0xff00) | (((xchg_left) & 0xff) << 8);"]);
        assert_eq!(lower(&[0xdb,0xe2]).unwrap(),lines!["r.x87_exception_pending = false;"]);
    }

    #[test]
    fn floating_control_state_is_explicit() {
        assert_eq!(lower(&[0x9b]).unwrap(),lines!["if r.x87_exception_pending { return Err(\"pending x87 exception at 0x401000\".into()); }"]);
        assert_eq!(lower(&[0xd9,0x6d,0xf8]).unwrap(),lines!["r.x87_control = m.read16(r.ebp.wrapping_add(0xfffffff8u32)) as u16;"]);
        assert_eq!(lower(&[0xd9,0x7d,0xf8]).unwrap(),lines!["m.write16(r.ebp.wrapping_add(0xfffffff8u32), u32::from(r.x87_control));"]);
        assert_eq!(lower(&[0x0f,0xae,0x5d,0xf0]).unwrap(),lines!["m.write32(r.ebp.wrapping_add(0xfffffff0u32), r.mxcsr);"]);
        assert_eq!(lower(&[0x0f,0xae,0x55,0x08]).unwrap(),lines!["let mxcsr = m.read32(r.ebp.wrapping_add(0x8u32));",
            "if mxcsr & 0xffff0000 != 0 { return Err(\"unsupported MXCSR reserved bits at 0x401000\".into()); }","r.mxcsr = mxcsr;"]);
    }

    #[test]
    fn repne_scasb_preserves_repeat_and_direction_semantics() {
        assert_eq!(lower(&[0xf2,0xae]).unwrap(),lines!["while r.ecx != 0 {","    let lhs = r.eax as u8;",
            "    let rhs = m.read8(r.edi) as u8;","    let (result, carry) = lhs.overflowing_sub(rhs);",
            "    r.carry = carry;","    r.zero = result == 0;","    r.parity = result.count_ones() & 1 == 0;",
            "    r.sign = result & 0x80 != 0;","    r.overflow = ((lhs ^ rhs) & (lhs ^ result) & 0x80) != 0;",
            "    r.edi = if r.direction { r.edi.wrapping_sub(1) } else { r.edi.wrapping_add(1) };",
            "    r.ecx = r.ecx.wrapping_sub(1);","    if r.zero { break; }","}"]);
    }

    #[test]
    fn repeated_store_and_breakpoint_are_explicit() {
        assert_eq!(lower(&[0xf3,0xab]).unwrap(),lines!["let count = r.ecx;","for _ in 0..count {",
            "    m.write32(r.edi, r.eax);","    r.edi = if r.direction { r.edi.wrapping_sub(4) } else { r.edi.wrapping_add(4) };",
            "}","r.ecx = 0;"]);
        assert_eq!(lower(&[0xcc]).unwrap(),lines!["return Err(\"guest breakpoint at 0x401000\".into());"]);
        assert!(lower(&[0xf3,0x90]).unwrap().is_empty());
        assert_eq!(lower(&[0x0f,0x98,0xc0]).unwrap(),lines!["r.eax = (r.eax & !0xff) | ((u32::from(r.sign)) & 0xff);"]);
    }

    #[test]
    fn bounded_timer_x87_forms_lower_with_reverse_division_and_pop(){
        assert_eq!(lower(&[0xd9,0xe8]).unwrap(),lines!["r.x87_st1 = r.x87_st0;","r.x87_st0 = 1.0;"]);
        assert_eq!(lower(&[0xde,0xf1]).unwrap(),lines!["r.x87_st0 = r.x87_st0 / r.x87_st1;","r.x87_st1 = 0.0;"]);
        assert_eq!(lower(&[0xdc,0x4b,8]).unwrap(),lines!["r.x87_st0 *= f64::from_bits(m.read64(r.ebx.wrapping_add(0x8u32)));"]);
        assert_eq!(lower(&[0xdd,0x1c,0x24]).unwrap(),lines!["m.write64(r.esp, r.x87_st0.to_bits());",
            "r.x87_st0 = r.x87_st1;","r.x87_st1 = 0.0;"]);
        assert!(lower(&[0xde,0xf2]).is_none());
    }

    #[test]
    fn startup_x87_and_sse_regression_forms(){
        let cases: &[(&[u8],&[&str])]=&[
            (&[0xd9,0x44,0x24,0x18],&["f32::from_bits"]),
            (&[0xd9,0xfb],&["sin_cos"]),
            (&[0xd9,0x1a],&["as f32"]),
            (&[0xf3,0x0f,0x10,0x0c,0x24],&["r.xmm1"]),
            (&[0xf3,0x0f,0x11,0x09],&["r.xmm1 as u32"]),
            (&[0x0f,0x28,0xda],&["r.xmm3 = r.xmm2;"]),
            (&[0x0f,0x57,0x1d,0xb0,0x9b,0x0a,1],&["m.read128"]),
            (&[0xf3,0x0f,0x5c,0x5d,0x0c],&["lhs - rhs"]),
            (&[0xf3,0x0f,0x5e,0xcb],&["lhs / rhs"]),
            (&[0x0f,0x14,0xf4],&["<< 96"]),
            (&[0x0f,0x29,0],&["m.write128"]),
            (&[0x0f,0x28,0x1c,0x24],&["m.read128"]),
            (&[0x0f,0xc6,0xc9,0],&["r.xmm1 = ((destination >> 0)"]),
            (&[0x0f,0xc6,0xd0,0x55],&["destination >> 32"]),
            (&[0x0f,0x58,0xd0],&["for lane in 0..4"]),
            (&[0xf3,0x0f,0x51,0xd2],&[".sqrt()"]),
            (&[0x0f,0x5e,0xc8],&["lhs / rhs"]),
            (&[0xf3,0x0f,0x59,0xcb],&["lhs * rhs"]),
            (&[0x0f,0x59,0xd1],&["for lane in 0..4"]),
            (&[0x0f,0x59,0x05,0xb0,0x9b,0x0a,1],&["m.read128"]),
            (&[0x0f,0x54,0xe5],&["r.xmm4 &= r.xmm5;"]),
            (&[0x0f,0x2f,0xcb],&["r.xmm1","r.xmm3","r.parity = unordered"]),
            (&[0x66,0x0f,0xd6,0x0c,0x24],&["m.write64"]),
            (&[0x0f,0x5c,0xda],&["lhs - rhs"]),
            (&[0x99],&["0x80000000"]),
            (&[0xf2,0x0f,0x2a,0xc0],&["as i32"]),
            (&[0xf2,0x0f,0x59,5,0xd0,0xb5,0x0a,1],&["f64::from_bits"]),
            (&[0x66,0x0f,0x5a,0xc0],&["u128::from(high) << 32"]),
            (&[0x66,0x0f,0x57,0xc0],&["r.xmm0 = 0;"]),
            (&[0x66,0x0f,0x13,0x44,0x24,4],&["m.write64"]),
            (&[0xdf,0x6c,0x24,4],&["as i64 as f64"]),
            (&[0xd9,0xe0],&["r.x87_st0 = -r.x87_st0;"]),
            (&[0xde,0xc1],&["r.x87_st1 + r.x87_st0"]),
            (&[0xd8,0x4c,0x24,0x10],&["f32::from_bits"]),
            (&[0x66,0x0f,0x6f,0x44,0x24,0x10],&["m.read128"]),
            (&[0x66,0x0f,0x7f,0x44,0x24,0x10],&["m.write128"]),
        ];
        for (bytes,expected) in cases{
            let body=lower(bytes).unwrap_or_else(||panic!("unsupported {bytes:02x?}")).join("\n");
            for needle in *expected{assert!(body.contains(*needle),"{bytes:02x?}: {body} missing {needle}");}
        }
    }

    #[test]
    fn signed_condition_and_shift_regressions(){
        assert_eq!(lower(&[0x0f,0x9c,0xc0]).unwrap(),lines![
            "r.eax = (r.eax & !0xff) | ((u32::from(r.sign != r.overflow)) & 0xff);"]);
        assert_eq!(lower(&[0x0f,0x9e,0xc0]).unwrap(),lines![
            "r.eax = (r.eax & !0xff) | ((u32::from(r.zero || r.sign != r.overflow)) & 0xff);"]);
        assert_eq!(lower(&[0x0f,0x9f,0xc0]).unwrap(),lines![
            "r.eax = (r.eax & !0xff) | ((u32::from(!r.zero && r.sign == r.overflow)) & 0xff);"]);
        let narrow=lower(&[0x66,0xd1,0xf8]).unwrap().join("\n");
        assert!(narrow.contains("as i16 as i32"));
        assert!(narrow.contains("result & 0x8000"));
        let byte=lower(&[0xd2,0xf8]).unwrap().join("\n");
        assert!(byte.contains("u32::from(r.ecx as u8) & 31"));
        assert!(byte.contains("as i8 as i32"));
        let rotate=lower(&[0xd1,0xd8]).unwrap().join("\n");
        assert!(rotate.contains("u64::from(r.carry) << 32"));
        assert!(rotate.contains("r.carry = (rotated & 0x100000000) != 0;"));
        assert!(!rotate.contains("r.zero ="));
        assert!(lower(&[0xd3,0xda]).unwrap().join("\n").contains("u32::from(r.ecx as u8) & 31"));
        let narrow_rotate=lower(&[0x66,0xd1,0xd8]).unwrap().join("\n");
        assert!(narrow_rotate.contains("count % 17"));
        assert!(narrow_rotate.contains("r.eax & !0xffff"));
    }

    #[test]
    fn signed_multiply_narrow_and_rotate_forms_lower(){
        let byte=lower(&[0xf6,0xeb]).unwrap().join("\n");
        assert!(byte.contains("i16::from(r.eax as u8 as i8)"));
        assert!(!byte.contains("r.edx ="));
        let word=lower(&[0x66,0xf7,0xeb]).unwrap().join("\n");
        assert!(word.contains("r.edx & !0xffff"));
        assert!(lower(&[0x66,0x0f,0xaf,0xc3]).unwrap().join("\n").contains("r.eax & !0xffff"));
        let immediate=lower(&[0x66,0x6b,0xc3,0xff]).unwrap().join("\n");
        assert!(immediate.contains("i32::from(u32::from(r.ebx as u16) as i16)"));
        assert!(immediate.contains("0xffffffffu32 as i16"));
        assert!(lower(&[0x66,0x69,0xc3,0,0x80]).unwrap().join("\n").contains("0x8000u32 as i16"));
        assert!(lower(&[0x6b,0xc3,0xff]).unwrap().join("\n").contains("0xffffffffu32 as i32"));
        assert!(lower(&[0x69,0xc3,0,0,0,0x80]).unwrap().join("\n").contains("0x80000000u32 as i32"));
        assert!(immediate.contains("r.carry = product != i32::from(result as i16);"));
        for (opcode,operation) in [(0xc0,"rotate_left"),(0xc8,"rotate_right"),(0xd0,"33 - count")]{
            let code=lower(&[0xd1,opcode]).unwrap().join("\n");
            assert!(code.contains(operation));
            assert!(code.contains("if count != 0"));
            assert!(code.contains("if count == 1"));
            assert!(!code.contains("r.zero ="));
        }
    }

    #[test]
    fn variable_blends_and_packed_tests_lower() {
        for opcode in [0x10, 0x14, 0x15, 0x17, 0x41] {
            for modrm in [0xc1, 0xc8, 0xc0, 0x03] {
                assert!(lower(&[0x66, 0x0f, 0x38, opcode, modrm]).is_some(),
                    "{opcode:#x}, {modrm:#x}");
            }
        }
        let ptest = lower(&[0x66, 0x0f, 0x38, 0x17, 0xc1]).unwrap();
        assert!(ptest.iter().any(|line| line.contains("r.carry =")));
        assert!(!ptest.iter().any(|line| line.contains("r.direction")));
    }

    #[test]
    fn bmi_bit_operations_preserve_defined_flag_contracts() {
        for body in [&[0xc4,0xe2,0x70,0xf2,0xc3][..], &[0xc4,0xe2,0x70,0xf7,0xc3],
            &[0xc4,0xe2,0x70,0xf5,0xc3], &[0xc4,0xe2,0x78,0xf3,0xdb],
            &[0xc4,0xe2,0x78,0xf3,0xd3], &[0xc4,0xe2,0x78,0xf3,0xcb]] {
            let rows=lower(body).unwrap().join("\n");
            assert!(rows.contains("r.zero = result == 0;"));
            assert!(rows.contains("r.overflow = false;"));
            assert!(!rows.contains("r.parity"));
        }
    }

    #[test]
    fn bmi2_shifts_preserve_flags_and_mask_counts() {
        for (prefix,operator) in [(0x71," << "), (0x73," >> "), (0x72,"as i32")] {
            for modrm in [0xc3,0xc0,0x03] {
                let rows=lower(&[0xc4,0xe2,prefix,0xf7,modrm]).unwrap().join("\n");
                assert!(rows.contains(operator));
                assert!(rows.contains("& 31"));
                assert!(!rows.contains("r.carry"));
            }
        }
        assert!(lower(&[0xc4,0xe3,0x7b,0xf0,0xc1,0xff]).unwrap()[0].contains("rotate_right(31)"));
    }

    #[test]
    fn carryless_multiply_selects_both_qword_lanes() {
        for control in [0,1,16,17,0xff] {
            for modrm in [0xc1,0xc0,0x03] {
                let rows=lower(&[0x66,0x0f,0x3a,0x44,modrm,control]).unwrap();
                assert!(rows[0].contains(&format!(">> {}", (control&1)*64)));
                assert!(rows[1].contains(&format!(">> {}", ((control>>4)&1)*64)));
                assert!(rows.join("\n").contains("remaining.trailing_zeros()"));
            }
        }
    }

    #[test]
    fn mulx_and_independent_carry_chains_lower() {
        for modrm in [0xc1,0xc0,0xd3,0x03,0x0b] {
            let rows=lower(&[0xc4,0xe2,0x73,0xf6,modrm]).unwrap();
            assert!(rows[0].contains("u64::from(r.edx)"));
            assert!(rows[1].contains("product as u32"));
            assert!(rows[2].contains("(product >> 32) as u32"));
            for (prefix,flag,other) in [(0x66,"carry","overflow"),(0xf3,"overflow","carry")] {
                let rows=lower(&[prefix,0x0f,0x38,0xf6,modrm]).unwrap().join("\n");
                assert!(rows.contains(&format!("u64::from(r.{flag})")));
                assert!(rows.contains(&format!("r.{flag} = sum >> 32 != 0;")));
                assert!(!rows.contains(&format!("r.{other}")));
            }
        }
        let alias=lower(&[0xc4,0xe2,0x7b,0xf6,0xc3]).unwrap();
        assert_eq!(alias[1],"r.eax = product as u32;");
        assert_eq!(alias[2],"r.eax = (product >> 32) as u32;");
    }

    #[test]
    fn parallel_bit_deposit_extract_snapshot_inputs_and_preserve_flags() {
        for prefix in [0x73,0x72] {
            for modrm in [0xc1,0xc0,0xd3,0x03,0x0b,0x43] {
                let mut bytes=vec![0xc4,0xe2,prefix,0xf5,modrm];
                if modrm==0x43 {bytes.push(8);}
                let rows=lower(&bytes).unwrap().join("\n");
                let mapping=if prefix==0x73 {
                    "source & packed_bit != 0 { result |= mask_bit; }"
                } else { "source & mask_bit != 0 { result |= packed_bit; }" };
                assert!(rows.contains(mapping));
                assert!(rows.contains("mask &= mask - 1;"));
                assert!(!rows.contains("r.carry"));
                assert!(!rows.contains("r.zero"));
            }
        }
    }

    #[test]
    fn crc32c_and_nontemporal_store_preserve_operand_widths() {
        for (prefix,opcode,bits) in [(&[0xf2][..],0xf0,8),(&[0x66,0xf2][..],0xf1,16),(&[0xf2][..],0xf1,32)] {
            for modrm in [0xc1,0xc0,0xc4,0x03] {
                let mut body = prefix.to_vec();
                body.extend([0x0f,0x38,opcode,modrm]);
                let rows = lower(&body).unwrap().join("\n");
                assert!(rows.contains(&format!("0..{bits}")));
                assert!(rows.contains("0x82f63b78u32"));
                assert!(!rows.contains("r.zero"));
            }
        }
        assert_eq!(lower(&[0x0f,0xc3,0x03]).unwrap(), lines!["m.write32(r.ebx, r.eax);"]);
    }

    #[test]
    fn legacy_float_comparisons_cover_all_predicates_and_widths() {
        for prefix in [None, Some(0x66), Some(0xf3), Some(0xf2)] {
            for predicate in 0..8 {
                for modrm in [0xc1, 0xc0, 0x03] {
                    let mut body: Vec<u8> = prefix.into_iter().collect();
                    body.extend([0x0f,0xc2,modrm,predicate]);
                    let rows = lower(&body).unwrap().join("\n");
                    assert!(rows.contains("u128::from(u"));
                    assert_eq!(rows.contains("destination & (!0u128"), matches!(prefix,Some(0xf2|0xf3)));
                }
            }
        }
        assert_eq!(float_comparison("cmpunordpd"), Some((64,false,Some(3))));
        assert_eq!(float_comparison("cmpnless"), Some((32,true,Some(6))));
    }

    #[test]
    fn dot_products_preserve_pairwise_order_and_immediate_masks() {
        for opcode in [0x40, 0x41] {
            for modrm in [0xc1, 0xc0, 0x03] {
                for control in [0, 0xff, 0x51, 0xa2, 0x31] {
                    let rows = lower(&[0x66, 0x0f, 0x3a, opcode, modrm, control]).unwrap();
                    let text = rows.join("\n");
                    assert!(text.contains(if opcode == 0x40 { "(p0 + p1) + (p2 + p3)" } else { "(p0 + p1).to_bits()" }));
                    if control == 0 {
                        assert!(!text.contains("result |= "));
                        assert!(text.contains("let p0 = 0.0"));
                    }
                    if modrm == 0x03 { assert!(text.contains("m.read128(")); }
                }
            }
        }
        assert_eq!(lower(&[0x66, 0x0f, 0x3a, 0x41, 0xc1, 0x33]),
            lower(&[0x66, 0x0f, 0x3a, 0x41, 0xc1, 0xff]));
    }

    #[test]
    fn explicit_float_rounding_uses_correct_lane_width_and_mode() {
        for opcode in 0x08..=0x0b {
            for (mode, method) in ["round_ties_even", "floor", "ceil", "trunc"].into_iter().enumerate() {
                for modrm in [0xc1, 0xc0, 0x03] {
                    let body = [0x66, 0x0f, 0x3a, opcode, modrm, mode as u8];
                    let rows = lower(&body).unwrap().join("\n");
                    assert!(rows.contains(&format!(".{method}()")));
                    let mut quiet = body;
                    quiet[5] |= 8;
                    assert_eq!(lower(&body), lower(&quiet));
                    let mut mxcsr = body;
                    mxcsr[5] |= 4;
                    assert!(lower(&mxcsr).is_none());
                }
            }
        }
    }

    #[test]
    fn horizontal_float_arithmetic_preserves_source_before_writing() {
        for prefix in [0xf2, 0x66] {
            for opcode in [0x7c, 0x7d] {
                for modrm in [0xc1, 0xc0, 0x03] {
                    let rows = lower(&[prefix, 0x0f, opcode, modrm]).unwrap();
                    assert!(rows.join("\n").contains("[destination, source].iter().copied()"));
                    assert!(rows.join("\n").contains(if opcode == 0x7c { "lhs + rhs" } else { "lhs - rhs" }));
                }
            }
        }
        let rows = lower(&[0xf3, 0x0f, 0x51, 0x03]).unwrap();
        assert!(rows[0].contains("m.read32("));
    }

    #[test]
    fn packed_sad_and_streaming_memory_forms_lower() {
        for control in 0..8 {
            for modrm in [0xc1, 0xc0, 0x03] {
                let rows = lower(&[0x66, 0x0f, 0x3a, 0x42, modrm, control]).unwrap();
                assert!(rows.join("\n").contains(&format!("({} + lane + byte)", ((control >> 2) & 1) * 4)));
                assert!(rows.join("\n").contains(&format!("({} + byte)", (control & 3) * 4)));
            }
        }
        for body in [&[0xf2, 0x0f, 0xf0, 0x03][..], &[0x66, 0x0f, 0x38, 0x2a, 0x03]] {
            assert!(lower(body).unwrap()[0].contains("m.read128("));
        }
        for body in [&[0x0f, 0x2b, 0x03][..], &[0x66, 0x0f, 0x2b, 0x03], &[0x66, 0x0f, 0xe7, 0x03]] {
            assert!(lower(body).unwrap()[0].contains("m.write128("));
        }
    }

    #[test]
    fn float_to_integer_conversion_distinguishes_rounding_and_invalid_results() {
        for (prefix, opcode, truncate) in [(0xf3, 0x2c, true), (0xf2, 0x2c, true),
            (0xf3, 0x2d, false), (0xf2, 0x2d, false), (0xf3, 0x5b, true),
            (0x66, 0x5b, false), (0x66, 0xe6, true), (0xf2, 0xe6, false)] {
            for modrm in [0xc1, 0xc0, 0x03] {
                let rows = lower(&[prefix, 0x0f, opcode, modrm]).unwrap().join("\n");
                assert!(rows.contains(if truncate { ".trunc()" } else { ".round_ties_even()" }));
                assert!(rows.contains("0x80000000u32"));
            }
        }
    }

    #[test]
    fn floating_conversions_and_alternating_arithmetic_lower() {
        for (prefix, opcode) in [(0xf3, 0x2a), (0xf2, 0x2a), (0xf3, 0x5a), (0xf2, 0x5a),
            (0x66, 0x5a), (0xf3, 0xe6), (0xf2, 0xd0), (0x66, 0xd0)] {
            for modrm in [0xc1, 0xc0, 0x03] {
                assert!(lower(&[prefix, 0x0f, opcode, modrm]).is_some(), "{prefix:02x} {opcode:02x} {modrm:02x}");
            }
        }
        for opcode in [0x5a, 0x5b] {
            for modrm in [0xc1, 0xc0, 0x03] {
                assert!(lower(&[0x0f, opcode, modrm]).is_some());
            }
        }
    }

    #[test]
    fn floating_min_max_preserve_source_bits_on_ties() {
        for prefix in [0xf3, 0xf2, 0x66] {
            for opcode in [0x5d, 0x5f] {
                for modrm in [0xc1, 0xc0, 0x03] {
                    let rows = lower(&[prefix, 0x0f, opcode, modrm]).unwrap();
                    assert!(rows.join("\n").contains("else { rhs }"));
                }
            }
        }
        for opcode in [0x5d, 0x5f] {
            assert!(lower(&[0x0f, opcode, 0xc1]).unwrap().join("\n").contains("else { rhs }"));
        }
    }

    #[test]
    fn double_precision_arithmetic_and_square_roots_lower() {
        for prefix in [0xf2, 0x66] {
            for opcode in [0x58, 0x59, 0x5c, 0x5e, 0x51] {
                for modrm in [0xc1, 0xc0, 0x03] {
                    let rows = lower(&[prefix, 0x0f, opcode, modrm]).unwrap();
                    assert!(rows.join("\n").contains("f64::from_bits"));
                }
            }
        }
        for opcode in [0x2e, 0x2f] {
            assert!(lower(&[0x66, 0x0f, opcode, 0xc1]).unwrap().iter().any(|row| row == "r.parity = unordered;"));
        }
    }

    #[test]
    fn sse41_lane_insertion_and_extraction_lower() {
        for opcode in [0x14, 0x15, 0x16, 0x17, 0x20, 0x21, 0x22] {
            for modrm in [0xc1, 0xc0, 0x03] {
                assert!(lower(&[0x66, 0x0f, 0x3a, opcode, modrm, 0xff]).is_some(),
                    "{opcode:#x}, {modrm:#x}");
            }
        }
        assert!(lower(&[0x66, 0x0f, 0x3a, 0x14, 0x03, 0xff]).unwrap()[0].starts_with("m.write8("));
        assert!(lower(&[0x66, 0x0f, 0x3a, 0x15, 0x03, 0xff]).unwrap()[0].starts_with("m.write16("));
        assert!(lower(&[0x66, 0x0f, 0x3a, 0x21, 0x03, 0xff]).unwrap()[0].contains("m.read32("));
    }

    #[test]
    fn packed_widening_uses_exact_memory_widths() {
        for base in [0x20, 0x30] {
            for (offset, bits) in [64, 32, 16, 64, 32, 64].into_iter().enumerate() {
                let opcode = base + offset as u8;
                let rows = lower(&[0x66, 0x0f, 0x38, opcode, 0x03]).unwrap();
                assert!(rows[0].contains(&format!("read{bits}(")), "{opcode:#x}");
                assert!(lower(&[0x66, 0x0f, 0x38, opcode, 0xc0]).is_some());
            }
        }
    }

    #[test]
    fn sse41_and_sse42_comparisons_and_blends_lower() {
        for opcode in [0x29, 0x2b, 0x37] {
            assert!(lower(&[0x66, 0x0f, 0x38, opcode, 0xc1]).is_some());
            assert!(lower(&[0x66, 0x0f, 0x38, opcode, 0x03]).is_some());
        }
        for opcode in [0x0c, 0x0d, 0x0e] {
            assert!(lower(&[0x66, 0x0f, 0x3a, opcode, 0xc1, 0x55]).is_some());
            assert!(lower(&[0x66, 0x0f, 0x3a, opcode, 0x03, 0xff]).is_some());
        }
    }

    #[test]
    fn sse41_packed_min_max_and_products_lower() {
        for opcode in [0x28, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40] {
            assert!(lower(&[0x66, 0x0f, 0x38, opcode, 0xc1]).is_some(), "{opcode:#x}");
            assert!(lower(&[0x66, 0x0f, 0x38, opcode, 0x03]).is_some(), "{opcode:#x}");
        }
    }

    #[test]
    fn horizontal_and_signed_packed_operations_lower(){
        for opcode in [1,2,3,4,5,6,7,8,9,10,11]{
            assert!(lower(&[0x66,0x0f,0x38,opcode,0xc1]).is_some(),"{opcode:#x}");
            assert!(lower(&[0x66,0x0f,0x38,opcode,0x03]).is_some(),"{opcode:#x}");
            assert!(lower(&[0x0f,0x38,opcode,0xc1]).is_none(),"{opcode:#x}");
        }
        assert!(lower(&[0x66,0x0f,0x38,4,0xc1]).unwrap().join("\n").contains("clamp(-32768, 32767)"));
        assert!(lower(&[0x66,0x0f,0x38,11,0xc1]).unwrap().join("\n").contains("product + 0x4000"));
    }

    #[test]
    fn duplicate_moves_and_packed_byte_operations_lower(){
        for body in [&[0xf2,0x0f,0x12,0xc1][..],&[0xf3,0x0f,0x12,0x03],&[0xf3,0x0f,0x16,0xc1],
            &[0x66,0x0f,0x38,0x1c,0xc1],&[0x66,0x0f,0x38,0x1d,0x03],&[0x66,0x0f,0x38,0x1e,0xc0],
            &[0x66,0x0f,0x38,0,0x03],&[0x66,0x0f,0x3a,0x0f,0xc1,0xff]]{
            assert!(lower(body).is_some(),"{body:02x?}");
        }
        assert!(lower(&[0x0f,0x38,0x1c,0xc1]).is_none());
        assert_eq!(lower(&[0x0f,0x28,0xc0]).unwrap(),lines!["// register move to itself"]);
    }

    #[test]
    fn scalar_and_half_vector_moves_preserve_unwritten_bits(){
        assert_eq!(lower(&[0xf3,0x0f,0x10,0xc1]).unwrap(),lines!["r.xmm0 = (r.xmm0 & (!0u128 << 32)) | u128::from(r.xmm1 as u32);"]);
        assert_eq!(lower(&[0xf2,0x0f,0x10,0xd1]).unwrap(),lines!["r.xmm2 = (r.xmm2 & (!0u128 << 64)) | u128::from(r.xmm1 as u64);"]);
        assert_eq!(lower(&[0x0f,0x12,0xc1]).unwrap(),lines!["r.xmm0 = (r.xmm0 & (!0u128 << 64)) | (r.xmm1 >> 64);"]);
        assert_eq!(lower(&[0x0f,0x16,0xc0]).unwrap(),lines!["r.xmm0 = (r.xmm0 & 0xffffffffffffffff) | (r.xmm0 << 64);"]);
        assert!(lower(&[0x66,0x0f,0x17,0x03]).unwrap().join("\n").contains("m.write64(r.ebx, (r.xmm0 >> 64) as u64)"));
        assert!(lower(&[0x66,0x0f,0xc6,0xc1,0xff]).is_some());
        assert!(lower(&[0x0f,0xc6,0x03,0x1b]).is_some());
    }

    #[test]
    fn packed_word_transfers_and_byte_sums_lower(){
        assert_eq!(lower(&[0x66,0x0f,0xc4,0xc0,0xff]).unwrap(),lines![
            "r.xmm0 = (r.xmm0 & !(0xffffu128 << 112)) | (u128::from(r.eax & 0xffff) << 112);"]);
        assert_eq!(lower(&[0x66,0x0f,0xc5,0xc1,8]).unwrap(),lines!["r.eax = ((r.xmm1 >> 0) & 0xffff) as u32;"]);
        assert!(lower(&[0x66,0x0f,0xc4,0x03,3]).unwrap().join("\n").contains("m.read16(r.ebx)"));
        assert!(lower(&[0x66,0x0f,0xf6,0xc1]).unwrap().join("\n").contains("abs_diff"));
        for prefix in [0x66,0xf3]{
            assert_eq!(lower(&[prefix,0x0f,0x6f,0xd1]).unwrap(),lines!["r.xmm2 = r.xmm1;"]);
            assert_eq!(lower(&[prefix,0x0f,0x7f,0x13]).unwrap(),lines!["m.write128(r.ebx, r.xmm2);"]);
        }
        assert_eq!(lower(&[0x66,0x0f,0x10,0x13]).unwrap(),lines!["r.xmm2 = m.read128(r.ebx);"]);
        assert_eq!(lower(&[0x0f,0x10,0xd1]).unwrap(),lines!["r.xmm2 = r.xmm1;"]);
        assert!(lower(&[0x0f,0xf6,0xc1]).is_none());
    }

    #[test]
    fn packed_saturating_arithmetic_and_multiply_preserve_lanes(){
        for opcode in [0xec,0xed,0xdc,0xdd,0xe8,0xe9,0xd8,0xd9,0xda,0xde,0xea,0xee,0xe0,0xe3,0xd5,0xe5,0xe4,0xf4,0xf5,0x63,0x6b,0x67]{
            assert!(lower(&[0x66,0x0f,opcode,0xc1]).is_some());
            assert!(lower(&[0x66,0x0f,opcode,0x03]).is_some());
            assert!(lower(&[0x0f,opcode,0xc1]).is_none());
        }
        assert!(lower(&[0x66,0x0f,0xec,0xc1]).unwrap().join("\n").contains("lhs.saturating_add(rhs) as u8"));
        assert!(lower(&[0x66,0x0f,0xe5,0xc1]).unwrap().join("\n").contains("i32::from(lhs) * i32::from(rhs)"));
        assert!(lower(&[0x66,0x0f,0xf5,0xc1]).unwrap().join("\n").contains("lhs.wrapping_add(rhs)"));
        assert!(lower(&[0x66,0x0f,0x67,0xc1]).unwrap().join("\n").contains("value.clamp(0, 255)"));
    }

    #[test]
    fn packed_shifts_and_shuffles_preserve_lane_boundaries(){
        for opcode in [0xf1,0xf2,0xf3,0xd1,0xd2,0xd3,0xe1,0xe2]{
            let code=lower(&[0x66,0x0f,opcode,0xc1]).unwrap().join("\n");
            assert!(code.contains("let count = (r.xmm1) as u64;"));
            assert!(code.contains("u128::from(value) << shift"));
            assert!(lower(&[0x66,0x0f,opcode,0x03]).is_some());
        }
        assert!(lower(&[0x66,0x0f,0x71,0xf0,0xff]).unwrap().join("\n").contains("count >= 16"));
        assert_eq!(lower(&[0x66,0x0f,0x73,0xf8,16]).unwrap(),lines!["r.xmm0 = 0;"]);
        assert_eq!(lower(&[0x66,0x0f,0x73,0xd8,15]).unwrap(),lines!["r.xmm0 = r.xmm0 >> 120;"]);
        for prefix in [0x66,0xf2,0xf3]{
            let code=lower(&[prefix,0x0f,0x70,0xc1,0x1b]).unwrap().join("\n");
            assert!(code.contains("let source = r.xmm1;"));
            assert!(lower(&[prefix,0x0f,0x70,0x03,0xff]).is_some());
        }
        for opcode in [0x60,0x61,0x62,0x6c,0x68,0x69,0x6a,0x6d]{
            assert!(lower(&[0x66,0x0f,opcode,0xc1]).unwrap().join("\n").contains("let from ="));
            assert!(lower(&[0x66,0x0f,opcode,0x03]).is_some());
        }
        assert!(lower(&[0x0f,0x50,0xc0]).unwrap().join("\n").contains("lane * 32 + 31"));
        assert!(lower(&[0x66,0x0f,0x50,0xc0]).unwrap().join("\n").contains("lane * 64 + 63"));
    }

    #[test]
    fn packed_integer_operations_keep_lanes_independent(){
        assert_eq!(lower(&[0x66,0x0f,0xdb,0xc1]).unwrap(),lines!["r.xmm0 = r.xmm0 & r.xmm1;"]);
        assert_eq!(lower(&[0x66,0x0f,0xdf,0xc1]).unwrap(),lines!["r.xmm0 = !r.xmm0 & r.xmm1;"]);
        for (opcode,width) in [(0xfc,8),(0xfd,16),(0xfe,32),(0xd4,64),(0xf8,8),(0xf9,16),(0xfa,32),(0xfb,64)]{
            let code=lower(&[0x66,0x0f,opcode,0xc1]).unwrap().join("\n");
            assert!(code.contains(&format!("as u{width};")));
            assert!(code.contains("wrapping_"));
            assert!(lower(&[0x66,0x0f,opcode,0x03]).is_some());
        }
        assert!(lower(&[0x66,0x0f,0x64,0xc1]).unwrap().join("\n").contains("as i8;"));
        assert!(lower(&[0x66,0x0f,0x76,0xc1]).unwrap().join("\n").contains("u32::MAX"));
        assert_eq!(lower(&[0x66,0x0f,0x6e,0xc0]).unwrap(),lines!["r.xmm0 = u128::from(r.eax);"]);
        assert_eq!(lower(&[0x66,0x0f,0x7e,0xc0]).unwrap(),lines!["r.eax = r.xmm0 as u32;"]);
        assert!(lower(&[0x66,0x0f,0xd7,0xc0]).unwrap().join("\n").contains("lane * 8 + 7"));
        assert!(lower(&[0x0f,0xfc,0xc1]).is_none()); // MMX is a different register file.
    }

    #[test]
    fn exchange_arithmetic_and_narrow_rotates_lower(){
        for opcode in [0xc0,0xc1,0xb0,0xb1]{
            let body=lower(&[0x0f,opcode,0xc0]).unwrap().join("\n");
            assert!(body.contains("r.carry = carry;"));
            assert!(body.contains("r.overflow ="));
            let memory=lower(&[0x0f,opcode,0x03]).unwrap().join("\n");
            assert!(memory.contains("let address = r.ebx;"));
            assert!(memory.contains("m.write"));
            assert!(lower(&[0xf0,0x0f,opcode,0x03]).is_none());
        }
        let xadd=lower(&[0x0f,0xc0,0xc4]).unwrap().join("\n");
        assert!(xadd.find(" | ((lhs)").unwrap()<xadd.find(" | (((result)").unwrap());
        for opcode in [0xc0,0xc8,0xd0,0xd8]{
            let code=lower(&[0xd2,opcode]).unwrap().join("\n");
            assert!(code.contains("if count == 1"));
            assert!(code.contains("r.eax & !0xff"));
            assert!(lower(&[0x66,0xd3,opcode]).is_some());
        }
        assert!(lower(&[0xc0,0xd0,9]).unwrap().join("\n").contains("count % 9"));
        assert!(lower(&[0x66,0xc1,0xd8,17]).unwrap().join("\n").contains("count % 17"));
    }

    #[test]
    fn register_bit_tests_wrap_indices_and_preserve_unmodified_flags(){
        for opcode in [0xa3,0xab,0xb3,0xbb]{
            let body=lower(&[0x0f,opcode,0xd8]).unwrap().join("\n");
            assert!(body.contains("1u32 << (r.ebx & 31)"));
            assert!(body.contains("r.carry = value & mask != 0;"));
            assert_eq!(body.contains("r.eax ="),opcode!=0xa3);
            assert!(!body.contains("r.zero ="));
            let narrow=lower(&[0x66,0x0f,opcode,0xd8]).unwrap().join("\n");
            assert!(narrow.contains(" & 15)"));
            assert_eq!(narrow.contains("r.eax & !0xffff"),opcode!=0xa3);
            let memory=lower(&[0x0f,opcode,0x03]).unwrap().join("\n");
            assert!(memory.contains("bit_index >> 5"));
            assert!(memory.contains("m.read32(address)"));
            assert_eq!(memory.contains("m.write32(address"),opcode!=0xa3);
            let narrow_memory=lower(&[0x66,0x0f,opcode,0x03]).unwrap().join("\n");
            assert!(narrow_memory.contains("as i16 as i32"));
            assert!(narrow_memory.contains("bit_index >> 4"));
            assert!(lower(&[0xf0,0x0f,opcode,0x03]).is_none());
        }
        assert!(lower(&[0x0f,0xba,0xf8,0xff]).unwrap().join("\n").contains("0xff & 31"));
        for opcode in [0x23,0x2b,0x33,0x3b]{
            let body=lower(&[0x0f,0xba,opcode,0xff]).unwrap().join("\n");
            assert!(body.contains("m.read32(r.ebx)"));
            assert!(body.contains("0xff & 31"));
            assert_eq!(body.contains("m.write32"),opcode!=0x23);
            assert!(lower(&[0x66,0x0f,0xba,opcode,0xff]).is_some());
        }
        assert!(lower(&[0xf0,0x0f,0xba,0x2b,1]).is_none());
    }

    #[test]
    fn bit_scans_and_variable_double_shifts_preserve_width(){
        let forward=lower(&[0x66,0x0f,0xbc,0xc3]).unwrap().join("\n");
        assert!(forward.contains("if value != 0"));
        assert!(forward.contains("value.trailing_zeros()"));
        assert!(forward.contains("r.eax & !0xffff"));
        assert!(lower(&[0x0f,0xbd,0xc3]).unwrap().join("\n").contains("31 - value.leading_zeros()"));
        for bytes in [&[0x0f,0xa5,0xd8][..],&[0x0f,0xad,0xd8]]{
            let body=lower(bytes).unwrap().join("\n");
            assert!(body.contains("u32::from(r.ecx as u8) & 31"));
            assert!(body.contains("if count != 0"));
            assert!(body.contains("if count == 1"));
        }
        let byte=lower(&[0xd2,0xe4]).unwrap().join("\n");
        assert!(byte.contains("count <= 8 &&"));
        assert!(byte.contains("r.eax & !0xff00"));
        let word=lower(&[0x66,0xd3,0xe8]).unwrap().join("\n");
        assert!(word.contains("count <= 16 &&"));
        assert!(word.contains("r.eax & !0xffff"));
    }

    #[test]
    fn conditional_moves_read_memory_and_preserve_register_width(){
        for opcode in 0x40..=0x4f{
            let reg=lower(&[0x0f,opcode,0xc3]).unwrap();
            assert!(reg[0].starts_with("if "));
            let narrow=lower(&[0x66,0x0f,opcode,0xc3]).unwrap();
            assert!(narrow[0].contains("r.eax & !0xffff"));
            let memory=lower(&[0x0f,opcode,0x03]).unwrap();
            assert_eq!(memory[0],"let source = m.read32(r.ebx);");
            assert!(memory[1].contains("r.eax = source;"));
        }
        assert_eq!(lower(&[0xf5]).unwrap(),lines!["r.carry = !r.carry;"]);
        assert_eq!(lower(&[0xf8]).unwrap(),lines!["r.carry = false;"]);
        assert_eq!(lower(&[0xf9]).unwrap(),lines!["r.carry = true;"]);
        assert_eq!(lower(&[0x0f,0xc8]).unwrap(),lines!["r.eax = r.eax.swap_bytes();"]);
        assert!(lower(&[0x66,0x98]).unwrap()[0].contains("r.eax & !0xffff"));
        assert!(lower(&[0x98]).unwrap()[0].contains("as i16 as i32"));
        assert!(lower(&[0x66,0x99]).unwrap()[0].contains("r.edx & !0xffff"));
    }

    #[test]
    fn unsigned_multiply_and_all_condition_codes_lower(){
        for opcode in 0x90..=0x9f{
            let rows=lower(&[0x0f,opcode,0xc4]).unwrap();
            assert!(rows[0].contains("r.eax & !0xff00"));
            assert!(rows[0].contains("u32::from("));
            assert!(lower(&[0x0f,opcode,0x03]).unwrap()[0].starts_with("m.write8("));
        }
        let byte=lower(&[0xf6,0xe4]).unwrap().join("\n");
        assert!(byte.contains("r.eax & !0xffff"));
        assert!(!byte.contains("r.edx ="));
        let word=lower(&[0x66,0xf7,0xe2]).unwrap().join("\n");
        assert!(word.contains("r.edx & !0xffff"));
        let dword=lower(&[0xf7,0xe2]).unwrap().join("\n");
        assert!(dword.contains("u64::from(r.edx)"));
        assert!(dword.contains("r.carry = r.edx != 0;"));
    }

    #[test]
    fn startup_integer_direction_and_multiplication_regressions(){
        let cases: &[(&[u8],&[&str])]=&[
            (&[0x8a,0x71,1],&["r.edx & !0xff00","<< 8"]),
            (&[0x84,0xf6],&["(r.edx >> 8) as u8"]),
            (&[0xf7,0xeb],&["r.edx = (bits >> 32) as u32","i64::from(r.eax as i32)"]),
            (&[0x6b,0xc8,7],&["i64::from(r.eax as i32)","* i64::from(0x7 as i32)","r.ecx = result"]),
            (&[0xf3,0xa5],&["if r.direction","wrapping_sub(4)","wrapping_add(4)","r.ecx = 0;"]),
            (&[0xab],&["m.write32(r.edi, r.eax)","if r.direction"]),
            (&[0x0f,0xbd,0xca],&["r.zero = value == 0","31 - value.leading_zeros()","if value != 0"]),
            (&[0xd3,0xe5],&["u32::from(r.ecx as u8)","& 31","if count != 0","wrapping_shl(count)"]),
        ];
        for (bytes,expected) in cases{
            let body=lower(bytes).unwrap_or_else(||panic!("unsupported {bytes:02x?}")).join("\n");
            for needle in *expected{assert!(body.contains(*needle),"{bytes:02x?}: {body} missing {needle}");}
        }
        assert_eq!(lower(&[0xfc]).unwrap(),lines!["r.direction = false;"]);
        assert_eq!(lower(&[0xfd]).unwrap(),lines!["r.direction = true;"]);
        assert!(!lower(&[0xab]).unwrap().join("\n").contains("r.ecx"));
    }
}
