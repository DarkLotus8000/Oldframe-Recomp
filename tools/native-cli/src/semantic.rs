//! Operand-level admission rules of the existing Python fallback translator.
//! This is semantic support evidence, not execution verification or generated IR.
#[derive(Clone,Debug)]
pub(crate) enum OperandKind {
    Register(String),
    Immediate(i64),
    Memory {segment:String,base:String,index:String,disp:i64},
    Other,
}

#[derive(Clone,Debug)]
pub(crate) struct Operand {
    pub kind: OperandKind,
    pub size: u8,
}

impl Operand {
    fn register(&self) -> Option<&str> {
        if let OperandKind::Register(name) = &self.kind {Some(name)} else {None}
    }

    fn immediate(&self) -> Option<i64> {
        if let OperandKind::Immediate(value) = self.kind {Some(value)} else {None}
    }

    fn memory(&self) -> bool {matches!(self.kind,OperandKind::Memory{..})}
    fn xmm(&self) -> bool {self.register().is_some_and(|s| s.starts_with("xmm"))}
    fn address(&self) -> bool {
        matches!(&self.kind,OperandKind::Memory{segment,..} if segment.is_empty() || segment == "fs")
    }

    fn value(&self) -> bool {
        const REGISTERS: &[&str] = &["eax","ebx","ecx","edx","esi","edi","ebp","esp",
            "al","bl","cl","dl","ah","bh","ch","dh","ax","bx","cx","dx","si","di","bp","sp"];
        match &self.kind {
            OperandKind::Register(name) => REGISTERS.contains(&name.as_str()),
            OperandKind::Immediate(_) => true,
            OperandKind::Memory{..} => self.address() && matches!(self.size,1|2|4),
            _ => false,
        }
    }

    fn store(&self) -> bool {self.immediate().is_none() && self.value()}
}

#[derive(Clone,Debug)]
pub(crate) struct Instruction {
    pub mnemonic: String,
    pub operands_text: String,
    pub size: usize,
    pub operands: Vec<Operand>,
}

impl Instruction {
    pub fn form(&self) -> String {
        let operands: Vec<_> = self.operands.iter().map(|operand| {
            let kind = match operand.kind {
                OperandKind::Register(_) => "reg", OperandKind::Immediate(_) => "imm",
                OperandKind::Memory{..} => "mem", OperandKind::Other => "other",
            };
            format!("{kind}:{}",operand.size)
        }).collect();
        format!("{} {}",self.mnemonic,operands.join(",")).trim_end().to_owned()
    }
}

pub(crate) fn control(mnemonic: &str) -> bool {
    matches!(mnemonic,"int3"|"ret"|"call"|"jmp"|"ja"|"jae"|"jb"|"jbe"|"je"|"jne"|"jge"|"jg"|
        "jl"|"jle"|"jns"|"js"|"jnp"|"jp")
}

pub(crate) fn supported(instruction: &Instruction) -> bool {
    let op = instruction.mnemonic.as_str();
    let args = instruction.operands.as_slice();
    let all_regs = || args.iter().all(|arg| arg.register().is_some());
    let all_xmm = || args.iter().all(Operand::xmm);
    let value = |i: usize| args.get(i).is_some_and(Operand::value);
    let store = |i: usize| args.get(i).is_some_and(Operand::store);
    let two = args.len() == 2;
    let one = args.len() == 1;
    let register = |i: usize| args.get(i).and_then(Operand::register);
    let xmm = |i: usize| args.get(i).is_some_and(Operand::xmm);
    let memory = |i: usize| args.get(i).is_some_and(Operand::memory);
    let address = |i: usize| args.get(i).is_some_and(Operand::address);
    let size = |i: usize| args.get(i).map_or(0,|arg| arg.size);
    let imm = |i: usize| args.get(i).and_then(Operand::immediate);
    // startup_lift.translate extensions, evaluated before lift.translate.
    match op {
        "bsr" if two && register(0).is_some() => return store(0) && value(1),
        "fld"|"fstp"|"fmul" if one && memory(0) && size(0)==4 => return address(0),
        "fild" if one && memory(0) && size(0)==8 => return address(0),
        "fsincos"|"fchs"|"cld"|"std"|"rep movsd"|"stosd" => return true,
        "faddp" if instruction.operands_text == "st(1)" => return true,
        "movss" if two && xmm(0) && memory(1) => return address(1),
        "movss" if two && memory(0) && xmm(1) => return address(0),
        "movq" if two && xmm(0) => return register(1).is_some() || address(1),
        "movq" if two && memory(0) && xmm(1) => return address(0),
        "movaps" if two && all_xmm() => return true,
        "movaps" if two && xmm(0) && memory(1) => return address(1),
        "movaps" if two && memory(0) && xmm(1) => return address(0),
        "xorps" if two && xmm(0) && register(0)==register(1) => return true,
        "xorps" if two && xmm(0) && memory(1) => return address(1),
        "xorpd" if two && xmm(0) && register(0)==register(1) => return true,
        "cvtsi2sd" if two && all_regs() && xmm(0) => return true,
        "mulsd" if two && xmm(0) && memory(1) => return address(1),
        "cvtpd2ps"|"unpcklps"|"sqrtss" if two && all_xmm() => return true,
        "movlpd" if two && memory(0) && xmm(1) => return address(0),
        "addss"|"subss"|"divss"|"mulss"|"addps"|"divps"|"mulps"|"subps"|"andps"
            if two && xmm(0) => return register(1).is_some() || address(1),
        "shufps" if args.len()==3 && xmm(0) && xmm(1) => return imm(2).is_some(),
        "cvtsd2ss" if instruction.operands_text=="xmm0, xmm0" => return true,
        "comiss" if two => return xmm(0) && (register(1).is_some() || address(1)),
        "div" if one && size(0)==4 => return value(0),
        "imul" if two && size(0)==4 => return value(0) && value(1) && store(0),
        "imul" if args.len()==3 && size(0)==4 => return value(1) && value(2) && store(0),
        "imul" if one && size(0)==4 => return value(0),
        _ => {}
    }
    // lift.translate fallback.
    match op {
        "mov" if two && all_regs() && register(0)==register(1) => true,
        "not" => value(0) && store(0),
        "leave"|"cdq"|"nop"|"prefetcht0" => true,
        "mov"|"movzx"|"movsx"|"cmovae" => value(1) && store(0),
        "movq"|"movlpd"|"movsd"|"movaps"|"movups"|"movdqa"|"movss" if two => {
            (register(0)==Some("xmm0") && address(1)) || (register(1)==Some("xmm0") && address(0))
        }
        "mulss" if two && register(0)==Some("xmm0") => address(1),
        "pxor"|"xorpd"|"xorps" => args.iter().all(|arg| arg.register()==Some("xmm0")),
        "shufps" if args.len()==3 => imm(2)==Some(0) && register(0)==Some("xmm0") && register(1)==Some("xmm0"),
        "lea" if two => {
            if let OperandKind::Memory{base,index,disp,..} = &args[1].kind {
                if register(0)==Some(base.as_str()) && index.is_empty() && *disp==0 {return true;}
            }
            address(1) && store(0)
        }
        "push" => value(0),
        "pop"|"setb"|"setne"|"sete" => store(0),
        "inc"|"dec"|"neg" => value(0) && store(0) && matches!(size(0),1|2|4),
        "add"|"sub"|"cmp"|"adc"|"sbb" => value(0) && value(1) && matches!(size(0),1|2|4) && (op=="cmp" || store(0)),
        "shrd"|"shld" if args.len()==3 && size(0)==4 && imm(2).is_some() =>
            value(0) && value(1) && value(2) && (imm(2).unwrap() & 31 == 0 || store(0)),
        "and"|"or"|"xor"|"test" => two && value(0) && value(1) && (op=="test" || store(0)),
        "shl"|"shr"|"sar" if two && size(0)==4 => {
            value(0) && if let Some(count) = imm(1) {count & 31 == 0 || store(0)}
                else {register(1).is_some() && value(1) && store(0)}
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executable_gaps::Decoder;

    #[test]
    fn fallback_admission_preserves_segment_and_operand_limits() {
        let mut decoder = Decoder::with_details().unwrap();
        let classify = |decoder: &mut Decoder,bytes: &[u8]| supported(&decoder.decode_detail(bytes,0x401000).unwrap().unwrap());
        assert!(classify(&mut decoder,&[0x64,0xa1,0,0,0,0]));
        assert!(!classify(&mut decoder,&[0x65,0xa1,0,0,0,0]));
        assert!(classify(&mut decoder,&[0xd9,0x05,0,0,0,0]));
        assert!(!classify(&mut decoder,&[0xdd,0x05,0,0,0,0]));
        assert!(classify(&mut decoder,&[0xf3,0x0f,0x58,0xc1]));
        assert!(!classify(&mut decoder,&[0x0f,0xa2]));
    }
}
