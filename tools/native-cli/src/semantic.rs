//! Operand-level admission rules of the native fallback translator.
//! This is semantic support evidence, not execution verification or generated IR.
#[derive(Clone,Debug)]
pub(crate) enum OperandKind {
    Register(String),
    Immediate(i64),
    Memory {segment:String,base:String,index:String,scale:i32,disp:i64},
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

}

#[derive(Clone,Debug)]
pub(crate) struct Instruction {
    pub mnemonic: String,
    pub operands_text: String,
    pub size: usize,
    pub prefix: [u8;4],
    pub address_size: u8,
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

#[path = "fallback_lower.rs"]
mod fallback_lower;
pub(crate) use fallback_lower::{basic as cache_translate,float_comparison,translate,value};

pub(crate) fn supported(instruction: &Instruction) -> bool {
    translate(instruction,0).is_some()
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
