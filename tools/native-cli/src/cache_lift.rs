//! Generate the bounded cache decoder and stream routines from verified original code regions.
use crate::{executable_gaps::Decoder,pe::FileMappings,semantic::{self,Instruction,OperandKind},
    startup_discovery::signed_branches,startup_emit::condition};
use sha2::{Digest,Sha256};
use std::collections::{BTreeMap,BTreeSet};

type Result<T>=std::result::Result<T,String>;

const CALLER_RVA:u64=0x0b1c10;
const CALLER_END_RVA:u64=0x0b1c42;
const CALLER_HASH:&str="a3c4c38188703cabf3c394bacf298d497e4b63cf253fd372ff36b33c6c77b665";
const DECODER_RVA:u64=0xb372b0;
const DECODER_END_RVA:u64=0xb37456;
const TABLE_RVA:u64=0xb37458;
const TABLE_SIZE:u64=32;
const DECODER_HASH:&str="e01d86dafc88c9c9332f27787292caff66e1c3e288b084e6c00c45c4bfa1c7c4";
const STREAM_RVA:u64=0x0b3860;
const ENTRY_RVA:u64=0x0b3930;
const READ_PAGES_RVA:u64=0x0a5c60;
const START_IO_RVA:u64=0x0a6c20;
const READ_COMPLETE_RVA:u64=0x0a6ba0;
const SELECT_PAGE_SPAN_RVA:u64=0x0aa550;
const PAGE_SPAN_READY_RVA:u64=0x0aa70c;
const CTOR_RVA:u64=0x0b3460;
const SETUP_RVA:u64=0x0b3aa0;
const JOB_RVA:u64=0x0b3b0f;
const SYNC_RVA:u64=0x0b3bb4;
const SETUP_END_RVA:u64=0x0b3bd7;
const SETUP_HASH:&str="0a9a4a8f0809bd9124236e176b64245e5d59bbe8f60ecef22fe07f2cd1744a64";
const STREAM_ROUTINES:&[(&str,u64,u64,&str)]=&[
    ("calculate archive read pages", READ_PAGES_RVA, 0x0a5ee2, "ac77ec1cb4b1156bd5b20f5816d65b0fd811cd0ef8354741cc876f67a123ff85"),
    ("signal I/O semaphore", 0x045b80, 0x045ba6, "5c590764d54a02d6e0d32d83fbce9169aec0dfa04d5425eca554512592e16a61"),
    ("finish archive page read", 0x0a6b00, 0x0a6b91, "15888d763df6c95241a752d9d4c9318f98b976c2e6f9433e9f0eb4a68d02845f"),
    ("archive read callback", READ_COMPLETE_RVA, 0x0a6c11, "25dd5f8407672eb40b6ffe2d5bd591295e340726052513d17ec757d4011bd5db"),
    ("submit archive page read", START_IO_RVA, 0x0a6dd7, "943dac81f0b6f0dad2dd2e9faef65178ec441c4ec169088c04a5733891dbe687"),
    ("select the ready page span", SELECT_PAGE_SPAN_RVA, PAGE_SPAN_READY_RVA, "bf6917d892b076899aad2c72626500efc52ae26788c8746834332b4d7108acd2"),
    ("query output buffer", 0x0b3290, 0x0b32e6, "019a7b60549dc457cf3fca98fe435c0bfc56ce8cc13fdd26154821017522b030"),
    ("construct stream", CTOR_RVA, 0x0b350e, "49b3c19f8fbf75af43e50227a1ee58dabcf7f3db903cf19a4d3390d37d6df721"),
    ("buffer space", 0x0b3550, 0x0b3587, "647823d1e158ed78d29f782dd30b9708dbbd9553a4d2201d7c72ec483dfd0dae"),
    ("flush", 0x0b3590, 0x0b3613, "35f7c0f5a2b59dbc961a460cc6c84ee1552bf851f65c8b0ee4a55cd4111a6da3"),
    ("decode or copy", 0x0b3620, 0x0b3722, "06a0d54767fa01d5a36004fff154dc0092580bb8fadfce00de2e3146ca0e4c8a"),
    ("refill", 0x0b3730, 0x0b3853, "e4c026d2f5a76750a8c1c0776ff8f287275d49f453a63a951f4f1a13505a3c51"),
    ("read frame", STREAM_RVA, 0x0b392f, "eeff37532dd39abe01546873823ab42ad5784ff2a536a80c5266faed7f0aed9b"),
    ("read entry", ENTRY_RVA, 0x0b3a9e, "614b903936c369c82b15aa654050651d259b19872588d0d3f18a3147e9a97e6b"),
];
const COPY_RVA:u64=0xb18440;
const ALLOCATE_RVA:u64=0x015390;
const INTERLEAVE_RVA:u64=0x0b32f0;
const DIAGNOSTIC_SLOT_RVA:u64=0xe8d438;
const QUERY_SLOT_RVA:u64=0xca7170;
const CLOCK_SLOT_RVA:u64=0xca709c;
const READ_SLOT_RVA:u64=0xca71f4;
const RELEASE_SLOT_RVA:u64=0xca719c;

fn verified<'a>(mapped:&FileMappings<'a>,base:u64,name:&str,start:u64,end:u64,digest:&str)->Result<&'a [u8]>{
    let body=mapped.exact_body(base+start,base+end).ok_or_else(||format!("{name} RVA is outside the PE sections"))?;
    if format!("{:x}",Sha256::digest(body))!=digest{return Err(format!("{name} bytes differ from the verified Warframe U5.1 executable"));}
    Ok(body)
}

fn disassemble(decoder:&mut Decoder,body:&[u8],start:u64)->Result<Vec<(u64,Instruction)>>{
    let mut result=Vec::new();
    let mut offset=0;
    while offset<body.len(){
        let pc=start+offset as u64;
        let insn=decoder.decode_detail(&body[offset..],pc)?.ok_or_else(||format!("incomplete disassembly at {start:#x}"))?;
        offset+=insn.size;
        result.push((pc,insn));
    }
    Ok(result)
}

fn immediate(insn:&Instruction)->Option<u64>{
    match insn.operands.first()?.kind{OperandKind::Immediate(v)=>Some(v as u64),_=>None}
}

pub fn render(image:&[u8])->Result<String>{
    let mapped=FileMappings::new(image)?;
    let base=mapped.base();
    let (caller,entry,table,copy,allocate,interleave,job,diagnostic_slot,span_ready)=
        (base+CALLER_RVA,base+DECODER_RVA,base+TABLE_RVA,base+COPY_RVA,base+ALLOCATE_RVA,base+INTERLEAVE_RVA,
        base+JOB_RVA,base+DIAGNOSTIC_SLOT_RVA,base+PAGE_SPAN_READY_RVA);
    let imports=BTreeMap::from([(base+QUERY_SLOT_RVA,(3,"query_memory")),(base+CLOCK_SLOT_RVA,(1,"query_counter")),
        (base+READ_SLOT_RVA,(5,"submit_archive_read")),(base+RELEASE_SLOT_RVA,(3,"release_io_semaphore"))]);
    let caller_code=verified(&mapped,base,"caller",CALLER_RVA,CALLER_END_RVA,CALLER_HASH)?;
    let decoder_body=verified(&mapped,base,"decoder",DECODER_RVA,TABLE_RVA+4*TABLE_SIZE,DECODER_HASH)?;
    let jump_targets:Vec<u64>=decoder_body[(TABLE_RVA-DECODER_RVA) as usize..].chunks_exact(4)
        .map(|bytes|u64::from(u32::from_le_bytes(bytes.try_into().unwrap()))).collect();
    if jump_targets.len()!=TABLE_SIZE as usize{return Err("invalid decoder jump table size".into());}
    let mut decoder=Decoder::with_details()?;
    let mut instructions=disassemble(&mut decoder,caller_code,caller)?;
    instructions.extend(disassemble(&mut decoder,&decoder_body[..(DECODER_END_RVA-DECODER_RVA) as usize],entry)?);
    let mut starts=BTreeSet::from([caller,entry]);
    starts.extend(&jump_targets);
    for &(name,start,end,digest) in STREAM_ROUTINES{
        instructions.extend(disassemble(&mut decoder,verified(&mapped,base,name,start,end,digest)?,base+start)?);
        starts.insert(base+start);
    }
    let setup=verified(&mapped,base,"set up stream",SETUP_RVA,SETUP_END_RVA,SETUP_HASH)?;
    // Preserve the verified synchronous branch; do not generate the scheduler block.
    instructions.extend(disassemble(&mut decoder,&setup[..(JOB_RVA-SETUP_RVA) as usize],base+SETUP_RVA)?);
    instructions.extend(disassemble(&mut decoder,&setup[(SYNC_RVA-SETUP_RVA) as usize..],base+SYNC_RVA)?);
    starts.insert(base+SETUP_RVA);
    let indexed:BTreeMap<_,_>=instructions.iter().cloned().collect();
    if indexed.len()!=instructions.len(){return Err("duplicate decoded cache instruction".into());}
    signed_branches(&indexed)?;
    for (pc,insn) in &instructions{
        let following=pc+insn.size as u64;
        let op=insn.mnemonic.as_str();
        if semantic::control(op)&&indexed.contains_key(&following){starts.insert(following);}
        let memory=insn.operands.first().and_then(|arg|match &arg.kind{
            OperandKind::Memory{base,index,scale,disp,..}=>Some((base,index,*scale,*disp as u64)),_=>None});
        if op=="jmp"&&memory.is_some(){
            let (base,index,scale,disp)=memory.unwrap();
            if !base.is_empty()||index!="edx"||scale!=4||disp!=table{return Err("unexpected computed jump".into());}
        }else if op=="call"&&memory.is_some(){
            let (base,index,_,disp)=memory.unwrap();
            if !base.is_empty()||!index.is_empty()||(disp!=diagnostic_slot&&!imports.contains_key(&disp)){
                return Err("unexpected indirect call".into());
            }
        }else if matches!(op,"call"|"jmp")||condition(op).is_some(){
            let dest=immediate(insn).ok_or_else(||format!("unsupported branch at {pc:#x}"))?;
            if op!="call"||![copy,allocate,interleave].contains(&dest){starts.insert(dest);}
        }
    }
    if starts.iter().any(|pc|*pc!=span_ready&&!indexed.contains_key(pc)){return Err("a branch target is outside the decoded functions".into());}
    let mut blocks:Vec<Vec<(u64,Instruction)>>=Vec::new();
    for (pc,insn) in instructions{
        if starts.contains(&pc){blocks.push(Vec::new());}
        blocks.last_mut().ok_or("missing first cache block")?.push((pc,insn));
    }
    let mut lines=Vec::<String>::new();
    macro_rules! out{
        ($depth:expr; $($line:expr),+ $(,)?)=>{
            $(lines.push(format!("{}{}", "    ".repeat($depth), $line));)+
        };
    }
    out!(0;
        "// Derived locally from the verified U5.1 executable by oldframe-cache-lift.",
        "use super::Memory;",
        "#[derive(Default)]",
        "struct Registers { eax: u32, ebx: u32, ecx: u32, edx: u32, esi: u32, edi: u32, ebp: u32, esp: u32, xmm0: u128, #[allow(dead_code)] x87_exception_pending: bool, carry: bool, zero: bool, parity: bool, sign: bool, overflow: bool }",
        format!("const LITERAL_TARGETS: [u32; {TABLE_SIZE}] = ["),
    );
    for target in jump_targets{
        out!(1; format!("{target:#x},"));
    }
    out!(0; "];");
    for (name,address) in [
        ("CALLER",caller),("STREAM",base+STREAM_RVA),("CTOR",base+CTOR_RVA),("SETUP",base+SETUP_RVA),
        ("READ_PAGES",base+READ_PAGES_RVA),("START_IO",base+START_IO_RVA),
        ("READ_COMPLETE",base+READ_COMPLETE_RVA),("SELECT_PAGE_SPAN",base+SELECT_PAGE_SPAN_RVA),
    ]{
        out!(0; format!("pub(super) const {name}: u32 = {address:#x};"));
    }
    out!(0; "pub(super) fn run(m: &mut Memory, stack: u32, start: u32, ecx: u32) -> u32 {");
    out!(1;
        "let mut r = Registers { esp: stack, ecx, ..Registers::default() };",
        "let mut block = start;",
        "loop {",
    );
    out!(2; "match block {");
    out!(3;
        "0 => return r.eax,",
        format!("{span_ready:#x} => {{"),
    );
    out!(4;
        "m.selected_span = Some((r.edi, r.esi));",
        "return 1;",
    );
    out!(3;
        "}",
        format!("{copy:#x} => {{"),
    );
    out!(4;
        "let dest = m.read32(r.esp + 4);",
        "m.move_bytes(dest, m.read32(r.esp + 8), m.read32(r.esp + 12));",
        "r.eax = dest;",
        "block = m.read32(r.esp);",
        "r.esp += 4;",
    );
    out!(3;
        "}",
        format!("{allocate:#x} => {{"),
    );
    out!(4; "let Some(ptr) = m.allocate_scratch(m.read32(r.esp + 8), m.read32(r.esp + 12)) else {");
    out!(5;
        "m.unsupported = true;",
        "return 0;",
    );
    out!(4;
        "};",
        "r.eax = ptr;",
        "block = m.read32(r.esp);",
        "r.esp += 4;",
    );
    out!(3;
        "}",
        format!("{interleave:#x} | {job:#x} => {{ m.unsupported = true; return 0; }}"),
    );
    for block in blocks{
        out!(3; format!("{:#x} => {{",block[0].0));
        let (pc,tail)=block.last().unwrap();
        let pc=*pc;
        let op=tail.mnemonic.as_str();
        let limit=block.len()-if semantic::control(op){1}else{0};
        for (address,insn) in &block[..limit]{
            let lowered=semantic::cache_translate(insn).ok_or_else(||format!("unsupported cache instruction {} at {address:#x}",insn.mnemonic))?;
            for line in lowered{
                out!(4; line);
            }
        }
        let following=pc+tail.size as u64;
        if op=="ret"{
            if entry<=pc&&pc<base+DECODER_END_RVA{
                out!(4; "m.decoded_lengths.push(r.eax);");
            }
            out!(4;
                "block = m.read32(r.esp);",
                format!("r.esp = r.esp.wrapping_add({});",4+immediate(tail).unwrap_or_default()),
            );
        }else if op=="int3"{
            out!(4; "m.unsupported = true;", "return 0;");
        }else if let Some(OperandKind::Memory{disp,..})=tail.operands.first().map(|operand|&operand.kind).filter(|_|op=="call"){
            if let Some(&(argc,method))=imports.get(&(*disp as u64)){
                let args=(0..argc).map(|i|if i==0{"m.read32(r.esp)".to_owned()}else{format!("m.read32(r.esp + {})",i*4)}).collect::<Vec<_>>().join(", ");
                out!(4;
                    format!("r.eax = m.{method}({args});"),
                    format!("r.esp += {};",argc*4),
                    format!("block = {following:#x};"),
                );
            }else{
                out!(4; "m.unsupported = true;", "return 0;");
            }
        }else{
            let next=if let Some(condition)=condition(op){
                let target=immediate(tail).ok_or("missing conditional target")?;
                format!("if {condition} {{ {target:#x} }} else {{ {following:#x} }}")
            }else if op=="call"{
                out!(4;
                    "r.esp = r.esp.wrapping_sub(4);",
                    format!("m.write32(r.esp, {following:#x});"),
                );
                format!("{:#x}",immediate(tail).ok_or("missing call target")?)
            }else if op=="jmp"{
                immediate(tail).map_or_else(||"LITERAL_TARGETS[r.edx as usize]".to_owned(),|target|format!("{target:#x}"))
            }else{
                if !starts.contains(&following){return Err(format!("missing fallthrough at {pc:#x}"));}
                format!("{following:#x}")
            };
            out!(4; format!("block = {next};"));
        }
        out!(3; "}");
    }
    out!(3; "_ => unreachable!(\"unknown translated block {block:#x}\"),");
    out!(2; "}");
    out!(1; "}");
    out!(0; "}");
    Ok(lines.join("\n")+"\n")
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_region_hash_and_decode_boundaries(){
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x203].copy_from_slice(&[0x31,0xc0,0xc3]);
        let mapped=FileMappings::new(&image).unwrap();
        let body=&image[0x200..0x203];
        let digest=format!("{:x}",Sha256::digest(body));
        assert_eq!(verified(&mapped,0x400000,"test",0x1000,0x1003,&digest).unwrap(),body);
        assert!(verified(&mapped,0x400000,"test",0x1000,0x1003,"invalid").is_err());
        assert!(verified(&mapped,0x400000,"test",0x2000,0x2001,&digest).is_err());
        let mut decoder=Decoder::with_details().unwrap();
        let instructions=disassemble(&mut decoder,body,0x401000).unwrap();
        assert_eq!(instructions.iter().map(|row|row.0).collect::<Vec<_>>(),[0x401000,0x401002]);
        assert!(disassemble(&mut decoder,&[0xe8],0x401000).is_err());
    }
}
