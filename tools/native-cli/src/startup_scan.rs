//! Bounded startup constructor, assertion and exact factory discovery.
use crate::{executable_gaps::Decoder,pe::FileMappings,semantic::{self,Instruction,OperandKind}};
use serde::Deserialize;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::collections::BTreeSet;

type Result<T> = std::result::Result<T,String>;

#[derive(Deserialize)]
pub struct Config {
    executable_sha256:String,
    byte_limit:usize,
    constructor_table:[u64;2],
    ranges:Vec<[u64;2]>,
    assertion_roots:Vec<u64>,
    factory_batches:Vec<FactoryBatch>,
}

#[derive(Deserialize)]
struct FactoryBatch {
    root:u64,
    end:Option<u64>,
    registrars:Vec<u64>,
}

fn decode(mapped:&FileMappings<'_>,decoder:&mut Decoder,pc:u64)->Result<Instruction>{
    decoder.decode_detail(mapped.address_bytes(pc),pc)?
        .ok_or_else(||format!("incomplete or unmapped startup instruction at {pc:#x}"))
}

fn constructors(mapped:&FileMappings<'_>,table:[u64;2],ranges:&[[u64;2]])->Result<Vec<u64>>{
    if table[1]<table[0] || (table[1]-table[0])%4!=0{
        return Err("invalid constructor table range".into());
    }
    let mut seen=BTreeSet::new();
    let mut targets=Vec::new();
    for pc in (table[0]..table[1]).step_by(4){
        let body=mapped.exact_body(pc,pc+4).ok_or_else(||format!("unmapped constructor slot {pc:#x}"))?;
        let target=u64::from(u32::from_le_bytes(body.try_into().unwrap()));
        if target!=0 && ranges.iter().any(|&[lo,hi]|lo<=target && target<hi) && seen.insert(target){
            targets.push(target);
        }
    }
    Ok(targets)
}

fn assertion_stops(mapped:&FileMappings<'_>,decoder:&mut Decoder,roots:&[u64],limit:usize)->Result<BTreeSet<u64>>{
    let mut stops=BTreeSet::new();
    for &root in roots{
        let mut pc=root;
        let mut instructions=Vec::new();
        let mut returned=false;
        for _ in 0..limit{
            let insn=decode(mapped,decoder,pc)?;
            let next=pc+insn.size as u64;
            returned=insn.mnemonic=="ret";
            instructions.push((pc,insn));
            if returned{break;}
            pc=next;
        }
        if !returned{return Err(format!("assertion scan budget exceeded at {root:#x}"));}
        for (i,(pc,insn)) in instructions.iter().enumerate(){
            if insn.mnemonic!="call" || insn.operands.len()!=1 ||
                !matches!(insn.operands[0].kind,OperandKind::Memory{disp:0x128d438,..}){
                continue;
            }
            if i==0 || i+3>=instructions.len(){return Err(format!("incomplete indirect assertion pattern at {pc:#x}"));}
            let (before_pc,before)=&instructions[i-1];
            let test=&instructions[i+1].1;
            let branch=&instructions[i+2].1;
            let trap=&instructions[i+3].1;
            if before.mnemonic!="push" || test.mnemonic!="test" || test.operands_text!="eax, eax" ||
                !matches!(branch.mnemonic.as_str(),"je"|"jz") || trap.mnemonic!="int3"{
                return Err(format!("unknown indirect assertion pattern at {pc:#x}"));
            }
            stops.insert(*before_pc);
        }
    }
    Ok(stops)
}

fn factory_roots(mapped:&FileMappings<'_>,decoder:&mut Decoder,batches:&[FactoryBatch],limit:usize)->Result<BTreeSet<u64>>{
    let mut roots=BTreeSet::new();
    for batch in batches{
        let mut pc=batch.root;
        let mut finished=false;
        for _ in 0..limit{
            if batch.end==Some(pc){finished=true;break;}
            let insn=decode(mapped,decoder,pc)?;
            let op=insn.mnemonic.as_str();
            if op=="ret"{finished=true;break;}
            if semantic::control(op) && !matches!(op,"call"|"int3"){
                return Err(format!("nonlinear automatic factory batch at {pc:#x}"));
            }
            if op=="call"{
                let Some(OperandKind::Immediate(target))=insn.operands.first().map(|operand|&operand.kind)
                    else{return Err(format!("indirect call in automatic factory batch at {pc:#x}"));};
                let target=*target as u64;
                if !batch.registrars.contains(&target){
                    let first=decode(mapped,decoder,target)?;
                    let second=decode(mapped,decoder,target+first.size as u64)?;
                    let exact=first.mnemonic=="mov" && first.operands_text.starts_with("eax, ") && first.operands.len()==2 &&
                        matches!(&first.operands[0].kind,OperandKind::Register(name) if name=="eax") &&
                        matches!(first.operands[1].kind,OperandKind::Immediate(_)) && second.mnemonic=="ret";
                    if !exact{return Err(format!("non-factory call {target:#x} in automatic batch {:#x}",batch.root));}
                    roots.insert(target);
                }
            }
            pc+=insn.size as u64;
        }
        if !finished{return Err(format!("automatic factory batch budget exceeded at {:#x}",batch.root));}
    }
    Ok(roots)
}

pub fn scan(image:&[u8],config:&Config)->Result<Value>{
    let digest=format!("{:x}",Sha256::digest(image));
    let mapped=FileMappings::new(image)?;
    scan_mapped(&mapped,&digest,config)
}

pub(crate) fn scan_mapped(mapped:&FileMappings<'_>,digest:&str,config:&Config)->Result<Value>{
    if digest!=config.executable_sha256{
        return Err("startup scan configuration belongs to a different executable".into());
    }
    let mut decoder=Decoder::with_details()?;
    Ok(json!({
        "constructor_targets":constructors(mapped,config.constructor_table,&config.ranges)?,
        "assertion_stops":assertion_stops(mapped,&mut decoder,&config.assertion_roots,config.byte_limit)?,
        "factory_roots":factory_roots(mapped,&mut decoder,&config.factory_batches,config.byte_limit)?,
    }))
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn constructor_order_filters_and_deduplicates(){
        let mut image=crate::pe::tests::fixture();
        for (i,target) in [0x401020u32,0,0x401010,0x401020,0x402000].into_iter().enumerate(){
            image[0x200+i*4..0x204+i*4].copy_from_slice(&target.to_le_bytes());
        }
        let mapped=FileMappings::new(&image).unwrap();
        assert_eq!(constructors(&mapped,[0x401000,0x401014],&[[0x401000,0x401100]]).unwrap(),[0x401020,0x401010]);
        assert!(constructors(&mapped,[0x4011fc,0x401204],&[]).is_err());
    }

    #[test]
    fn assertion_requires_exact_neighboring_pattern(){
        let mut image=crate::pe::tests::fixture();
        let code=[0x68,0,0x10,0x40,0,0xff,0x15,0x38,0xd4,0x28,1,0x85,0xc0,0x74,1,0xcc,0xc3];
        image[0x200..0x200+code.len()].copy_from_slice(&code);
        let mut decoder=Decoder::with_details().unwrap();
        assert_eq!(assertion_stops(&FileMappings::new(&image).unwrap(),&mut decoder,&[0x401000],100).unwrap(),
            BTreeSet::from([0x401000]));
        image[0x20f]=0x90;
        assert!(assertion_stops(&FileMappings::new(&image).unwrap(),&mut decoder,&[0x401000],100).is_err());
    }

    #[test]
    fn factory_batch_requires_exact_leaf_and_respects_registrar(){
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x20b].copy_from_slice(&[0xe8,0x1b,0,0,0,0xe8,0x36,0xfd,1,0,0xc3]);
        image[0x220..0x226].copy_from_slice(&[0xb8,0x78,0x56,0x34,0x12,0xc3]);
        let batches=[FactoryBatch{root:0x401000,end:None,registrars:vec![0x420d40]}];
        let mut decoder=Decoder::with_details().unwrap();
        assert_eq!(factory_roots(&FileMappings::new(&image).unwrap(),&mut decoder,&batches,100).unwrap(),
            BTreeSet::from([0x401020]));
        image[0x225]=0x90;
        assert!(factory_roots(&FileMappings::new(&image).unwrap(),&mut decoder,&batches,100).is_err());
    }
}
