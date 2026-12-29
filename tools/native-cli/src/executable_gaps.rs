//! File-backed executable byte coverage; this is not a code-discovery pass.
use crate::{coverage::{address, decode, Index}, pe};
use capstone_sys::{cs_arch, cs_close, cs_disasm_iter, cs_err, cs_errno, cs_free, cs_insn,
                   cs_malloc, cs_mode, cs_open, csh};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, String>;

pub(crate) struct Decoder {
    handle: csh,
    instruction: *mut cs_insn,
}

impl Decoder {
    pub(crate) fn new() -> Result<Self> {
        let mut handle = 0;
        unsafe {
            let error = cs_open(cs_arch::CS_ARCH_X86, cs_mode::CS_MODE_32, &mut handle);
            if error != cs_err::CS_ERR_OK {
                return Err(format!("Capstone open failed: {error}"));
            }
            let instruction = cs_malloc(handle);
            if instruction.is_null() {
                cs_close(&mut handle);
                return Err("Capstone instruction allocation failed".into());
            }
            Ok(Self { handle, instruction })
        }
    }

    pub(crate) fn with_details() -> Result<Self> {
        use capstone_sys::{cs_option, cs_opt_type, cs_opt_value};
        let mut decoder = Self::new()?;
        unsafe {
            let error = cs_option(decoder.handle, cs_opt_type::CS_OPT_DETAIL, cs_opt_value::CS_OPT_ON as usize);
            if error != cs_err::CS_ERR_OK { return Err(format!("Capstone detail failed: {error}")); }
            cs_free(decoder.instruction, 1);
            decoder.instruction = cs_malloc(decoder.handle);
            if decoder.instruction.is_null() { return Err("Capstone instruction allocation failed".into()); }
        }
        Ok(decoder)
    }

    pub(crate) fn decode_detail(&mut self, body: &[u8], address: u64) -> Result<Option<crate::semantic::Instruction>> {
        use crate::semantic::{Instruction,Operand,OperandKind};
        use capstone_sys::{cs_reg_name,x86_op_type};
        use std::ffi::CStr;
        if self.length(body,address)?.is_none() {return Ok(None);}
        unsafe {
            let row = &*self.instruction;
            let detail = row.detail.as_ref().ok_or("missing Capstone instruction detail")?;
            let x86 = &detail.__bindgen_anon_1.x86;
            let name = |reg| {
                let ptr = cs_reg_name(self.handle,reg);
                if ptr.is_null() {String::new()} else {CStr::from_ptr(ptr).to_string_lossy().into_owned()}
            };
            let operands = x86.operands[..usize::from(x86.op_count)].iter().map(|arg| {
                let kind = match arg.type_ {
                    x86_op_type::X86_OP_REG => OperandKind::Register(name(arg.__bindgen_anon_1.reg)),
                    x86_op_type::X86_OP_IMM => OperandKind::Immediate(arg.__bindgen_anon_1.imm),
                    x86_op_type::X86_OP_MEM => {
                        let mem = arg.__bindgen_anon_1.mem;
                        OperandKind::Memory{segment:name(mem.segment),base:name(mem.base),index:name(mem.index),
                            scale:mem.scale,disp:mem.disp}
                    }
                    _ => OperandKind::Other,
                };
                Operand{kind,size:arg.size}
            }).collect();
            Ok(Some(Instruction {
                mnemonic:CStr::from_ptr(row.mnemonic.as_ptr()).to_string_lossy().into_owned(),
                operands_text:CStr::from_ptr(row.op_str.as_ptr()).to_string_lossy().into_owned(),
                size:usize::from(row.size),prefix:x86.prefix,address_size:x86.addr_size,operands,
            }))
        }
    }

    pub(crate) fn written_registers(&self) -> Result<Vec<String>> {
        use capstone_sys::{cs_regs_access,cs_reg_name};
        use std::ffi::CStr;
        let (mut reads,mut writes)=([0u16;64],[0u16;64]);
        let (mut read_count,mut write_count)=(0u8,0u8);
        unsafe {
            let error=cs_regs_access(self.handle,self.instruction,&mut reads,&mut read_count,&mut writes,&mut write_count);
            if error!=cs_err::CS_ERR_OK{return Err(format!("Capstone register access failed: {error}"));}
            Ok(writes[..usize::from(write_count)].iter().filter_map(|&reg|{
                let ptr=cs_reg_name(self.handle,u32::from(reg));
                (!ptr.is_null()).then(||CStr::from_ptr(ptr).to_string_lossy().into_owned())
            }).collect())
        }
    }

    pub(crate) fn operand_references(&mut self, body: &[u8], address: u64) -> Result<Vec<(u64,u64,&'static str)>> {
        if self.length(body,address)?.is_none() { return Ok(Vec::new()); }
        self.current_operand_references(address)
    }

    /// The caller must have just successfully decoded this instruction.
    pub(crate) fn current_operand_references(&self, address: u64) -> Result<Vec<(u64,u64,&'static str)>> {
        use capstone_sys::x86_op_type;
        let mut result = Vec::new();
        unsafe {
            let detail = (*self.instruction).detail.as_ref().ok_or("missing Capstone instruction detail")?;
            let x86 = &detail.__bindgen_anon_1.x86;
            // Capstone's generic group IDs: jump=1, call=2.
            let control = detail.groups[..usize::from(detail.groups_count)].iter().any(|&g| matches!(g,1|2));
            let operands = &x86.operands[..usize::from(x86.op_count)];
            for operand in operands {
                if x86.encoding.imm_size == 4 && !control && operand.type_ == x86_op_type::X86_OP_IMM {
                    result.push((address + u64::from(x86.encoding.imm_offset),
                        u64::from(operand.__bindgen_anon_1.imm as u32),"immediate"));
                }
                if x86.encoding.disp_size == 4 && operand.type_ == x86_op_type::X86_OP_MEM {
                    let memory = operand.__bindgen_anon_1.mem;
                    if memory.base == 0 && memory.index == 0 && memory.segment == 0 {
                        result.push((address + u64::from(x86.encoding.disp_offset),
                            u64::from(memory.disp as u32),"absolute_memory"));
                    }
                }
            }
        }
        Ok(result)
    }

    pub(crate) fn length(&mut self, body: &[u8], address: u64) -> Result<Option<usize>> {
        let mut code = body.as_ptr();
        let mut size = body.len().min(15);
        let mut pc = address;
        unsafe {
            if !cs_disasm_iter(self.handle, &mut code, &mut size, &mut pc, self.instruction) {
                let error = cs_errno(self.handle);
                return if error == cs_err::CS_ERR_OK { Ok(None) }
                       else { Err(format!("Capstone decode failed: {error}")) };
            }
            let row = &*self.instruction;
            let length = usize::from(row.size);
            Ok((row.address == address && length > 0 && length <= 15 && length <= body.len()).then_some(length))
        }
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        unsafe {
            if !self.instruction.is_null() { cs_free(self.instruction, 1); }
            cs_close(&mut self.handle);
        }
    }
}

#[derive(Debug, Serialize)]
struct Gap<'a> {
    section: &'a str,
    start: u64,
    end: u64,
    bytes: u64,
    category: &'static str,
    target_addresses: &'a [u64],
}

#[derive(Debug, Serialize)]
struct Section<'a> {
    name: &'a str,
    start: u64,
    end: u64,
    file_backed_bytes: u64,
    indexed_instruction_bytes: u64,
    uncovered_bytes: u64,
    overlapping_instruction_starts: usize,
}

fn select(addresses: &[u64], start: u64, end: u64) -> &[u64] {
    &addresses[addresses.partition_point(|&pc| pc < start)..addresses.partition_point(|&pc| pc < end)]
}

fn gap<'a>(name: &'a str, section_start: u64, body: &[u8], first: u64, last: u64, targets: &'a [u64]) -> Gap<'a> {
    let evidence = select(targets, first, last);
    let category = if !evidence.is_empty() { "referenced" }
        else if body[(first - section_start) as usize..(last - section_start) as usize]
            .iter().all(|&b| matches!(b, 0 | 0x90 | 0xcc)) { "padding_like" }
        else { "unclassified" };
    Gap { section: name, start: first, end: last, bytes: last - first, category, target_addresses: evidence }
}

fn section_gaps<'a>(name: &'a str, start: u64, body: &[u8], addresses: &[u64], targets: &'a [u64],
                    decoder: &mut Decoder) -> Result<(Section<'a>, Vec<Gap<'a>>, Vec<u64>)> {
    let end = start + body.len() as u64;
    let mut cursor = start;
    let mut gaps = Vec::new();
    let mut failures = Vec::new();
    let mut overlaps = 0;
    let mut covered = 0;
    for &pc in select(addresses, start, end) {
        let Some(length) = decoder.length(&body[(pc - start) as usize..], pc)? else {
            failures.push(pc);
            continue;
        };
        if pc > cursor {
            gaps.push(gap(name, start, body, cursor, pc, targets));
        } else if pc < cursor {
            overlaps += 1;
        }
        let instruction_end = pc + length as u64;
        covered += instruction_end.saturating_sub(cursor.max(pc));
        cursor = cursor.max(instruction_end);
    }
    if cursor < end {
        gaps.push(gap(name, start, body, cursor, end, targets));
    }
    Ok((Section { name, start, end, file_backed_bytes: end - start,
                  indexed_instruction_bytes: covered, uncovered_bytes: end - start - covered,
                  overlapping_instruction_starts: overlaps }, gaps, failures))
}

/// Count decoded instruction forms, including already supported forms, at
/// every unique indexed address. Raw opcode candidates are intentionally
/// conservative: a match can be data, but zero excludes that byte sequence.
pub fn instruction_inventory(image:&[u8],index:&Index)->Result<Value>{
    use sha2::{Digest,Sha256};
    let sha=format!("{:x}",Sha256::digest(image));
    if index.executable_sha256!=sha{return Err("analysis index belongs to a different executable".into());}
    let mut addresses=Vec::new();
    for function in &index.functions{
        addresses.extend(decode(&function.instruction_deltas,function.start)?);
    }
    let instances=addresses.len();
    addresses.sort_unstable();
    addresses.dedup();
    let mapped=pe::FileMappings::new(image)?;
    let batches:Vec<_>=addresses.chunks(8192).collect();
    let rows=crate::ir_generation_cache::parallel_map_with_state(&batches,crate::available_workers(),
        ||Decoder::with_details(),|decoder,batch|{
            let decoder=decoder.as_mut().map_err(|error|error.clone())?;
            let mut forms=BTreeMap::<String,(u64,u64)>::new();
            let mut mnemonics=BTreeMap::<String,u64>::new();
            let mut failures=0usize;
            for &pc in *batch{
                if let Some(instruction)=decoder.decode_detail(mapped.address_bytes(pc),pc)?{
                    let row=forms.entry(instruction.form()).or_insert((0,pc));
                    row.0+=1;
                    *mnemonics.entry(instruction.mnemonic).or_default()+=1;
                }else{failures+=1;}
            }
            Ok((forms,mnemonics,failures))
        })?;
    let mut forms=BTreeMap::<String,(u64,u64)>::new();
    let mut mnemonics=BTreeMap::<String,u64>::new();
    let mut failures=0;
    for (batch,names,failed) in rows{
        for (form,(count,pc)) in batch{
            let row=forms.entry(form).or_insert((0,pc));
            row.0+=count;
            row.1=row.1.min(pc);
        }
        for (name,count) in names{*mnemonics.entry(name).or_default()+=count;}
        failures+=failed;
    }
    let mut vex_map2=0usize;
    let mut vex_map3_rorx=0usize;
    let mut adx_opcode=0usize;
    for (offset,window) in image.windows(3).enumerate(){
        if window==[0x0f,0x38,0xf6]{adx_opcode+=1;}
        if window[0]!=0xc4{continue;}
        if let Some(&opcode)=image.get(offset+3){
            match window[1]&31{
                2 if matches!(opcode,0xf2|0xf3|0xf5|0xf6|0xf7)=>vex_map2+=1,
                3 if opcode==0xf0=>vex_map3_rorx+=1,
                _=>{},
            }
        }
    }
    let candidates=["andn","bextr","bzhi","blsi","blsmsk","blsr","rorx","shlx","shrx","sarx","pdep","pext","mulx","adcx","adox"];
    let pruning:Vec<_>=candidates.iter().map(|name|json!({"mnemonic":name,
        "indexed_addresses":mnemonics.get(*name).copied().unwrap_or(0)})).collect();
    Ok(json!({"executable_sha256":sha,"indexed_instruction_instances":instances,
        "unique_indexed_addresses":addresses.len(),"decode_failures":failures,
        "mnemonics":mnemonics,"forms":forms.into_iter().map(|(form,(count,pc))|
            json!({"form":form,"unique_addresses":count,"sample_address":format!("{pc:#010x}")})).collect::<Vec<_>>(),
        "modern_instruction_candidates":pruning,
        "raw_file_opcode_candidates":{"vex_map2_bmi_opcode":vex_map2,"vex_map3_rorx_opcode":vex_map3_rorx,"adx_opcode_0f38f6":adx_opcode},
        "scope":"unique IDA indexed addresses; raw opcode matches are not proof of executable instructions"}))
}

pub fn inventory(image: &[u8], index: &Index) -> Result<Value> {
    let mut addresses = Vec::new();
    let mut targets = BTreeSet::new();
    for function in &index.functions {
        addresses.extend(decode(&function.instruction_deltas, function.start)?);
        targets.extend(function.direct_callees.iter().copied());
        for (_, _, successors) in &function.basic_blocks {
            for &delta in successors {
                targets.insert(address(function.start, delta)?);
            }
        }
        for site in &function.indirect_sites {
            targets.extend(site.resolved_targets.iter().copied());
        }
    }
    addresses.sort_unstable();
    addresses.dedup();
    let (entry, executable) = pe::executable_sections(image)?;
    if entry != 0 { targets.insert(entry); }
    let targets: Vec<_> = targets.into_iter().filter(|pc| addresses.binary_search(pc).is_err()).collect();
    let mut decoder = Decoder::new()?;
    let (mut sections, mut gaps, mut failures) = (Vec::new(), Vec::new(), Vec::new());
    for section in &executable {
        let (row, ranges, errors) = section_gaps(&section.name, section.start, section.body,
                                                 &addresses, &targets, &mut decoder)?;
        sections.push(row);
        gaps.extend(ranges);
        failures.extend(errors);
    }
    let mut gap_bytes = BTreeMap::<&str, u64>::new();
    let mut uncovered = BTreeSet::new();
    for row in &gaps {
        *gap_bytes.entry(row.category).or_default() += row.bytes;
        uncovered.extend(row.target_addresses.iter().copied());
    }
    let interior: Vec<_> = targets.iter().copied().filter(|pc| !uncovered.contains(pc)
        && sections.iter().any(|row| row.start <= *pc && *pc < row.end)).collect();
    gaps.sort_by_key(|row| (row.category != "referenced", row.category == "padding_like",
                            std::cmp::Reverse(row.bytes), row.start));
    Ok(json!({
        "executable_sha256": index.executable_sha256,
        "status": "byte_coverage_not_code_discovery",
        "summary": {
            "unique_indexed_addresses": addresses.len(),
            "executable_file_backed_bytes": sections.iter().map(|s| s.file_backed_bytes).sum::<u64>(),
            "indexed_instruction_bytes": sections.iter().map(|s| s.indexed_instruction_bytes).sum::<u64>(),
            "uncovered_bytes": gap_bytes.values().sum::<u64>(),
            "gap_ranges": gaps.len(), "gap_bytes_by_category": gap_bytes,
            "unindexed_targets_in_gaps": uncovered.len(),
            "unindexed_targets_inside_indexed_bytes": interior.len(),
            "indexed_decode_failures_in_executable_sections": failures.len()
        },
        "sections": sections, "gaps": gaps, "decode_failures": failures, "interior_targets": interior
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instruction_inventory_counts_supported_and_duplicate_addresses_separately(){
        use sha2::{Digest,Sha256};
        let mut image=crate::pe::tests::fixture();
        image[0x200..0x202].copy_from_slice(&[0x90,0xc3]);
        image[0x210..0x215].copy_from_slice(&[0xc4,0xe2,0x73,0xf6,0xc3]);
        let index:Index=serde_json::from_value(json!({
            "executable_sha256":format!("{:x}",Sha256::digest(&image)),
            "functions":[
                {"start":0x401000,"instruction_deltas":"AAI=","basic_blocks":[]},
                {"start":0x401001,"instruction_deltas":"AA==","basic_blocks":[]}
            ]
        })).unwrap();
        let report=instruction_inventory(&image,&index).unwrap();
        assert_eq!(report["indexed_instruction_instances"],3);
        assert_eq!(report["unique_indexed_addresses"],2);
        assert_eq!(report["decode_failures"],0);
        assert_eq!(report["mnemonics"],json!({"nop":1,"ret":1}));
        assert_eq!(report["raw_file_opcode_candidates"]["vex_map2_bmi_opcode"],1);
        assert!(report["modern_instruction_candidates"].as_array().unwrap().iter().all(|row|row["indexed_addresses"]==0));
    }

    #[test]
    fn gap_union_and_categories() {
        let start = 0x401000;
        let body = [0xb8, 1, 0, 0, 0, 0x90, 0x90, 0xc3, 0xc3];
        let mut decoder = Decoder::new().unwrap();
        let targets = [start + 6];
        let (row, gaps, failures) = section_gaps(".text", start, &body, &[start, start + 8], &targets, &mut decoder).unwrap();
        assert_eq!((row.indexed_instruction_bytes, row.overlapping_instruction_starts), (6, 0));
        assert!(failures.is_empty());
        assert_eq!(serde_json::to_value(gaps).unwrap(), json!([{
            "section": ".text", "start": start + 5, "end": start + 8, "bytes": 3,
            "category": "referenced", "target_addresses": targets
        }]));
        let (row, gaps, _) = section_gaps(".text", start, &body, &[start, start + 7, start + 8], &[], &mut decoder).unwrap();
        assert_eq!(row.indexed_instruction_bytes, 7);
        assert_eq!(gaps[0].category, "padding_like");
        let (row, gaps, _) = section_gaps(".text", start, &body, &[start, start + 1, start + 8], &[], &mut decoder).unwrap();
        assert_eq!((row.indexed_instruction_bytes, row.overlapping_instruction_starts), (6, 1));
        assert_eq!(gaps[0].category, "unclassified");
    }

    #[test]
    fn truncated_instruction_is_not_counted_as_code() {
        let mut decoder = Decoder::new().unwrap();
        let (row, gaps, failures) = section_gaps(".text", 0x1000, &[0x90, 0x0f], &[0x1000, 0x1001], &[], &mut decoder).unwrap();
        assert_eq!(failures, vec![0x1001]);
        assert_eq!(row.indexed_instruction_bytes, 1);
        assert_eq!(gaps[0].start, 0x1001);
    }
}
