//! Render the bridge's generated native wrappers and checked dispatch table.
use crate::{executable_gaps::Decoder,ir_probe::REGISTERS,semantic};
use serde_json::{json,Value};
use std::collections::{BTreeMap,BTreeSet};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn address(row:&Value,key:&str)->Result<u64>{row[key].as_u64().ok_or_else(||format!("missing {key}").into())}
fn hex(bytes:&[u8])->String{bytes.iter().map(|b|format!("{b:02x}")).collect()}

fn register_array(line:&str)->Result<String>{
    let mut result=String::new();
    let mut cursor=0;
    while let Some(i)=line[cursor..].find("r."){
        let i=cursor+i;
        let boundary=i==0||!line.as_bytes()[i-1].is_ascii_alphanumeric()&&line.as_bytes()[i-1]!=b'_';
        result.push_str(&line[cursor..i]);
        if !boundary{result.push_str("r.");cursor=i+2;continue;}
        let end=i+2+line[i+2..].bytes().take_while(|b|b.is_ascii_lowercase()).count();
        let name=&line[i+2..end];
        if name.is_empty()||line.as_bytes().get(end).is_some_and(|b|b.is_ascii_alphanumeric()||*b==b'_'){
            result.push_str("r.");cursor=i+2;continue;
        }
        let reg=REGISTERS.iter().position(|&reg|reg==name).ok_or_else(||format!("unsupported bridge register {name}"))?;
        result.push_str(&format!("r[{reg}]"));
        cursor=end;
    }
    result.push_str(&line[cursor..]);
    Ok(result)
}

fn indent(lines:&[String])->Result<String>{
    Ok(lines.iter().map(|line|Ok(format!("    {}",register_array(line)?))).collect::<Result<Vec<_>>>()?.join("\n"))
}

fn native_steps(leaves:&[&Value])->Result<String>{
    let mut decoder=Decoder::with_details()?;
    let mut functions=Vec::new();
    for (name,body) in [("native_before",&[0xf7,0xd3][..]),("native_after",&[0x89,0xc6][..]),
        ("native_callee",&[0x89,0xc8,0xf7,0xd0][..])]{
        let mut lines=Vec::new();
        let mut offset=0;
        while offset<body.len(){
            let pc=0x30000+offset as u64;
            let insn=decoder.decode_detail(&body[offset..],pc)?.ok_or("invalid native step")?;
            lines.extend(semantic::translate(&insn,pc).ok_or("unsupported native step")?);
            offset+=insn.size;
        }
        functions.push(format!("fn {name}(r: &mut [u32; 8]) {{\n{}\n}}",indent(&lines)?));
    }
    let mut arms=Vec::new();
    for leaf in leaves{
        let start=address(leaf,"start")?;
        let cleanup=address(leaf,"cleanup")?;
        let lines=leaf["lines"].as_array().ok_or("missing native leaf lines")?.iter()
            .map(|line|line.as_str().ok_or("invalid native leaf line").map(str::to_owned))
            .collect::<std::result::Result<Vec<_>,_>>()?;
        functions.push(format!("fn leaf_{start:x}(r: &mut [u32; 8], m: &Memory) -> u32 {{\n{}\n    let pc = m.read32(r[4]);\n    r[4] = r[4].wrapping_add({});\n    pc\n}}",indent(&lines)?,4+cleanup));
        arms.push(format!("        {start:#x} => leaf_{start:x}(r, m),"));
    }
    arms.push("        _ => std::process::abort(),".to_owned());
    functions.push(format!("fn native_leaf(pc: u32, r: &mut [u32; 8], m: &Memory) -> u32 {{\n    match pc {{\n{}\n    }}\n}}",arms.join("\n")));
    Ok(functions.join("\n\n")+"\n")
}

fn dispatch_source(blocks:&[Value])->Result<String>{
    let mut names=BTreeMap::new();
    let mut returns=BTreeMap::<u64,BTreeSet<u64>>::new();
    let mut lines=Vec::new();
    for block in blocks{
        let start=address(block,"start")?;
        let name=block["name"].as_str().ok_or("missing guest entry name")?;
        if names.insert(start,name).is_some(){return Err("duplicate guest entry address".into());}
        lines.push(format!("extern \"C\" Memory *{name}(State &, addr_t, Memory *);"));
        if let Some(leaf)=block.get("leaf"){
            let leaf=address(leaf,"start")?;
            returns.entry(leaf).or_default().insert(block["return_pc"].as_u64().unwrap_or(start+5));
        }
    }
    for (leaf,pcs) in returns{
        let pcs=pcs.iter().map(|pc|format!("{pc:#x}")).collect::<Vec<_>>().join(", ");
        lines.extend([format!("extern \"C\" Memory *sub_{leaf:x}(State &state, addr_t pc, Memory *memory) {{"),
            format!("    static const addr_t returns[] = {{{pcs}}};"),
            format!("    return dispatch_native_leaf(state, pc, memory, {leaf:#x}, returns, sizeof(returns) / sizeof(returns[0]));"),
            "}".to_owned()]);
    }
    lines.extend(["".to_owned(),"static Memory *dispatch(State &state, addr_t pc, Memory *memory) {".to_owned(),"    switch (pc) {".to_owned()]);
    for (pc,name) in names{lines.push(format!("    case {pc:#x}: return {name}(state, pc, memory);"));}
    lines.extend(["    default: return nullptr;".to_owned(),"    }".to_owned(),"}".to_owned()]);
    Ok(lines.join("\n")+"\n")
}

fn synthetic_call(pc:u64,target:u64)->Result<Vec<u8>>{
    let displacement=i32::try_from(target as i64-pc as i64-5)?;
    let mut body=vec![0xe8];
    body.extend(displacement.to_le_bytes());
    body.extend([0x89,0xc7]);
    Ok(body)
}

pub fn plan(selection:&Value)->Result<Value>{
    let mut blocks=vec![json!({"kind":"synthetic","start":0x401000,"name":"sub_401000",
        "body":"8b010fc889020f57c1f30f10d0"}),
        json!({"kind":"synthetic_call","start":0x402000,"name":"sub_402000","body":hex(&synthetic_call(0x402000,0x403000)?)})];
    for (i,leaf) in selection["native_leaves"].as_array().ok_or("missing selected leaves")?.iter().enumerate(){
        let pc=0x30000000+i as u64*0x1000;
        let target=address(leaf,"start")?;
        blocks.push(json!({"kind":"native_leaf_call","start":pc,"name":format!("sub_{pc:x}"),
            "body":hex(&synthetic_call(pc,target)?),"leaf":leaf}));
    }
    for row in selection["original_prefixes"].as_array().into_iter().flatten(){
        if row["kind"]!="original_prefix"{return Err("invalid original prefix selection".into());}
        blocks.push(row.clone());
    }
    let synthetic_count=blocks.len();
    for field in ["existing","original_callers"]{
        blocks.extend(selection[field].as_array().ok_or("missing selected blocks")?.iter().cloned());
    }
    let mut leaf_positions=BTreeMap::<u64,usize>::new();
    let mut leaves=Vec::<&Value>::new();
    for block in &blocks{
        if let Some(leaf)=block.get("leaf"){
            let start=address(leaf,"start")?;
            if let Some(&i)=leaf_positions.get(&start){leaves[i]=leaf;}
            else{leaf_positions.insert(start,leaves.len());leaves.push(leaf);}
        }
    }
    let native=native_steps(&leaves)?;
    let dispatch=dispatch_source(&blocks)?;
    Ok(json!({"native_steps":native,"dispatch":dispatch,"synthetic_artifacts":&blocks[..synthetic_count]}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn native_wrappers_reuse_existing_instruction_bodies(){
        let leaf=json!({"start":0x501000,"lines":["r.eax = m.read32(r.ecx.wrapping_add(0x4u32));"],"cleanup":4});
        let source=native_steps(&[&leaf]).unwrap();
        assert!(source.contains("r[3] = !r[3];"));
        assert!(source.contains("r[6] = r[0];"));
        assert!(source.contains("r[0] = r[1];"));
        assert!(source.contains("r[0] = !r[0];"));
        assert!(source.contains("r[0] = m.read32(r[1].wrapping_add(0x4u32));"));
        assert!(source.contains("r[4] = r[4].wrapping_add(8);"));
    }

    #[test]
    fn dispatch_groups_return_sites_and_rejects_duplicate_entries(){
        let leaf=json!({"start":0x502000});
        let a=json!({"start":0x501000,"name":"sub_501000","leaf":leaf,"return_pc":0x501006});
        let b=json!({"start":0x503000,"name":"sub_503000","leaf":leaf,"return_pc":0x503005});
        let source=dispatch_source(&[a.clone(),b]).unwrap();
        assert_eq!(source.matches("Memory *sub_502000(").count(),1);
        assert!(source.contains("0x501006, 0x503005"));
        assert!(dispatch_source(&[a.clone(),a]).is_err());
        assert_eq!(synthetic_call(0x402000,0x403000).unwrap(),[0xe8,0xfb,0x0f,0,0,0x89,0xc7]);
    }
}
