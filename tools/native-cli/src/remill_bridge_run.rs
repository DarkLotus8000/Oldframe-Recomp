//! Differential execution of the mixed native/Remill x86 bridge.
use crate::{executable_gaps::Decoder,ir_probe::{REGISTERS,MEMORY_BASE,MEMORY_SIZE},probe_vectors,
    remill_audit::execute_input,remill_bridge_build::unhex,semantic::OperandKind,unicorn_probe::Unicorn};
use serde_json::{json,Value};
use std::{io::Write,path::Path,process::Command};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
pub(crate) const FLAGS:u32=0xcd5;
pub(crate) const INPUT_WIDTH:usize=43+MEMORY_SIZE;
pub(crate) const OUTPUT_WIDTH:usize=42+MEMORY_SIZE;
pub(crate) const NATIVE_PC:u64=0x30000;
pub(crate) const NATIVE_BEFORE:[u8;2]=[0xf7,0xd3];
pub(crate) const NATIVE_AFTER:[u8;2]=[0x89,0xc6];
pub(crate) const CALLEE_PC:u64=0x403000;
pub(crate) const CALLEE_BODY:[u8;5]=[0x89,0xc8,0xf7,0xd0,0xc3];

fn register(name:&str)->Result<usize>{
    REGISTERS.iter().position(|&reg|reg==name).ok_or_else(||format!("unknown bridge register {name}").into())
}

pub(crate) fn words(value:u128)->[u32;4]{std::array::from_fn(|i|(value>>(i*32)) as u32)}

struct OriginalMemory{
    registers:[u32;8],
    writes:Vec<(usize,[u8;4])>,
}

// Register setup and pointer writes depend only on the caller, not the case seed.
fn prepare_original_memory(block:&Value)->Result<OriginalMemory>{
    let mut actual:[u32;8]=std::array::from_fn(|i|MEMORY_BASE+16+i as u32*12);
    actual[4]=MEMORY_BASE+96;
    let mut registers=actual;
    registers[3]^=u32::MAX;
    let mut writes=Vec::new();
    let mut cursor=MEMORY_BASE+160;
    let mut decoder=Decoder::with_details()?;
    let body=unhex(block["body"].as_str().ok_or("missing caller bytes")?)?;
    let start=block["start"].as_u64().ok_or("missing caller address")?;
    let mut offset=0;
    while offset<body.len(){
        let pc=start+offset as u64;
        let insn=decoder.decode_detail(&body[offset..],pc)?.ok_or("invalid caller instruction")?;
        offset+=insn.size;
        if insn.mnemonic=="lea"{continue;}
        let Some((base,disp))=insn.operands.iter().find_map(|op|match &op.kind{
            OperandKind::Memory{base,disp,..}=>Some((base,*disp)),_=>None,
        })else{continue;};
        let address=i64::from(actual[register(base)?])+disp;
        let position=address-i64::from(MEMORY_BASE);
        if !(0..=MEMORY_SIZE as i64-4).contains(&position){return Err(format!("cannot sandbox original memory operand at {pc:#x}").into());}
        if insn.mnemonic=="mov"{
            if let Some(OperandKind::Register(name))=insn.operands.first().map(|op|&op.kind){
                if let Ok(reg)=register(name){
                    writes.push((position as usize,cursor.to_le_bytes()));
                    actual[reg]=cursor;
                    cursor+=8;
                }
            }
        }
    }
    let memory=&block["leaf"]["memory"];
    if let Some(base)=memory["base"].as_str().filter(|&base|base!="esp"){
        let address=i64::from(actual[register(base)?])+memory["disp"].as_i64().ok_or("missing leaf displacement")?;
        if !(i64::from(MEMORY_BASE)..=i64::from(MEMORY_BASE)+MEMORY_SIZE as i64-4).contains(&address){
            return Err("native leaf memory base escaped the bounded arena".into());
        }
    }
    Ok(OriginalMemory{registers,writes})
}

pub(crate) fn inputs(block:&Value,count:usize)->Result<Vec<Vec<u32>>>{
    let mut rows=Vec::with_capacity(count);
    let pc=block["start"].as_u64().ok_or("missing block start")?;
    let kind=block["kind"].as_str().ok_or("missing block kind")?;
    let original=(kind=="original_leaf_call").then(||prepare_original_memory(block)).transpose()?;
    let raw_block=block["complete_indexed_block"]==true;
    if count>0x80000000{return Err("bridge case count exceeds protocol range".into());}
    // Verify SSE2 bit transfers with payloads that must not be changed
    // by either native floating-point calling convention.
    let packed_double=block["memory_forms"].as_array().is_some_and(|forms|forms.iter().any(|form|
        form.as_str().is_some_and(|form|form.starts_with("movapd ")||form.starts_with("movupd "))));
    const DOUBLE_EDGES:[(u64,u64);4]=[
        (0x7ff0000000000001,0xfff0000000000001),
        (0,0x8000000000000000),
        (0x7ff0000000000000,0xfff0000000000000),
        (0x7ff8123456789abc,1),
    ];
    for (i,input) in probe_vectors::inputs(count,0x51,false).into_iter().enumerate(){
        let mut values=input.registers;
        let flags=(input.flags|((i as u32&1)<<4))&FLAGS;
        if kind=="synthetic"{
            values[1]=MEMORY_BASE+16+(i%16) as u32;
            values[2]=MEMORY_BASE+128+(i%16) as u32;
        }else if matches!(kind,"synthetic_call"|"native_leaf_call"|"original_leaf_call"){
            values[4]=MEMORY_BASE+64+(i%16) as u32;
            let memory=&block["leaf"]["memory"];
            if let Some(base)=memory["base"].as_str().filter(|&base|base!="esp"){
                let value=(i64::from(MEMORY_BASE)+144+(i%16) as i64-memory["disp"].as_i64().ok_or("missing leaf displacement")?) as u32;
                values[register(base)?]=value^if base=="ebx"{u32::MAX}else{0};
            }
        }else if let Some(base)=block["memory_operand"]["base"].as_str(){
            let memory=&block["memory_operand"];
            let offset=if memory["aligned"]==true{16*(i%3)}else{i%16};
            let value=(i64::from(MEMORY_BASE)+128+offset as i64-memory["disp"].as_i64().ok_or("missing memory displacement")?) as u32;
            values[register(base)?]=value^if base=="ebx"&&!raw_block{u32::MAX}else{0};
        }
        let mut initial:[u8;MEMORY_SIZE]=std::array::from_fn(|offset|offset.wrapping_mul(37).wrapping_add(i.wrapping_mul(53)) as u8);
        if let Some(original)=&original{
            values=original.registers;
            for (position,bytes) in &original.writes{initial[*position..*position+4].copy_from_slice(bytes);}
        }
        let mut row=Vec::with_capacity(INPUT_WIDTH);
        row.extend(values);
        row.extend([flags,u32::try_from(pc)?,u32::try_from(i)?|if raw_block{0x80000000}else{0}]);
        let mut xmm=probe_vectors::xmm_inputs(i);
        if packed_double&&i<DOUBLE_EDGES.len(){
            let (lo,hi)=DOUBLE_EDGES[i];
            xmm.fill(u128::from(lo)|(u128::from(hi)<<64));
            let (lo,hi)=DOUBLE_EDGES[(i+1)%DOUBLE_EDGES.len()];
            let offset=128+if block["memory_operand"]["aligned"]==true{16*(i%3)}else{i%16};
            initial[offset..offset+8].copy_from_slice(&lo.to_le_bytes());
            initial[offset+8..offset+16].copy_from_slice(&hi.to_le_bytes());
        }
        row.extend(xmm.into_iter().flat_map(words));
        row.extend(initial.into_iter().map(u32::from));
        rows.push(row);
    }
    Ok(rows)
}

fn compare(block:&Value,inputs:&[Vec<u32>],expected:&[Vec<u32>],actual:&[Vec<u32>])->Result<Value>{
    if expected.len()!=inputs.len()||actual.len()!=inputs.len()||expected.iter().chain(actual).any(|row|row.len()!=OUTPUT_WIDTH){
        return Err("unexpected native results".into());
    }
    let mask=block["flags_mask"].as_u64().unwrap_or(u64::from(FLAGS)) as u32;
    let mut failed=0;
    let mut first=Value::Null;
    for (i,(want,got)) in expected.iter().zip(actual).enumerate(){
        if want[..8]!=got[..8]||(want[8]&mask)!=(got[8]&mask)||want[9..]!=got[9..]{
            failed+=1;
            if first.is_null(){
                let mut want=want.clone();
                let mut got=got.clone();
                want[8]&=mask;
                got[8]&=mask;
                let differences:Vec<_>=want.iter().zip(&got).enumerate()
                    .filter(|(_, (expected,actual))|expected!=actual)
                    .map(|(index,(&expected,&actual))|{
                        let field=match index{
                            0..=7=>REGISTERS[index].to_owned(),
                            8=>"eflags".into(),
                            9=>"next_pc".into(),
                            10..=41=>format!("xmm{}[{}]",(index-10)/4,(index-10)%4),
                            _=>format!("memory[{:#x}]",MEMORY_BASE+(index-42) as u32),
                        };
                        json!({"field":field,"expected":format!("{expected:#010x}"),"actual":format!("{actual:#010x}")})
                    }).collect();
                first=json!({"case":i,"differences":differences,"input":inputs[i],"expected":want,"actual":got});
            }
        }
    }
    Ok(json!({"cases":inputs.len(),"passed":inputs.len()-failed,"failed":failed,"first_divergence":first}))
}

// Keep the independent original-x86 oracle in memory for both host builds.
// Only the COFF object path may change between their guest inventories.
pub struct ReferenceCases{
    blocks:Vec<Value>,
    batches:Vec<Vec<Vec<u32>>>,
    expected:Vec<Vec<Vec<u32>>>,
    count:usize,
}

fn same_guest_block(reference:&Value,native:&Value)->bool{
    let (Some(reference),Some(native))=(reference.as_object(),native.as_object())else{return false;};
    reference.iter().filter(|(key,_)|key.as_str()!="object")
        .eq(native.iter().filter(|(key,_)|key.as_str()!="object"))
}

fn native_rows(binary:&Path,batches:&[Vec<Vec<u32>>])->Result<Vec<Vec<u32>>>{
    let mut stdin=Vec::new();
    for row in batches.iter().flatten(){
        for (i,value) in row.iter().enumerate(){
            if i!=0{write!(stdin," ")?;}
            write!(stdin,"{value}")?;
        }
        writeln!(stdin)?;
    }
    let (ok,out,err)=execute_input(&mut Command::new(binary),Some(stdin),180)?;
    if !ok{return Err(format!("native bridge failed: {}",String::from_utf8_lossy(&err)).into());}
    let output=String::from_utf8(out)?;
    Ok(output.lines().map(|line|line.split_whitespace().map(str::parse)
        .collect::<std::result::Result<Vec<u32>,_>>()).collect::<std::result::Result<Vec<_>,_>>()?)
}

fn compare_host(build:&Value,reference:&ReferenceCases,actual:&[Vec<u32>])->Result<Vec<Value>>{
    let blocks=build["blocks"].as_array().ok_or("missing bridge blocks")?;
    let evidence=build["evidence"].as_array().ok_or("missing bridge evidence")?;
    if blocks.len()!=reference.blocks.len()||blocks.len()!=evidence.len()||
        !blocks.iter().zip(&reference.blocks).all(|(block,original)|same_guest_block(block,original)){
        return Err("bridge guest inventory differs from original-x86 reference".into());
    }
    let count=reference.count;
    if actual.len()!=count.checked_mul(blocks.len()).ok_or("case count overflow")?{return Err("unexpected native result count".into());}
    let mut results=Vec::new();
    for (i,block) in blocks.iter().enumerate(){
        let mut row=evidence[i].clone();
        let comparison=compare(block,&reference.batches[i],&reference.expected[i],&actual[i*count..(i+1)*count])?;
        row.as_object_mut().ok_or("invalid evidence row")?.extend(comparison.as_object().unwrap().clone());
        results.push(row);
    }
    Ok(results)
}

pub fn execute_reference(build:&Value,unicorn:&Path,count:usize)->Result<(Vec<Value>,ReferenceCases)>{
    if build["target"]!=crate::remill_bridge_build::TARGET{return Err("expected i686 reference bridge".into());}
    if count==0{return Err("case count must be positive".into());}
    let blocks=build["blocks"].as_array().ok_or("missing bridge blocks")?;
    let evidence=build["evidence"].as_array().ok_or("missing bridge evidence")?;
    if blocks.is_empty()||blocks.len()!=evidence.len(){return Err("bridge evidence count mismatch".into());}
    let batches=blocks.iter().map(|block|inputs(block,count)).collect::<Result<Vec<_>>>()?;
    let workers=std::env::var("OLDFRAME_BRIDGE_JOBS").ok().filter(|value|!value.is_empty())
        .map(|value|value.parse::<usize>()).transpose()?
        .unwrap_or_else(||crate::available_workers().min(32));
    if !(1..=32).contains(&workers){return Err("OLDFRAME_BRIDGE_JOBS must be 1..32".into());}
    let workers=workers.min(blocks.len());
    let cursor=std::sync::atomic::AtomicUsize::new(0);
    let binary=Path::new(build["binary"].as_str().ok_or("missing bridge binary")?).canonicalize()?;
    // The native executable and independent Unicorn cases have no shared mutable state.
    let (mut reference,actual)=std::thread::scope(|scope|->Result<(Vec<(usize,Vec<Vec<u32>>)>,Vec<Vec<u32>>)>{
        let native=scope.spawn(||native_rows(&binary,&batches).map_err(|error|error.to_string()));
        let handles:Vec<_>=(0..workers).map(|_|{
            let (cursor,batches)=(&cursor,&batches);
            scope.spawn(move||->std::result::Result<Vec<(usize,Vec<Vec<u32>>)>,String>{
                let api=Unicorn::load(unicorn).map_err(|e|e.to_string())?;
                let mut rows=Vec::new();
                loop{
                    let i=cursor.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
                    let Some(block)=blocks.get(i)else{break;};
                    rows.push((i,api.bridge_results(block,&batches[i]).map_err(|e|format!("reference block {} ({}): {e}",block["name"],block["kind"]))?));
                }
                Ok(rows)
            })
        }).collect();
        let mut rows=Vec::new();
        for handle in handles{rows.extend(handle.join().map_err(|_|"bridge reference worker panicked")??);}
        let actual=native.join().map_err(|_|"native bridge worker panicked")??;
        Ok((rows,actual))
    })?;
    reference.sort_by_key(|(i,_)|*i);
    if reference.len()!=blocks.len()||reference.iter().enumerate().any(|(i,(j,_))|i!=*j){return Err("incomplete bridge reference inventory".into());}
    let reference=ReferenceCases{blocks:blocks.clone(),batches,expected:reference.into_iter().map(|(_,rows)|rows).collect(),count};
    let results=compare_host(build,&reference,&actual)?;
    Ok((results,reference))
}

pub fn execute_native(build:&Value,reference:&ReferenceCases)->Result<Vec<Value>>{
    if build["target"]!=crate::production_admission::PRODUCTION_TARGET||build["guest_address_bits"]!=32{
        return Err("expected AMD64 host with PE32 guest bridge".into());
    }
    let blocks=build["blocks"].as_array().ok_or("missing native bridge blocks")?;
    if blocks.len()!=reference.blocks.len()||
        !blocks.iter().zip(&reference.blocks).all(|(block,original)|same_guest_block(block,original)){
        return Err("native bridge guest inventory differs from original-x86 reference".into());
    }
    let binary=Path::new(build["binary"].as_str().ok_or("missing native bridge binary")?).canonicalize()?;
    let hash=build["binary_sha256"].as_str().ok_or("missing native bridge binary digest")?;
    if !crate::report_cache::file_digest_matches(&binary,hash){return Err("native bridge binary changed after build".into());}
    let actual=native_rows(&binary,&reference.batches)?;
    compare_host(build,reference,&actual)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn original_oracle_is_immutable_and_requires_identical_guest_inputs(){
        let x86=json!({"start":0x401000,"kind":"synthetic","body":"90","object":"x86.obj","flags_mask":0});
        let mut x64=x86.clone();
        x64["object"]=json!("x64.obj");
        assert!(same_guest_block(&x86,&x64));
        let input=vec![vec![0;INPUT_WIDTH]];
        let mut expected=vec![vec![0;OUTPUT_WIDTH]];
        expected[0][8]=FLAGS;
        let reference=ReferenceCases{blocks:vec![x86],batches:vec![input],expected:vec![expected],count:1};
        let build=json!({"blocks":[x64],"evidence":[{}]});
        let actual=vec![vec![0;OUTPUT_WIDTH]];
        assert_eq!(compare_host(&build,&reference,&actual).unwrap()[0]["passed"],1);
        assert_eq!(reference.expected[0][0][8],FLAGS);
        let mut wrong=build.clone();
        wrong["blocks"][0]["body"]=json!("91");
        assert!(compare_host(&wrong,&reference,&actual).is_err());
        wrong=build.clone();
        wrong["blocks"][0]["flags_mask"]=json!(FLAGS);
        assert!(compare_host(&wrong,&reference,&actual).is_err());
        let mut different=actual.clone();
        different[0][0]=1;
        assert_eq!(compare_host(&build,&reference,&different).unwrap()[0]["failed"],1);
        assert_eq!(reference.expected[0][0][8],FLAGS);
        let mut native=build.clone();
        native["target"]=json!(crate::production_admission::PRODUCTION_TARGET);
        native["guest_address_bits"]=json!(64);
        assert!(execute_native(&native,&reference).unwrap_err().to_string().contains("PE32"));
        native["guest_address_bits"]=json!(32);
        let scratch=crate::test_scratch("bridge-native-identity");
        let binary=scratch.join("bridge.exe");
        std::fs::write(&binary,b"changed").unwrap();
        native["binary"]=json!(binary);
        native["binary_sha256"]=json!("0".repeat(64));
        assert!(execute_native(&native,&reference).unwrap_err().to_string().contains("changed after build"));
        std::fs::remove_dir_all(scratch).unwrap();
    }

    #[test]
    fn exact_word_order_and_bridge_memory_patterns(){
        assert_eq!(words(0x0123456789abcdefdeadbeefcafebabe),[0xcafebabe,0xdeadbeef,0x89abcdef,0x01234567]);
        let block=json!({"kind":"synthetic","start":0x401000});
        let rows=inputs(&block,2).unwrap();
        assert_eq!(rows[0].len(),INPUT_WIDTH);
        assert_eq!(&rows[0][1..3],&[MEMORY_BASE+16,MEMORY_BASE+128]);
        assert_eq!(&rows[0][43..47],&[0,37,74,111]);
        assert_eq!(&rows[1][43..47],&[53,90,127,164]);
        assert_eq!(rows[1][8]&16,16);
    }

    #[test]
    fn original_memory_setup_is_identical_across_cases(){
        let block=json!({"kind":"original_leaf_call","start":0x401000,"body":"8b01",
            "leaf":{"memory":{"base":"eax","disp":0}}});
        let rows=inputs(&block,2).unwrap();
        assert_eq!(&rows[0][..8],&rows[1][..8]);
        let pointer=(MEMORY_BASE+160).to_le_bytes().map(u32::from);
        assert_eq!(&rows[0][43+28..43+32],&pointer);
        assert_eq!(&rows[1][43+28..43+32],&pointer);
        assert_ne!(rows[0][43],rows[1][43]);
    }

    #[test]
    fn packed_double_cases_preserve_exact_ieee_payloads(){
        let block=json!({"kind":"original_prefix","start":0x401000,"body":"660f1100",
            "memory_forms":["movupd mem:16,reg:16"],"memory_operand":{"aligned":false,"base":"eax","disp":0}});
        let rows=inputs(&block,4).unwrap();
        assert_eq!(&rows[0][11..15],&[1,0x7ff00000,1,0xfff00000]);
        let start=43+128;
        assert_eq!(&rows[0][start..start+8],&[0;8]);
        assert_eq!(&rows[0][start+8..start+16],&[0,0,0,0,0,0,0,128]);
        assert_eq!(&rows[1][11..15],&[0,0,0,0x80000000]);
    }

    #[test]
    fn original_movaps_case_96_preserves_signaling_nan_bits(){
        let block=json!({"kind":"original_prefix","start":0x407817,"body":"0f294030",
            "memory_forms":["movaps mem:16,reg:16"],"memory_operand":{"aligned":true,"base":"eax","disp":48}});
        let rows=inputs(&block,256).unwrap();
        assert_eq!(rows[96][13],0x7fa012f7);
        let mut expected=vec![0;OUTPUT_WIDTH];
        let offset=42+128+2*4;
        for (i,byte) in 0x7fa012f7u32.to_le_bytes().into_iter().enumerate(){
            expected[offset+i]=u32::from(byte);
        }
        let mut actual=expected.clone();
        actual[offset+2]|=0x40;
        let result=compare(&block,&[rows[96].clone()],&[expected],&[actual]).unwrap();
        assert_eq!(result["failed"],1);
    }

    #[test]
    fn comparison_masks_only_declared_undefined_flags(){
        let block=json!({"flags_mask":0xc01});
        let input=vec![vec![0;INPUT_WIDTH]];
        let expected=vec![vec![0;OUTPUT_WIDTH]];
        let mut actual=expected.clone();
        actual[0][8]=0x40;
        assert_eq!(compare(&block,&input,&expected,&actual).unwrap()["failed"],0);
        actual[0][9]=1;
        actual[0][42]=0x40;
        let result=compare(&block,&input,&expected,&actual).unwrap();
        assert_eq!(result["failed"],1);
        assert_eq!(result["first_divergence"]["case"],0);
        assert_eq!(result["first_divergence"]["differences"],json!([
            {"field":"next_pc","expected":"0x00000000","actual":"0x00000001"},
            {"field":format!("memory[{MEMORY_BASE:#x}]"),"expected":"0x00000000","actual":"0x00000040"}
        ]));
    }
}
