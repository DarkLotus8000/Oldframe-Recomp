//! Compile generated IR independently and compare register, flag and memory state with Unicorn.
use crate::{ir_probe::{self,FLAGS,REGISTERS,MEMORY_BASE,MEMORY_SIZE},
    probe_vectors::{self,Input},unicorn_probe::Unicorn,write_report};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::BTreeMap,fs,io::{Write,BufWriter},path::Path,process::{Command,Stdio},thread};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn hex(body:&[u8])->String {
    use std::fmt::Write as _;
    let mut text=String::with_capacity(body.len()*2);
    for byte in body{write!(text,"{byte:02x}").unwrap();}
    text
}

fn unhex(body:&str)->Result<Vec<u8>> {
    if !body.is_ascii() || body.len()%2!=0{return Err("invalid instruction bytes".into());}
    (0..body.len()).step_by(2).map(|i|Ok(u8::from_str_radix(&body[i..i+2],16)?)).collect()
}

fn native_results(cases:&[Value],batches:&[Vec<Input>],output:&Path,memory:bool)->Result<NativeRows> {
    let source=output.join("probe.rs");
    let binary=output.join(if cfg!(windows){"probe.exe"}else{"probe"});
    let stamp=output.join("probe.sha256");
    let rendered=probe_vectors::rust_source(cases,memory);
    let compiler=compiler_version()?;
    let mut hash=Sha256::new();
    hash.update(rendered.as_bytes());hash.update(compiler);hash.update(b"-O");
    let key=format!("{:x}",hash.finalize());
    // Avoid reading and hashing an obsolete binary when its source identity changed.
    let valid_stamp=fs::read_to_string(&stamp).ok().is_some_and(|old|{
        let Some((old_key,digest))=old.trim().split_once(' ')else{return false;};
        old_key==key&&crate::report_cache::file_digest_matches(&binary,digest)
    });
    if !crate::file_matches(&source, rendered.as_bytes()) {
        fs::write(&source,&rendered)?;
    }
    // A matching binary is already bound to the exact rendered source and
    // compiler. Restoring a missing or edited inspection copy needs no rebuild.
    if !valid_stamp {
        let status=Command::new("rustc").arg("-O").arg(&source).arg("-o").arg(&binary).status()?;
        if !status.success(){return Err("native probe compilation failed".into());}
        let digest=hex(&crate::report_cache::file_digest(&binary)?);
        fs::write(&stamp,format!("{key} {digest}\n"))?;
    }
    let simd=cases.iter().any(|case|case["sse"]==true);
    let mut child=Command::new(binary.canonicalize()?).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let mut stdin=BufWriter::with_capacity(65536,child.stdin.take().ok_or("missing native probe stdin")?);
    let (completed,write)=thread::scope(|scope| {
        let writer=scope.spawn(move ||->std::io::Result<()> {
            // All fields have fixed widths. Assemble the frame on the stack
            // and make one buffered write per input instead of up to 19.
            let mut frame = [0u8; 172];
            let base = if memory { 44 } else { 40 };
            let length = base + if simd { 128 } else { 0 };
            for (i,batch) in batches.iter().enumerate() {
                let id = u32::try_from(i).map_err(std::io::Error::other)?;
                frame[..4].copy_from_slice(&id.to_le_bytes());
                for (j,input) in batch.iter().enumerate() {
                    for (word, value) in frame[4..36].chunks_exact_mut(4).zip(input.registers) {
                        word.copy_from_slice(&value.to_le_bytes());
                    }
                    frame[36..40].copy_from_slice(&input.flags.to_le_bytes());
                    if memory {
                        let seed = u32::try_from(j).map_err(std::io::Error::other)?;
                        frame[40..44].copy_from_slice(&seed.to_le_bytes());
                    }
                    if simd {
                        for (word, value) in frame[base..length].chunks_exact_mut(16).zip(probe_vectors::xmm_for(&cases[i],j)) {
                            word.copy_from_slice(&value.to_le_bytes());
                        }
                    }
                    stdin.write_all(&frame[..length])?;
                }
            }
            stdin.flush()
        });
        let result=child.wait_with_output();
        let write=writer.join().map_err(|_|std::io::Error::other("native probe input worker panicked"))?;
        Ok::<_,std::io::Error>((result?,write))
    })?;
    // A guest-probe panic can close stdin early. Preserve its real stderr
    // instead of reporting only the resulting writer's broken pipe.
    if !completed.status.success(){return Err(format!("native probe failed: {}",String::from_utf8_lossy(&completed.stderr)).into());}
    write?;
    NativeRows::new(completed.stdout,batches.iter().map(Vec::len).sum(),simd,memory)
}

// Compact little-endian wire format: eight GPRs, flags, optional XMMs and
// raw memory. Preserve every compared byte without decimal formatting/parsing.
// Keep the binary output compact until each row is compared. Expanding
// every memory byte into u128 would use 16 times the original storage.
struct NativeRows {
    bytes: Vec<u8>,
    stride: usize,
    xmm_bytes: usize,
    memory_bytes: usize,
}

impl NativeRows {
    fn new(bytes: Vec<u8>, count: usize, simd: bool, memory: bool) -> Result<Self> {
        let xmm_bytes = if simd { 8 * 16 } else { 0 };
        let memory_bytes = if memory { MEMORY_SIZE } else { 0 };
        let stride = 36 + xmm_bytes + memory_bytes;
        if count.checked_mul(stride) != Some(bytes.len()) {
            return Err("unexpected native probe output byte count".into());
        }
        Ok(Self { bytes, stride, xmm_bytes, memory_bytes })
    }

    fn row_bytes(&self, index: usize) -> &[u8] {
        &self.bytes[index * self.stride..(index + 1) * self.stride]
    }

    fn from_reference(rows: Vec<Vec<u128>>, simd: bool, memory: bool) -> std::result::Result<Self, String> {
        let count = rows.len();
        let registers = 9 + if simd { 8 } else { 0 };
        let memory_bytes = if memory { MEMORY_SIZE } else { 0 };
        let stride = 36 + if simd { 128 } else { 0 } + memory_bytes;
        let mut bytes = Vec::with_capacity(count.checked_mul(stride).ok_or("reference result size overflow")?);
        for row in rows {
            if row.len() != registers + memory_bytes {
                return Err("reference result width mismatch".into());
            }
            for &word in &row[..9] {
                bytes.extend_from_slice(&u32::try_from(word).map_err(|_| "invalid reference register width")?.to_le_bytes());
            }
            for &word in &row[9..registers] {
                bytes.extend_from_slice(&word.to_le_bytes());
            }
            for &byte in &row[registers..] {
                bytes.push(u8::try_from(byte).map_err(|_| "invalid reference memory byte")?);
            }
        }
        Self::new(bytes, count, simd, memory).map_err(|error| error.to_string())
    }

    fn decode(&self, index: usize, row: &mut Vec<u128>) {
        let body = self.row_bytes(index);
        row.clear();
        row.extend(body[..36].chunks_exact(4).map(|word| u128::from(u32::from_le_bytes(word.try_into().unwrap()))));
        row.extend(body[36..36+self.xmm_bytes].chunks_exact(16).map(|word| u128::from_le_bytes(word.try_into().unwrap())));
        row.extend(body[36+self.xmm_bytes..].iter().map(|&byte| u128::from(byte)));
    }

    #[cfg(test)]
    fn matches(&self, index: usize, expected: &[u128]) -> bool {
        if expected.len() != 9 + self.xmm_bytes / 16 + self.memory_bytes { return false; }
        let body = &self.bytes[index * self.stride..(index + 1) * self.stride];
        let registers = body[..36].chunks_exact(4).map(|word| u128::from(u32::from_le_bytes(word.try_into().unwrap())));
        let xmm = body[36..36+self.xmm_bytes].chunks_exact(16).map(|word| u128::from_le_bytes(word.try_into().unwrap()));
        let memory = body[36+self.xmm_bytes..].iter().map(|&byte| u128::from(byte));
        registers.chain(xmm).chain(memory).eq(expected.iter().copied())
    }
}

#[cfg(test)]
#[test]
fn native_wire_format_preserves_every_field(){
    let mut body=Vec::new();
    for word in 0..9u32{body.extend((u32::MAX-word).to_le_bytes());}
    for word in 0..8u128{body.extend((u128::MAX-word).to_le_bytes());}
    body.extend((0..MEMORY_SIZE).map(|i|i as u8));
    let rows = NativeRows::new(body.clone(), 1, true, true).unwrap();
    let mut row = Vec::new();
    rows.decode(0, &mut row);
    assert!(rows.matches(0, &row));
    let reference = NativeRows::from_reference(vec![row.clone()], true, true).unwrap();
    assert_eq!(rows.row_bytes(0), reference.row_bytes(0));
    assert!(NativeRows::from_reference(vec![vec![0;9]], true, true).is_err());
    assert_eq!(row.len(),17+MEMORY_SIZE);
    assert_eq!(row[0],u32::MAX as u128);
    assert_eq!(row[8],(u32::MAX-8) as u128);
    assert_eq!(row[9],u128::MAX);
    assert_eq!(row[16],u128::MAX-7);
    assert_eq!(row[17..],(0..MEMORY_SIZE).map(|i|i as u128).collect::<Vec<_>>());
    row[17] ^= 1;
    assert!(!rows.matches(0, &row));
    assert!(!rows.matches(0, &row[..9]));
    assert!(NativeRows::new(body[..body.len()-1].to_vec(),1,true,true).is_err());
    let scalar = NativeRows::new(body[..36].to_vec(), 1, false, false).unwrap();
    scalar.decode(0, &mut row);
    assert_eq!(row.len(), 9);
    assert!(scalar.matches(0, &row));
}

#[derive(Clone,Copy)]
pub struct Options<'a> {
    pub image:&'a [u8],
    pub cases:&'a [Value],
    pub group:&'a str,
    pub count:usize,
    pub seed:i64,
    pub output:&'a Path,
    pub unicorn:&'a Path,
}

// Hash common probe inputs once for all requested groups.
// All probe groups use the same Rust compiler in a single tool process.
fn compiler_version()->Result<&'static [u8]>{
    static VERSION:std::sync::OnceLock<std::result::Result<Vec<u8>,String>>=std::sync::OnceLock::new();
    VERSION.get_or_init(||{
        let compiler=Command::new("rustc").args(["--version","--verbose"]).output().map_err(|error|error.to_string())?;
        if !compiler.status.success(){return Err("rustc version check failed".into());}
        Ok(compiler.stdout)
    }).as_ref().map(Vec::as_slice).map_err(|error|error.clone().into())
}

pub struct EvidenceIdentity(Sha256);

impl EvidenceIdentity{
    pub fn new(image:&[u8],unicorn:&Path)->Result<Self>{
        let compiler=compiler_version()?;
        let mut hash=Sha256::new();
        hash.update(Sha256::digest(image));
        hash.update(crate::report_cache::file_digest(unicorn)?);
        for input in [compiler,
            include_bytes!("probe_run.rs"),include_bytes!("probe_vectors.rs"),include_bytes!("unicorn_probe.rs"),include_bytes!("ir_probe.rs"),
            include_bytes!("../Cargo.lock")]{
            hash.update(Sha256::digest(input));
        }
        Ok(Self(hash))
    }

    fn key(&self,options:&Options<'_>)->Result<String>{
        // The case key separately includes original bytes, operands, address and emitted Rust.
        let mut hash=self.0.clone();
        hash.update(Sha256::digest(serde_json::to_vec(&(options.group,options.count,options.seed))?));
        Ok(format!("{:x}",hash.finalize()))
    }
}

fn case_key(case:&Value,buffer:&mut Vec<u8>)->Result<String>{
    buffer.clear();
    serde_json::to_writer(&mut *buffer,case)?;
    Ok(format!("{:x}",Sha256::digest(buffer.as_slice())))
}

fn summarize_cases(report:&mut Value,cases:&[Value],count:usize)->Result<()>{
    let failures=report["divergences"].as_array().ok_or("missing probe divergences")?;
    let mut forms=BTreeMap::<String,Value>::new();
    for case in cases{
        let form=case["form"].as_str().ok_or("missing probe form")?;
        let stats=forms.entry(form.to_owned()).or_insert_with(||json!({"instructions":0,"cases":0,"failed_cases":0}));
        stats["instructions"]=json!(stats["instructions"].as_u64().unwrap()+1);
        stats["cases"]=json!(stats["cases"].as_u64().unwrap()+count as u64);
    }
    let mut failed=0u64;
    for row in failures{
        let n=row["failed_cases"].as_u64().ok_or("missing failure count")?;
        let stats=forms.get_mut(row["form"].as_str().ok_or("missing failure form")?).ok_or("unknown failure form")?;
        stats["failed_cases"]=json!(stats["failed_cases"].as_u64().unwrap()+n);
        failed+=n;
    }
    let total=cases.len().checked_mul(count).ok_or("case count overflow")? as u64;
    if failed>total{return Err("invalid failed case total".into());}
    report["summary"]=json!({"selected_instruction_addresses":cases.len(),"instruction_forms":forms.len(),"executed_cases":total,
        "passed_cases":total-failed,"failed_cases":failed,"addresses_with_divergences":failures.len(),
        "failing_forms":forms.iter().filter(|(_,stats)|stats["failed_cases"]!=0).collect::<BTreeMap<_,_>>()});
    report["hardware_horizontal_alias_cases"]=json!(hardware_alias_count(cases,count));
    report["hardware_dot_product_cases"]=json!(hardware_dot_count(cases,count));
    report["hardware_bmi_cases"]=json!(hardware_bmi_count(cases,count));
    report["hardware_extended_integer_cases"]=json!(hardware_extended_count(cases,count));
    report["forms"]=json!(forms);
    report["selected_addresses"]=json!(cases.iter().map(|row|&row["address"]).collect::<Vec<_>>());
    Ok(())
}

pub fn run_with_evidence(options:Options<'_>,reuse:bool,identity:&EvidenceIdentity)->Result<(Value,bool)>{
    if options.count==0||options.cases.is_empty(){return Err("invalid probe inputs".into());}
    let key=identity.key(&options)?;
    let mut buffer=Vec::new();
    let keys=options.cases.iter().map(|case|case_key(case,&mut buffer)).collect::<Result<Vec<_>>>()?;
    let report_path=options.output.join("report.json");
    let stamp_path=options.output.join("evidence.json");
    let mut previous=None;
    let mut verified=std::collections::BTreeSet::new();
    if reuse{
        if let Ok(stamp)=fs::read(&stamp_path){
            if let Ok(stamp)=serde_json::from_slice::<Value>(&stamp){
                let bytes = (stamp["key"] == key).then(|| fs::read(&report_path).ok()).flatten();
                if let Some(bytes) = bytes.filter(|bytes| stamp["report_sha256"].as_str().is_some_and(|digest|
                    crate::report_cache::digest_matches(bytes, digest))) {
                    let report:Value=serde_json::from_slice(&bytes)?;
                    if let Some(old)=stamp["case_keys"].as_array(){
                        if report["summary"]["executed_cases"]==old.len()*options.count{
                            let failed=report["divergences"].as_array().ok_or("missing cached divergences")?;
                            let addresses=report["selected_addresses"].as_array().ok_or("missing cached addresses")?;
                            let inventory_hash=hex(&crate::report_cache::json_digest(old)?);
                            let known:std::collections::HashSet<_>=addresses.iter().filter_map(Value::as_u64).collect();
                            let failed_addresses:std::collections::HashSet<_>=failed.iter().filter_map(|row|row["address"].as_u64()).collect();
                            if addresses.len()==old.len()&&stamp["inventory_sha256"]==inventory_hash&&
                                addresses.iter().all(|address|address.as_u64().is_some())&&failed.iter().all(|row|row["address"].as_u64().is_some_and(|address|known.contains(&address))){
                                // A fully matching successful inventory needs no report rewrite.
                                if failed.is_empty()&&report["summary"]["failed_cases"]==0&&
                                    report["summary"]["passed_cases"]==options.cases.len()*options.count&&
                                    addresses.iter().eq(options.cases.iter().map(|case|&case["address"]))&&
                                    old.iter().map(Value::as_str).eq(keys.iter().map(|key|Some(key.as_str()))){
                                    return Ok((report,true));
                                }
                                for (address,key) in addresses.iter().zip(old){
                                    if !failed_addresses.contains(&address.as_u64().unwrap()){
                                        if let Some(key)=key.as_str(){verified.insert(key.to_owned());}
                                    }
                                }
                            }
                            previous=Some(report);
                        }
                    }
                }
            }
        }
    }
    // The usual cold path can borrow the complete case inventory without cloning its IR.
    let missing:Vec<_>=if verified.is_empty(){Vec::new()}else{options.cases.iter().zip(&keys).filter(|(_,key)|!verified.contains(*key)).map(|(case,_)|case.clone()).collect()};
    let selected=if verified.is_empty(){options.cases}else{missing.as_slice()};
    let reused=options.cases.len()-selected.len();
    let count=options.count;
    let mut report=if selected.is_empty(){let mut report=previous.ok_or("missing cached probe report")?;report["divergences"]=json!([]);report}
        else{run_inner(Options{cases:selected,..options},false)?};
    summarize_cases(&mut report,options.cases,count)?;
    let bytes = crate::report_bytes(&report)?;
    crate::write_report_bytes(&report_path, &bytes)?;
    write_report(&stamp_path,&json!({"key":key,"case_keys":keys,
        "inventory_sha256":hex(&crate::report_cache::json_digest(&keys)?),
        "report_sha256":format!("{:x}",Sha256::digest(&bytes))}))?;
    if report["summary"]["failed_cases"]!=0{
        let fingerprint=hex(&crate::report_cache::json_digest(&report)?);
        let regression=options.output.join("regressions").join(format!("{fingerprint}.json"));
        write_report(&regression,&report)?;
        println!("Saved reproducible divergence: {}",crate::logging::path_text(&regression));
    }
    if reused!=0&& !selected.is_empty(){println!("IR differential evidence: reused {reused} instruction cases, freshly executed {}",selected.len());}
    Ok((report,selected.is_empty()))
}

pub fn replay_failures(image:&[u8],previous:&Value,output:&Path,unicorn:&Path)->Result<Value>{
    if previous["executable_sha256"]!=format!("{:x}",Sha256::digest(image)){return Err("regression belongs to a different executable".into());}
    let group=previous["group"].as_str().ok_or("missing regression probe group")?;
    let seed=previous["seed"].as_i64().ok_or("missing regression seed")?;
    let addresses=previous["summary"]["selected_instruction_addresses"].as_u64().ok_or("missing regression address count")?;
    let total=previous["summary"]["executed_cases"].as_u64().ok_or("missing regression case count")?;
    if addresses==0||total==0||total%addresses!=0{return Err("invalid regression inventory".into());}
    let count=usize::try_from(total/addresses)?;
    let mapped=crate::pe::FileMappings::new(image)?;
    let mut decoder=crate::executable_gaps::Decoder::with_details()?;
    let mut cases=Vec::new();
    for row in previous["divergences"].as_array().ok_or("missing divergences")?{
        let address=row["address"].as_u64().ok_or("missing divergence address")?;
        let body=unhex(row["bytes"].as_str().ok_or("missing divergence bytes")?)?;
        let end=address.checked_add(body.len() as u64).ok_or("regression address overflow")?;
        if mapped.exact_body(address,end)!=Some(body.as_slice()){return Err(format!("regression original bytes changed at {address:#x}").into());}
        let insn=decoder.decode_detail(&body,address)?.ok_or("regression decode failed")?;
        let lines=crate::semantic::translate(&insn,address).ok_or_else(||format!("current translator does not support {address:#x}"))?;
        let lines:Vec<_>=lines.into_iter().map(Value::String).collect();
        cases.push(ir_probe::candidate(&insn,address,&body,&lines,group).ok_or("regression no longer eligible for bounded probe")?);
    }
    if cases.is_empty(){return Err("no divergences to replay".into());}
    let mut report=run_inner(Options{image,cases:&cases,group,count,seed,output,unicorn},false)?;
    report["status"]=json!("bounded_current_translator_regression_replay");
    write_report(&output.join("report.json"),&report)?;
    Ok(report)
}

// Unicorn's legacy horizontal SSSE3 helpers overwrite their source when both
// operands alias. Match only the exact affected encodings, never other forms.
fn horizontal_alias(body: &[u8]) -> Option<usize> {
    match body {
        [0x66, 0x0f, 0x38, 1..=3 | 5..=7, modrm] if modrm & 0xc0 == 0xc0
            && (modrm >> 3) & 7 == modrm & 7 => Some(usize::from(modrm & 7)),
        _ => None,
    }
}

// Unicorn accumulates all four DPPS products sequentially rather than
// using the pairwise reduction observed on x86. Scope the independent
// hardware oracle to register forms with all four products enabled.
fn dot_product_reference(body: &[u8]) -> Option<(usize, usize, u8)> {
    match body {
        [0x66, 0x0f, 0x3a, 0x40, modrm, control]
            if modrm & 0xc0 == 0xc0 && control & 0xf0 == 0xf0 =>
            Some((usize::from((modrm >> 3) & 7), usize::from(modrm & 7), control & 15)),
        _ => None,
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn hardware_dot_product(lhs: u128, rhs: u128, output: u8) -> std::result::Result<u128, String> {
    if !std::is_x86_feature_detected!("sse4.1") {
        return Err("SSE4.1 CPU required for DPPS reference".into());
    }
    #[cfg(target_arch = "x86")]
    use std::arch::x86::__m128;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::__m128;
    #[target_feature(enable = "sse4.1")]
    unsafe fn execute(lhs: u128, rhs: u128) -> u128 {
        let mut destination: __m128 = unsafe { std::mem::transmute(lhs) };
        let source: __m128 = unsafe { std::mem::transmute(rhs) };
        unsafe {
            std::arch::asm!("dpps xmm0, xmm1, 255", inout("xmm0") destination,
                in("xmm1") source, options(nomem, nostack, preserves_flags));
            std::mem::transmute(destination)
        }
    }
    let full = unsafe { execute(lhs, rhs) };
    let mut mask = 0u128;
    for lane in 0..4 {
        if output & (1 << lane) != 0 { mask |= u128::from(u32::MAX) << (lane * 32); }
    }
    Ok(full & mask)
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn hardware_dot_product(_: u128, _: u128, _: u8) -> std::result::Result<u128, String> {
    Err("x86 SSE4.1 hardware required for DPPS reference".into())
}

fn hardware_dot_count(cases: &[Value], count: usize) -> usize {
    cases.iter().filter(|case| case["bytes"].as_str().and_then(|body| unhex(body).ok())
        .is_some_and(|body| dot_product_reference(&body).is_some())).count() * count
}

#[test]
fn dot_product_reference_is_limited_to_four_enabled_register_products() {
    assert_eq!(dot_product_reference(&[0x66,0x0f,0x3a,0x40,0xd3,0xff]), Some((2,3,15)));
    assert_eq!(dot_product_reference(&[0x66,0x0f,0x3a,0x40,0xc0,0xf1]), Some((0,0,1)));
    assert!(dot_product_reference(&[0x66,0x0f,0x3a,0x40,0x03,0xff]).is_none());
    assert!(dot_product_reference(&[0x66,0x0f,0x3a,0x40,0xc1,0x71]).is_none());
    assert!(dot_product_reference(&[0x66,0x0f,0x3a,0x41,0xc1,0xff]).is_none());
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn dot_product_hardware_reproduces_reported_rounding_disagreement() {
    if !std::is_x86_feature_detected!("sse4.1") { return; }
    let lhs = 0x3ba3c5713c7618993da3adb33d4a9493u128;
    let rhs = 0x3c9dda6e3c9c83dc44bc408c3d521660u128;
    assert_eq!(hardware_dot_product(lhs, rhs, 15).unwrap(), 0x42f0bb2742f0bb2742f0bb2742f0bb27);
    assert_eq!(hardware_dot_product(lhs, rhs, 1).unwrap(), 0x42f0bb27);
    assert_eq!(hardware_dot_product(lhs, rhs, 0).unwrap(), 0);
}

fn hardware_alias_count(cases: &[Value], count: usize) -> usize {
    cases.iter().filter(|case| {
        case["bytes"].as_str().and_then(|body| unhex(body).ok()).is_some_and(|body| horizontal_alias(&body).is_some())
    }).count() * count
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn hardware_horizontal(opcode: u8, input: u128) -> std::result::Result<u128, String> {
    if !std::is_x86_feature_detected!("ssse3") {
        return Err("SSSE3 CPU required for horizontal alias reference".into());
    }
    #[cfg(target_arch = "x86")]
    use std::arch::x86::__m128i;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::__m128i;
    // Execute the actual legacy same-register instruction, not the Rust lowering.
    #[target_feature(enable = "ssse3")]
    unsafe fn execute(opcode: u8, input: u128) -> u128 {
        let mut value: __m128i = unsafe { std::mem::transmute(input) };
        macro_rules! instruction {
            ($name:literal) => {
                unsafe {
                    std::arch::asm!(concat!($name, " xmm0, xmm0"),
                        inout("xmm0") value, options(pure, nomem, nostack, preserves_flags));
                }
            };
        }
        match opcode {
            1 => instruction!("phaddw"),
            2 => instruction!("phaddd"),
            3 => instruction!("phaddsw"),
            5 => instruction!("phsubw"),
            6 => instruction!("phsubd"),
            7 => instruction!("phsubsw"),
            _ => unreachable!("not a horizontal SSSE3 opcode"),
        }
        unsafe { std::mem::transmute(value) }
    }
    Ok(unsafe { execute(opcode, input) })
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
fn hardware_horizontal(_: u8, _: u128) -> std::result::Result<u128, String> {
    Err("x86 SSSE3 hardware required for horizontal alias reference".into())
}

#[test]
fn horizontal_alias_reference_is_narrowly_scoped() {
    for opcode in [1, 2, 3, 5, 6, 7] {
        for reg in 0..8 {
            assert_eq!(horizontal_alias(&[0x66, 0x0f, 0x38, opcode, 0xc0 | (reg << 3) | reg]), Some(reg as usize));
        }
        assert_eq!(horizontal_alias(&[0x66, 0x0f, 0x38, opcode, 0xc1]), None);
        assert_eq!(horizontal_alias(&[0x66, 0x0f, 0x38, opcode, 0x03]), None);
    }
    assert_eq!(horizontal_alias(&[0x66, 0x0f, 0x38, 4, 0xc0]), None);
    assert_eq!(horizontal_alias(&[0x0f, 0x38, 1, 0xc0]), None);
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn horizontal_hardware_reference_has_known_results() {
    if !std::is_x86_feature_detected!("ssse3") { return; }
    assert_eq!(hardware_horizontal(1, u128::MAX).unwrap(), 0xfffefffefffefffefffefffefffefffe);
    assert_eq!(hardware_horizontal(2, u128::MAX).unwrap(), 0xfffffffefffffffefffffffefffffffe);
    assert_eq!(hardware_horizontal(3, 0x7fff7fff7fff7fff7fff7fff7fff7fff).unwrap(), 0x7fff7fff7fff7fff7fff7fff7fff7fff);
    for opcode in [5, 6, 7] {
        assert_eq!(hardware_horizontal(opcode, u128::MAX).unwrap(), 0);
    }
}

// Unicorn 2.1 BMI helpers disagree with physical x86 on BEXTR, BZHI
// and BLSI. Decode only these exact 32-bit VEX encodings and use hardware
// for the destination and defined arithmetic flags, not other guest state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BmiReference { Bextr, Bzhi, Blsi }

fn bmi_reference(body:&[u8])->Option<(BmiReference,usize,usize,Option<usize>)>{
    let [0xc4,0xe2,vex,opcode,modrm,tail @ ..]=body else{return None;};
    let (vex,opcode,modrm)=(*vex,*opcode,*modrm);
    if vex & 0x87 != 0 {return None;}
    let vvvv=usize::from((!vex >> 3)&15);
    if vvvv>=8{return None;}
    let reg=usize::from((modrm>>3)&7);
    let source=if modrm&0xc0==0xc0{
        if !tail.is_empty(){return None;}
        Some(usize::from(modrm&7))
    }else{None};
    let (op,destination,control)=match opcode{
        0xf7=>(BmiReference::Bextr,reg,vvvv),
        0xf5=>(BmiReference::Bzhi,reg,vvvv),
        0xf3 if reg==3=>(BmiReference::Blsi,vvvv,0),
        _=>return None,
    };
    Some((op,destination,control,source))
}

#[cfg(any(target_arch="x86",target_arch="x86_64"))]
fn hardware_bmi(op:BmiReference,source:u32,control:u32)->std::result::Result<(u32,u32),String>{
    let bmi2=op==BmiReference::Bzhi;
    if (bmi2&&!std::is_x86_feature_detected!("bmi2"))||
        (!bmi2&&!std::is_x86_feature_detected!("bmi1")){
        return Err("BMI1/BMI2 CPU required for independent BMI reference".into());
    }
    let result:u32;
    let flags:usize;
    macro_rules! execute {
        ($instruction:literal,$push:literal) => {
            unsafe {std::arch::asm!($instruction,$push,"pop {flags}",
                source=in(reg)source,control=in(reg)control,
                result=lateout(reg)result,flags=lateout(reg)flags);}
        };
    }
    macro_rules! instruction {
        ($instruction:literal) => {{
            #[cfg(target_arch="x86_64")]
            execute!($instruction,"pushfq");
            #[cfg(target_arch="x86")]
            execute!($instruction,"pushfd");
        }};
    }
    match op{
        BmiReference::Bextr=>instruction!("bextr {result:e}, {source:e}, {control:e}"),
        BmiReference::Bzhi=>instruction!("bzhi {result:e}, {source:e}, {control:e}"),
        BmiReference::Blsi=>instruction!("blsi {result:e}, {source:e} /* {control:e} */"),
    }
    Ok((result,flags as u32))
}

#[cfg(not(any(target_arch="x86",target_arch="x86_64")))]
fn hardware_bmi(_:BmiReference,_:u32,_:u32)->std::result::Result<(u32,u32),String>{
    Err("x86 hardware required for independent BMI reference".into())
}

fn bmi_memory_source(case:&Value,input:&Input,index:usize)->std::result::Result<u32,String>{
    let spec=&case["memory"];
    let register=|field:&str|->std::result::Result<u32,String>{
        if spec[field].is_null(){return Ok(0);}
        let slot=REGISTERS.iter().position(|name|spec[field].as_str()==Some(*name))
            .ok_or("invalid BMI memory register")?;
        Ok(input.registers[slot])
    };
    if spec["base"].is_null()&&spec["index"].is_null(){return Err("missing bounded BMI memory operand".into());}
    let address=register("base")?.wrapping_add(register("index")?.wrapping_mul(
        spec["scale"].as_u64().ok_or("missing BMI memory scale")? as u32))
        .wrapping_add(spec["disp"].as_i64().ok_or("missing BMI displacement")? as u32);
    let offset=address.checked_sub(MEMORY_BASE).ok_or("BMI memory source below window")? as usize;
    let bytes=probe_vectors::memory_bytes(index);
    let source=bytes.get(offset..offset+4).ok_or("BMI memory source outside window")?;
    Ok(u32::from_le_bytes(source.try_into().unwrap()))
}

fn hardware_bmi_count(cases:&[Value],count:usize)->usize{
    cases.iter().filter(|case|case["bytes"].as_str().and_then(|body|unhex(body).ok())
        .is_some_and(|body|bmi_reference(&body).is_some())).count()*count
}

#[test]
fn bmi_reference_encoding_scope(){
    assert_eq!(bmi_reference(&[0xc4,0xe2,0x70,0xf7,0xc3]),Some((BmiReference::Bextr,0,1,Some(3))));
    assert_eq!(bmi_reference(&[0xc4,0xe2,0x78,0xf3,0xdb]),Some((BmiReference::Blsi,0,0,Some(3))));
    assert_eq!(bmi_reference(&[0xc4,0xe2,0x70,0xf5,0x03]),Some((BmiReference::Bzhi,0,1,None)));
    assert!(bmi_reference(&[0xc4,0xe2,0x73,0xf5,0xc3]).is_none()); // PDEP
    assert!(bmi_reference(&[0xc4,0xe2,0x78,0xf3,0xd3]).is_none()); // BLSMSK
    assert!(bmi_reference(&[0xc4,0xe2,0xf0,0xf7,0xc3]).is_none()); // 64-bit
}

#[cfg(any(target_arch="x86",target_arch="x86_64"))]
#[test]
fn bmi_hardware_reference_checks_reported_and_boundary_inputs(){
    if std::is_x86_feature_detected!("bmi1"){
        let (value,flags)=hardware_bmi(BmiReference::Bextr,0xc591fe22,0xe3bc3a00).unwrap();
        assert_eq!(value,0xc591fe22);
        assert_eq!(flags&0x841,0);
        let (value,flags)=hardware_bmi(BmiReference::Blsi,0x80000000,0).unwrap();
        assert_eq!(value,0x80000000);
        assert_eq!(flags&0x8c1,0x81);
        let (value,flags)=hardware_bmi(BmiReference::Blsi,0,0).unwrap();
        assert_eq!((value,flags&0x8c1),(0,0x40));
    }
    if std::is_x86_feature_detected!("bmi2"){
        let (value,flags)=hardware_bmi(BmiReference::Bzhi,u32::MAX,32).unwrap();
        assert_eq!((value,flags&0x8c1),(u32::MAX,0x81));
        let (value,flags)=hardware_bmi(BmiReference::Bzhi,u32::MAX,31).unwrap();
        assert_eq!((value,flags&0x8c1),(0x7fffffff,0));
    }
}

// Unicorn does not execute every ADX encoding. Use a separate, bounded
// hardware oracle for these exact scalar instructions, not a software copy
// of the lowering. Other registers and read-only memory must stay unchanged.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum ExtendedInteger { Mulx, Adcx, Adox }

fn extended_integer(body:&[u8])->Option<(ExtendedInteger,usize,usize,Option<usize>)>{
    let (op,modrm,secondary,tail)=match body {
        [0xc4,0xe2,vex,0xf6,modrm,tail @ ..] if *vex&0x87==3=>{
            let low=usize::from((!*vex>>3)&15);
            if low>=8{return None;}
            (ExtendedInteger::Mulx,*modrm,low,tail)
        }
        [0x66,0x0f,0x38,0xf6,modrm,tail @ ..]=>(ExtendedInteger::Adcx,*modrm,0,tail),
        [0xf3,0x0f,0x38,0xf6,modrm,tail @ ..]=>(ExtendedInteger::Adox,*modrm,0,tail),
        _=>return None,
    };
    let source=if modrm&0xc0==0xc0{
        if !tail.is_empty(){return None;}
        Some(usize::from(modrm&7))
    }else{None};
    Some((op,usize::from((modrm>>3)&7),secondary,source))
}

#[cfg(any(target_arch="x86",target_arch="x86_64"))]
fn hardware_mulx(multiplier:u32,source:u32,alias:bool)->std::result::Result<(u32,u32),String>{
    if !std::is_x86_feature_detected!("bmi2"){return Err("BMI2 CPU required for MULX reference".into());}
    let high:u32;
    if alias{
        unsafe{std::arch::asm!("mulx {high:e}, {high:e}, {source:e}",
            high=out(reg)high,source=in(reg)source,in("edx")multiplier,options(nostack,preserves_flags));}
        return Ok((high,high));
    }
    let low:u32;
    unsafe{std::arch::asm!("mulx {high:e}, {low:e}, {source:e}",
        high=out(reg)high,low=out(reg)low,source=in(reg)source,in("edx")multiplier,options(nostack,preserves_flags));}
    Ok((high,low))
}

#[cfg(not(any(target_arch="x86",target_arch="x86_64")))]
fn hardware_mulx(_:u32,_:u32,_:bool)->std::result::Result<(u32,u32),String>{
    Err("x86 BMI2 hardware required for MULX reference".into())
}

#[cfg(any(target_arch="x86",target_arch="x86_64"))]
fn hardware_adx(op:ExtendedInteger,mut destination:u32,source:u32,seed:bool)->std::result::Result<(u32,bool),String>{
    if !std::is_x86_feature_detected!("adx"){return Err("ADX CPU required for independent carry reference".into());}
    let flag:u8;
    let seed=u32::from(seed);
    match op{
        ExtendedInteger::Adcx=>unsafe{std::arch::asm!(
            "bt {seed:e}, 0","adcx {destination:e}, {source:e}","setc {flag}",
            seed=in(reg)seed,destination=inout(reg)destination,source=in(reg)source,
            flag=lateout(reg_byte)flag,options(nostack));},
        ExtendedInteger::Adox=>unsafe{std::arch::asm!(
            "add {scratch:e}, {seed:e}","adox {destination:e}, {source:e}","seto {flag}",
            scratch=inout(reg)0x7fffffffu32=>_,seed=in(reg)seed,
            destination=inout(reg)destination,source=in(reg)source,
            flag=lateout(reg_byte)flag,options(nostack));},
        ExtendedInteger::Mulx=>return Err("invalid ADX oracle instruction".into()),
    }
    Ok((destination,flag!=0))
}

#[cfg(not(any(target_arch="x86",target_arch="x86_64")))]
fn hardware_adx(_:ExtendedInteger,_:u32,_:u32,_:bool)->std::result::Result<(u32,bool),String>{
    Err("x86 ADX hardware required for independent carry reference".into())
}

fn extended_integer_rows(case:&Value,encoding:(ExtendedInteger,usize,usize,Option<usize>),
    inputs:&[Input],memory:bool)->std::result::Result<Vec<Vec<u128>>,String>{
    let (op,destination,secondary,source)=encoding;
    if case["sse"]==true{return Err("extended integer reference requires scalar state".into());}
    inputs.iter().enumerate().map(|(i,input)|{
        let value=match source{
            Some(slot)=>input.registers[slot],
            None if memory=>bmi_memory_source(case,input,i)?,
            None=>return Err("extended integer memory operand without memory probe".into()),
        };
        let mut row=Vec::with_capacity(9+if memory{MEMORY_SIZE}else{0});
        row.extend(input.registers.into_iter().map(u128::from));
        let mut flags=input.flags;
        if op==ExtendedInteger::Mulx{
            let (high,low)=hardware_mulx(input.registers[2],value,destination==secondary)?;
            row[secondary]=u128::from(low);
            row[destination]=u128::from(high);
        }else{
            let mask=if op==ExtendedInteger::Adcx{1}else{0x800};
            let (result,carry)=hardware_adx(op,input.registers[destination],value,flags&mask!=0)?;
            row[destination]=u128::from(result);
            flags=(flags&!mask)|if carry{mask}else{0};
        }
        row.push(u128::from(flags));
        if memory{row.extend(probe_vectors::memory_bytes(i).into_iter().map(u128::from));}
        Ok(row)
    }).collect()
}

fn hardware_extended_count(cases:&[Value],count:usize)->usize{
    cases.iter().filter(|case|case["bytes"].as_str().and_then(|body|unhex(body).ok())
        .is_some_and(|body|extended_integer(&body).is_some())).count()*count
}

#[test]
fn extended_integer_reference_scope(){
    assert_eq!(extended_integer(&[0xc4,0xe2,0x73,0xf6,0xc3]),Some((ExtendedInteger::Mulx,0,1,Some(3))));
    assert_eq!(extended_integer(&[0xc4,0xe2,0x7b,0xf6,0xc3]),Some((ExtendedInteger::Mulx,0,0,Some(3))));
    assert_eq!(extended_integer(&[0x66,0x0f,0x38,0xf6,0x03]),Some((ExtendedInteger::Adcx,0,0,None)));
    assert_eq!(extended_integer(&[0xf3,0x0f,0x38,0xf6,0xc3]),Some((ExtendedInteger::Adox,0,0,Some(3))));
    assert!(extended_integer(&[0xc4,0xe2,0xf3,0xf6,0xc3]).is_none());
    assert!(extended_integer(&[0x66,0x0f,0x38,0xf6,0xc3,0]).is_none());
}

#[cfg(any(target_arch="x86",target_arch="x86_64"))]
#[test]
fn extended_integer_hardware_boundary_results(){
    if std::is_x86_feature_detected!("bmi2"){
        assert_eq!(hardware_mulx(u32::MAX,2,false).unwrap(),(1,0xfffffffe));
        assert_eq!(hardware_mulx(u32::MAX,2,true).unwrap(),(1,1));
    }
    if std::is_x86_feature_detected!("adx"){
        for op in [ExtendedInteger::Adcx,ExtendedInteger::Adox]{
            assert_eq!(hardware_adx(op,u32::MAX,0,true).unwrap(),(0,true));
            assert_eq!(hardware_adx(op,0x7fffffff,0,true).unwrap(),(0x80000000,false));
            assert_eq!(hardware_adx(op,0,0,false).unwrap(),(0,false));
        }
    }
}

fn reference_results(cases:&[Value],batches:&[Vec<Input>],unicorn:&Path,memory:bool)->Result<Vec<NativeRows>>{
    let workers=std::env::var("OLDFRAME_IR_JOBS").ok().filter(|v|!v.is_empty()).map(|v|v.parse::<usize>()).transpose()?
        .unwrap_or_else(||crate::available_workers().min(32));
    if workers==0||workers>32{return Err("OLDFRAME_IR_JOBS must be 1..32".into());}
    // Reuse the ordered dynamic-worker executor, including the calling
    // thread. Hardware-only batches do not need to load the Unicorn DLL.
    let indices:Vec<_>=(0..cases.len()).collect();
    let rows=crate::ir_generation_cache::parallel_map_with_state(&indices,workers,
        ||None::<Unicorn>,|api,&i|{
            let case=&cases[i];
            let body=unhex(case["bytes"].as_str().ok_or("missing instruction bytes")?).map_err(|e|e.to_string())?;
            let mut expected=if let Some(encoding)=extended_integer(&body){
                extended_integer_rows(case,encoding,&batches[i],memory)
            }else{
                if api.is_none(){*api=Some(Unicorn::load(unicorn).map_err(|e|e.to_string())?);}
                api.as_ref().unwrap().results(case,&body,&batches[i],memory).map_err(|e|e.to_string())
            }.map_err(|e|format!("reference case {} ({} {}): {e}",case["address"],case["mnemonic"],case["bytes"]))?;
            // Keep Unicorn's GPR, flags, memory and other XMM observations.
            // Only the affected destination is obtained from physical x86.
            if let Some(slot) = horizontal_alias(&body) {
                for (j, row) in expected.iter_mut().enumerate() {
                    row[9 + slot] = hardware_horizontal(body[3], probe_vectors::xmm_for(case, j)[slot])?;
                }
            }
            if let Some((destination, source, output)) = dot_product_reference(&body) {
                for (j, row) in expected.iter_mut().enumerate() {
                    let xmm = probe_vectors::xmm_for(case, j);
                    row[9 + destination] = hardware_dot_product(xmm[destination], xmm[source], output)?;
                }
            }
            if expected.len()!=batches[i].len(){return Err(format!("original-x86 result count mismatch at {}",case["address"]));}
            if let Some((op,destination,control,source))=bmi_reference(&body){
                for (j,(row,input)) in expected.iter_mut().zip(&batches[i]).enumerate(){
                    let value=match source{
                        Some(slot)=>input.registers[slot],
                        None if memory=>bmi_memory_source(case,input,j)?,
                        None=>return Err("BMI memory operand without memory probe".into()),
                    };
                    let (value,flags)=hardware_bmi(op,value,input.registers[control])?;
                    let mask=if op==BmiReference::Bextr{0x841}else{0x8c1};
                    row[destination]=u128::from(value);
                    row[8]=(row[8]&!mask)|(u128::from(flags)&mask);
                }
            }
            NativeRows::from_reference(expected,case["sse"]==true,memory)
        })?;
    Ok(rows)
}

pub fn run(options:Options<'_>)->Result<Value> {
    run_inner(options,true)
}

fn run_inner(options:Options<'_>,persist:bool)->Result<Value> {
    let Options{image,cases,group,count,seed,output,unicorn}=options;
    if count==0 || cases.is_empty() || !ir_probe::valid_group(group){return Err("invalid probe inputs".into());}
    let memory=ir_probe::has_memory(group);
    let simd=ir_probe::is_simd(group);
    let inputs=probe_vectors::inputs(count,seed.unsigned_abs(),group=="shifts");
    let batches:Vec<_>=cases.iter().map(|case|
        if memory{inputs.iter().enumerate().map(|(i,input)|probe_vectors::memory_input(case,input,i)).collect()}
        else{inputs.clone()}).collect();
    fs::create_dir_all(output)?;
    // Reference execution needs neither the generated source nor its compiled
    // executable. Let it run while the native probe compiles and executes.
    let (actual,reference)=thread::scope(|scope|->Result<_>{
        let worker=scope.spawn(||reference_results(cases,&batches,unicorn,memory).map_err(|error|error.to_string()));
        let actual=native_results(cases,&batches,output,memory);
        let reference=worker.join().map_err(|_|"IR reference worker panicked")?;
        Ok((actual?,reference?))
    })?;
    let mut forms=BTreeMap::<String,Value>::new();
    let mut failures=Vec::new();
    let mut total_failed=0;
    let mut decoded = Vec::with_capacity(17 + MEMORY_SIZE);
    let mut decoded_reference = Vec::with_capacity(17 + MEMORY_SIZE);
    for (i,case) in cases.iter().enumerate() {
        let stats=forms.entry(case["form"].as_str().ok_or("missing form")?.to_owned())
            .or_insert_with(||json!({"instructions":0,"cases":0,"failed_cases":0}));
        stats["instructions"]=json!(stats["instructions"].as_u64().unwrap()+1);
        stats["cases"]=json!(stats["cases"].as_u64().unwrap()+count as u64);
        let expected=&reference[i];
        let mut first=None;
        let mut failed=0usize;
        if expected.stride != actual.stride || expected.bytes.len() / expected.stride != count ||
            expected.memory_bytes != actual.memory_bytes || expected.xmm_bytes != actual.xmm_bytes {
            return Err("reference/native result width mismatch".into());
        }
        for j in 0..count {
            let index = i * count + j;
            if actual.row_bytes(index) == expected.row_bytes(j) { continue; }
            actual.decode(index, &mut decoded);
            expected.decode(j, &mut decoded_reference);
            let got = decoded.as_slice();
            let want = decoded_reference.as_slice();
            let input=&batches[i][j];
            let differences=probe_vectors::differences(case,want,got,input);
            if differences.is_empty(){continue;}
            failed+=1;
            if first.is_none() {
                let mut row=json!({"initial_registers":input.registers,"initial_flags":input.flags,
                    "expected":want[..9].iter().map(|v|*v as u32).collect::<Vec<_>>(),
                    "actual":got[..9].iter().map(|v|*v as u32).collect::<Vec<_>>(),"differences":differences});
                let mut offset=9;
                if simd {
                    offset+=8;
                    row["initial_xmm"]=json!(probe_vectors::xmm_for(case,j).iter().map(|v|format!("{v:032x}")).collect::<Vec<_>>());
                    row["expected_xmm"]=json!(want[9..offset].iter().map(|v|format!("{v:032x}")).collect::<Vec<_>>());
                    row["actual_xmm"]=json!(got[9..offset].iter().map(|v|format!("{v:032x}")).collect::<Vec<_>>());
                }
                if memory {
                    row["initial_memory"]=json!(hex(&probe_vectors::memory_bytes(j)));
                    row["memory_differences"]=json!(want[offset..].iter().zip(&got[offset..]).enumerate()
                        .filter(|(_, (a,b))|a!=b).map(|(i,(a,b))|json!([MEMORY_BASE+i as u32,*a as u8,*b as u8])).collect::<Vec<_>>());
                }
                first=Some(row);
            }
        }
        if let Some(first)=first {
            let mut row=case.clone();
            row["failed_cases"]=json!(failed);
            row["first_divergence"]=first;
            failures.push(row);
            stats["failed_cases"]=json!(stats["failed_cases"].as_u64().unwrap()+failed as u64);
            total_failed+=failed;
        }
    }
    let total=cases.len()*count;
    let hardware_cases = hardware_alias_count(cases,count);
    if hardware_cases != 0 {
        println!("Reference: {hardware_cases} horizontal alias destinations checked on x86 hardware; remaining state checked with Unicorn");
    }
    let bmi_cases=hardware_bmi_count(cases,count);
    if bmi_cases!=0 {println!("Reference: {bmi_cases} BMI destinations and defined flags checked on x86 hardware; remaining state checked with Unicorn");}
    let extended_cases=hardware_extended_count(cases,count);
    if extended_cases!=0 {println!("Reference: {extended_cases} MULX/ADX cases checked with physical x86 scalar results and unchanged-state contracts");}
    let summary=json!({"selected_instruction_addresses":cases.len(),"instruction_forms":forms.len(),"executed_cases":total,
        "passed_cases":total-total_failed,"failed_cases":total_failed,"addresses_with_divergences":failures.len(),
        "failing_forms":forms.iter().filter(|(_,stats)|stats["failed_cases"]!=0).map(|(k,v)|(k,v)).collect::<BTreeMap<_,_>>()});
    let report=json!({"status":"bounded_native_ir_differential_probe","executable_sha256":format!("{:x}",Sha256::digest(image)),
        "group":group,"seed":seed,"hardware_horizontal_alias_cases":hardware_cases,"hardware_dot_product_cases":hardware_dot_count(cases,count),"hardware_bmi_cases":bmi_cases,"hardware_extended_integer_cases":extended_cases,"modeled_flags":FLAGS.into_iter().collect::<BTreeMap<_,_>>(),"register_order":REGISTERS,
        "memory_base":memory.then_some(MEMORY_BASE),"memory_size":if memory{MEMORY_SIZE}else{0},
        "summary":summary,"forms":forms,"selected_addresses":cases.iter().map(|row|&row["address"]).collect::<Vec<_>>(),"divergences":failures});
    if persist { write_report(&output.join("report.json"),&report)?; }
    Ok(report)
}

#[cfg(all(test,windows))]
mod tests {
    use super::*;
    use crate::{executable_gaps::Decoder,semantic,ir_probe};
    use std::path::PathBuf;

    fn case(body:&str,group:&str)->Value {
        let bytes=unhex(body).unwrap();
        let mut decoder=Decoder::with_details().unwrap();
        let insn=decoder.decode_detail(&bytes,0x401000).unwrap().unwrap_or_else(||panic!("cannot decode {body}"));
        let lines=semantic::translate(&insn,0x401000).unwrap_or_else(||panic!("missing translation for {group}: {body} ({})",insn.mnemonic));
        let lines:Vec<_>=lines.into_iter().map(Value::String).collect();
        ir_probe::candidate(&insn,0x401000,&bytes,&lines,group).unwrap_or_else(||panic!("probe rejected {group}: {body} ({} {})",insn.mnemonic,insn.operands_text))
    }

    fn check(group:&str,bodies:&[&str],count:usize,wrong:Option<(usize,&str)>){
        check_family(group, None, bodies, count, wrong);
    }

    fn check_family(group:&str,family:Option<&str>,bodies:&[&str],count:usize,wrong:Option<(usize,&str)>){
        let Some(dll)=std::env::var_os("UNICORN_DLL") else {
            eprintln!("Skipping Unicorn execution regression: set UNICORN_DLL");
            return;
        };
        let dll=PathBuf::from(dll);
        // Keep generated probe binaries across test runs, but execute both implementations fresh.
        let output=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-probe-cache").join(group);
        let output = family.map_or_else(|| output.clone(), |family| output.join(family));
        let _writer=crate::lock_output(&output).unwrap();
        let mut cases:Vec<_>=bodies.iter().map(|body|case(body,group)).collect();
        let execute=|cases:&[Value],variant:&str| {
            let directory=output.join(variant);
            run(Options{image:&[],cases,group,count,seed:81,output:&directory,unicorn:&dll}).unwrap()
        };
        let report=execute(&cases,"positive");
        assert_eq!(report["summary"]["failed_cases"],0,"{}; first divergence: {}; full report: {}",
            report["summary"],report["divergences"][0],crate::logging::path_text(&output.join("positive/report.json")));
        if let Some((i,difference))=wrong {
            if REGISTERS.contains(&difference){
                // Corrupt the requested register directly: a removed
                // instruction may first diverge only in flags on a zero input.
                cases[i]["lines"].as_array_mut().unwrap().push(json!(format!("r.{difference} ^= 1;")));
            }else{
                cases[i]["lines"]=json!([]);
            }
            let report=execute(&cases[i..i+1],"negative");
            assert!(report["summary"]["failed_cases"].as_u64().unwrap()>0);
            assert!(report["divergences"][0]["first_divergence"]["differences"].as_array().unwrap().iter().any(|v|v==difference),
                "negative control did not detect {difference}: {}",report["divergences"][0]);
        }
    }

    #[test]
    fn integer_execution_regression(){
        check("integer",&["86e0","86c4","87d8","6693","94","00d8","6601d8","01d8","80c0ff","83d0ff","80d4ff","18d8","6683d8ff","f6d0","f6d4","f6d8","f7d8","6639d8","6631d8","660dffff","29d8","6629d8",
            "f6e0","f6e4","f6e3","66f7e0","66f7e2","f7e0","f7e2","f7e3",
            "0f90c0","0f91c4","0f92c0","0f93c4","0f94c0","0f95c4","0f96c0","0f97c4",
            "0f98c0","0f99c4","0f9ac0","0f9bc4","0f9cc0","0f9dc4","0f9ec0","0f9fc4",
            "6698","98","6699","99","f5","f8","f9","0fc8","0fcf",
            "0f40c3","0f41c3","0f42c3","0f43c3","0f44c3","0f45c3","0f46c3","0f47c3",
            "0f48c3","0f49c3","0f4ac3","0f4bc3","0f4cc3","0f4dc3","0f4ec3","0f4fc3",
            "660f43c3","660f44c3","660f4fc3","f6e8","f6ec","f6eb","66f7e8","66f7eb",
            "660fafc3","666bc3ff","6669c30080","6bc3ff","69c300000080",
            "0fbcc3","0fbdc3","660fbcc3","660fbdc3","0fbcc0","660fbdc0",
            "0fa3d8","0fabd8","0fb3d8","0fbbd8","660fa3d8","660fabd8","660fb3d8","660fbbd8",
            "0fbae0ff","0fbae81f","0fbaf000","0fbaf820","660fbaf80f","660fbaf810","0fbbc0",
            "0fc0c4","0fc0e0","0fc0c0","0fc1d8","0fc1c0","660fc1d8",
            "0fb0dc","0fb0e3","0fb0c0","0fb1d8","0fb1c3","660fb1d8"],80,None);
    }

    #[test]
    fn bounded_x87_timer_sequences_match_original_execution(){
        // Use exact finite binary fractions and at most two occupied slots.
        // Compare both stored doubles, registers and memory; no extended-
        // precision, exception-state or arbitrary-depth claim is implied.
        let Some(dll)=std::env::var_os("UNICORN_DLL")else{return;};
        let dll=PathBuf::from(dll);
        let mut decoder=Decoder::with_details().unwrap();
        let mut cases=Vec::new();
        for denominator in [1i64,2,4,8,16,-2,-8,1024,1<<30]{
            let bits=denominator.to_le_bytes();
            let mut body=vec![0xdb,0xe3]; // FNINIT, reset reference FPU for each input.
            let mut first=vec![0xc7,0x03];
            first.extend_from_slice(&bits[..4]);
            let mut second=vec![0xc7,0x43,4];
            second.extend_from_slice(&bits[4..]);
            let instructions:Vec<&[u8]>=vec![&first,&second,&[0xdf,0x2b],&[0xd9,0xe8],&[0xde,0xf1],
                &[0xdd,0x5b,8],&[0xdf,0x2b],&[0xdc,0x4b,8],&[0xdd,0x5b,16]];
            let mut lines=Vec::new();
            for bytes in instructions{
                let pc=0x401000+body.len() as u64;
                let insn=decoder.decode_detail(bytes,pc).unwrap().unwrap();
                lines.extend(semantic::translate(&insn,pc).unwrap_or_else(||panic!("missing x87 sequence instruction {bytes:02x?}")));
                body.extend_from_slice(bytes);
            }
            cases.push(json!({"address":0x401000,"bytes":hex(&body),"form":"bounded x87 timer sequence",
                "mnemonic":"x87_sequence","x87_sequence":true,"memory":{"base":"ebx","index":null,"scale":1,
                    "disp":0,"stack":false,"aligned":false},"lines":lines}));
        }
        let output=PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test-probe-cache/x87-timer");
        let _writer=crate::lock_output(&output).unwrap();
        let report=run(Options{image:&[],cases:&cases,group:"memory",count:16,seed:81,output:&output,unicorn:&dll}).unwrap();
        assert_eq!(report["summary"]["failed_cases"],0,"first divergence: {}",report["divergences"][0]);
    }

    #[test]
    fn shift_execution_regression(){
        check("shifts",&["d1e0","d3e0","c1e020","c1e005","d1e8","d3e8","c1e81f","d1f8","d3f8","c1f801","0fa4d801","0fa4d805","0facd801","0facd81f","0facd820",
            "d1c0","d3c0","c1c020","c1c01f","d1c8","d3c8","c1c802","d1d0","d3d0","c1d020","c1d01f",
            "d1d8","d3d8","c1d81f","0fa5d8","0fadd8",
            "d0e0","d2e4","c0e008","c0e01f","d0e8","d2ec","c0e809","c0e820",
            "66d1e0","66d3e0","66c1e010","66c1e01f","66d1e8","66d3e8","66c1e811",
            "d0c0","d2c4","c0c008","c0c010","d0c8","d2cc","c0c809",
            "d0d0","d2d4","c0d009","c0d00a","d0d8","d2dc","c0d812",
            "66d1c0","66d3c8","66c1c010","66c1c811","66d1d0","66d3d8","66c1d011","66c1d812"],96,None);
    }

    #[test]
    fn memory_execution_regression(){
        check("memory",&["8b448bf0","88442404","6601442404","50","58","c9","8d448bf0","f623","66f723","f723","0f9303","0f9703","0f9c03","0f9f03","0f4303","0f4403","0f4503","0f4c03","0f4f03","660f4403","f62b","66f72b","660faf03",
            "d103","d10b","d113","d11b","0fbc03","0fbd03","660fbc03","660fbd03",
            "d023","d22b","66d123","66d32b","0fa503","0fad03",
            "0fba23ff","0fba2b20","0fba3300","0fba3b1f","660fba2b10","660fba3bff",
            "d003","d20b","d213","d21b","66d103","66d30b","66d313","66d31b"],40,Some((1,"memory")));
    }

    #[test]
    fn bmi_bit_operation_execution_regression() {
        check_family("integer",Some("bmi-bit-operations"),&[
            "c4e270f2c3","c4e270f2c0","c4e270f2c1",
            "c4e270f7c3","c4e270f7c0","c4e270f7c1",
            "c4e270f5c3","c4e270f5c0","c4e270f5c1",
            "c4e278f3db","c4e278f3d8","c4e278f3d3","c4e278f3d0",
            "c4e278f3cb","c4e278f3c8"
        ],80,Some((3,"eax")));
        check_family("memory",Some("bmi-bit-operations"),&[
            "c4e270f203","c4e270f703","c4e270f503",
            "c4e278f31b","c4e278f313","c4e278f30b"
        ],40,None);
    }

    #[test]
    fn bmi2_flag_preserving_shift_execution_regression() {
        check_family("integer",Some("bmi2-shifts"),&[
            "c4e37bf0c100","c4e37bf0c101","c4e37bf0c11f","c4e37bf0c120","c4e37bf0c0ff",
            "c4e271f7c3","c4e271f7c0","c4e271f7cb",
            "c4e273f7c3","c4e273f7c0","c4e273f7cb",
            "c4e272f7c3","c4e272f7c0","c4e272f7cb"
        ],80,None);
        check_family("memory",Some("bmi2-shifts"),&[
            "c4e37bf00300","c4e37bf0031f","c4e37bf003ff",
            "c4e271f703","c4e273f703","c4e272f703"
        ],40,None);
    }

    #[test]
    fn carryless_multiply_execution_regression() {
        check_family("sse",Some("carryless-multiply"),&[
            "660f3a44c100","660f3a44c101","660f3a44c110","660f3a44c111","660f3a44c1ff",
            "660f3a44c000","660f3a44c001","660f3a44c010","660f3a44c011","660f3a44c0ff",
            "660f3a440300","660f3a440301","660f3a440310","660f3a440311","660f3a4403ff"
        ],64,None);
    }

    #[test]
    fn register_indexed_memory_bits_execution_regression(){
        check_family("memory",Some("memory-bit-string"),&[
            "0fa30b","0fab0b","0fb30b","0fbb0b",
            "660fa30b","660fab0b","660fb30b","660fbb0b",
            "0fa3548b08","0fab548b08","0fb3548b08","0fbb548b08",
            "660fa3548b08","660fab548b08","660fb3548b08","660fbb548b08"
        ],72,None);
    }

    #[test]
    fn memory_exchange_execution_regression(){
        check_family("memory",Some("memory-exchange"),&[
            "0fc003","0fc023","0fc01b","660fc103","660fc11b","0fc103","0fc11b","0fc14808",
            "0fb003","0fb023","0fb01b","660fb103","660fb11b","0fb103","0fb11b","0fb14808"
        ],80,None);
    }

    #[test]
    fn cmpxchg8b_execution_regression(){
        check_family("memory",Some("cmpxchg8b"),&[
            "0fc70b","0fc709","0fc74808","0fc70a","0fc70c90","0fc74c2408"
        ],80,Some((0,"memory")));
    }

    #[test]
    fn mulx_and_adx_execution_regression() {
        check_family("integer", Some("mulx-adx"), &[
            "c4e273f6c3","c4e273f6c0","c4e273f6d3","c4e27bf6c3","c4e26bf6d2",
            "660f38f6c3","660f38f6c0","660f38f6d3",
            "f30f38f6c3","f30f38f6c0","f30f38f6d3"],80,None);
        check_family("memory", Some("mulx-adx"), &[
            "c4e273f603","c4e273f60b","c4e27bf64308",
            "660f38f603","660f38f60b","f30f38f603","f30f38f60b"],40,None);
    }

    #[test]
    fn parallel_bit_deposit_extract_execution_regression() {
        check_family("integer", Some("bit-deposit-extract"), &[
            "c4e273f5c1","c4e273f5c0","c4e273f5d3","c4e273f5c9",
            "c4e272f5c1","c4e272f5c0","c4e272f5d3","c4e272f5c9"], 80, None);
        check_family("memory", Some("bit-deposit-extract"), &[
            "c4e273f503","c4e273f50b","c4e273f54308",
            "c4e272f503","c4e272f50b","c4e272f54308"], 40, None);
    }

    #[test]
    fn crc32c_and_nontemporal_store_execution_regression() {
        check_family("integer", Some("crc32c"), &[
            "f20f38f0c1","f20f38f0c0","f20f38f0c4","f20f38f0e3",
            "66f20f38f1c1","66f20f38f1c0","66f20f38f1d3",
            "f20f38f1c1","f20f38f1c0","f20f38f1d3"], 80, None);
        check_family("memory", Some("crc32c-and-movnti"), &[
            "f20f38f003","f20f38f00b","66f20f38f103","66f20f38f10b",
            "f20f38f103","f20f38f10b","0fc303","0fc30b","0fc35308"], 40, None);
    }

    #[test]
    fn bit_count_and_big_endian_execution_regression() {
        // Keep new families independent so an added instruction does not
        // rebuild the large existing integer and memory regression binaries.
        check_family("integer", Some("bit-counts"), &[
            "f30fb8c1", "f30fb8c0", "f30fb8d3", "66f30fb8c1", "66f30fb8c0", "66f30fb8d3",
            "f30fbdc1", "f30fbdc0", "f30fbdd3", "66f30fbdc1", "66f30fbdc0", "66f30fbdd3",
            "f30fbcc1", "f30fbcc0", "f30fbcd3", "66f30fbcc1", "66f30fbcc0", "66f30fbcd3"], 80, None);
        check_family("memory", Some("bit-counts-and-movbe"), &[
            "f30fb803", "f30fb80b", "66f30fb803", "66f30fb80b", "f30fbd03",
            "f30fbd0b", "66f30fbd03", "66f30fbd0b", "f30fbc03", "f30fbc0b",
            "66f30fbc03", "66f30fbc0b", "0f38f003", "0f38f00b", "660f38f003",
            "660f38f00b", "0f38f103", "0f38f10b", "660f38f103", "660f38f10b"], 40, None);
    }

    #[test]
    fn stack_aliasing_execution_regression(){
        check("stack",&["54","5c","ff3424","8f0424","8f442404","8f4424fc","6650","6658","666aff","66c9","66ff3424","668f0424"],64,None);
    }

    #[test]
    fn scalar_string_comparison_execution_regression(){
        check_family("strings",Some("scalar-comparisons"),&[
            "a6","66a7","a7","f3a6","f366a7","f3a7","f2a6","f266a7","f2a7",
            "ae","66af","af","f3ae","f366af","f3af","f266af","f2af",
            "66f3a7","66f2af"
        ],72,None);
    }

    #[test]
    fn scalar_string_transfer_execution_regression(){
        check_family("strings",Some("scalar-transfers"),&[
            "ac","66ad","ad","f3ac","f366ad","f3ad",
            "aa","66ab","f3aa","f366ab",
            "a4","66a5","a5","f3a4","f366a5",
            "66f3ad","66f3ab","66f3a5"
        ],72,None);
    }

    #[test]
    fn repeated_string_execution_regression(){
        check("strings",&["f2ae","f3ab","f3a5","ab"],72,Some((1,"memory")));
    }

    #[test]
    fn sse_float_predicate_execution_regression() {
        check_family("sse-float", Some("predicates"), &[
            "0fc2c100", "0fc2c101", "0fc2c102", "0fc2c103", "0fc2c104", "0fc2c105", "0fc2c106", "0fc2c107",
            "0fc2c000", "0fc2c001", "0fc2c002", "0fc2c003", "0fc2c004", "0fc2c005", "0fc2c006", "0fc2c007",
            "0fc2d300", "0fc2d301", "0fc2d302", "0fc2d303", "0fc2d304", "0fc2d305", "0fc2d306", "0fc2d307",
            "660fc2c100", "660fc2c101", "660fc2c102", "660fc2c103", "660fc2c104", "660fc2c105", "660fc2c106", "660fc2c107",
            "660fc2c000", "660fc2c001", "660fc2c002", "660fc2c003", "660fc2c004", "660fc2c005", "660fc2c006", "660fc2c007",
            "660fc2d300", "660fc2d301", "660fc2d302", "660fc2d303", "660fc2d304", "660fc2d305", "660fc2d306", "660fc2d307",
            "f30fc2c100", "f30fc2c101", "f30fc2c102", "f30fc2c103", "f30fc2c104", "f30fc2c105", "f30fc2c106", "f30fc2c107",
            "f30fc2c000", "f30fc2c001", "f30fc2c002", "f30fc2c003", "f30fc2c004", "f30fc2c005", "f30fc2c006", "f30fc2c007",
            "f30fc2d300", "f30fc2d301", "f30fc2d302", "f30fc2d303", "f30fc2d304", "f30fc2d305", "f30fc2d306", "f30fc2d307",
            "f20fc2c100", "f20fc2c101", "f20fc2c102", "f20fc2c103", "f20fc2c104", "f20fc2c105", "f20fc2c106", "f20fc2c107",
            "f20fc2c000", "f20fc2c001", "f20fc2c002", "f20fc2c003", "f20fc2c004", "f20fc2c005", "f20fc2c006", "f20fc2c007",
            "f20fc2d300", "f20fc2d301", "f20fc2d302", "f20fc2d303", "f20fc2d304", "f20fc2d305", "f20fc2d306", "f20fc2d307"], 64, None);
    }

    #[test]
    fn sse_float_execution_regression(){
        check("sse-float",&["f30f58c1","f30f5cc1","f30f59c1","f30f5ec1","f30f51c1","0f58c1","0f5cc1","0f59c1","0f5ec1","0f2fc1",
            "f20f58c1", "f20f58c0", "f20f58d3", "f20f59c1", "f20f59c0", "f20f59d3", "f20f5cc1", "f20f5cc0", "f20f5cd3", "f20f5ec1",
            "f20f5ec0", "f20f5ed3", "f20f51c1", "f20f51c0", "f20f51d3", "660f58c1", "660f58c0", "660f58d3", "660f59c1", "660f59c0",
            "660f59d3", "660f5cc1", "660f5cc0", "660f5cd3", "660f5ec1", "660f5ec0", "660f5ed3", "660f51c1", "660f51c0", "660f51d3",
            "660f2ec1", "660f2ec0", "660f2fc1", "660f2fc0", "0f51c1", "0f51c0", "0f2ec1", "0f2ec0",
            "f30f5dc1", "f30f5dc8", "f30f5dc0", "f30f5dd3", "f30f5fc1", "f30f5fc8", "f30f5fc0", "f30f5fd3",
            "f20f5dc1", "f20f5dc8", "f20f5dc0", "f20f5dd3", "f20f5fc1", "f20f5fc8", "f20f5fc0", "f20f5fd3",
            "660f5dc1", "660f5dc8", "660f5dc0", "660f5dd3", "660f5fc1", "660f5fc8", "660f5fc0", "660f5fd3",
            "0f5dc1", "0f5dc8", "0f5dc0", "0f5dd3", "0f5fc1", "0f5fc8", "0f5fc0", "0f5fd3",
            "f30f2ac1", "f30f2ac8", "f30f2ac0", "f30f2ad3", "f20f2ac1", "f20f2ac8", "f20f2ac0", "f20f2ad3",
            "f30f5ac1", "f30f5ac8", "f30f5ac0", "f30f5ad3", "f20f5ac1", "f20f5ac8", "f20f5ac0", "f20f5ad3",
            "660f5ac1", "660f5ac8", "660f5ac0", "660f5ad3", "0f5ac1", "0f5ac8", "0f5ac0", "0f5ad3",
            "f30fe6c1", "f30fe6c8", "f30fe6c0", "f30fe6d3", "0f5bc1", "0f5bc8", "0f5bc0", "0f5bd3",
            "f20fd0c1", "f20fd0c8", "f20fd0c0", "f20fd0d3", "660fd0c1", "660fd0c8", "660fd0c0", "660fd0d3",
            "f30f2cc1", "f30f2cc8", "f30f2cc0", "f30f2cd3", "f20f2cc1", "f20f2cc8", "f20f2cc0", "f20f2cd3",
            "f30f2dc1", "f30f2dc8", "f30f2dc0", "f30f2dd3", "f20f2dc1", "f20f2dc8", "f20f2dc0", "f20f2dd3",
            "f30f5bc1", "f30f5bc8", "f30f5bc0", "f30f5bd3", "660f5bc1", "660f5bc8", "660f5bc0", "660f5bd3",
            "660fe6c1", "660fe6c8", "660fe6c0", "660fe6d3", "f20fe6c1", "f20fe6c8", "f20fe6c0", "f20fe6d3",
            "f20f7cc1", "f20f7cc8", "f20f7cc0", "f20f7cd3",
            "f20f7dc1", "f20f7dc8", "f20f7dc0", "f20f7dd3",
            "660f7cc1", "660f7cc8", "660f7cc0", "660f7cd3",
            "660f7dc1", "660f7dc8", "660f7dc0", "660f7dd3",
            "660f3a08c100", "660f3a08c101", "660f3a08c102", "660f3a08c103", "660f3a08c108", "660f3a08c109",
            "660f3a08c10a", "660f3a08c10b", "660f3a08c000", "660f3a08c001", "660f3a08c002", "660f3a08c003",
            "660f3a09c100", "660f3a09c101", "660f3a09c102", "660f3a09c103", "660f3a09c108", "660f3a09c109",
            "660f3a09c10a", "660f3a09c10b", "660f3a09c000", "660f3a09c001", "660f3a09c002", "660f3a09c003",
            "660f3a0ac100", "660f3a0ac101", "660f3a0ac102", "660f3a0ac103", "660f3a0ac108", "660f3a0ac109",
            "660f3a0ac10a", "660f3a0ac10b", "660f3a0ac000", "660f3a0ac001", "660f3a0ac002", "660f3a0ac003",
            "660f3a0bc100", "660f3a0bc101", "660f3a0bc102", "660f3a0bc103", "660f3a0bc108", "660f3a0bc109",
            "660f3a0bc10a", "660f3a0bc10b", "660f3a0bc000", "660f3a0bc001", "660f3a0bc002", "660f3a0bc003",
            "660f3a40c100", "660f3a40c1ff", "660f3a40c1f0", "660f3a40c10f", "660f3a40c151", "660f3a40c1a2",
            "660f3a40c131", "660f3a40c1c3", "660f3a40c111", "660f3a40c122", "660f3a40c144", "660f3a40c188",
            "660f3a40c000", "660f3a40c0ff", "660f3a40c0f0", "660f3a40c00f", "660f3a40c051", "660f3a40c0a2",
            "660f3a40c031", "660f3a40c0c3", "660f3a40c011", "660f3a40c022", "660f3a40c044", "660f3a40c088",
            "660f3a40d300", "660f3a40d3ff", "660f3a40d3f0", "660f3a40d30f", "660f3a40d351", "660f3a40d3a2",
            "660f3a40d331", "660f3a40d3c3", "660f3a40d311", "660f3a40d322", "660f3a40d344", "660f3a40d388",
            "660f3a41c100", "660f3a41c1ff", "660f3a41c1f0", "660f3a41c10f", "660f3a41c151", "660f3a41c1a2",
            "660f3a41c131", "660f3a41c1c3", "660f3a41c111", "660f3a41c122", "660f3a41c144", "660f3a41c188",
            "660f3a41c000", "660f3a41c0ff", "660f3a41c0f0", "660f3a41c00f", "660f3a41c051", "660f3a41c0a2",
            "660f3a41c031", "660f3a41c0c3", "660f3a41c011", "660f3a41c022", "660f3a41c044", "660f3a41c088",
            "660f3a41d300", "660f3a41d3ff", "660f3a41d3f0", "660f3a41d30f", "660f3a41d351", "660f3a41d3a2",
            "660f3a41d331", "660f3a41d3c3", "660f3a41d311", "660f3a41d322", "660f3a41d344", "660f3a41d388"],64,Some((0,"xmm0")));
    }

    #[test]
    fn sse_execution_regression(){
        check("sse",&["0f28c1","0f57c0","0fc6c11b","0f14c1","0f54c1","0f2800","0f2900","f30f1000","f30f1100","f30f7ec1","660f1200","660f124304","660f1300","f20f1000","f30f7e00",
            "660fdbc1","660fdfc1","660febc1","660fefc1","660f54c1","660f55c1","660f56c1",
            "0f55c1","0f56c1","0f57c1","660ffcc1","660ffdc1","660ffec1","660fd4c1",
            "660ff8c1","660ff9c1","660ffac1","660ffbc1",
            "660f74c1","660f75c1","660f76c1","660f64c1","660f65c1","660f66c1",
            "660f6ec0","660f7ec0","660fd7c0","660ffc03","660f6503","660f6e03","660f7e03",
            "660ffcc0","660f76c0","660f64c0",
            "660ff1c1","660ff2c1","660ff3c1","660fd1c1","660fd2c1","660fd3c1","660fe1c1","660fe2c1",
            "660f71f000","660f71f010","660f71f0ff","660f72f01f","660f72f020","660f73f03f","660f73f040",
            "660f71d00f","660f71e010","660f72e0ff","660f73d03f","660f73f80f","660f73f810","660f73d80f","660f73d810",
            "660f70c11b","f20f70c100","f30f70c1ff","660f70031b","f20f7003e4","f30f70031b",
            "660f60c1","660f61c1","660f62c1","660f6cc1","660f68c1","660f69c1","660f6ac1","660f6dc1",
            "660f6003","660f6d03","0f15c1","660f14c1","660f15c1","0f1403","0f50c0","660f50c0",
            "660ff103","660fe203","660ff1c0","660ff2ca","660fd3d3","660fe2f7",
            "660fecc1","660fedc1","660fdcc1","660fddc1","660fe8c1","660fe9c1","660fd8c1","660fd9c1",
            "660fdac1","660fdec1","660feac1","660feec1","660fe0c1","660fe3c1","660fd5c1","660fe5c1","660fe4c1",
            "660ff4c1","660ff5c1","660f63c1","660f6bc1","660f67c1",
            "660fec03","660fdd03","660fe503","660ff403","660ff503","660f6303","660f6703",
            "660fecc0","660ff5c0","660f6bc0",
            "660ff6c1","660ff603","660ff6c0","660fc4c0ff","660fc4c003","660fc40303",
            "660fc5c108","660fc5c107","660f6fd1","f30f6fd1","f30f6f13","f30f7f13","660f7f13",
            "660f10d1","660f1013","660f1113","660f28d1","660f2913","0f10d1","0f1113",
            "f30f10c1","f30f11d1","f30f10c0","f20f10d1","f20f11d1","f20f10c0","f20f1013","f20f1113",
            "660f1213","660f1313","0f1203","0f1303","0f1603","0f1703","660f1603","660f1703",
            "0f12c1","0f12c0","0f16c1","0f16c0","660fc6c100","660fc6c101","660fc6c102","660fc6c1ff","660fc6c003","660fc60302","0fc6031b",
            "f20f12c1","f20f1203","f30f12c1","f30f1203","f30f16c1","f30f1603",
            "660f381cc1","660f381dc1","660f381ec1","660f381c03","660f381d03","660f381e03",
            "660f381cc0","660f381dc0","660f381ec0","660f3800c1","660f380003","660f3800c0",
            "660f3a0fc100","660f3a0fc101","660f3a0fc10f","660f3a0fc110","660f3a0fc111","660f3a0fc11f","660f3a0fc120","660f3a0fc1ff",
            "660f3a0fc008","660f3a0f0308","660f3a0f0310","660f3a0f0320",
            "660f3801c1","660f380103","660f3801c0","660f3802c1","660f380203","660f3802c0","660f3803c1","660f380303","660f3803c0","660f3804c1","660f380403","660f3804c0",
            "660f3805c1","660f380503","660f3805c0","660f3806c1","660f380603","660f3806c0","660f3807c1","660f380703","660f3807c0","660f3808c1","660f380803","660f3808c0",
            "660f3809c1","660f380903","660f3809c0","660f380ac1","660f380a03","660f380ac0","660f380bc1","660f380b03","660f380bc0",
            "660f3828c1","660f382803","660f3828c0","660f3838c1","660f383803","660f3838c0","660f3839c1","660f383903","660f3839c0","660f383ac1","660f383a03","660f383ac0",
            "660f383bc1","660f383b03","660f383bc0","660f383cc1","660f383c03","660f383cc0","660f383dc1","660f383d03","660f383dc0","660f383ec1","660f383e03","660f383ec0",
            "660f383fc1","660f383f03","660f383fc0","660f3840c1","660f384003","660f3840c0",
            "660f3829c1","660f382903","660f3829c0","660f382bc1","660f382b03","660f382bc0","660f3837c1","660f383703","660f3837c0",
            "660f3a0cc100","660f3a0cc101","660f3a0cc155","660f3a0cc1ff","660f3a0c0355","660f3a0c03ff","660f3a0cc055",
            "660f3a0dc100","660f3a0dc101","660f3a0dc155","660f3a0dc1ff","660f3a0d0355","660f3a0d03ff","660f3a0dc055",
            "660f3a0ec100","660f3a0ec101","660f3a0ec155","660f3a0ec1ff","660f3a0e0355","660f3a0e03ff","660f3a0ec055",
            "660f3820c1","660f382003","660f3820c0","660f3821c1","660f382103","660f3821c0","660f3822c1","660f382203","660f3822c0","660f3823c1","660f382303","660f3823c0",
            "660f3824c1","660f382403","660f3824c0","660f3825c1","660f382503","660f3825c0","660f3830c1","660f383003","660f3830c0","660f3831c1","660f383103","660f3831c0",
            "660f3832c1","660f383203","660f3832c0","660f3833c1","660f383303","660f3833c0","660f3834c1","660f383403","660f3834c0","660f3835c1","660f383503","660f3835c0",
            "660f3810c1", "660f3810c8", "660f3810c0", "660f381003", "660f38100b",
            "660f3814c1", "660f3814c8", "660f3814c0", "660f381403", "660f38140b",
            "660f3815c1", "660f3815c8", "660f3815c0", "660f381503", "660f38150b",
            "660f3817c1", "660f3817c8", "660f3817c0", "660f381703", "660f38170b",
            "660f3841c1", "660f3841c8", "660f3841c0", "660f384103", "660f38410b",
            "660f3a14c100", "660f3a14c1ff", "660f3a14c055", "660f3a140300", "660f3a1403ff", "660f3a140355",
            "660f3a15c100", "660f3a15c1ff", "660f3a15c055", "660f3a150300", "660f3a1503ff", "660f3a150355",
            "660f3a16c100", "660f3a16c1ff", "660f3a16c055", "660f3a160300", "660f3a1603ff", "660f3a160355",
            "660f3a17c100", "660f3a17c1ff", "660f3a17c055", "660f3a170300", "660f3a1703ff", "660f3a170355",
            "660f3a20c100", "660f3a20c1ff", "660f3a20c055", "660f3a200300", "660f3a2003ff", "660f3a200355",
            "660f3a21c100", "660f3a21c1ff", "660f3a21c055", "660f3a210300", "660f3a2103ff", "660f3a210355",
            "660f3a22c100", "660f3a22c1ff", "660f3a22c055", "660f3a220300", "660f3a2203ff", "660f3a220355",
            "660f3a42c100", "660f3a42c000", "660f3a420300", "660f3a42c101", "660f3a42c001", "660f3a420301", "660f3a42c102", "660f3a42c002",
            "660f3a420302", "660f3a42c103", "660f3a42c003", "660f3a420303", "660f3a42c104", "660f3a42c004", "660f3a420304", "660f3a42c105",
            "660f3a42c005", "660f3a420305", "660f3a42c106", "660f3a42c006", "660f3a420306", "660f3a42c107", "660f3a42c007", "660f3a420307",
            "660f3a42c1ff", "660f3a4203ff", "f20ff003", "f20ff00b", "f20ff013", "660f382a03", "660f382a0b", "660f382a13",
            "0f2b03", "0f2b0b", "0f2b13", "660f2b03", "660f2b0b", "660f2b13", "660fe703", "660fe70b",
            "660fe713"],64,Some((0,"xmm0")));
    }
}
