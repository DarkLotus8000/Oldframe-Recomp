use oldframe_tools::{remill_bridge_build::{self,Inputs as BuildInputs},remill_bridge_select::{self,Inputs as SelectionInputs},
    remill_bridge_run,remill_compile,write_report};
use serde_json::{json,Value};
use std::{env,fs,path::{Path,PathBuf},process::Command,time::Instant};

fn read(path:&Path)->Result<Value,Box<dyn std::error::Error>>{Ok(serde_json::from_slice(&fs::read(path)?)?)}

// A targeted leaf uses only the tool paths from the previous inventories.
// Deserialize the required fields without allocating all unrelated entries.
fn leaf_object_tools(bytes:&[u8])->serde_json::Result<Value>{
    #[derive(serde::Deserialize)]
    struct Tools{executable_sha256:Value,llc:Value,llvm_nm:Value}
    let Tools{executable_sha256,llc,llvm_nm}=serde_json::from_slice(bytes)?;
    Ok(json!({"executable_sha256":executable_sha256,"llc":llc,"llvm_nm":llvm_nm}))
}

fn leaf_audit_tools(bytes:&[u8])->serde_json::Result<Value>{
    #[derive(serde::Deserialize)]
    struct Summary{llvm_opt:Value}
    #[derive(serde::Deserialize)]
    struct Tools{executable_sha256:Value,summary:Summary}
    let Tools{executable_sha256,summary}=serde_json::from_slice(bytes)?;
    Ok(json!({"executable_sha256":executable_sha256,"summary":{"llvm_opt":summary.llvm_opt}}))
}

fn comparable(mut value:Value)->Value{
    value.as_object_mut().unwrap().remove("elapsed_seconds");
    // Synthetic objects live in separate output roots for the parity run.
    if let Some(rows)=value["results"].as_array_mut(){
        for row in rows{
            if matches!(row["kind"].as_str(),Some("synthetic"|"synthetic_call"|"native_leaf_call")){
                row["object"]=json!("<synthetic object>");
            }
        }
    }
    value
}

// Require the same guest blocks and full case counts in both host runs.
// The native object paths and symbol decorations deliberately differ.
fn native_comparison_counts(reference:&[Value],native:&[Value],count:usize)->Result<(u64,u64),Box<dyn std::error::Error>>{
    if reference.is_empty()||reference.len()!=native.len(){return Err("incomplete native x64 comparison inventory".into());}
    let(mut passed,mut failed)=(0u64,0u64);
    for (x86,x64) in reference.iter().zip(native){
        for field in ["kind","start","end","entry","body","native_leaf","native_leaf_bytes","indexed_owner","instruction_addresses","arithmetic_forms","memory_forms","memory_operand","memory_arithmetic","complete_indexed_block","bitwise_memory_normalization"]{
            if x86[field]!=x64[field]{return Err(format!("native x64 comparison identity mismatch: {field}").into());}
        }
        let p=x64["passed"].as_u64().ok_or("missing native passed count")?;
        let f=x64["failed"].as_u64().ok_or("missing native failed count")?;
        let reference_count=x86["passed"].as_u64().zip(x86["failed"].as_u64())
            .and_then(|(passed,failed)|passed.checked_add(failed));
        if x86["cases"]!=count||reference_count!=Some(count as u64)||
            x64["cases"]!=count||p.checked_add(f)!=Some(count as u64){
            return Err("incomplete native x64 comparison inventory".into());
        }
        passed=passed.checked_add(p).ok_or("native passed count overflow")?;
        failed=failed.checked_add(f).ok_or("native failed count overflow")?;
    }
    Ok((passed,failed))
}

fn print_divergences(host:&str,rows:&[Value]){
    for row in rows.iter().filter(|row|row["failed"].as_u64().unwrap_or(0)!=0){
        let diff=&row["first_divergence"];
        oldframe_tools::logging::error(format!("{host} bridge divergence; {}; bytes {}; {} failed; case {}; {}",
            row["start"],row["body"],row["failed"],diff["case"],
            diff["differences"]));
    }
}

fn run()->Result<bool,Box<dyn std::error::Error>>{
    let started=Instant::now();
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut objects=oldframe_tools::logging::native_path("target/remill-objects/manifest.json");
    let mut audit=oldframe_tools::logging::native_path("target/remill-audit.json");
    let mut bitcode=oldframe_tools::logging::native_path("target/remill-frontier");
    let mut ir=oldframe_tools::logging::native_path("target/translation-ir");
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut root=PathBuf::from(r"C:\Tools\remill");
    let mut output=oldframe_tools::logging::native_path("target/remill-bridge-probe");
    let mut unicorn=env::var_os("UNICORN_DLL").map(PathBuf::from);
    let (mut clang,mut reference)=(None,None);
    let(mut count,mut limit,mut leaves,mut callers)=(64,32,8,16);
    let mut build_only=false;
    let mut x64_experimental=false;
    let mut prepare_production=false;
    let mut expand_arithmetic=false;
    let mut original_prefixes=24usize;
    let mut memory_prefixes=0usize;
    let mut memory_arithmetic_prefixes=0usize;
    let mut register_blocks=0usize;
    let mut memory_blocks=0usize;
    let mut leaf=None;
    let mut explicit_output=false;
    while let Some(flag)=args.next(){
        if flag=="--build-only"{build_only=true;continue;}
        if flag=="--x64-experimental"{x64_experimental=true;continue;}
        if flag=="--prepare-production"{prepare_production=true;continue;}
        if flag=="--expand-register-arithmetic"{expand_arithmetic=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str(){
            Some("--objects")=>objects=value.into(),Some("--audit")=>audit=value.into(),
            Some("--bitcode-dir")=>bitcode=value.into(),Some("--ir")=>ir=value.into(),Some("--analysis-index")=>index=value.into(),
            Some("--remill-root")=>root=value.into(),Some("--output")=>{output=value.into();explicit_output=true;},
            Some("--clang")=>clang=Some(PathBuf::from(value)),Some("--unicorn")=>unicorn=Some(PathBuf::from(value)),
            Some("--compare")=>reference=Some(PathBuf::from(value)),
            Some("--leaf")=>leaf=Some(oldframe_tools::discovery_frontier::address(value.to_str().ok_or("invalid leaf address")?)?),
            Some("--limit")=>limit=value.to_str().ok_or("invalid limit")?.parse()?,
            Some("--original-prefixes")=>original_prefixes=value.to_str().ok_or("invalid prefix count")?.parse()?,
            Some("--memory-prefixes")=>memory_prefixes=value.to_str().ok_or("invalid memory prefix count")?.parse()?,
            Some("--memory-blocks")=>memory_blocks=value.to_str().ok_or("invalid memory block count")?.parse()?,
            Some("--register-blocks")=>register_blocks=value.to_str().ok_or("invalid register block count")?.parse()?,
            Some("--memory-arithmetic-prefixes")=>memory_arithmetic_prefixes=value.to_str().ok_or("invalid memory arithmetic prefix count")?.parse()?,
            Some("--native-leaves")=>leaves=value.to_str().ok_or("invalid leaf count")?.parse()?,
            Some("--original-callers")=>callers=value.to_str().ok_or("invalid caller count")?.parse()?,
            Some("--cases")=>count=value.to_str().ok_or("invalid case count")?.parse()?,
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    if x64_experimental&&(build_only||reference.is_some()){return Err("--x64-experimental requires differential execution, not build-only or historical comparison".into());}
    if expand_arithmetic&&(!x64_experimental||leaf.is_some()){
        return Err("--expand-register-arithmetic requires a non-targeted --x64-experimental run".into());
    }
    if (memory_prefixes!=0||memory_arithmetic_prefixes!=0||register_blocks!=0||memory_blocks!=0)&&!expand_arithmetic{return Err("original block and memory prefix options require --expand-register-arithmetic".into());}
    if expand_arithmetic&&!explicit_output{output=oldframe_tools::logging::native_path("target/remill-bridge-expanded");}
    if let Some(root)=leaf{
        if reference.is_some(){return Err("targeted leaf verification does not use a historical report".into());}
        if !explicit_output{output=PathBuf::from(format!("target/remill-bridge-leaf-{root:x}"));}
    }
    let native_report_name=if expand_arithmetic{"x64-expanded-report.json"}else{"report.json"};
    if count==0{return Err("case count must be positive".into());}
    if prepare_production{
        if !x64_experimental||!expand_arithmetic||register_blocks==0||count<256{
            return Err("--prepare-production requires expanded AMD64 verification, complete register blocks and at least 256 cases".into());
        }
        if explicit_output{return Err("--prepare-production uses the default expanded output directory; omit --output".into());}
    }
    if build_only&&reference.is_some(){return Err("--compare requires execution, not --build-only".into());}
    let _writer=oldframe_tools::lock_output(&output)?;
    if prepare_production{
        let table=output.join("x64-experimental/production-register/blocks.rs");
        if table.exists(){fs::remove_file(table)?;}
    }
    let expected=reference.as_deref().map(read).transpose()?;
    let image=fs::read(installation.join("Warframe.exe"))?;
    let executable_sha256=x64_experimental.then(||oldframe_tools::production_admission::digest(&image));
    if x64_experimental{
        let directory=output.join("x64-experimental");
        fs::create_dir_all(&directory)?;
        write_report(&directory.join(native_report_name),&json!({"target":"x86_64-pc-windows-msvc","guest_address_bits":32,
            "status":"pending_reference_build_or_execution","production_admitted":false,
            "executable_sha256":executable_sha256,"requested_leaf":leaf.map(|pc|format!("{pc:#x}")),
            "cases_per_block":count}))?;
    }
    let inputs=oldframe_tools::ir_generation_cache::parallel_map(&[0,1,2],oldframe_tools::available_workers(),|kind|{
        let result=match kind{
            0=>oldframe_tools::ir_probe::checked_manifest(&image,&ir,&index).map_err(|error|error.to_string()),
            1=>fs::read(&objects).map_err(|error|error.to_string()).and_then(|bytes|
                (if leaf.is_some(){leaf_object_tools(&bytes)}else{oldframe_tools::object_report_view(&bytes)})
                    .map_err(|error|error.to_string())),
            _=>fs::read(&audit).map_err(|error|error.to_string()).and_then(|bytes|
                (if leaf.is_some(){leaf_audit_tools(&bytes)}else{oldframe_tools::bridge_audit_view(&bytes)})
                    .map_err(|error|error.to_string())),
        };
        result
    })?;
    let [ir_manifest,object_report,audit_report]:[Value;3]=inputs.try_into().map_err(|_|"incomplete bridge input inventory")?;
    let selection_started=Instant::now();
    let mut selection=if let Some(root)=leaf{
        if object_report["executable_sha256"]!=ir_manifest["executable_sha256"]||
            audit_report["executable_sha256"]!=ir_manifest["executable_sha256"]{
            return Err("targeted leaf tool inventories belong to a different executable".into());
        }
        remill_bridge_select::select_leaf(&image,&ir,root)?
    }else{
        remill_bridge_select::select_with_register_arithmetic(SelectionInputs{image:&image,objects:&object_report,audit:&audit_report,
            object_dir:objects.parent().unwrap_or(Path::new(".")),bitcode_dir:&bitcode,ir:&ir,limit,native_leaves:leaves,original_callers:callers},expand_arithmetic)?
    };
    if expand_arithmetic{
        let bytes=fs::read(&index)?;
        if ir_manifest["analysis_index_sha256"]!=oldframe_tools::production_admission::digest(&bytes){
            return Err("original prefix index identity mismatch".into());
        }
        let analysis:oldframe_tools::coverage::Index=serde_json::from_slice(&bytes)?;
        if register_blocks!=0{
            let blocks=if prepare_production{
                let startup=read(Path::new("target/startup-discovery.json"))?;
                if startup["executable_sha256"]!=executable_sha256.as_deref().unwrap_or("")||
                    startup["analysis_index_sha256"]!=ir_manifest["analysis_index_sha256"]{
                    return Err("production startup discovery identity mismatch".into());
                }
                let addresses:std::collections::BTreeSet<u64>=serde_json::from_value(startup["production_instruction_addresses"].clone())
                    .map_err(|_|"missing production instruction inventory; regenerate startup first")?;
                remill_bridge_select::select_production_register_blocks(&image,&analysis,&selection,register_blocks,&addresses)?
            }else{remill_bridge_select::select_original_register_blocks(&image,&analysis,&selection,register_blocks)?};
            println!("Bridge complete indexed register blocks: {} selected; {} requested",blocks.len(),register_blocks);
            if blocks.is_empty(){return Err("no complete indexed register fallthrough blocks found".into());}
            selection["original_prefixes"]=json!(blocks);
        }else{selection["original_prefixes"]=json!([]);}
        if memory_blocks!=0{
            let blocks=remill_bridge_select::select_original_memory_blocks(&image,&analysis,&selection,memory_blocks)?;
            println!("Bridge complete indexed scalar-memory blocks: {} selected; {} requested",blocks.len(),memory_blocks);
            if blocks.is_empty(){return Err("no complete indexed scalar-memory fallthrough blocks found".into());}
            selection["original_prefixes"].as_array_mut().unwrap().extend(blocks);
        }
        let prefixes=remill_bridge_select::select_original_prefixes(&image,&analysis,&selection,original_prefixes)?;
        println!("Bridge original prefixes: {} selected; {} requested",prefixes.len(),original_prefixes);
        if original_prefixes!=0&&prefixes.is_empty(){return Err("no exact indexed arithmetic prefixes found".into());}
        selection["original_prefixes"].as_array_mut().unwrap().extend(prefixes);
        if memory_prefixes!=0{
            let memory=remill_bridge_select::select_original_memory_prefixes(&image,&analysis,&selection,memory_prefixes)?;
            println!("Bridge original memory prefixes: {} selected; {} requested",memory.len(),memory_prefixes);
            if memory.is_empty(){return Err("no exact indexed memory prefixes found".into());}
            selection["original_prefixes"].as_array_mut().unwrap().extend(memory);
        }
        if memory_arithmetic_prefixes!=0{
            let memory=remill_bridge_select::select_original_memory_arithmetic_prefixes(&image,&analysis,&selection,memory_arithmetic_prefixes)?;
            println!("Bridge original memory arithmetic prefixes: {} selected; {} requested",memory.len(),memory_arithmetic_prefixes);
            if memory.is_empty(){return Err("no exact indexed memory arithmetic prefixes found".into());}
            selection["original_prefixes"].as_array_mut().unwrap().extend(memory);
        }
        println!("Bridge standalone selection: {}",selection["existing_selection"]);
        println!("Bridge original caller selection: {}",selection["original_caller_selection"]);
    }
    println!("Bridge selection: {} standalone artifacts; {} original prefixes; {} original callers; {} of {} eligible leaves",
        selection["existing"].as_array().unwrap().len(),
        selection["original_prefixes"].as_array().map_or(0,Vec::len),
        selection["original_callers"].as_array().unwrap().len(),
        selection["native_leaves"].as_array().unwrap().len(),
        selection["eligible_native_leaves"].as_array().unwrap().len());
    drop(ir_manifest);
    let selection_seconds=selection_started.elapsed().as_secs_f64();
    let llc=PathBuf::from(object_report["llc"].as_str().ok_or("missing llc path")?);
    let nm=PathBuf::from(object_report["llvm_nm"].as_str().ok_or("missing llvm-nm path")?);
    let dis=remill_compile::find_tool("llvm-dis",audit_report["summary"]["llvm_opt"].as_str().map(Path::new)).ok_or("llvm-dis not found")?;
    // The selection owns its inputs; release the large parsed inventories
    // before allocating build and execution buffers.
    drop(object_report);
    drop(audit_report);
    if x64_experimental{
        write_report(&output.join("x64-experimental").join("selection.json"),&selection)?;
    }
    let build_started=Instant::now();
    let (clang,version)=if let Some(clang)=clang{
        let version=Command::new(&clang).arg("--version").output()?;
        if !version.status.success(){return Err("clang version check failed".into());}
        (clang,String::from_utf8_lossy(&version.stdout).into_owned())
    }else{
        remill_bridge_build::bridge_compiler(&llc).ok_or("clang++ not found; supply --clang")?
    };
    let version=version.lines().next().ok_or("empty clang version")?;
    // Only targeted admission needs the original executable after selection.
    let image=if leaf.is_some(){Some(image)}else{None};
    println!("Bridge compiler: {} ({version})",oldframe_tools::logging::path_text(&clang));
    let build=remill_bridge_build::build(BuildInputs{selection:&selection,remill_root:&root,output:&output,clang:&clang,llc:&llc,dis:&dis,nm:&nm})?;
    write_report(&output.join("build.json"),&build)?;
    if build_only{println!("Built {}",build["binary"]);return Ok(true);}
    let unicorn=oldframe_tools::unicorn_location::resolve(unicorn.as_deref())?;
    let build_seconds=build_started.elapsed().as_secs_f64();
    let execution_started=Instant::now();
    let (results,reference_cases)=remill_bridge_run::execute_reference(&build,&unicorn,count)?;
    let reference_cases=x64_experimental.then_some(reference_cases);
    println!("Bridge timing: selection {:.3}s, build/ABI {:.3}s, execution {:.3}s",
        selection_seconds,build_seconds,execution_started.elapsed().as_secs_f64());
    let existing=selection["existing"].as_array().unwrap().len();
    let mut report=json!({"status":"bounded_x86_ffi_execution_probe","target":remill_bridge_build::TARGET,
        "bridge_compiler":clang.to_string_lossy(),"bridge_compiler_version":version,
        "existing_candidate_found":existing!=0,"existing_artifacts":existing,
        "original_callers":selection["original_callers"].as_array().unwrap().len(),
        "original_prefixes":selection["original_prefixes"].as_array().map_or(0,Vec::len),
        "existing_selection":selection["existing_selection"],
        "eligible_native_leaves":selection["eligible_native_leaves"].as_array().unwrap().len(),
        "original_caller_selection":selection["original_caller_selection"],"results":results,
        "elapsed_seconds":(started.elapsed().as_secs_f64()*1000.0).round()/1000.0});
    if let Some(root)=leaf{
        let matching:Vec<_>=report["results"].as_array().ok_or("missing probe results")?.iter()
            .filter(|row|row["kind"]=="native_leaf_call"&&row["native_leaf"]==format!("{root:#x}")).collect();
        if matching.len()!=1||matching[0]["cases"]!=count{return Err("targeted leaf execution inventory mismatch".into());}
        let passed=matching[0]["failed"]==0&&matching[0]["passed"]==count;
        report["admission_unicorn_sha256"]=json!(oldframe_tools::production_admission::digest(&fs::read(&unicorn)?));
        report["admission_identity"]=oldframe_tools::production_admission::proof_identity(image.as_deref().ok_or("missing targeted executable")?,&oldframe_tools::production_admission::digest(&fs::read(&index)?));
        report["targeted_leaf"]=json!({"address":format!("{root:#x}"),"bounded_cases":count,
            "passed":passed,"production_admitted":false,"candidate":selection["native_leaves"][0]});
    }
    let reference_report_sha256=oldframe_tools::write_report_digest(&output.join("report.json"),&report)?;
    if let Some(expected)=expected{
        // Compiler discovery may express the same path using a different spelling.
        let mut a=comparable(expected);
        let mut b=comparable(report.clone());
        let same=a["bridge_compiler"].as_str().and_then(|s|Path::new(s).canonicalize().ok())==
            b["bridge_compiler"].as_str().and_then(|s|Path::new(s).canonicalize().ok());
        if same{a["bridge_compiler"]=Value::Null;b["bridge_compiler"]=Value::Null;}
        if a!=b{
            if let Some(i)=a["results"].as_array().unwrap().iter().zip(b["results"].as_array().unwrap()).position(|(a,b)|a!=b){
                eprintln!("First differing bridge result {i}: reference {}, Rust {}",a["results"][i],b["results"][i]);
            }
            return Err("Remill bridge execution report mismatch".into());
        }
        println!("Rust/reference Remill bridge execution: MATCH");
    }
    let results=report["results"].as_array().unwrap();
    let passed=results.iter().map(|row|row["passed"].as_u64().unwrap()).sum::<u64>();
    let failed=results.iter().map(|row|row["failed"].as_u64().unwrap()).sum::<u64>();
    println!("{}",serde_json::to_string_pretty(&json!({"entries":results.len(),"passed":passed,"failed":failed,"elapsed_seconds":report["elapsed_seconds"]}))?);
    if failed!=0{
        print_divergences("i686",results);
        println!("Reference bridge report: {}",oldframe_tools::logging::path_text(&output.join("report.json")));
    }
    if x64_experimental{
        let reference_failed=failed;
        if reference_failed!=0{
            // The i686 bridge is another implementation under test, not the
            // oracle. Both hosts are compared independently with Unicorn.
            // Still fail the combined experiment; never admit these blocks.
            oldframe_tools::logging::warning("i686 bridge diverged; running independent AMD64 diagnostic comparison");
        }
        let directory=output.join("x64-experimental");
        fs::create_dir_all(&directory)?;
        let report_path=directory.join(native_report_name);
        // A failed new build must not leave the old report looking like the
        // latest run completed successfully.
        write_report(&report_path,&json!({"target":"x86_64-pc-windows-msvc","guest_address_bits":32,
            "status":"pending_native_build_or_execution","production_admitted":false,
            "executable_sha256":executable_sha256,"requested_leaf":leaf.map(|pc|format!("{pc:#x}")),
            "cases_per_block":count,"reference_failed":reference_failed,"reference_passed":passed}))?;
        let native=oldframe_tools::remill_bridge_x64::build(oldframe_tools::remill_bridge_x64::Inputs{
            reference:&build,remill_root:&root,output:&directory,clang:&clang,llc:&llc,dis:&dis,nm:&nm})?;
        let native_build_sha256=oldframe_tools::write_report_digest(&directory.join("build.json"),&native)?;
        let native_results=remill_bridge_run::execute_native(&native,reference_cases.as_ref().ok_or("missing original-x86 reference cases")?)?;
        let (passed,failed)=native_comparison_counts(results,&native_results,count)?;
        let mut native_report=json!({"target":native["target"],"guest_address_bits":32,
            "status":if failed!=0{"native_x64_differential_failed"}else if reference_failed!=0{"reference_x86_differential_failed"}else{"experimental_x64_host_x86_guest_differential"},
            "reference_passed":results.iter().map(|row|row["passed"].as_u64().unwrap()).sum::<u64>(),
            "reference_failed":reference_failed,
            "reference_divergences":results.iter().filter(|row|row["failed"]!=0).collect::<Vec<_>>(),
            "production_admitted":false,"executable_sha256":executable_sha256,
            "unicorn_sha256":oldframe_tools::production_admission::digest(&fs::read(&unicorn)?),
            "reference_binary_sha256":oldframe_tools::production_admission::digest(&fs::read(
                build["binary"].as_str().ok_or("missing reference binary path")?)?),
            "reference_report_sha256":reference_report_sha256,"native_build_report_sha256":native_build_sha256,
            "binary_sha256":native["binary_sha256"],"cases_per_block":count,"expanded_register_arithmetic":expand_arithmetic,
            "original_caller_blocks":native_results.iter().filter(|row|row["kind"]=="original_leaf_call").count(),
            "original_standalone_blocks":native_results.iter().filter(|row|matches!(row["kind"].as_str(),Some("existing"|"original_prefix"))).count(),
            "original_prefix_blocks":native_results.iter().filter(|row|row["kind"]=="original_prefix"&&row["complete_indexed_block"]!=true).count(),
            "complete_indexed_register_blocks":native_results.iter().filter(|row|row["complete_indexed_block"]==true&&row["memory_operand"].is_null()).count(),
            "complete_indexed_memory_blocks":native_results.iter().filter(|row|row["complete_indexed_block"]==true&&row["memory_operand"].is_object()).count(),
            "original_memory_prefix_blocks":native_results.iter().filter(|row|row["memory_forms"].is_array()&&row["complete_indexed_block"]!=true).count(),
            "original_memory_arithmetic_prefix_blocks":native_results.iter().filter(|row|row["memory_arithmetic"]==true).count(),
            "original_arithmetic_prefix_blocks":native_results.iter().filter(|row|row["arithmetic_forms"].is_array()&&row["complete_indexed_block"]!=true).count(),
            "existing_selection":selection["existing_selection"],"original_caller_selection":selection["original_caller_selection"],
            "synthetic_blocks":native_results.iter().filter(|row|matches!(row["kind"].as_str(),Some("synthetic"|"synthetic_call"|"native_leaf_call"))).count(),
            "results":native_results,"passed":passed,"failed":failed});
        if leaf.is_some(){
            // Deliberately distinct from a production admission receipt.
            native_report["targeted_leaf_evidence"]=report["targeted_leaf"].clone();
            native_report["targeted_leaf_evidence"]["passed"]=json!(failed==0&&reference_failed==0);
            native_report["verification_identity"]=report["admission_identity"].clone();
        }
        write_report(&report_path,&native_report)?;
        println!("Native x64 report: {}",oldframe_tools::logging::path_text(&report_path));
        if failed!=0{print_divergences("AMD64",native_report["results"].as_array().unwrap());}
        if reference_failed!=0||failed!=0{
            println!("AMD64 comparisons: {passed} passed; {failed} failed");
            return Err(format!("combined bridge verification failed; i686 {reference_failed} failed; AMD64 {failed} failed; no production admission").into());
        }
        if prepare_production{
            oldframe_tools::remill_bridge_x64::prepare_production_register_blocks(
                oldframe_tools::remill_bridge_x64::Inputs{reference:&build,remill_root:&root,output:&directory,clang:&clang,llc:&llc,dis:&dis,nm:&nm},
                &native,native_report["results"].as_array().ok_or("missing AMD64 results")?,
                executable_sha256.as_deref().ok_or("missing original executable identity")?)?;
        }
        oldframe_tools::logging::pass(format!("experimental native x64 Remill; {passed} original-x86 comparisons; no production admission"));
    }
    Ok(failed==0)
}

fn main(){
    match run(){Ok(true)=>{},Ok(false)=>std::process::exit(1),Err(error)=>{oldframe_tools::logging::error(error);std::process::exit(1);}}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn targeted_leaf_tools_skip_large_inventory_fields(){
        let objects=json!({"executable_sha256":"image","llc":"llc","llvm_nm":"nm",
            "entries":[{"unused":[1,2,3]}],"objects":{"unused":[4,5,6]}});
        let audit=json!({"executable_sha256":"image","summary":{"llvm_opt":"opt","unused":[1,2]},
            "entries":[{"unused":[1,2,3]}]});
        let obj=leaf_object_tools(&serde_json::to_vec(&objects).unwrap()).unwrap();
        let aud=leaf_audit_tools(&serde_json::to_vec(&audit).unwrap()).unwrap();
        assert_eq!(obj,json!({"executable_sha256":"image","llc":"llc","llvm_nm":"nm"}));
        assert_eq!(aud,json!({"executable_sha256":"image","summary":{"llvm_opt":"opt"}}));
        assert!(leaf_object_tools(b"{}").is_err());
        assert!(leaf_audit_tools(b"{}").is_err());
    }
    #[test]
    fn native_comparison_inventory_checks_each_guest_block(){
        let row=json!({"kind":"existing","start":"0x401000","body":"90","cases":64,"passed":64,"failed":0});
        assert_eq!(native_comparison_counts(&[row.clone()],&[row.clone()],64).unwrap(),(64,0));
        let mut wrong=row.clone();
        wrong["start"]=json!("0x401001");
        assert!(native_comparison_counts(&[row.clone()],&[wrong],64).is_err());
        let mut wrong=row.clone();
        wrong["passed"]=json!(63);
        assert!(native_comparison_counts(&[row.clone()],&[wrong.clone()],64).is_err());
        wrong["failed"]=json!(1);
        assert_eq!(native_comparison_counts(&[row.clone()],&[wrong.clone()],64).unwrap(),(63,1));
        assert_eq!(native_comparison_counts(&[wrong],&[row],64).unwrap(),(64,0));
    }
}
