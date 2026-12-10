use oldframe_tools::{bulk_translation,report_cache,write_report};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{env,fs,path::{Path,PathBuf},time::Instant};

fn read(path:&Path) -> Result<Value,Box<dyn std::error::Error>> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}

#[derive(serde::Deserialize)]
struct CacheIdentity<'a> {
    executable_sha256: &'a str,
    translator_sha256: &'a str,
}

fn previous_cache(bytes: &[u8], image: &str, translator: &str) -> Value {
    // When the translator changes, the full function inventory is stale.
    // Skip its payload instead of allocating thousands of obsolete JSON rows.
    let Ok(identity) = serde_json::from_slice::<CacheIdentity<'_>>(bytes) else { return Value::Null; };
    if identity.executable_sha256 != image || identity.translator_sha256 != translator {
        return Value::Null;
    }
    serde_json::from_slice(bytes).unwrap_or_default()
}

// A small stage receipt can identify a stale cache before opening the large
// function inventory. This is only a negative reuse hint: a matching or
// missing hint still requires the normal embedded cache identity checks.
fn cache_may_match(stamp: &Value, image: &str, translator: &str) -> bool {
    stamp["executable_sha256"].as_str().is_none_or(|value| value == image) &&
        stamp["translator_sha256"].as_str().is_none_or(|value| value == translator)
}

fn file_hash(path:&Path)->Result<String,Box<dyn std::error::Error>>{
    use std::fmt::Write;
    let mut hash=String::with_capacity(64);
    for byte in report_cache::file_digest(path)?{write!(hash,"{byte:02x}").unwrap();}
    Ok(hash)
}

fn stage_report(cache:&Path,report:&Path,stamp:&Value,key:&str,workers:usize)->Option<Value>{
    if stamp["key"]!=key{return None;}
    // The function cache is not parsed on a complete hit. Stream its digest
    // while reading and checking the smaller report on another available worker.
    let results=oldframe_tools::ir_generation_cache::parallel_map(&[false,true],oldframe_tools::ir_generation_cache::artifact_io_workers(workers),|report_only|{
        if *report_only{
            let bytes=fs::read(report).map_err(|error|error.to_string())?;
            if stamp["report_sha256"]!=digest(&bytes){return Err("semantic report changed".into());}
            serde_json::from_slice(&bytes).map_err(|error|error.to_string())
        }else{
            if stamp["cache_sha256"]!=file_hash(cache).map_err(|error|error.to_string())?{
                return Err("semantic cache changed".into());
            }
            Ok(Value::Null)
        }
    }).ok()?;
    results.into_iter().nth(1)
}

fn print_summary(mut result:Value)->Result<(),Box<dyn std::error::Error>>{
    // The full ranking is already persisted. Include only three useful
    // original-executable candidates in the compact agent output.
    if env::var("OLDFRAME_COMPACT_LOG").as_deref()==Ok("1"){
        for row in result["unsupported_forms"].as_array().into_iter().flatten().take(3){
            if let Some(form)=row["form"].as_str(){
                let sample=row["sample_addresses"].get(0).and_then(Value::as_str).unwrap_or("unknown");
                println!("Instruction priority: {form}; {} blocks; {} functions; sample {sample}",
                    row["unlockable_blocks"],row["unlockable_functions"]);
            }
        }
    }
    for field in ["unsupported_forms","unresolved_indirect_forms","pe_imports"] {result.as_object_mut().ok_or("invalid semantic report")?.remove(field);}
    println!("{}",serde_json::to_string_pretty(&result)?);
    Ok(())
}

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started=Instant::now();
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut cache=oldframe_tools::logging::native_path("target/bulk-translation-cache.json");
    let mut report=oldframe_tools::logging::native_path("target/bulk-translation-report.json");
    let mut compare_cache=None;
    let mut compare_report=None;
    let mut workers=oldframe_tools::available_workers();
    while let Some(flag)=args.next() {
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--analysis-index")=>index=value.into(),
            Some("--cache")=>cache=value.into(),
            Some("--report")=>report=value.into(),
            Some("--compare-cache")=>compare_cache=Some(PathBuf::from(value)),
            Some("--compare-report")=>compare_report=Some(PathBuf::from(value)),
            Some("--workers")=>workers=value.to_str().ok_or("invalid workers")?.parse()?,
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let inputs=oldframe_tools::ir_generation_cache::parallel_map(&[installation.join("Warframe.exe"),index],oldframe_tools::ir_generation_cache::artifact_io_workers(workers),|path|{
        let bytes=fs::read(path).map_err(|error|error.to_string())?;
        let hash=digest(&bytes);
        Ok((bytes,hash))
    })?;
    let [(image,image_sha),(index_bytes,index_sha)]=
        <[_;2]>::try_from(inputs).map_err(|_|"incomplete semantic inputs")?;
    let translator = bulk_translation::translator_digest();
    let stage_key=digest(&serde_json::to_vec(&(&image_sha,&index_sha,&translator,
        digest(include_bytes!("bulk_translation.rs"))))?);
    let stamp=report.with_extension("stage.json");
    let prior_stamp = read(&stamp).unwrap_or_default();
    if compare_cache.is_none()&&compare_report.is_none(){
        if let Some(mut result)=stage_report(&cache,&report,&prior_stamp,&stage_key,workers){
            drop(image);
            drop(index_bytes);
            result["cache_hits"]=result["recognized_functions"].clone();
            result["cache_misses"]=json!(0);
            result["elapsed_seconds"]=json!(started.elapsed().as_secs_f64());
            result["instructions_per_second"]=Value::Null;
            println!("Semantic census: reused exact prior report and function cache");
            return print_summary(result);
        }
    }
    let index:Value=serde_json::from_slice(&index_bytes)?;
    drop(index_bytes);
    let previous = if cache_may_match(&prior_stamp, &image_sha, &translator) {
        fs::read(&cache).ok().map_or(Value::Null, |bytes| previous_cache(&bytes, &image_sha, &translator))
    } else {
        Value::Null
    };
    let (mut result,new_cache)=bulk_translation::census(&image,&index,&previous,workers)?;
    drop(index);
    drop(image);
    let changed=new_cache!=previous||!cache.is_file();
    result["analysis_index_sha256"]=json!(index_sha);
    result["translator_sha256"]=new_cache["translator_sha256"].clone();
    if let Some(reference)=compare_cache {
        bulk_translation::compare_cache(&read(&reference)?,&new_cache)?;
        println!("Rust/reference semantic function cache: MATCH");
    }
    if let Some(reference)=compare_report {
        let a=bulk_translation::comparable(read(&reference)?)?;
        let b=bulk_translation::comparable(result.clone())?;
        if a!=b {
            let fields:std::collections::BTreeSet<_>=a.as_object().unwrap().keys().chain(b.as_object().unwrap().keys()).collect();
            for field in fields {
                if a[field]!=b[field] {
                    if let (Some(x),Some(y))=(a[field].as_array(),b[field].as_array()) {
                        eprintln!("{field}: {} reference rows, {} Rust rows",x.len(),y.len());
                        if let Some(i)=x.iter().zip(y).position(|(a,b)|a!=b) {eprintln!("First differing row {i}: reference {}, Rust {}",x[i],y[i]);}
                    } else {eprintln!("{field}: reference {}, Rust {}",a[field],b[field]);}
                }
            }
            return Err("bulk translation report mismatch".into());
        }
        println!("Rust/reference bulk translation report: MATCH");
    }
    let elapsed=(started.elapsed().as_secs_f64()*1000.0).round()/1000.0;
    result["elapsed_seconds"]=json!(elapsed);
    result["instructions_per_second"]=json!((result["decoded_instruction_instances"].as_u64().unwrap_or_default() as f64/elapsed.max(0.001)*10.0).round()/10.0);
    drop(previous);
    let cache_sha=if changed {
        if let Some(parent)=cache.parent().filter(|p|!p.as_os_str().is_empty()) {fs::create_dir_all(parent)?;}
        let mut bytes=serde_json::to_vec(&new_cache)?;
        drop(new_cache);
        bytes.push(b'\n');
        let hash=digest(&bytes);
        fs::write(&cache,bytes)?;
        hash
    }else{
        drop(new_cache);
        file_hash(&cache)?
    };
    let report_sha = oldframe_tools::write_report_digest(&report, &result)?;
    write_report(&stamp,&json!({"key":stage_key,"cache_sha256":cache_sha,"report_sha256":report_sha,
        "executable_sha256":image_sha,"translator_sha256":translator}))?;
    print_summary(result)
}

fn main() {
    if let Err(error)=run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn report_digest_matches_actual_pretty_serialization() {
        let root = oldframe_tools::test_scratch("semantic-report-digest");
        let path = root.join("report.json");
        let report = json!({"functions":[1,2,3],"text":"line\nnext"});
        let digest = oldframe_tools::write_report_digest(&path, &report).unwrap();
        assert_eq!(digest, file_hash(&path).unwrap());
        assert_eq!(oldframe_tools::write_report_digest(&path, &report).unwrap(), digest);
        fs::write(&path, b"damaged").unwrap();
        assert_eq!(oldframe_tools::write_report_digest(&path, &report).unwrap(), digest);
        assert_eq!(file_hash(&path).unwrap(), digest);
    }

    #[test]
    fn stale_receipt_skips_large_cache_but_legacy_receipts_remain_usable() {
        let stamp = json!({"executable_sha256":"image","translator_sha256":"translator"});
        assert!(cache_may_match(&stamp, "image", "translator"));
        assert!(!cache_may_match(&stamp, "different", "translator"));
        assert!(!cache_may_match(&stamp, "image", "different"));
        assert!(cache_may_match(&Value::Null, "image", "translator"));
        assert!(cache_may_match(&json!({"key":"old"}), "image", "translator"));
    }

    #[test]
    fn stale_semantic_cache_is_not_materialized() {
        let cache = json!({"executable_sha256":"image","translator_sha256":"translator",
            "functions":{"fixture":{"result":[1,2,3]}}});
        let bytes = serde_json::to_vec(&cache).unwrap();
        assert_eq!(previous_cache(&bytes, "image", "translator"), cache);
        assert!(previous_cache(&bytes, "other", "translator").is_null());
        assert!(previous_cache(&bytes, "image", "changed").is_null());
        assert!(previous_cache(&bytes[..bytes.len()-1], "image", "translator").is_null());
    }

    #[test]
    fn semantic_receipt_checks_both_files_in_serial_and_parallel(){
        let root=oldframe_tools::test_scratch("semantic-stage-receipt");
        let cache=root.join("cache.json");
        let report=root.join("report.json");
        let stamp=root.join("receipt.json");
        fs::write(&cache,b"function cache").unwrap();
        fs::write(&report,b"{\"recognized_functions\":42}").unwrap();
        write_report(&stamp,&json!({"key":"same","cache_sha256":file_hash(&cache).unwrap(),
            "report_sha256":file_hash(&report).unwrap()})).unwrap();
        let stamp = read(&stamp).unwrap();
        let expected=Some(json!({"recognized_functions":42}));
        assert_eq!(stage_report(&cache,&report,&stamp,"same",1),expected);
        assert_eq!(stage_report(&cache,&report,&stamp,"same",12),expected);
        assert!(stage_report(&cache,&report,&stamp,"changed",12).is_none());
        fs::write(&cache,b"modified cache").unwrap();
        assert!(stage_report(&cache,&report,&stamp,"same",12).is_none());
        fs::write(&cache,b"function cache").unwrap();
        fs::write(&report,b"{\"recognized_functions\":43}").unwrap();
        assert!(stage_report(&cache,&report,&stamp,"same",12).is_none());
    }
}
