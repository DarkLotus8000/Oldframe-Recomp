use oldframe_tools::{remill_frontier,write_report,coverage::Index};
use serde::Deserialize;
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{env,fs,path::PathBuf,time::Instant};

// Deserialize only the identity on the complete frontier hit path. Its
// selection key already fingerprints the full previously validated index/cache.
#[derive(Deserialize)]
struct CacheIdentity{
    executable_sha256:String,
    translator_sha256:String,
}

fn cache_identity_matches(bytes:&[u8],image_sha:&str,translator:&str)->bool{
    serde_json::from_slice::<CacheIdentity>(bytes).is_ok_and(|cache|
        cache.executable_sha256==image_sha&&cache.translator_sha256==translator)
}

fn run() -> Result<(),Box<dyn std::error::Error>> {
    let started=Instant::now();
    let mut args=env::args_os().skip(1);
    let installation=PathBuf::from(args.next().ok_or("missing installation directory")?);
    let mut index=oldframe_tools::logging::native_path("target/ida-analysis.json");
    let mut cache=oldframe_tools::logging::native_path("target/bulk-translation-cache.json");
    let mut coverage=oldframe_tools::logging::native_path("target/bulk-translation-report.json");
    let mut output=oldframe_tools::logging::native_path("target/remill-frontier");
    let mut manifest=None;
    let mut remill=PathBuf::from(r"C:\Tools\remill\install\bin\remill-lift-17.exe");
    let mut limit=256;
    let mut workers=oldframe_tools::available_workers();
    let mut compare=None;
    let mut retry_failed=false;
    while let Some(flag)=args.next() {
        if flag=="--retry-failed"{retry_failed=true;continue;}
        let value=args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--analysis-index")=>index=value.into(),
            Some("--semantic-cache")=>cache=value.into(),
            Some("--coverage-report")=>coverage=value.into(),
            Some("--output")=>output=value.into(),
            Some("--manifest-output")=>manifest=Some(PathBuf::from(value)),
            Some("--remill")=>remill=value.into(),
            Some("--limit")=>limit=value.to_str().ok_or("invalid limit")?.parse()?,
            Some("--workers")=>workers=value.to_str().ok_or("invalid workers")?.parse()?,
            Some("--compare")=>compare=Some(PathBuf::from(value)),
            _=>return Err(format!("unknown option: {}",flag.to_string_lossy()).into()),
        }
    }
    let input_started = Instant::now();
    let io_workers=oldframe_tools::ir_generation_cache::artifact_io_workers(workers);
    let inputs=oldframe_tools::ir_generation_cache::parallel_map(&[installation.join("Warframe.exe"),index,cache],io_workers,|path|{
        let bytes=fs::read(path).map_err(|error|error.to_string())?;
        let hash=Sha256::digest(&bytes);
        Ok((bytes,hash))
    })?;
    let [(image,image_hash),(index_bytes,index_hash),(cache_bytes,cache_hash)]=
        <[_;3]>::try_from(inputs).map_err(|_|"incomplete frontier input inventory")?;
    let image_sha=format!("{image_hash:x}");
    let index_sha=format!("{index_hash:x}");
    let translator=oldframe_tools::bulk_translation::translator_digest();
    let coverage:Value=serde_json::from_slice(&fs::read(coverage)?)?;
    if coverage["executable_sha256"]!=image_sha||coverage["analysis_index_sha256"]!=index_sha||
        coverage["translator_sha256"]!=translator{
        return Err("stale semantic coverage report; run oldframe-bulk-translation before frontier selection".into());
    }
    let input_elapsed = input_started.elapsed();
    let tool_started = Instant::now();
    eprintln!("Remill: checking installed toolchain and semantic cache");
    let tool=remill_frontier::toolchain_digest(&remill,io_workers)?;
    let tool_elapsed = tool_started.elapsed();
    let key=remill_frontier::selection_key(index_hash.into(),cache_hash.into(),&coverage,image_hash.into(),&tool,limit);
    let _writer=oldframe_tools::lock_output(&output)?;
    let manifest=manifest.unwrap_or_else(|| output.join("manifest.json"));
    let previous:Value=fs::read(&manifest).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let reuse_started = Instant::now();
    let reused=!retry_failed&&previous["executable_sha256"]==image_sha&&previous["selection_key"]==key&&
        cache_identity_matches(&cache_bytes,&image_sha,&translator)&&remill_frontier::reusable(&previous,&key,&output,workers);
    eprintln!("Remill timing: input hashing {:.3}s; toolchain hashing {:.3}s; cache check {:.3}s",
        input_elapsed.as_secs_f64(), tool_elapsed.as_secs_f64(), reuse_started.elapsed().as_secs_f64());
    if reused{eprintln!("Remill: reused complete content-checked frontier");}else{eprintln!("Remill: selecting candidate ranges");}
    let mut report=if reused {
        drop(image);
        drop(index_bytes);
        drop(cache_bytes);
        previous
    } else {
        // A changed input or damaged artifact requires full semantic validation.
        let parse_started = Instant::now();
        let mut parsed=oldframe_tools::ir_generation_cache::parallel_map(&[index_bytes.as_slice(),cache_bytes.as_slice()],workers,|bytes|
            serde_json::from_slice::<Value>(bytes).map_err(|error|error.to_string()))?.into_iter();
        drop(index_bytes);
        drop(cache_bytes);
        let full_index=parsed.next().ok_or("missing analysis index")?;
        if full_index["executable_sha256"]!=image_sha{return Err("analysis index belongs to a different executable".into());}
        let cache=parsed.next().ok_or("missing semantic cache")?;
        let parse_elapsed = parse_started.elapsed();
        let validation_started = Instant::now();
        if !oldframe_tools::bulk_translation::cache_current(&full_index,&cache){
            return Err("stale semantic cache; run oldframe-bulk-translation before frontier selection".into());
        }
        let index=Index::deserialize(&full_index)?;
        drop(full_index);
        eprintln!("Remill timing: input parsing {:.3}s; semantic validation and index conversion {:.3}s",
            parse_elapsed.as_secs_f64(), validation_started.elapsed().as_secs_f64());
        remill_frontier::report(&image,index,cache,coverage,&remill,&output,&tool,&key,limit,workers,previous,retry_failed)?
    };
    if let Some(reference)=compare {
        let expected:Value=serde_json::from_slice(&fs::read(&reference)?)?;
        let a=remill_frontier::comparable(expected)?;
        let b=remill_frontier::comparable(report.clone())?;
        if a!=b {
            for field in ["blocks","outside_instructions","excluded_ranges"] {
                let x=a[field].as_array().ok_or("missing reference rows")?;
                let y=b[field].as_array().ok_or("missing Rust rows")?;
                if x!=y {
                    eprintln!("{field}: reference {} rows, Rust {} rows",x.len(),y.len());
                    if let Some(i)=x.iter().zip(y).position(|(a,b)|a!=b) {
                        eprintln!("First differing {field} row {i}: reference {}, Rust {}",x[i],y[i]);
                    }
                }
            }
            return Err("frontier report mismatch".into());
        }
        println!("Rust/reference Remill frontier: MATCH");
    }
    if !reused {
        report["elapsed_seconds"]=json!((started.elapsed().as_secs_f64()*1000.0).round()/1000.0);
        report["inventory_sha256"]=json!(remill_frontier::inventory_digest(&report));
        write_report(&manifest,&report)?;
    } else {
        report["reused_failures"]=json!(0);
        for (generated,reused,selected) in [("generated_blocks","reused_blocks","selected_blocks"),
            ("generated_outside_instructions","reused_outside_instructions","selected_outside_instructions")] {
            report[generated]=json!(0);
            report[reused]=report[selected].clone();
        }
    }
    for field in ["blocks","outside_instructions","excluded_ranges","selection_key"] {
        report.as_object_mut().unwrap().remove(field);
    }
    report["elapsed_seconds"]=json!((started.elapsed().as_secs_f64()*1000.0).round()/1000.0);
    println!("{}",serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn main() {
    if let Err(error)=run() {
        oldframe_tools::logging::error(error);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn frontier_cache_identity_checks_current_inputs(){
        let bytes=serde_json::to_vec(&json!({"executable_sha256":"image","translator_sha256":"translator",
            "functions":{"fixture":{"result":[1,2,3]}}})).unwrap();
        assert!(cache_identity_matches(&bytes,"image","translator"));
        assert!(!cache_identity_matches(&bytes,"other","translator"));
        assert!(!cache_identity_matches(&bytes,"image","changed"));
        assert!(!cache_identity_matches(b"{}","image","translator"));
        assert!(!cache_identity_matches(&bytes[..bytes.len()-1],"image","translator"));
    }
}
