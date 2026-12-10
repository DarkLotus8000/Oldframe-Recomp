//! Complete IR generation receipts for exact-input focused iterations.
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path,sync::atomic::{AtomicBool,AtomicUsize,Ordering}};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const SIDECARS:[&str;5]=["remill_blocks.json","cross_version_contracts.json","winapi_bindings.json",
    "blocked_blocks.json","outside_flowchart.json"];

// File sizes and access costs differ substantially. Pull the next item rather
// than partitioning a sorted inventory into fixed, potentially uneven chunks.
pub fn parallel_map<T:Sync,R:Send>(items:&[T],workers:usize,
    work:impl Fn(&T)->std::result::Result<R,String>+Sync)->std::result::Result<Vec<R>,String>{
    parallel_map_with_state(items,workers,||(),|_,item|work(item))
}

// A worker can retain its scratch buffer across independent batches. Stop
// claiming new work after an error and join every worker before returning.
pub fn parallel_map_with_state<T:Sync,R:Send,S>(items:&[T],workers:usize,
    init:impl Fn()->S+Sync,work:impl Fn(&mut S,&T)->std::result::Result<R,String>+Sync)->std::result::Result<Vec<R>,String>{
    if items.is_empty(){return Ok(Vec::new());}
    let workers=workers.max(1).min(items.len());
    if workers==1{
        let mut state=init();
        return items.iter().map(|item|work(&mut state,item)).collect();
    }
    let cursor=AtomicUsize::new(0);
    let cancelled=AtomicBool::new(false);
    let collect=||{
        let mut state=init();
        let mut rows=Vec::new();
        while !cancelled.load(Ordering::Relaxed){
            let index=cursor.fetch_add(1,Ordering::Relaxed);
            let Some(item)=items.get(index)else{break;};
            match work(&mut state,item){
                Ok(value)=>rows.push((index,value)),
                Err(error)=>{
                    cancelled.store(true,Ordering::Relaxed);
                    return Err(error);
                }
            }
        }
        Ok::<_,String>(rows)
    };
    let rows=std::thread::scope(|scope|{
        let handles:Vec<_>=(1..workers).map(|_|scope.spawn(&collect)).collect();
        let mut result=collect();
        if let Ok(rows)=&mut result{rows.reserve(items.len()-rows.len());}
        for handle in handles{
            match handle.join(){
                Ok(Ok(batch))=>{if let Ok(rows)=&mut result{rows.extend(batch);}}
                Ok(Err(error))=>{if result.is_ok(){result=Err(error);}}
                Err(_)=>{if result.is_ok(){result=Err("parallel worker panicked".into());}}
            }
        }
        result
    })?;
    // Each index is claimed once. Restore input order in linear time rather
    // than sorting the combined dynamic-worker inventory.
    let mut ordered:Vec<Option<R>>=std::iter::repeat_with(||None).take(items.len()).collect();
    for (index,value) in rows{ordered[index]=Some(value);}
    ordered.into_iter().map(|value|value.ok_or_else(||"incomplete parallel work inventory".into())).collect()
}

/// Limit concurrent reads of thousands of small artifacts, independently
/// of the assigned CPU budget. Override for fast SSDs or benchmarks.
pub fn artifact_io_workers(workers: usize) -> usize {
    std::env::var("OLDFRAME_ARTIFACT_IO_WORKERS").ok()
        .and_then(|value| value.parse::<usize>().ok()).unwrap_or(2).clamp(1, workers.max(1))
}

pub fn key(image:&[u8],inputs:&[&Path],seeds:&[u64],limit:Option<usize>,workers:usize)->Result<String>{
    // Paths matter because the manifest contains the resolved Remill artifact paths.
    // Preserve input ordering and the existing content-key serialization.
    // Hash the original image in the same pool as the independent input files.
    let hashes=parallel_map_with_state(&(0..=inputs.len()).collect::<Vec<_>>(),artifact_io_workers(workers),||[0;65536],|buffer,&i|{
        if i==inputs.len(){return Ok(Some(Sha256::digest(image).into()));}
        let path=inputs[i];
        if path.is_file(){crate::report_cache::file_digest_buffered(path,buffer).map(Some).map_err(|error|error.to_string())}
        else{Ok(None)}
    })?;
    let image_hash=hashes.last().copied().flatten().ok_or("missing image digest")?;
    let keys:Vec<_>=inputs.iter().zip(hashes.into_iter().take(inputs.len())).collect();
    let options=serde_json::to_vec(&(keys,seeds,limit))?;
    crate::report_cache::key_from_digests([image_hash,Sha256::digest(options).into()])
}

#[cfg(test)]
fn digest(path:&Path)->Result<String>{
    use std::fmt::Write;
    let mut text=String::with_capacity(64);
    for byte in crate::report_cache::file_digest(path)?{write!(text,"{byte:02x}").unwrap();}
    Ok(text)
}

fn file_name(name:&str)->bool{
    name.len()>11&&name.starts_with("shard_")&&name.ends_with(".json")&&
        name[6..name.len()-5].bytes().all(|byte|byte.is_ascii_hexdigit())
}

fn inventory(output:&Path,manifest:&Value,manifest_hash:String,remill:Option<&Path>,workers:usize)->Result<BTreeMap<String,Option<String>>>{
    let shards=manifest["shard_inputs"].as_object().ok_or("missing IR shard inventory")?;
    let mut actual=BTreeSet::new();
    for entry in fs::read_dir(output)?{
        let name=entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with("shard_")&&name.ends_with(".json"){actual.insert(name);}
    }
    if actual.len()!=shards.len()||actual.iter().any(|name|!shards.contains_key(name)){
        return Err("IR shard inventory changed".into());
    }
    let mut files=Vec::with_capacity(shards.len()*2+SIDECARS.len());
    for (name,row) in shards{
        if !file_name(name){return Err("invalid IR shard filename".into());}
        files.push((name.clone(),Some(row["sha256"].as_str().ok_or("missing IR shard digest")?)));
        let index=Path::new(name).with_extension("idx").to_string_lossy().into_owned();
        files.push((index,Some(row["offset_index_sha256"].as_str().ok_or("missing IR offset digest")?)));
    }
    let mut result=BTreeMap::new();
    result.insert("manifest.json".to_owned(),Some(manifest_hash));
    for name in SIDECARS{
        if output.join(name).is_file(){files.push((name.to_owned(),None));}
        else if matches!(name,"blocked_blocks.json"|"outside_flowchart.json"){return Err("missing required IR sidecar".into());}
        else{result.insert(name.to_owned(),None);}
    }
    let bitcode=remill.map(bitcode_inventory).transpose()?.unwrap_or_default();
    let directory=remill.and_then(Path::parent).unwrap_or(Path::new("."));
    let mut selected:Vec<_>=bitcode.blocks.iter().chain(&bitcode.outside_instructions)
        .filter(|row|row.status!="failed").collect();
    if std::env::var("OLDFRAME_ARTIFACT_READ_ORDER").as_deref() != Ok("candidate") {
        selected.sort_unstable_by(|a,b| a.bitcode.cmp(&b.bitcode));
    }
    // Hash large IR files and the small artifact tree in separate passes.
    // Avoid mixing long sequential reads with thousands of small seeks. Bound
    // both passes so large shards do not compete for HDD head position.
    let rows = parallel_map_with_state(&files,artifact_io_workers(workers),||[0;65536],|buffer,(name,expected)|{
        let path=output.join(name);
        let hash=if let Some(expected)=expected{
            if !crate::report_cache::file_digest_matches_buffered(&path,expected,buffer){
                return Err(format!("IR artifact changed: {name}"));
            }
            (*expected).to_owned()
        }else{
            crate::report_cache::file_digest_buffered(&path,buffer)
                .map(|hash|crate::report_cache::digest_hex(&hash))
                .map_err(|error|error.to_string())?
        };
        Ok((name.clone(),Some(hash)))
    })?;
    result.extend(rows);
    let batches: Vec<_> = selected.chunks(64).collect();
    parallel_map_with_state(&batches, artifact_io_workers(workers), Vec::new,
        |bytes, batch| check_bitcode_batch(directory, batch, bytes))?;
    Ok(result)
}

#[derive(Default,serde::Deserialize)]
struct BitcodeInventory{
    blocks:Vec<Artifact>,
    outside_instructions:Vec<Artifact>,
}

#[derive(serde::Deserialize)]
struct Artifact{
    status:String,
    bitcode:Option<String>,
    artifact_sha256:Option<String>,
}

fn bitcode_inventory(path:&Path)->Result<BitcodeInventory>{
    if !path.is_file(){return Ok(BitcodeInventory::default());}
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn check_bitcode_batch(directory:&Path,batch:&[&Artifact],bytes:&mut Vec<u8>)->std::result::Result<(),String>{
    for row in batch{
        let artifact=directory.join(row.bitcode.as_deref().ok_or("missing bitcode path")?);
        crate::report_cache::read_artifact_bytes(&artifact,bytes)
            .map_err(|error|error.to_string())?;
        if bytes.len()<=4||(!bytes.starts_with(b"BC\xc0\xde")&&!bytes.starts_with(b"\xde\xc0\x17\x0b"))||
            !row.artifact_sha256.as_deref().is_some_and(|hash|crate::report_cache::digest_matches(bytes,hash)){
            return Err("Remill bitcode changed".into());
        }
    }
    Ok(())
}

#[cfg(test)]
fn check_bitcode(path:&Path,workers:usize)->Result<()>{
    let manifest=bitcode_inventory(path)?;
    let directory=path.parent().unwrap_or(Path::new("."));
    let selected:Vec<_>=manifest.blocks.iter().chain(&manifest.outside_instructions)
        .filter(|row|row.status!="failed").collect();
    let batches:Vec<_>=selected.chunks(32).collect();
    parallel_map_with_state(&batches,workers,Vec::new,|bytes,batch|check_bitcode_batch(directory,batch,bytes))?;
    Ok(())
}

pub fn load(output:&Path,key:&str,remill:&Path,workers:usize)->Option<Value>{
    let receipt:Value=serde_json::from_slice(&fs::read(output.join("generation-receipt.json")).ok()?).ok()?;
    if receipt["key"]!=key{return None;}
    let mut receipt=receipt;
    let expected:BTreeMap<String,Option<String>>=serde_json::from_value(receipt.as_object_mut()?.remove("files")?).ok()?;
    let manifest_bytes=fs::read(output.join("manifest.json")).ok()?;
    let manifest_hash=expected.get("manifest.json")?.as_ref()?;
    if !crate::report_cache::digest_matches(&manifest_bytes,manifest_hash){return None;}
    let mut manifest:Value=serde_json::from_slice(&manifest_bytes).ok()?;
    drop(manifest_bytes);
    if inventory(output,&manifest,manifest_hash.clone(),Some(remill),workers).ok()?!=expected{return None;}
    manifest["changed_shards"]=json!(0);
    manifest["reused_shards"]=manifest["shards"].clone();
    manifest["unchanged_regenerated_shards"]=json!(0);
    Some(manifest)
}

// On generation, use the actual in-memory manifest rather than opening
// and parsing the identical file again. The on-disk manifest is still
// hashed, and every shard and sidecar is independently content-checked.
pub fn save_generated(output:&Path,key:&str,manifest:&Value,workers:usize)->Result<()> {
    let mut persisted = manifest.clone();
    let fields = persisted.as_object_mut().ok_or("missing generated manifest")?;
    fields.remove("changed_shards");
    fields.remove("reused_shards");
    fields.remove("unchanged_regenerated_shards");
    let bytes = crate::report_bytes(&persisted)?;
    if !crate::file_matches(&output.join("manifest.json"), &bytes) {
        return Err("generated IR manifest changed before receipt publication".into());
    }
    let manifest_hash = format!("{:x}", Sha256::digest(&bytes));
    crate::write_report(&output.join("generation-receipt.json"), &json!({
        "key":key,"files":inventory(output,manifest,manifest_hash,None,workers)?
    }))
}

pub fn save(output:&Path,key:&str,workers:usize)->Result<()>{
    let bytes=fs::read(output.join("manifest.json"))?;
    let manifest:Value=serde_json::from_slice(&bytes)?;
    let manifest_hash=format!("{:x}",Sha256::digest(&bytes));
    drop(bytes);
    crate::write_report(&output.join("generation-receipt.json"),&json!({"key":key,"files":inventory(output,&manifest,manifest_hash,None,workers)?}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn parallel_receipt_work_preserves_order_and_errors(){
        let items:Vec<_>=(0..19).collect();
        for workers in [0,1,2,12,128]{
            let mapped=parallel_map(&items,workers,|item|Ok(item*2)).unwrap();
            assert_eq!(mapped,items.iter().map(|item|item*2).collect::<Vec<_>>());
            assert!(parallel_map(&items,workers,|item|if *item==10{Err("fixture".into())}else{Ok(())}).is_err());
        }
        assert!(parallel_map(&[] as &[u8],4,|_|Ok(())).unwrap().is_empty());
    }

    #[test]
    fn failed_parallel_work_does_not_process_the_remaining_inventory(){
        let items:Vec<_>=(0..10000).collect();
        let visited=AtomicUsize::new(0);
        let result=parallel_map(&items,12,|_|{
            visited.fetch_add(1,Ordering::Relaxed);
            Err::<(),_>("damaged artifact".into())
        });
        assert!(result.is_err());
        assert!((1..=12).contains(&visited.load(Ordering::Relaxed)));
    }

    #[test]
    fn parallel_input_keys_match_serial_keys(){
        let output=crate::test_scratch("ir-generation-key");
        let first=output.join("first");
        let second=output.join("second");
        let missing=output.join("missing");
        fs::write(&first,b"first").unwrap();
        fs::write(&second,b"second").unwrap();
        let inputs=[first.as_path(),missing.as_path(),second.as_path()];
        let serial=key(b"image",&inputs,&[1,2],Some(3),1).unwrap();
        assert_eq!(serial,key(b"image",&inputs,&[1,2],Some(3),12).unwrap());
        assert_ne!(serial,key(b"image",&[second.as_path(),missing.as_path(),first.as_path()],&[1,2],Some(3),12).unwrap());
        fs::write(&missing,b"present").unwrap();
        assert_ne!(serial,key(b"image",&inputs,&[1,2],Some(3),12).unwrap());
    }

    #[test]
    fn bitcode_validation_detects_missing_or_changed_artifacts(){
        let output=crate::test_scratch("ir-generation-bitcode");
        let bitcode=output.join("one.bc");
        fs::write(&bitcode,b"BC\xc0\xdeexample").unwrap();
        let manifest=output.join("manifest.json");
        crate::write_report(&manifest,&json!({"blocks":[{"status":"generated","bitcode":"one.bc",
            "artifact_sha256":digest(&bitcode).unwrap()}],"outside_instructions":[]})).unwrap();
        for workers in [1,2]{assert!(check_bitcode(&manifest,workers).is_ok());}
        crate::write_report(&manifest,&json!({"blocks":[]})).unwrap();
        assert!(check_bitcode(&manifest,2).is_err());
        crate::write_report(&manifest,&json!({"blocks":[{"status":"generated","bitcode":"one.bc",
            "artifact_sha256":digest(&bitcode).unwrap()}],"outside_instructions":[]})).unwrap();
        fs::write(&bitcode,b"BC\xc0\xdechanged").unwrap();
        assert!(check_bitcode(&manifest,2).is_err());
        fs::remove_file(&bitcode).unwrap();
        assert!(check_bitcode(&manifest,2).is_err());
    }

    #[test]
    fn parallel_bitcode_batches_check_last_artifact(){
        let output=crate::test_scratch("ir-generation-bitcode-batches");
        let body=b"BC\xc0\xdeexample";
        let hash=format!("{:x}",Sha256::digest(body));
        let blocks:Vec<_>=(0..70).map(|i|{
            let name=format!("{i}.bc");
            fs::write(output.join(&name),body).unwrap();
            json!({"status":"generated","bitcode":name,"artifact_sha256":hash})
        }).collect();
        let manifest=output.join("manifest.json");
        crate::write_report(&manifest,&json!({"blocks":blocks,"outside_instructions":[]})).unwrap();
        assert!(check_bitcode(&manifest,1).is_ok());
        assert!(check_bitcode(&manifest,12).is_ok());
        fs::write(output.join("69.bc"),b"BC\xc0\xdeother").unwrap();
        assert!(check_bitcode(&manifest,12).is_err());
    }

    #[test]
    fn exact_generation_requires_complete_unmodified_artifacts(){
        let output=crate::test_scratch("ir-generation-receipt");
        let shard=output.join("shard_0040.json");
        let index=shard.with_extension("idx");
        fs::write(&shard,b"[]").unwrap();
        fs::write(&index,b"index").unwrap();
        for name in ["blocked_blocks.json","outside_flowchart.json"]{fs::write(output.join(name),b"[]").unwrap();}
        let manifest=json!({"shards":1,"shard_inputs":{"shard_0040.json":{
            "sha256":digest(&shard).unwrap(),"offset_index_sha256":digest(&index).unwrap()}}});
        crate::write_report(&output.join("manifest.json"),&manifest).unwrap();
        save(&output,"key",2).unwrap();
        let receipt=fs::read(output.join("generation-receipt.json")).unwrap();
        let mut generated=manifest.clone();
        generated["changed_shards"]=json!(1);
        generated["reused_shards"]=json!(0);
        save_generated(&output,"key",&generated,2).unwrap();
        assert_eq!(fs::read(output.join("generation-receipt.json")).unwrap(),receipt);
        generated["shards"]=json!(2);
        assert!(save_generated(&output,"key",&generated,2).is_err());
        assert_eq!(fs::read(output.join("generation-receipt.json")).unwrap(),receipt);
        let remill=output.join("missing.json");
        assert_eq!(load(&output,"key",&remill,2).unwrap()["reused_shards"],1);
        assert!(load(&output,"changed",&remill,2).is_none());
        let bitcode=output.join("one.bc");
        fs::write(&bitcode,b"BC\xc0\xdebody").unwrap();
        crate::write_report(&remill,&json!({"blocks":[{"status":"generated","bitcode":"one.bc",
            "artifact_sha256":digest(&bitcode).unwrap()}],"outside_instructions":[]})).unwrap();
        assert_eq!(load(&output,"key",&remill,12),load(&output,"key",&remill,1));
        assert!(load(&output,"key",&remill,12).is_some());
        fs::write(&bitcode,b"BC\xc0\xdechanged").unwrap();
        assert!(load(&output,"key",&remill,12).is_none());
        fs::remove_file(&remill).unwrap();
        fs::write(&index,b"wrong").unwrap();
        assert!(load(&output,"key",&remill,2).is_none());
        fs::write(&index,b"index").unwrap();
        fs::write(output.join("winapi_bindings.json"),b"[]").unwrap();
        assert!(load(&output,"key",&remill,2).is_none());
        fs::remove_file(output.join("winapi_bindings.json")).unwrap();
        fs::write(output.join("blocked_blocks.json"),b"[1]").unwrap();
        assert!(load(&output,"key",&remill,2).is_none());
    }
}
