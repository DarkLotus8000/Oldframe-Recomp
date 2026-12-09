//! Complete IR generation receipts for exact-input focused iterations.
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path,sync::atomic::{AtomicUsize,Ordering}};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const SIDECARS:[&str;5]=["remill_blocks.json","cross_version_contracts.json","winapi_bindings.json",
    "blocked_blocks.json","outside_flowchart.json"];

// File sizes and access costs differ substantially. Pull the next item rather
// than partitioning a sorted inventory into fixed, potentially uneven chunks.
pub fn parallel_map<T:Sync,R:Send>(items:&[T],workers:usize,
    work:impl Fn(&T)->std::result::Result<R,String>+Sync)->std::result::Result<Vec<R>,String>{
    let workers=workers.max(1).min(items.len());
    if workers<=1{return items.iter().map(work).collect();}
    let cursor=AtomicUsize::new(0);
    let collect=||{
        let mut rows=Vec::new();
        loop{
            let index=cursor.fetch_add(1,Ordering::Relaxed);
            let Some(item)=items.get(index)else{break;};
            rows.push((index,work(item)?));
        }
        Ok::<_,String>(rows)
    };
    let mut rows=std::thread::scope(|scope|{
        // The calling thread participates instead of waiting for an extra
        // spawned worker. Total active workers still match the budget.
        let handles:Vec<_>=(1..workers).map(|_|scope.spawn(&collect)).collect();
        let mut rows=collect()?;
        rows.reserve(items.len()-rows.len());
        for handle in handles{rows.extend(handle.join().map_err(|_|"parallel worker panicked")??);}
        Ok::<_,String>(rows)
    })?;
    rows.sort_unstable_by_key(|(index,_)|*index);
    Ok(rows.into_iter().map(|(_,value)|value).collect())
}

pub fn key(image:&[u8],inputs:&[&Path],seeds:&[u64],limit:Option<usize>,workers:usize)->Result<String>{
    // Paths matter because the manifest contains the resolved Remill artifact paths.
    // Preserve input ordering and the existing content-key serialization.
    // Hash the original image in the same pool as the independent input files.
    let hashes=parallel_map(&(0..=inputs.len()).collect::<Vec<_>>(),workers,|&i|{
        if i==inputs.len(){return Ok(Some(Sha256::digest(image).into()));}
        let path=inputs[i];
        if path.is_file(){crate::report_cache::file_digest(path).map(Some).map_err(|error|error.to_string())}
        else{Ok(None)}
    })?;
    let image_hash=hashes.last().copied().flatten().ok_or("missing image digest")?;
    let keys:Vec<_>=inputs.iter().zip(hashes.into_iter().take(inputs.len())).collect();
    let options=serde_json::to_vec(&(keys,seeds,limit))?;
    crate::report_cache::key_from_digests([image_hash,Sha256::digest(options).into()])
}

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

fn inventory(output:&Path,manifest:&Value,manifest_hash:String,workers:usize)->Result<BTreeMap<String,Option<String>>>{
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
    let rows=parallel_map(&files,workers,|(name,expected)|{
        let hash=digest(&output.join(name)).map_err(|error|error.to_string())?;
        if expected.is_some_and(|expected|expected!=hash){return Err(format!("IR artifact changed: {name}"));}
        Ok((name.clone(),Some(hash)))
    })?;
    result.extend(rows);
    Ok(result)
}

fn check_bitcode(path:&Path,workers:usize)->Result<()>{
    if !path.is_file(){return Ok(());}
    #[derive(serde::Deserialize)]
    struct Inventory{
        blocks:Vec<Artifact>,
        outside_instructions:Vec<Artifact>,
    }
    #[derive(serde::Deserialize)]
    struct Artifact{
        status:String,
        bitcode:Option<String>,
        artifact_sha256:Option<String>,
    }
    let manifest:Inventory=serde_json::from_slice(&fs::read(path)?)?;
    let directory=path.parent().unwrap_or(Path::new("."));
    let selected:Vec<_>=manifest.blocks.iter().chain(&manifest.outside_instructions)
        .filter(|row|row.status!="failed").collect();
    // Batch small files to reduce atomic work allocation and reuse a buffer
    // per batch instead of allocating once per bitcode artifact.
    let batches:Vec<_>=selected.chunks(32).collect();
    parallel_map(&batches,workers,|batch|{
        use std::io::Read;
        let mut bytes=Vec::new();
        for row in *batch{
            let artifact=directory.join(row.bitcode.as_deref().ok_or("missing bitcode path")?);
            bytes.clear();
            fs::File::open(artifact).and_then(|mut file|file.read_to_end(&mut bytes))
                .map_err(|error|error.to_string())?;
            if bytes.len()<=4||(!bytes.starts_with(b"BC\xc0\xde")&&!bytes.starts_with(b"\xde\xc0\x17\x0b"))||
                !row.artifact_sha256.as_deref().is_some_and(|hash|crate::report_cache::digest_matches(&bytes,hash)){
                return Err("Remill bitcode changed".into());
            }
        }
        Ok(())
    })?;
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
    if inventory(output,&manifest,manifest_hash.clone(),workers).ok()?!=expected{return None;}
    check_bitcode(remill,workers).ok()?;
    manifest["changed_shards"]=json!(0);
    manifest["reused_shards"]=manifest["shards"].clone();
    Some(manifest)
}

pub fn save(output:&Path,key:&str,workers:usize)->Result<()>{
    let bytes=fs::read(output.join("manifest.json"))?;
    let manifest:Value=serde_json::from_slice(&bytes)?;
    let manifest_hash=format!("{:x}",Sha256::digest(&bytes));
    drop(bytes);
    crate::write_report(&output.join("generation-receipt.json"),&json!({"key":key,"files":inventory(output,&manifest,manifest_hash,workers)?}))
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
        let remill=output.join("missing.json");
        assert_eq!(load(&output,"key",&remill,2).unwrap()["reused_shards"],1);
        assert!(load(&output,"changed",&remill,2).is_none());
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
