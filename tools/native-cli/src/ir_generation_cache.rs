//! Complete IR generation receipts for exact-input focused iterations.
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const SIDECARS:[&str;5]=["remill_blocks.json","cross_version_contracts.json","winapi_bindings.json",
    "blocked_blocks.json","outside_flowchart.json"];

pub fn key(image:&[u8],inputs:&[&Path],seeds:&[u64],limit:Option<usize>)->Result<String>{
    // Paths matter because the manifest contains the resolved Remill artifact paths.
    let mut keys=Vec::with_capacity(inputs.len());
    for path in inputs{
        let hash=if path.is_file(){Some(crate::report_cache::file_digest(path)?)}else{None};
        keys.push((path,hash));
    }
    let options=serde_json::to_vec(&(keys,seeds,limit))?;
    crate::report_cache::key_from_digests([Sha256::digest(image).into(),Sha256::digest(options).into()])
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

fn inventory(output:&Path,manifest:&Value,workers:usize)->Result<BTreeMap<String,Option<String>>>{
    let shards=manifest["shard_inputs"].as_object().ok_or("missing IR shard inventory")?;
    let mut actual=BTreeSet::new();
    for entry in fs::read_dir(output)?{
        let name=entry?.file_name().to_string_lossy().into_owned();
        if name.starts_with("shard_")&&name.ends_with(".json"){actual.insert(name);}
    }
    if actual.len()!=shards.len()||actual.iter().any(|name|!shards.contains_key(name)){
        return Err("IR shard inventory changed".into());
    }
    let mut files=vec![("manifest.json".to_owned(),None)];
    for (name,row) in shards{
        if !file_name(name){return Err("invalid IR shard filename".into());}
        files.push((name.clone(),Some(row["sha256"].as_str().ok_or("missing IR shard digest")?)));
        let index=Path::new(name).with_extension("idx").to_string_lossy().into_owned();
        files.push((index,Some(row["offset_index_sha256"].as_str().ok_or("missing IR offset digest")?)));
    }
    let mut result=BTreeMap::new();
    for name in SIDECARS{
        if output.join(name).is_file(){files.push((name.to_owned(),None));}
        else if matches!(name,"blocked_blocks.json"|"outside_flowchart.json"){return Err("missing required IR sidecar".into());}
        else{result.insert(name.to_owned(),None);}
    }
    std::thread::scope(|scope|->Result<()>{
        let size=files.len().div_ceil(workers.max(1));
        let handles:Vec<_>=files.chunks(size).map(|batch|scope.spawn(move||->std::result::Result<Vec<(String,Option<String>)>,String>{
            let mut rows=Vec::with_capacity(batch.len());
            for (name,expected) in batch{
                let hash=digest(&output.join(name)).map_err(|error|error.to_string())?;
                if expected.is_some_and(|expected|expected!=hash){return Err(format!("IR artifact changed: {name}"));}
                rows.push((name.clone(),Some(hash)));
            }
            Ok(rows)
        })).collect();
        for handle in handles{result.extend(handle.join().map_err(|_|"IR receipt worker panicked")??);}
        Ok(())
    })?;
    Ok(result)
}

fn check_bitcode(path:&Path,workers:usize)->Result<()>{
    if !path.is_file(){return Ok(());}
    let manifest:Value=serde_json::from_slice(&fs::read(path)?)?;
    let directory=path.parent().unwrap_or(Path::new("."));
    let selected:Vec<_>=["blocks","outside_instructions"].into_iter().flat_map(|field|
        manifest[field].as_array().into_iter().flatten()).filter(|row|row["status"]!="failed").collect();
    if selected.is_empty(){return Ok(());}
    std::thread::scope(|scope|->Result<()>{
        let handles:Vec<_>=selected.chunks(selected.len().div_ceil(workers.max(1))).map(|batch|
            scope.spawn(move||->std::result::Result<(),String>{
                for row in batch{
                    let artifact=directory.join(row["bitcode"].as_str().ok_or("missing bitcode path")?);
                    if !crate::remill_frontier::artifact_matches(&artifact,row){return Err("Remill bitcode changed".into());}
                }
                Ok(())
            })).collect();
        for handle in handles{handle.join().map_err(|_|"IR bitcode worker panicked")??;}
        Ok(())
    })
}

pub fn load(output:&Path,key:&str,remill:&Path,workers:usize)->Option<Value>{
    let receipt:Value=serde_json::from_slice(&fs::read(output.join("generation-receipt.json")).ok()?).ok()?;
    if receipt["key"]!=key{return None;}
    let mut manifest:Value=serde_json::from_slice(&fs::read(output.join("manifest.json")).ok()?).ok()?;
    if serde_json::to_value(inventory(output,&manifest,workers).ok()?).ok()?!=receipt["files"]{return None;}
    check_bitcode(remill,workers).ok()?;
    manifest["changed_shards"]=json!(0);
    manifest["reused_shards"]=manifest["shards"].clone();
    Some(manifest)
}

pub fn save(output:&Path,key:&str,workers:usize)->Result<()>{
    let manifest:Value=serde_json::from_slice(&fs::read(output.join("manifest.json"))?)?;
    crate::write_report(&output.join("generation-receipt.json"),&json!({"key":key,"files":inventory(output,&manifest,workers)?}))
}

#[cfg(test)]
mod tests{
    use super::*;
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
