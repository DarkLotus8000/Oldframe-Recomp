use oldframe_tools::{compare_report, load_inputs, worklist, write_report};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet, env, fs, path::{Path,PathBuf}, time::Instant};

#[derive(Deserialize,Serialize)]
struct Cache{key:String,plan:worklist::Plan}

fn cache_key(executable:&Path,index:&Path,seeds:&[u64],excluded:&BTreeSet<u64>,limit:Option<usize>)->Result<String,Box<dyn std::error::Error>>{
    let binary=env::current_exe()?;
    let mut digest=Sha256::new();
    for path in [executable,index,&binary]{digest.update(fs::read(path)?);}
    digest.update(serde_json::to_vec(&(seeds,excluded,limit))?);
    Ok(format!("{:x}",digest.finalize()))
}

fn cached_plan(path: &Path, key: &str) -> Option<worklist::Plan> {
    let entry: Cache = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    (entry.key == key).then_some(entry.plan)
}

fn address(value: &str) -> Result<u64, std::num::ParseIntError> {
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse()
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut args = env::args_os().skip(1);
    let installation = PathBuf::from(args.next().ok_or("usage: oldframe-worklist INSTALLATION --seed ADDRESS [--exclude ADDRESS] [--limit N] [--analysis-index PATH] [--output PATH] [--compare PATH]")?);
    let mut index_path = PathBuf::from("target/ida-analysis.json");
    let mut output = PathBuf::from("target/worklist-rust.json");
    let mut cache = None;
    let mut seeds = Vec::new();
    let mut excluded = BTreeSet::new();
    let mut limit = None;
    let mut compare = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("missing option value")?;
        match flag.to_str() {
            Some("--analysis-index") => index_path = value.into(),
            Some("--output") => output = value.into(),
            Some("--compare") => compare = Some(PathBuf::from(value)),
            Some("--cache") => cache = Some(PathBuf::from(value)),
            Some("--seed") => seeds.push(address(value.to_str().ok_or("invalid seed")?)?),
            Some("--exclude") => { excluded.insert(address(value.to_str().ok_or("invalid exclusion")?)?); }
            Some("--limit") => limit = Some(value.to_str().ok_or("invalid limit")?.parse()?),
            _ => return Err(format!("unknown option: {}", flag.to_string_lossy()).into()),
        }
    }
    if seeds.is_empty() { return Err("at least one --seed is required".into()); }
    let executable=installation.join("Warframe.exe");
    let key=cache.as_deref().map(|_|cache_key(&executable,&index_path,&seeds,&excluded,limit)).transpose()?;
    let cached=cache.as_deref().zip(key.as_deref()).and_then(|(path,key)|cached_plan(path,key));
    let cache_hit=cached.is_some();
    let (_, index) = load_inputs(&installation, &index_path)?;
    let plan = cached.unwrap_or_else(||worklist::plan(&index, &seeds, &excluded, limit));
    if let (Some(path),Some(key))=(cache.as_deref(),key){write_report(path,&serde_json::to_value(Cache{key,plan:plan.clone()})?)?;}
    let mut report = serde_json::to_value(&plan)?;
    if cache.is_some(){report["cache_hit"]=serde_json::json!(cache_hit);}
    if let Some(reference) = compare {
        compare_report(&reference, &report)?;
        println!("Rust/reference dependency worklist: MATCH");
    }
    write_report(&output, &report)?;
    println!("Planned {} functions, {} cycles, {} missing targets in {:.3}s",
             plan.work.len(), plan.cycles.len(), plan.missing.len(), started.elapsed().as_secs_f64());
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worklist_cache_tracks_index_content_and_plan_inputs() {
        let directory=env::temp_dir().join(format!("oldframe-worklist-cache-{}",std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let executable=directory.join("Warframe.exe");
        let index=directory.join("index.json");
        let cache=directory.join("plan.json");
        fs::write(&executable,b"exe").unwrap();
        fs::write(&index,b"index1").unwrap();
        let seeds=[1];
        let excluded=BTreeSet::new();
        let key=cache_key(&executable,&index,&seeds,&excluded,None).unwrap();
        assert!(cached_plan(&cache,&key).is_none());
        let plan=worklist::Plan{work:vec![1,2],cycles:vec![],missing:vec![]};
        write_report(&cache,&serde_json::to_value(Cache{key:key.clone(),plan:plan.clone()}).unwrap()).unwrap();
        assert_eq!(cached_plan(&cache,&key),Some(plan));
        fs::write(&index,b"index2").unwrap();
        let changed=cache_key(&executable,&index,&seeds,&excluded,None).unwrap();
        assert_ne!(key,changed);
        assert!(cached_plan(&cache,&changed).is_none());
        assert_ne!(changed,cache_key(&executable,&index,&seeds,&excluded,Some(1)).unwrap());
        assert_ne!(changed,cache_key(&executable,&index,&[2],&excluded,None).unwrap());
        assert_ne!(changed,cache_key(&executable,&index,&seeds,&BTreeSet::from([2]),None).unwrap());
        fs::write(&cache,b"{").unwrap();
        assert!(cached_plan(&cache,&key).is_none());
        fs::remove_dir_all(directory).unwrap();
    }
}
