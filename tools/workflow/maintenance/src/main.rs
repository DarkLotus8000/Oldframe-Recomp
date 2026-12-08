//! Explicitly invoked, user-only maintenance.
use std::{env,fs,io::{self,Write},path::{Path,PathBuf},process::Command};

type Result<T> = std::result::Result<T,Box<dyn std::error::Error>>;

#[derive(Default)]
struct Usage { files:u64, bytes:u64, linked:bool }

impl Usage {
    fn add(&mut self,other:Self) {
        self.files+=other.files;
        self.bytes+=other.bytes;
        self.linked|=other.linked;
    }
}

fn linked(metadata:&fs::Metadata)->bool {
    if metadata.file_type().is_symlink(){return true;}
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes()&0x400!=0
    }
    #[cfg(not(windows))]
    { false }
}

fn usage(path:&Path)->io::Result<Usage>{
    let metadata=fs::symlink_metadata(path)?;
    if linked(&metadata){return Ok(Usage{linked:true,..Usage::default()});}
    if metadata.is_file(){return Ok(Usage{files:1,bytes:metadata.len(),linked:false});}
    let mut total=Usage::default();
    if metadata.is_dir(){
        for entry in fs::read_dir(path)?{total.add(usage(&entry?.path())?);}
    }else{total.linked=true;}
    Ok(total)
}

fn safe_directory(root:&Path,relative:&Path)->io::Result<bool>{
    let mut current=root.to_path_buf();
    for part in relative.components(){
        let std::path::Component::Normal(name)=part else{return Ok(false);};
        current.push(name);
        let metadata=match fs::symlink_metadata(&current){
            Ok(metadata)=>metadata,
            Err(error) if error.kind()==io::ErrorKind::NotFound=>return Ok(false),
            Err(error)=>return Err(error),
        };
        if linked(&metadata)||!metadata.is_dir(){return Ok(false);}
    }
    Ok(true)
}

fn candidates(build_cache:bool,test_fixtures:bool,duplicate_builds:bool)->Vec<PathBuf>{
    let mut rows=Vec::new();
    for target in ["target","target/native-cli","target/workflow","target/i686-pc-windows-msvc",
        "tools/native-cli/target","tools/ida-export/target","tools/workflow/target"]{
        if duplicate_builds&&matches!(target,"tools/native-cli/target"|"tools/workflow/target"){
            rows.push(Path::new(target).components().collect());
            continue;
        }
        for profile in ["debug","release"]{
            let path=Path::new(target).components().collect::<PathBuf>().join(profile);
            rows.push(path.join("incremental"));
            if build_cache{
                for name in ["deps","build",".fingerprint"]{rows.push(path.join(name));}
            }
        }
    }
    if test_fixtures{rows.push(Path::new("target").join("test-fixtures"));}
    rows
}

fn tracked(root:&Path,relative:&Path)->Result<bool>{
    let output=Command::new("git").args(["ls-files","-z","--"]).arg(relative).current_dir(root).output()?;
    if !output.status.success(){return Err("git ls-files failed; refusing cleanup".into());}
    Ok(!output.stdout.is_empty())
}

fn mib(bytes:u64)->f64{bytes as f64/1048576.0}

fn inventory(root:&Path)->Result<()>{
    for target in ["target","tools/native-cli/target","tools/ida-export/target","tools/workflow/target"]{
        if !safe_directory(root,Path::new(target))?{continue;}
        let mut rows=Vec::new();
        for entry in fs::read_dir(root.join(target))?{
            let entry=entry?;
            rows.push((entry.file_name(),usage(&entry.path())?));
        }
        rows.sort_by_key(|(_,row)|std::cmp::Reverse(row.bytes));
        let mut total=Usage::default();
        for (name,row) in rows{
            println!("{:>10.2} MiB {:>8} files  {}{}",mib(row.bytes),row.files,
                Path::new(target).components().collect::<PathBuf>().join(name).display(),if row.linked{" (links skipped)"}else{""});
            total.add(row);
        }
        println!("{:>10.2} MiB {:>8} files  {} total\n",mib(total.bytes),total.files,Path::new(target).components().collect::<PathBuf>().display());
    }
    Ok(())
}

fn run()->Result<()>{
    let (mut apply,mut build_cache,mut show_inventory,mut test_fixtures,mut duplicate_builds)=(false,false,false,false,false);
    for argument in env::args().skip(1){
        match argument.as_str(){
            "--apply"=>apply=true,
            "--build-cache"=>build_cache=true,
            "--inventory"=>show_inventory=true,
            "--test-fixtures"=>test_fixtures=true,
            "--duplicate-builds"=>duplicate_builds=true,
            _=>return Err(format!("unknown option: {argument}").into()),
        }
    }
    if apply&&show_inventory{return Err("--inventory is read-only".into());}
    let root=env::current_dir()?.canonicalize()?;
    if !root.join("tools/native-cli/Cargo.toml").is_file()||!root.join(".git").exists(){
        return Err("run cleanup from the Oldframe-Recomp repository".into());
    }
    println!("Close game processes, build tools and agents before applying cleanup.");
    if show_inventory{return inventory(&root);}
    let mut rows=Vec::new();
    let mut total=Usage::default();
    for relative in candidates(build_cache,test_fixtures,duplicate_builds){
        if !safe_directory(&root,&relative)?{continue;}
        if relative.ends_with("target")&&!root.join(&relative).join("CACHEDIR.TAG").is_file(){
            println!("Preserved {} (not a recognized Cargo cache)",relative.display());
            continue;
        }
        let row=usage(&root.join(&relative))?;
        if row.linked||tracked(&root,&relative)?{
            println!("Preserved {} (linked, special or tracked files)",relative.display());
            continue;
        }
        println!("{:>10.2} MiB {:>8} files  {}",mib(row.bytes),row.files,relative.display());
        total.add(row);
        rows.push(relative);
    }
    println!("Reclaimable logical file size: {:.2} MiB across {} files",mib(total.bytes),total.files);
    println!("Protected: game files, IDA indexes, IR, Remill bitcode/objects, verification evidence and vendored DLLs.");
    if !apply{
        println!("Preview only. Add --apply to request deletion; --build-cache or --duplicate-builds includes more Cargo artifacts.");
        return Ok(());
    }
    if rows.is_empty(){return Ok(());}
    println!("Deleted compiler caches must be rebuilt; the next compilation may be slower.");
    print!("Type DELETE to remove only the listed directories: ");
    io::stdout().flush()?;
    let mut answer=String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim()!="DELETE"{println!("Cancelled; nothing deleted.");return Ok(());}
    let pipeline=Path::new("target/pipeline");
    if !safe_directory(&root,Path::new("target"))?{return Err("unsafe target directory".into());}
    if !root.join(pipeline).exists(){fs::create_dir(root.join(pipeline))?;}
    if !safe_directory(&root,pipeline)?{return Err("unsafe pipeline directory".into());}
    let lock_path=root.join(pipeline).join(".writer.lock");
    if fs::symlink_metadata(&lock_path).is_ok_and(|metadata|linked(&metadata)){
        return Err("unsafe pipeline lock".into());
    }
    let lock=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(lock_path)?;
    lock.try_lock().map_err(|error|format!("pipeline is running: {error}"))?;
    for relative in rows{
        if !safe_directory(&root,&relative)?||usage(&root.join(&relative))?.linked||tracked(&root,&relative)?
            ||relative.ends_with("target")&&!root.join(&relative).join("CACHEDIR.TAG").is_file(){
            return Err(format!("cleanup target changed: {}",relative.display()).into());
        }
        fs::remove_dir_all(root.join(&relative))?;
        println!("Removed {}",relative.display());
    }
    println!("Cleanup completed.");
    Ok(())
}

fn main(){
    if let Err(error)=run(){eprintln!("ERROR: {error}");std::process::exit(1);}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn duplicate_builds_select_only_old_local_targets(){
        let rows=candidates(false,false,true);
        let native=Path::new("tools").join("native-cli").join("target");
        let workflow=Path::new("tools").join("workflow").join("target");
        assert!(rows.contains(&native)&&rows.contains(&workflow));
        assert!(!rows.iter().any(|path|path!=&native&&path.starts_with(&native)));
        assert!(!rows.iter().any(|path|path!=&workflow&&path.starts_with(&workflow)));
        assert!(!rows.contains(&Path::new("tools").join("ida-export").join("target")));
    }

    #[test]
    fn only_known_cargo_cache_subdirectories_are_selected(){
        assert!(candidates(false,false,false).iter().all(|path|path.ends_with("incremental")));
        assert!(candidates(true,false,false).iter().all(|path|["incremental","deps","build",".fingerprint"]
            .iter().any(|name|path.ends_with(name))));
        assert!(!candidates(true,false,false).iter().any(|path|path.starts_with("target/remill-frontier")||
            path.starts_with("target/remill-objects")||path.starts_with("target/translation-ir")));
    }
}
