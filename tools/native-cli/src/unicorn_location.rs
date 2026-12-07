//! Locate the existing native Unicorn library without launching a Python interpreter.
use std::{env,fs,path::{Path,PathBuf}};

fn dll_in(path:&Path)->Option<PathBuf>{
    if path.is_file(){return Some(path.to_owned());}
    ["unicorn.dll","unicorn2.dll"].iter().map(|name|path.join(name)).find(|p|p.is_file())
}

fn python_packages(root:&Path)->Vec<PathBuf>{
    let mut paths=Vec::new();
    if let Ok(entries)=fs::read_dir(root){
        let mut entries:Vec<_>=entries.flatten().map(|e|e.path()).filter(|p|p.is_dir()).collect();
        entries.sort();
        for path in entries.into_iter().rev(){
            paths.push(path.join("Lib/site-packages/unicorn/lib"));
            paths.push(path.join("site-packages/unicorn/lib"));
        }
    }
    paths
}

pub fn resolve(explicit:Option<&Path>)->Result<PathBuf,Box<dyn std::error::Error>>{
    if let Some(path)=explicit.map(Path::to_owned).or_else(||env::var_os("UNICORN_DLL").map(PathBuf::from)){
        let dll=dll_in(&path).ok_or_else(||format!("no Unicorn DLL at {}",path.display()))?;
        crate::unicorn_probe::Unicorn::load(&dll)?;
        return Ok(dll.canonicalize()?);
    }
    let mut candidates=vec![PathBuf::from("target/unicorn")];
    if let Some(path)=env::var_os("PATH"){
        for directory in env::split_paths(&path){
            candidates.push(directory.join("Lib/site-packages/unicorn/lib"));
            if let Some(parent)=directory.parent(){
                candidates.push(parent.join("Lib/site-packages/unicorn/lib"));
            }
            candidates.push(directory);
        }
    }
    if let Some(root)=env::var_os("VIRTUAL_ENV"){candidates.push(PathBuf::from(root).join("Lib/site-packages/unicorn/lib"));}
    if let Some(local)=env::var_os("LOCALAPPDATA"){
        let local=PathBuf::from(local);
        candidates.extend(python_packages(&local.join("Programs/Python")));
        candidates.extend(python_packages(&local.join("Python")));
    }
    if let Some(roaming)=env::var_os("APPDATA"){candidates.extend(python_packages(&PathBuf::from(roaming).join("Python")));}
    if let Some(programs)=env::var_os("ProgramFiles"){candidates.extend(python_packages(&PathBuf::from(programs)));}
    for path in candidates{
        if let Some(dll)=dll_in(&path){
            if crate::unicorn_probe::Unicorn::load(&dll).is_ok(){return Ok(dll.canonicalize()?);}
        }
    }
    Err("Unicorn 2.1 DLL not found; set UNICORN_DLL to the host-architecture unicorn.dll or its directory".into())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn resolves_library_file_and_directory_candidates(){
        let root=env::temp_dir().join(format!("oldframe-unicorn-location-{}",std::process::id()));
        let _=fs::remove_dir_all(&root);
        let path=root.join("Python314/Lib/site-packages/unicorn/lib");
        fs::create_dir_all(&path).unwrap();
        let dll=path.join("unicorn.dll");
        fs::write(&dll,b"test").unwrap();
        assert_eq!(dll_in(&path),Some(dll.clone()));
        assert_eq!(dll_in(&dll),Some(dll));
        assert!(python_packages(&root).contains(&path));
        assert!(dll_in(&root).is_none());
        fs::remove_dir_all(root).unwrap();
    }
}
