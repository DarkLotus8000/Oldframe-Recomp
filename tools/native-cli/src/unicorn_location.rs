//! Locate the existing native Unicorn library for independent x86 verification.
use std::{env,path::{Path,PathBuf}};

fn dll_in(path:&Path)->Option<PathBuf>{
    if path.is_file(){return Some(path.to_owned());}
    ["unicorn.dll","unicorn2.dll"].iter().map(|name|path.join(name)).find(|p|p.is_file())
}

pub fn resolve(explicit:Option<&Path>)->Result<PathBuf,Box<dyn std::error::Error>>{
    if let Some(path)=explicit.map(Path::to_owned).or_else(||env::var_os("UNICORN_DLL").map(PathBuf::from)){
        let dll=dll_in(&path).ok_or_else(||format!("no Unicorn DLL at {}",path.display()))?;
        crate::unicorn_probe::Unicorn::load(&dll)?;
        return Ok(dll.canonicalize()?);
    }
    let repository=Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bundled=repository.join("tools/unicorn").join(match env::consts::ARCH{
        "x86_64"=>"x64",
        "x86"=>"x86",
        other=>other,
    });
    let mut candidates=vec![bundled,repository.join("target/unicorn")];
    if let Some(path)=env::var_os("PATH"){candidates.extend(env::split_paths(&path));}
    for path in candidates{
        if let Some(dll)=dll_in(&path){
            if crate::unicorn_probe::Unicorn::load(&dll).is_ok(){return Ok(dll.canonicalize()?);}
        }
    }
    Err("Unicorn 2.1 DLL not found; run tools\\vendor-unicorn.cmd or set UNICORN_DLL to the host-architecture DLL".into())
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::fs;
    #[test]
    fn resolves_library_file_and_directory_candidates(){
        let root=env::temp_dir().join(format!("oldframe-unicorn-location-{}",std::process::id()));
        let _=fs::remove_dir_all(&root);
        let path=root.join("unicorn");
        fs::create_dir_all(&path).unwrap();
        let dll=path.join("unicorn.dll");
        fs::write(&dll,b"test").unwrap();
        assert_eq!(dll_in(&path),Some(dll.clone()));
        assert_eq!(dll_in(&dll),Some(dll));
        assert!(dll_in(&root).is_none());
        fs::remove_dir_all(root).unwrap();
    }
}
