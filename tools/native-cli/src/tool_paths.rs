//! Windows paths at external tool boundaries; Rust filesystem paths stay unchanged.
use std::{ffi::OsString, fs, io, path::{Path, PathBuf}};

// Resolve relative paths and dot components before adding the extended prefix.
// Unlike canonicalization this also works for paths which do not yet exist,
// optional include directories, and UNC paths without contacting the server.
#[cfg(windows)]
pub(crate) fn external(path: &Path) -> io::Result<PathBuf> {
    use std::{os::windows::ffi::{OsStrExt,OsStringExt},path::{Component,Prefix}};
    let absolute=std::path::absolute(path)?;
    if absolute.as_os_str().encode_wide().count()<248 {
        return Ok(path.to_owned());
    }
    let Some(Component::Prefix(prefix))=absolute.components().next() else {
        return Err(io::Error::other("expected an absolute Windows tool path"));
    };
    let extended=match prefix.kind(){
        Prefix::Disk(_)=>{
            let mut value=OsString::from(r"\\?\");
            value.push(absolute.as_os_str());
            value
        }
        Prefix::UNC(_,_)=>{
            let mut value=OsString::from(r"\\?\UNC\");
            let tail:Vec<_>=absolute.as_os_str().encode_wide().skip(2).collect();
            value.push(OsString::from_wide(&tail));
            value
        }
        _=>return Ok(absolute),
    };
    Ok(extended.into())
}

#[cfg(not(windows))]
pub(crate) fn external(path: &Path) -> io::Result<PathBuf> { Ok(path.to_owned()) }

pub(crate) fn argument(prefix: &str, path: &Path) -> io::Result<OsString> {
    let mut result = OsString::from(prefix);
    result.push(external(path)?);
    Ok(result)
}

#[cfg(windows)]
pub(crate) fn needs_short_stage(path: &Path) -> io::Result<bool> {
    use std::{os::windows::ffi::OsStrExt,path::{Component,Prefix}};
    let absolute=std::path::absolute(path)?;
    Ok(absolute.as_os_str().encode_wide().count()>=248 || matches!(absolute.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(),
            Prefix::Verbatim(_) | Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(_, _))))
}

#[cfg(not(windows))]
pub(crate) fn needs_short_stage(_: &Path) -> io::Result<bool> { Ok(false) }

/// Older Remill builds may reject MAX_PATH-length and verbatim paths.
/// Stage only incompatible output paths before copying to the unpublished destination.
pub(crate) struct RemillOutput {
    path: PathBuf,
    staging: Option<PathBuf>,
}

impl RemillOutput {
    pub(crate) fn new(destination: &Path) -> io::Result<Self> {
        if !needs_short_stage(destination)? {
            return Ok(Self {path:destination.to_owned(),staging:None});
        }
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::path::absolute(std::env::var_os("OLDFRAME_SHORT_TEMP")
            .map(PathBuf::from).unwrap_or_else(std::env::temp_dir))?;
        for _ in 0..128 {
            let directory = root.join(format!("of-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
            let path = directory.join("out.bc");
            if needs_short_stage(&path)? {
                return Err(io::Error::other("Remill requires a short non-verbatim temporary path; set OLDFRAME_SHORT_TEMP to an existing short writable directory"));
            }
            match fs::create_dir(&directory) {
                Ok(()) => return Ok(Self {path,staging:Some(directory)}),
                Err(error) if error.kind()==io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("could not reserve a short Remill temporary directory"))
    }

    pub(crate) fn path(&self) -> &Path { &self.path }
    pub(crate) fn staged(&self) -> bool { self.staging.is_some() }

    pub(crate) fn finish(&self, destination: &Path) -> io::Result<()> {
        if self.staged() { fs::copy(&self.path,destination)?; }
        Ok(())
    }
}

impl Drop for RemillOutput {
    fn drop(&mut self) {
        if let Some(directory)=&self.staging {
            let _=fs::remove_file(&self.path);
            let _=fs::remove_dir(directory);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_paths_are_unchanged() {
        let path=if cfg!(windows){Path::new(r"C:\x.bc")}else{Path::new("x.bc")};
        assert_eq!(external(path).unwrap(),path);
        let mut expected=OsString::from("--bc_out=");
        expected.push(path);
        assert_eq!(argument("--bc_out=",path).unwrap(),expected);
        let output=RemillOutput::new(path).unwrap();
        assert_eq!(output.path(),path);
        assert!(!output.staged());
    }

    #[cfg(windows)]
    #[test]
    fn extended_paths_do_not_require_existing_directories_or_unc_shares() {
        let path=PathBuf::from(format!(r"C:\{}\{}\missing\file.bc","a".repeat(120),"b".repeat(120)));
        assert_eq!(external(&path).unwrap(),PathBuf::from(format!(r"\\?\{}",path.display())));
        let unc=PathBuf::from(format!(r"\\example\share\{}\{}\missing.bc","a".repeat(120),"b".repeat(120)));
        let expected=PathBuf::from(format!(r"\\?\UNC\example\share\{}\{}\missing.bc","a".repeat(120),"b".repeat(120)));
        assert_eq!(external(&unc).unwrap(),expected);
        assert_eq!(external(&expected).unwrap(),expected);
    }

    #[cfg(windows)]
    #[test]
    fn long_paths_support_new_outputs_and_short_staging() {
        let root=crate::test_scratch("long-tool-path");
        let parent=root.join("a".repeat(120)).join("b".repeat(120));
        fs::create_dir_all(&parent).unwrap();
        let path=parent.join("test.bc");
        let extended=external(&path).unwrap();
        assert!(extended.to_string_lossy().starts_with(r"\\?\"));
        fs::write(&extended,b"BC\xc0\xde").unwrap();
        assert_eq!(fs::read(&path).unwrap(),b"BC\xc0\xde");
        let destination=parent.join("staged.bc");
        let output=RemillOutput::new(&destination).unwrap();
        assert!(output.staged());
        assert!(!needs_short_stage(output.path()).unwrap());
        assert!(needs_short_stage(Path::new(r"\\?\C:\x.bc")).unwrap());
        fs::write(output.path(),b"BC\xc0\xde").unwrap();
        output.finish(&destination).unwrap();
        let staging=output.path().parent().unwrap().to_owned();
        drop(output);
        assert!(!staging.exists());
        assert_eq!(fs::read(destination).unwrap(),b"BC\xc0\xde");
        fs::remove_dir_all(root).unwrap();
    }
}
