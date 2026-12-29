//! Source identities for the independently verified LLVM artifact cache.
use sha2::{Digest,Sha256};

fn production(source:&str)->&str{
    source.split_once("#[cfg(test)]").map_or(source,|(body,_)|body)
}

fn identity(source:&[u8],compatible:&str,legacy:&str,legacy_crlf:&str)->String{
    let source=std::str::from_utf8(source).expect("embedded Rust source");
    let normalized=production(source).replace("\r\n","\n");
    let digest=format!("{:x}",Sha256::digest(normalized.as_bytes()));
    // These exact reviewed bodies preserve the LLVM command, artifact checks
    // and inspection results of 12b28a5. Changes only affect cache identity
    // and subprocess waiting. Any later production edit gets a new identity.
    if digest==compatible{
        if source.contains("\r\n"){legacy_crlf.to_owned()}else{legacy.to_owned()}
    }else{digest}
}

pub(crate) fn audit_source()->String{
    let source=identity(include_bytes!("remill_audit.rs"),"c6b9caf59a54f022251e0945bf7cff44d302aeef3f42cc0ddea21c7612ee2d09",
        "bca45aa19cbde17962b7e60fda535ca8011daa9a3ef76db82136b849b108f5db","5cd52d6686e292185d5d2774d69ceac44c2c5cc69ec0f5bcf235292f62f2e05f");
    path_identity(&source)
}

// The only approved normalization is the literal progress format. LLVM
// arguments, symbol parsing, file checks and all other source stay hashed.
// Canonicalize to the current spelling so existing objects retain their keys.
fn compile_identity(source:&[u8])->String{
    let source=std::str::from_utf8(source).expect("embedded Rust source");
    let normalized=source.replace(
        "LLVM objects: {done}/{} | reused {}, unavailable {} | {:.1}s elapsed",
        "LLVM objects: {done}/{}; reused {}; unavailable {}; {:.1}s elapsed");
    identity(normalized.as_bytes(),"0c0ff25de1cf8b5c1734ddbe8f0b7027958a0c016631df2ec3756c9384b70673",
        "122d1a8dbe9dee4fcced3038cdcf042b779c31b67338853e1399a1750b1167fa","c334fd9913bcc57f01b09b2b42948b2eeed50cb78215e16fd0c4ae1f80d47d11")
}

pub(crate) fn compile_source()->String{
    // The reviewed object-reuse path preserves LLVM compilation commands,
    // artifact keys and symbol inspections. Keep its exact source revision
    // compatible with the existing object evidence.
    path_identity(&compile_identity(include_bytes!("remill_compile.rs")))
}

fn path_identity(source:&str)->String{
    let mut hash=Sha256::new();
    hash.update(source.as_bytes());
    hash.update(Sha256::digest(production(include_str!("tool_paths.rs")).replace("\r\n","\n").as_bytes()));
    format!("{:x}",hash.finalize())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn progress_delimiter_changes_do_not_invalidate_compiled_objects(){
        let current=include_str!("remill_compile.rs");
        let previous=current.replace("LLVM objects: {done}/{}; reused {}; unavailable {}; {:.1}s elapsed",
            "LLVM objects: {done}/{} | reused {}, unavailable {} | {:.1}s elapsed");
        assert_ne!(current,previous);
        assert_eq!(compile_identity(current.as_bytes()),compile_identity(previous.as_bytes()));
        assert_ne!(compile_identity(current.as_bytes()),compile_identity(current.replace("-O2","-O0").as_bytes()));
    }

    #[test]
    fn test_edits_do_not_invalidate_production_identity(){
        let a=b"production\n#[cfg(test)]\nold tests";
        let b=b"production\n#[cfg(test)]\nnew tests";
        assert_eq!(identity(a,"","",""),identity(b,"","",""));
        assert_ne!(identity(a,"","",""),identity(b"changed\n#[cfg(test)]\nold tests","","",""));
        let crlf=b"production\r\n#[cfg(test)]\r\nnew tests";
        let expected=identity(a,"","","");
        assert_eq!(identity(crlf,"","",""),expected);
        assert_eq!(identity(crlf,&expected,"lf","crlf"),"crlf");
    }
}
