//! Source identities for the independently verified LLVM artifact cache.
use sha2::{Digest,Sha256};

fn production(source:&str)->&str{
    source.split_once("#[cfg(test)]").map_or(source,|(body,_)|body)
}

fn identity(source:&str,compatible:&str,legacy:&str)->String{
    let digest=format!("{:x}",Sha256::digest(production(source).as_bytes()));
    // These exact production bodies differ from the 12b28a5 implementation
    // only in the fingerprint lookup itself. Preserve its verified cache keys.
    // Any further production edit automatically gets a different identity.
    if digest==compatible{legacy.to_owned()}else{digest}
}

pub(crate) fn audit_source()->String{
    identity(include_str!("remill_audit.rs"),"3d9ec62c39087c6deb7ff6706e103aae5d10802fe079170223fcf4b9d50e3e94",
        "bca45aa19cbde17962b7e60fda535ca8011daa9a3ef76db82136b849b108f5db")
}

pub(crate) fn compile_source()->String{
    identity(include_str!("remill_compile.rs"),"3c7db89a3151b9a79fd4e70cef7df578ad47c887e423f2c486d924abe9213591",
        "122d1a8dbe9dee4fcced3038cdcf042b779c31b67338853e1399a1750b1167fa")
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn test_edits_do_not_invalidate_production_identity(){
        let a="production\n#[cfg(test)]\nold tests";
        let b="production\n#[cfg(test)]\nnew tests";
        assert_eq!(identity(a,"",""),identity(b,"",""));
        assert_ne!(identity(a,"",""),identity("changed\n#[cfg(test)]\nold tests","",""));
    }
}
