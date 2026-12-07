//! Stable dirty-page evidence shared by runtime and native verification tools.
pub fn dirty_page_hashes(before:&[u8],after:&[u8],live_stack:usize,page_size:usize,detailed:Option<usize>)->String{
    assert_ne!(page_size,0);
    assert_eq!(before.len(),after.len());
    before.chunks(page_size).zip(after.chunks(page_size)).enumerate().filter_map(|(page,(old,new))|{
        if old==new{return None;}
        let address=page*page_size;
        let mut bytes=new.to_vec();
        let start=0x10000usize.saturating_sub(address);
        let end=live_stack.saturating_sub(address).min(bytes.len()).min(old.len());
        if start<end{bytes[start..end].copy_from_slice(&old[start..end]);}
        if old==bytes{return None;}
        let hash=old.iter().zip(&bytes).fold(0xcbf29ce484222325u64,|hash,(old,new)|{
            let changed=old!=new;
            [u8::from(changed),if changed{*new}else{0}].into_iter().fold(hash,|hash,byte|
                (hash^u64::from(byte)).wrapping_mul(0x100000001b3))
        });
        if detailed==Some(address){
            use std::fmt::Write;
            let mut contents=String::with_capacity(bytes.len()*2);
            for byte in bytes{write!(contents,"{byte:02x}").unwrap();}
            Some(format!("{address:08x}:{hash:016x}:{contents}"))
        }else{Some(format!("{address:08x}:{hash:016x}"))}
    }).collect::<Vec<_>>().join(",")
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn dead_stack_bytes_do_not_hide_live_memory(){
        let before=vec![0;0x10010];
        let mut after=before.clone();
        after[0xffff]=1;
        after[0x10000]=2;
        after[0x10005]=3;
        let result=dirty_page_hashes(&before,&after,0x10005,0x1000,Some(0x10000));
        assert!(result.starts_with("0000f000:"));
        assert!(result.ends_with(":00000000000300000000000000000000"));
        after[0xffff]=0;
        after[0x10005]=0;
        assert_eq!(dirty_page_hashes(&before,&after,0x10005,0x1000,None),"");
    }

    #[test]
    fn unchanged_and_changed_pages_keep_original_order(){
        let before=[0,0,0,0];
        let after=[0,1,2,0];
        assert_eq!(dirty_page_hashes(&before,&before,0,2,None),"");
        let text=dirty_page_hashes(&before,&after,0,2,Some(2));
        let parts:Vec<_>=text.split(',').collect();
        assert_eq!(parts.len(),2);
        assert!(parts[0].starts_with("00000000:"));
        assert!(parts[1].starts_with("00000002:"));
        assert!(parts[1].ends_with(":0200"));
    }
}
