//! Read only requested functions from a hash-validated IR shard.
use serde::de::{DeserializeOwned,DeserializeSeed,Error,IgnoredAny,SeqAccess,Visitor};
use serde::Deserializer;
use serde_json::Value;
#[cfg(test)]
use sha2::{Digest,Sha256};
use std::{fs,path::Path};
use std::{collections::BTreeSet,fmt,marker::PhantomData};

struct Selected<'a,T>{
    wanted:&'a BTreeSet<u64>,
    marker:PhantomData<T>,
}

impl<'de,T:DeserializeOwned> DeserializeSeed<'de> for Selected<'_,T>{
    type Value=Vec<(u64,T)>;

    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        d.deserialize_seq(self)
    }
}

impl<'de,T:DeserializeOwned> Visitor<'de> for Selected<'_,T>{
    type Value=Vec<(u64,T)>;

    fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("IR function array")}

    fn visit_seq<A:SeqAccess<'de>>(self,mut seq:A)->Result<Self::Value,A::Error>{
        let mut rows=Vec::new();
        while let Some(row)=seq.next_element_seed(SelectedFunction::<T>{wanted:self.wanted,marker:PhantomData})?{
            if let Some(row)=row{rows.push(row);}
        }
        Ok(rows)
    }
}

struct SelectedFunction<'a,T>{
    wanted:&'a BTreeSet<u64>,
    marker:PhantomData<T>,
}

impl<'de,T:DeserializeOwned> DeserializeSeed<'de> for SelectedFunction<'_,T>{
    type Value=Option<(u64,T)>;

    fn deserialize<D:Deserializer<'de>>(self,d:D)->Result<Self::Value,D::Error>{
        d.deserialize_tuple(3,self)
    }
}

impl<'de,T:DeserializeOwned> Visitor<'de> for SelectedFunction<'_,T>{
    type Value=Option<(u64,T)>;

    fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result{f.write_str("IR function tuple")}

    fn visit_seq<A:SeqAccess<'de>>(self,mut seq:A)->Result<Self::Value,A::Error>{
        let root:u64=seq.next_element()?.ok_or_else(||A::Error::custom("missing function address"))?;
        seq.next_element::<IgnoredAny>()?.ok_or_else(||A::Error::custom("missing function metadata"))?;
        if self.wanted.contains(&root){
            let blocks=seq.next_element()?.ok_or_else(||A::Error::custom("missing function blocks"))?;
            Ok(Some((root,blocks)))
        }else{
            // The JSON parser still validates syntax without allocating instruction trees.
            seq.next_element::<IgnoredAny>()?.ok_or_else(||A::Error::custom("missing function blocks"))?;
            Ok(None)
        }
    }
}

pub(crate) fn selected_functions<T:DeserializeOwned>(data:&[u8],wanted:&BTreeSet<u64>)->serde_json::Result<Vec<(u64,T)>>{
    let mut parser=serde_json::Deserializer::from_slice(data);
    let rows=Selected::<T>{wanted,marker:PhantomData}.deserialize(&mut parser)?;
    parser.end()?;
    Ok(rows)
}

// Fixed-width little-endian records avoid parsing an entire JSON shard for sparse queries.
const MAGIC:&[u8;8]=b"OFRIDX01";
const RECORD_SIZE:usize=24;

pub(crate) fn offset_index(records:&[(u64,usize,usize)])->Vec<u8>{
    let mut bytes=Vec::with_capacity(MAGIC.len()+records.len()*RECORD_SIZE);
    bytes.extend(MAGIC);
    for &(root,start,length) in records{
        bytes.extend(root.to_le_bytes());
        bytes.extend((start as u64).to_le_bytes());
        bytes.extend((length as u64).to_le_bytes());
    }
    bytes
}

type ReadResult<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn selected_indexed<T:DeserializeOwned>(data:&[u8],index:&[u8],count:usize,wanted:&BTreeSet<u64>)->ReadResult<Vec<(u64,T)>>{
    let records=index.strip_prefix(MAGIC).ok_or("invalid IR offset index header")?;
    if records.len()%RECORD_SIZE!=0||records.len()/RECORD_SIZE!=count{
        return Err("invalid IR offset index length".into());
    }
    if data.first()!=Some(&b'['){return Err("invalid IR shard header".into());}
    let mut rows=Vec::new();
    let mut next=1usize;
    let mut seen=BTreeSet::new();
    for (i,record) in records.chunks_exact(RECORD_SIZE).enumerate(){
        let word=|offset|u64::from_le_bytes(record[offset..offset+8].try_into().unwrap());
        let root=word(0);
        let start=usize::try_from(word(8))?;
        let length=usize::try_from(word(16))?;
        let end=start.checked_add(length).ok_or("IR offset overflow")?;
        if start!=next||length==0||!seen.insert(root){return Err("invalid IR offset sequence".into());}
        let row=data.get(start..end).ok_or("IR offset outside shard")?;
        if row.first()!=Some(&b'[')||row.last()!=Some(&b']'){return Err("invalid IR indexed row".into());}
        let delimiter=if i+1==count{b']'}else{b','};
        if data.get(end)!=Some(&delimiter){return Err("invalid IR offset boundary".into());}
        next=end+1;
        if wanted.contains(&root){
            let (actual,_,blocks):(u64,IgnoredAny,T)=serde_json::from_slice(row)?;
            if actual!=root{return Err("IR indexed function identity mismatch".into());}
            rows.push((root,blocks));
        }
    }
    if count==0{
        if data.get(1)!=Some(&b']'){return Err("invalid empty IR shard".into());}
        next=2;
    }
    if !data[next..].iter().all(u8::is_ascii_whitespace){return Err("unexpected trailing IR bytes".into());}
    Ok(rows)
}

pub(crate) fn read_selected<T:DeserializeOwned>(path:&Path,metadata:&Value,wanted:&BTreeSet<u64>)->ReadResult<Vec<(u64,T)>>{
    let data=fs::read(path)?;
    if !metadata["sha256"].as_str().is_some_and(|expected|crate::report_cache::digest_matches(&data,expected)){
        return Err(format!("IR shard content mismatch: {}",crate::logging::path_text(&path)).into());
    }
    // Historical shards and synthetic fixtures do not have offset indexes.
    let Some(expected)=metadata["offset_index_sha256"].as_str()else{
        return Ok(selected_functions(&data,wanted)?);
    };
    let index=fs::read(path.with_extension("idx"))?;
    if !crate::report_cache::digest_matches(&index,expected){return Err("IR offset index content mismatch; regenerate IR".into());}
    let count=usize::try_from(metadata["functions"].as_u64().ok_or("missing IR function count")?)?;
    selected_indexed(&data,&index,count,wanted)
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{json,Value};

    #[test]
    fn offset_index_matches_sparse_json_selection(){
        let parts=[b"[1,2,[]]".as_slice(),b"[3,4,[[3,4,\"supported\",[],[]]]]".as_slice(),b"[5,6,[]]".as_slice()];
        let mut data=vec![b'['];
        let mut records=Vec::new();
        for (i,part) in parts.iter().enumerate(){
            if i!=0{data.push(b',');}
            records.push(((i*2+1) as u64,data.len(),part.len()));
            data.extend(*part);
        }
        data.extend(b"]\n");
        let index=offset_index(&records);
        let wanted=BTreeSet::from([3,5]);
        assert_eq!(selected_indexed::<Vec<Value>>(&data,&index,3,&wanted).unwrap(),
            selected_functions::<Vec<Value>>(&data,&wanted).unwrap());
        let mut damaged=index.clone();
        damaged[16]^=1;
        assert!(selected_indexed::<Vec<Value>>(&data,&damaged,3,&wanted).is_err());
        assert!(selected_indexed::<Vec<Value>>(&data,&index,2,&wanted).is_err());
        assert!(selected_indexed::<Vec<Value>>(b"[]\n",&offset_index(&[]),0,&wanted).unwrap().is_empty());
    }

    #[test]
    fn selected_rows_preserve_exact_blocks_and_order(){
        let data=br#"[[1,2,[[1,2,"fully_supported",[],[[1,1,["ret",0]]]]]],[3,4,[]],[5,6,[]]]"#;
        let rows=selected_functions::<Vec<Value>>(data,&BTreeSet::from([5,1])).unwrap();
        assert_eq!(rows,vec![(1,vec![json!([1,2,"fully_supported",[],[[1,1,["ret",0]]]])]),(5,vec![])]);
        assert!(selected_functions::<Vec<Value>>(data,&BTreeSet::new()).unwrap().is_empty());
        assert!(selected_functions::<Vec<Value>>(br#"[[1,2]]"#,&BTreeSet::new()).is_err());
        assert!(selected_functions::<Vec<Value>>(br#"[[1,2,[broken]]]"#,&BTreeSet::new()).is_err());
    }
}
