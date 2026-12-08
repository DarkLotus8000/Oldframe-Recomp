//! Read only requested functions from a hash-validated IR shard.
use serde::de::{DeserializeOwned,DeserializeSeed,Error,IgnoredAny,SeqAccess,Visitor};
use serde::Deserializer;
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

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{json,Value};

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
