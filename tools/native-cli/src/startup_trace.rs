use std::collections::BTreeSet;

// One bit per executed address, with pages allocated only when visited.
pub(crate) struct ReferenceTrace{
    pages:Vec<Option<Box<[u64;64]>>>,
}

impl ReferenceTrace{
    pub(crate) fn new()->Self{Self{pages:vec![None;0x2000000/4096]}}

    #[cfg(any(windows,test))]
    pub(crate) fn record(&mut self,pc:u64)->Result<(),&'static str>{
        if pc>=0x2000000{return Err("reference trace outside guest mapping");}
        let page=&mut self.pages[(pc>>12) as usize];
        let words=page.get_or_insert_with(||Box::new([0;64]));
        let offset=(pc&4095) as usize;
        words[offset>>6]|=1u64<<(offset&63);
        Ok(())
    }

    pub(crate) fn merge(&mut self,other:Self){
        for (page,incoming) in self.pages.iter_mut().zip(other.pages){
            let Some(incoming)=incoming else{continue;};
            if let Some(words)=page{
                for (word,other) in words.iter_mut().zip(incoming.iter()){*word|=*other;}
            }else{*page=Some(incoming);}
        }
    }

    pub(crate) fn addresses(&self)->BTreeSet<u64>{
        let mut addresses=BTreeSet::new();
        for (page,words) in self.pages.iter().enumerate(){
            let Some(words)=words else{continue;};
            for (index,&word) in words.iter().enumerate(){
                let mut bits=word;
                while bits!=0{
                    let bit=bits.trailing_zeros();
                    addresses.insert(page as u64*4096+index as u64*64+u64::from(bit));
                    bits&=bits-1;
                }
            }
        }
        addresses
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn union_preserves_every_address_across_pages(){
        let mut a=ReferenceTrace::new();
        let mut b=ReferenceTrace::new();
        for pc in [1,63,64,4095,4096,0x1ffffff]{a.record(pc).unwrap();}
        for pc in [63,65,4095,4097,0x10000]{b.record(pc).unwrap();}
        let expected:BTreeSet<_>=a.addresses().union(&b.addresses()).copied().collect();
        a.merge(b);
        assert_eq!(a.addresses(),expected);
        a.merge(ReferenceTrace::new());
        assert_eq!(a.addresses(),expected);
    }
}
