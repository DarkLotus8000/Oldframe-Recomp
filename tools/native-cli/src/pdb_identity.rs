//! Validate the identity of a locally supplied MSF 7 PDB, not its symbol records.
use std::io::{Read,Seek,SeekFrom};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn dword(bytes:&[u8],offset:usize)->Result<u32>{
    Ok(u32::from_le_bytes(bytes.get(offset..offset.checked_add(4).ok_or("PDB offset overflow")?)
        .ok_or("truncated PDB field")?.try_into()?))
}

fn read_at(reader:&mut (impl Read+Seek),offset:u64,bytes:&mut [u8])->Result<()>{
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(bytes)?;
    Ok(())
}

pub fn identity(reader:&mut (impl Read+Seek))->Result<([u8;16],u32)>{
    let length=reader.seek(SeekFrom::End(0))?;
    let mut header=[0u8;56];
    read_at(reader,0,&mut header)?;
    if &header[..32]!=b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"{return Err("unsupported PDB format; expected MSF 7".into());}
    let block_size=dword(&header,32)? as usize;
    let blocks=dword(&header,40)?;
    let directory_size=dword(&header,44)? as usize;
    let map_block=dword(&header,52)?;
    if !(512..=16384).contains(&block_size)||!block_size.is_power_of_two()||
        u64::from(blocks)*block_size as u64>length||map_block>=blocks{
        return Err("invalid PDB block layout".into());
    }
    let count=directory_size.div_ceil(block_size);
    if directory_size<4||count>block_size/4{return Err("unsupported or invalid PDB directory block map".into());}
    let mut map=vec![0u8;count*4];
    read_at(reader,u64::from(map_block)*block_size as u64,&mut map)?;
    let mut directory=vec![0u8;directory_size];
    for (index,chunk) in directory.chunks_mut(block_size).enumerate(){
        let block=dword(&map,index*4)?;
        if block>=blocks{return Err("PDB directory block outside file".into());}
        read_at(reader,u64::from(block)*block_size as u64,chunk)?;
    }

    let streams=dword(&directory,0)? as usize;
    let table_end=streams.checked_mul(4).and_then(|size|size.checked_add(4)).ok_or("PDB stream table overflow")?;
    if streams<2||table_end>directory.len(){return Err("invalid PDB stream table".into());}
    let stream0=dword(&directory,4)?;
    let info_size=dword(&directory,8)?;
    if info_size<28||info_size==u32::MAX{return Err("missing PDB information stream".into());}
    let blocks0=if stream0==u32::MAX{0}else{(stream0 as usize).div_ceil(block_size)};
    let blocks1=(info_size as usize).div_ceil(block_size);
    let list=blocks0.checked_mul(4).and_then(|size|table_end.checked_add(size)).ok_or("PDB block list overflow")?;
    let end=blocks1.checked_mul(4).and_then(|size|list.checked_add(size)).ok_or("PDB info block list overflow")?;
    let info_blocks=directory.get(list..end).ok_or("truncated PDB info block list")?;
    for chunk in info_blocks.chunks_exact(4){
        if u32::from_le_bytes(chunk.try_into()?)>=blocks{return Err("PDB info stream block outside file".into());}
    }
    let block=dword(info_blocks,0)?;
    let mut info=[0u8;28];
    read_at(reader,u64::from(block)*block_size as u64,&mut info)?;
    Ok((info[12..28].try_into()?,dword(&info,8)?))
}

pub fn verify_pe32(executable:&[u8],pdb:&mut (impl Read+Seek))->Result<([u8;16],u32)>{
    let expected=crate::pe::codeview_identity(executable)?;
    let actual=identity(pdb)?;
    if actual!=expected{return Err("PDB GUID or age does not match the donor executable".into());}
    Ok(actual)
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::io::Cursor;

    fn put(bytes:&mut [u8],at:usize,value:u32){bytes[at..at+4].copy_from_slice(&value.to_le_bytes());}

    #[test]
    fn matches_only_the_same_guid_and_age(){
        let guid=[0x42;16];
        let mut pdb=vec![0u8;6*512];
        pdb[..32].copy_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
        for (at,value) in [(32,512),(40,6),(44,16),(52,3),(3*512,4),(4*512,2),
            (4*512+4,u32::MAX),(4*512+8,28),(4*512+12,5),(5*512+8,7)]{put(&mut pdb,at,value);}
        pdb[5*512+12..5*512+28].copy_from_slice(&guid);
        let mut image=crate::pe::tests::fixture();
        // Debug directory RVA 0x1000, RSDS record at raw offset 0x240.
        for (at,value) in [(0x128,0x1000),(0x12c,28),(0x20c,2),(0x210,24),(0x218,0x240),(0x254,7)]{
            put(&mut image,at,value);
        }
        image[0x240..0x244].copy_from_slice(b"RSDS");
        image[0x244..0x254].copy_from_slice(&guid);
        assert_eq!(verify_pe32(&image,&mut Cursor::new(&pdb)).unwrap(),(guid,7));
        put(&mut pdb,5*512+8,8);
        assert!(verify_pe32(&image,&mut Cursor::new(&pdb)).is_err());
        put(&mut pdb,4*512+12,6);
        assert!(identity(&mut Cursor::new(&pdb)).is_err());
    }
}
