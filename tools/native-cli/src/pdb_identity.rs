//! Read identities and native public function symbols from local MSF 7 PDBs.
use std::{collections::{BTreeMap,BTreeSet},io::{Read,Seek,SeekFrom}};
use serde::Serialize;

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

#[derive(Clone,Copy)]
struct Stream{size:usize,list:usize}

struct Msf{
    block_size:usize,
    blocks:u32,
    directory:Vec<u8>,
    streams:Vec<Option<Stream>>,
}

fn directory(reader:&mut (impl Read+Seek))->Result<Msf>{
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
    let mut list=table_end;
    let mut entries=Vec::with_capacity(streams);
    for stream in 0..streams{
        let size=dword(&directory,4+stream*4)?;
        if size==u32::MAX{entries.push(None);continue;}
        let size=size as usize;
        let end=list.checked_add(size.div_ceil(block_size)*4).ok_or("PDB block list overflow")?;
        if end>directory.len(){return Err("truncated PDB stream block list".into());}
        entries.push(Some(Stream{size,list}));
        list=end;
    }
    Ok(Msf{block_size,blocks,directory,streams:entries})
}

impl Msf{
    fn read(&self,reader:&mut (impl Read+Seek),index:usize,prefix:Option<usize>)->Result<Vec<u8>>{
        let stream=self.streams.get(index).copied().flatten().ok_or("PDB stream missing")?;
        let size=prefix.unwrap_or(stream.size);
        if size>stream.size||size>512*1024*1024{return Err("invalid or oversized PDB stream".into());}
        let mut bytes=Vec::new();
        bytes.try_reserve_exact(size)?;
        bytes.resize(size,0);
        // Merge consecutive blocks into a single read to avoid random I/O
        // on large symbol streams stored on a hard disk.
        let mut cursor=0;
        while cursor<size{
            let first=cursor/self.block_size;
            let block=dword(&self.directory,stream.list+first*4)?;
            if block>=self.blocks{return Err("PDB stream block outside file".into());}
            let mut count=1usize;
            while first+count<size.div_ceil(self.block_size){
                let next=dword(&self.directory,stream.list+(first+count)*4)?;
                if next>=self.blocks{return Err("PDB stream block outside file".into());}
                if u64::from(next)!=u64::from(block)+count as u64{break;}
                count+=1;
            }
            let end=(cursor+count*self.block_size).min(size);
            read_at(reader,u64::from(block)*self.block_size as u64,&mut bytes[cursor..end])?;
            cursor=end;
        }
        Ok(bytes)
    }

    fn identity(&self,reader:&mut (impl Read+Seek))->Result<([u8;16],u32)>{
        let info=self.read(reader,1,Some(28))?;
        Ok((info[12..28].try_into()?,dword(&info,8)?))
    }
}

pub fn identity(reader:&mut (impl Read+Seek))->Result<([u8;16],u32)>{
    directory(reader)?.identity(reader)
}

pub fn verify_pe32(executable:&[u8],pdb:&mut (impl Read+Seek))->Result<([u8;16],u32)>{
    let expected=crate::pe::codeview_identity(executable)?;
    let actual=identity(pdb)?;
    if actual!=expected{return Err("PDB GUID or age does not match the donor executable".into());}
    Ok(actual)
}

#[derive(Serialize)]
pub struct PublicFunctions{
    pub guid_bytes:String,
    pub age:u32,
    pub symbols:BTreeMap<u64,BTreeSet<String>>,
}

fn word(bytes:&[u8],offset:usize)->Result<u16>{
    Ok(u16::from_le_bytes(bytes.get(offset..offset.checked_add(2).ok_or("PDB offset overflow")?)
        .ok_or("truncated PDB word")?.try_into()?))
}

fn symbol_stream(dbi:&[u8],age:u32,machine:u16)->Result<usize>{
    // DBI v7 header, original PE section offsets only; OMAP requires
    // an explicit address translation rather than a guessed public symbol VA.
    if dbi.len()<64||dword(dbi,0)?!=u32::MAX||dword(dbi,4)?!=19990903||
        dword(dbi,8)?!=age||word(dbi,58)?!=machine{
        return Err("unsupported or mismatched native PDB DBI header".into());
    }
    let mut debug_start=64usize;
    for offset in [24,28,32,36,40,52]{
        let size=dword(dbi,offset)?;
        if size>i32::MAX as u32{return Err("negative DBI substream size".into());}
        debug_start=debug_start.checked_add(size as usize).ok_or("DBI offset overflow")?;
    }
    let debug_size=dword(dbi,48)? as usize;
    let debug_end=debug_start.checked_add(debug_size).ok_or("DBI debug header overflow")?;
    let debug=dbi.get(debug_start..debug_end).ok_or("truncated DBI optional debug header")?;
    if debug.len()%2!=0{return Err("invalid DBI optional debug header".into());}
    for slot in [3usize,4]{
        if slot*2<debug.len()&&word(debug,slot*2)?!=u16::MAX{
            return Err("PDB uses OMAP; symbol addresses require explicit remapping".into());
        }
    }
    let stream=word(dbi,20)?;
    if stream==u16::MAX{return Err("PDB symbol record stream missing".into());}
    Ok(usize::from(stream))
}

fn public_records(records:&[u8],sections:&[crate::pe::FileSection<'_>])->Result<BTreeMap<u64,BTreeSet<String>>>{
    let mut symbols=BTreeMap::<u64,BTreeSet<String>>::new();
    let mut cursor=0;
    while cursor<records.len(){
        let size=usize::from(word(records,cursor)?);
        if size<2{return Err("invalid CodeView symbol record length".into());}
        let end=cursor.checked_add(2+size).ok_or("CodeView record overflow")?;
        let record=records.get(cursor+2..end).ok_or("truncated CodeView symbol record")?;
        cursor=end;
        if word(record,0)?!=0x110e{continue;} // S_PUB32
        let payload=&record[2..];
        let flags=dword(payload,0)?;
        if flags&2==0||flags&12!=0{continue;} // native function, not managed/MSIL
        let offset=dword(payload,4)? as usize;
        let segment=usize::from(word(payload,8)?);
        let Some(section)=segment.checked_sub(1).and_then(|index|sections.get(index))else{continue;};
        if !section.executable||offset>=section.body.len(){continue;}
        let tail=payload.get(10..).ok_or("missing public symbol name")?;
        let length=tail.iter().position(|&byte|byte==0).ok_or("unterminated public symbol name")?;
        let Ok(name)=std::str::from_utf8(&tail[..length])else{continue;};
        if name.is_empty(){continue;}
        let address=section.start.checked_add(offset as u64).ok_or("public symbol address overflow")?;
        symbols.entry(address).or_default().insert(name.to_owned());
    }
    Ok(symbols)
}

/// Public functions only: no private procedure records or type/ABI inference.
pub fn public_functions(executable:&[u8],reader:&mut (impl Read+Seek))->Result<PublicFunctions>{
    let msf=directory(reader)?;
    let (guid,age)=msf.identity(reader)?;
    if (guid,age)!=crate::pe::codeview_identity(executable)?{
        return Err("PDB GUID or age does not match the donor executable".into());
    }
    let dbi=msf.read(reader,3,None)?;
    let records=msf.read(reader,symbol_stream(&dbi,age,0x14c)?,None)?;
    let sections=crate::pe::FileMappings::new(executable)?.sections()?;
    let symbols=public_records(&records,&sections)?;
    let guid_bytes=guid.iter().map(|byte|format!("{byte:02x}")).collect::<Vec<_>>().join("");
    Ok(PublicFunctions{guid_bytes,age,symbols})
}

/// Inspect public native function names without executing or translating code.
/// AMD64 preferred addresses are preserved as u64; no x86 guest mapping.
pub fn inspect_native_functions(executable:&[u8],reader:&mut (impl Read+Seek))->Result<(u16,PublicFunctions)>{
    let(machine,expected,sections)=crate::pe::native_debug_sections(executable)?;
    let msf=directory(reader)?;
    let(guid,age)=msf.identity(reader)?;
    if (guid,age)!=expected{return Err("PDB GUID or age does not match the executable".into());}
    let dbi=msf.read(reader,3,None)?;
    let records=msf.read(reader,symbol_stream(&dbi,age,machine)?,None)?;
    let symbols=public_records(&records,&sections)?;
    let guid_bytes=guid.iter().map(|byte|format!("{byte:02x}")).collect::<Vec<_>>().join("");
    Ok((machine,PublicFunctions{guid_bytes,age,symbols}))
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::io::Cursor;

    fn put(bytes:&mut [u8],at:usize,value:u32){bytes[at..at+4].copy_from_slice(&value.to_le_bytes());}

    fn public_record(name:&str,flags:u32,segment:u16,offset:u32)->Vec<u8>{
        let mut bytes=Vec::new();
        let size=2+10+name.len()+1;
        bytes.extend_from_slice(&(size as u16).to_le_bytes());
        bytes.extend_from_slice(&0x110eu16.to_le_bytes());
        bytes.extend_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&offset.to_le_bytes());
        bytes.extend_from_slice(&segment.to_le_bytes());
        bytes.extend_from_slice(name.as_bytes());
        bytes.push(0);
        bytes
    }

    #[test]
    fn public_symbols_require_matching_pdb_and_file_backed_executable_sections(){
        let guid=[0x31;16];
        let mut records=public_record("?Read@Example@@",3,1,0x20);
        records.extend(public_record("Data",1,1,0x24));
        records.extend(public_record("Outside",3,1,0x200));
        records.extend(public_record("OtherSection",3,2,0));
        records.extend(public_record("Managed",7,1,0x25));
        let mut pdb=vec![0u8;8*512];
        pdb[..32].copy_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
        for (at,value) in [(32,512),(40,8),(44,36),(52,3),(3*512,4),(4*512,5),
            (4*512+4,u32::MAX),(4*512+8,28),(4*512+12,u32::MAX),(4*512+16,64),
            (4*512+20,records.len() as u32),(4*512+24,5),(4*512+28,6),(4*512+32,7),
            (5*512+8,7),(6*512,u32::MAX),(6*512+4,19990903),(6*512+8,7)]{put(&mut pdb,at,value);}
        pdb[5*512+12..5*512+28].copy_from_slice(&guid);
        pdb[6*512+20..6*512+22].copy_from_slice(&4u16.to_le_bytes());
        pdb[6*512+58..6*512+60].copy_from_slice(&0x14cu16.to_le_bytes());
        pdb[7*512..7*512+records.len()].copy_from_slice(&records);
        let mut image=crate::pe::tests::fixture();
        for (at,value) in [(0x128,0x1000),(0x12c,28),(0x19c,0x20000000),
            (0x20c,2),(0x210,24),(0x218,0x240),(0x254,7)]{put(&mut image,at,value);}
        image[0x240..0x244].copy_from_slice(b"RSDS");
        image[0x244..0x254].copy_from_slice(&guid);
        let symbols=public_functions(&image,&mut Cursor::new(&pdb)).unwrap().symbols;
        assert_eq!(symbols,BTreeMap::from([(0x401020,BTreeSet::from(["?Read@Example@@".to_owned()]))]));
        let(machine,native)=inspect_native_functions(&image,&mut Cursor::new(&pdb)).unwrap();
        assert_eq!(machine,0x14c);
        assert_eq!(native.symbols,symbols);

        // A PE32+ optional header is 16 bytes longer; its image base has
        // significant high bits. Section RVAs and CodeView offsets stay u32.
        let mut amd64=image.clone();
        amd64[0x178..0x1b8].fill(0);
        amd64[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        amd64[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        amd64[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        let base=0x1_4000_0000u64;
        amd64[0xb0..0xb8].copy_from_slice(&base.to_le_bytes());
        put(&mut amd64,0x104,16);
        put(&mut amd64,0x138,0x1000);
        put(&mut amd64,0x13c,28);
        for (at,value) in [(0x194,0x1000),(0x198,0x200),(0x19c,0x200),(0x1ac,0x20000000)]{
            put(&mut amd64,at,value);
        }
        assert!(inspect_native_functions(&amd64,&mut Cursor::new(&pdb)).is_err());
        pdb[6*512+58..6*512+60].copy_from_slice(&0x8664u16.to_le_bytes());
        let(machine,native)=inspect_native_functions(&amd64,&mut Cursor::new(&pdb)).unwrap();
        assert_eq!(machine,0x8664);
        assert_eq!(native.symbols,BTreeMap::from([(base+0x1020,BTreeSet::from(["?Read@Example@@".to_owned()]))]));
        assert!(public_functions(&amd64,&mut Cursor::new(&pdb)).is_err());
        assert!(crate::pe::FileMappings::new(&amd64).is_err());
        assert!(crate::pe::imports(&amd64).is_err());
        amd64[0xb0..0xb8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(inspect_native_functions(&amd64,&mut Cursor::new(&pdb)).is_err());
        pdb[6*512+58..6*512+60].copy_from_slice(&0x14cu16.to_le_bytes());
        put(&mut pdb,5*512+8,8);
        assert!(public_functions(&image,&mut Cursor::new(&pdb)).is_err());
    }

    #[test]
    fn rejects_omap_without_an_address_translation(){
        let mut dbi=vec![0u8;74];
        put(&mut dbi,0,u32::MAX);
        put(&mut dbi,4,19990903);
        put(&mut dbi,8,7);
        put(&mut dbi,48,10);
        dbi[58..60].copy_from_slice(&0x14cu16.to_le_bytes());
        dbi[64..].fill(0xff);
        assert_eq!(symbol_stream(&dbi,7,0x14c).unwrap(),0);
        dbi[70..72].copy_from_slice(&2u16.to_le_bytes());
        assert!(symbol_stream(&dbi,7,0x14c).is_err());
    }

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
