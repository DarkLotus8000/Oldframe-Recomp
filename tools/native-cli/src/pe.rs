//! PE32 import-slot discovery and native PE debug metadata without loading the executable.
use serde_json::{json,Value};
use std::collections::{BTreeMap,BTreeSet};

type Result<T> = std::result::Result<T, String>;

/// Check native host executable headers without reading the executable body.
pub(crate) fn validate_amd64_executable(reader:&mut (impl std::io::Read+std::io::Seek))->std::io::Result<()>{
    use std::io::{Error,ErrorKind,SeekFrom};
    let invalid=||Error::new(ErrorKind::InvalidData,"expected AMD64 PE32+ executable image");
    let file_size=reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    let mut dos=[0u8;64];
    reader.read_exact(&mut dos)?;
    if &dos[..2]!=b"MZ"{return Err(invalid());}
    let offset=u64::from(u32::from_le_bytes(dos[60..64].try_into().unwrap()));
    if offset<64||offset+24>file_size{return Err(invalid());}
    reader.seek(SeekFrom::Start(offset))?;
    let mut coff=[0u8;24];
    reader.read_exact(&mut coff)?;
    if &coff[..6]!=b"PE\0\0\x64\x86"{return Err(invalid());}
    let sections=u64::from(u16::from_le_bytes(coff[6..8].try_into().unwrap()));
    let optional_size=u64::from(u16::from_le_bytes(coff[20..22].try_into().unwrap()));
    let flags=u16::from_le_bytes(coff[22..24].try_into().unwrap());
    if sections==0||flags&0x2002!=2||optional_size<112||offset+24+optional_size+sections*40>file_size{
        return Err(invalid());
    }
    let mut optional=[0u8;112];
    reader.read_exact(&mut optional)?;
    let directories=u64::from(u32::from_le_bytes(optional[108..112].try_into().unwrap()));
    if optional[..2]!=[0x0b,0x02]||directories>(optional_size-112)/8{return Err(invalid());}
    Ok(())
}

fn bytes(data: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    data.get(offset..offset.checked_add(len).ok_or("PE offset overflow")?)
        .ok_or_else(|| format!("truncated PE data at {offset:#x}"))
}

fn word(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(bytes(data, offset, 2)?.try_into().unwrap()))
}

fn dword(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(bytes(data, offset, 4)?.try_into().unwrap()))
}

fn ascii_string(region: &[u8]) -> Result<&str> {
    let end = region.iter().position(|&b| b == 0).ok_or("unterminated PE string")?;
    if !region[..end].is_ascii() {
        return Err("non-ASCII PE string".into());
    }
    Ok(std::str::from_utf8(&region[..end]).unwrap())
}

struct Pe<'a> {
    data: &'a [u8],
    base: u64,
    headers: usize,
    optional: usize,
    directories: usize,
    directory_offset: usize,
    sections: Vec<(u64, u64, usize)>,
}

impl<'a> Pe<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        Self::parse(data,false)
    }

    fn parse(data:&'a [u8],allow_amd64:bool)->Result<Self>{
        if data.get(..2) != Some(b"MZ".as_slice()) {
            return Err("not a PE image".into());
        }
        let pe = dword(data, 0x3c)? as usize;
        if bytes(data, pe, 4)? != b"PE\0\0" {
            return Err("invalid PE signature".into());
        }
        let section_count = usize::from(word(data, pe + 6)?);
        let optional_size = usize::from(word(data, pe + 20)?);
        let optional = pe + 24;
        bytes(data, optional, optional_size)?;
        let magic=word(bytes(data,optional,optional_size)?,0)?;
        let (directory_offset,base)=match magic{
            0x10b if optional_size>=96=>(96,u64::from(dword(data,optional+28)?)),
            0x20b if allow_amd64&&optional_size>=112&&word(data,pe+4)?==0x8664=>
                (112,u64::from_le_bytes(bytes(data,optional+24,8)?.try_into().unwrap())),
            _=>return Err(if allow_amd64{"expected PE32 or AMD64 PE32+"}else{"inventory requires PE32"}.into()),
        };
        let headers = dword(data, optional + 60)? as usize;
        let directories = (dword(data, optional + directory_offset-4)? as usize).min((optional_size-directory_offset)/8);
        let mut sections = Vec::with_capacity(section_count);
        for i in 0..section_count {
            let at = optional + optional_size + i * 40;
            bytes(data, at, 40)?;
            let rva=u64::from(dword(data,at+12)?);
            let size=u64::from(dword(data,at+16)?);
            base.checked_add(rva).and_then(|start|start.checked_add(size)).ok_or("PE section address overflow")?;
            sections.push((rva,size,
                           dword(data, at + 20)? as usize));
        }
        Ok(Self { data, base, headers, optional, directories, directory_offset, sections })
    }

    fn region(&self, rva: u64) -> Result<&'a [u8]> {
        if rva < self.headers as u64 && rva < self.data.len() as u64 {
            return Ok(&self.data[rva as usize..self.headers.min(self.data.len())]);
        }
        for &(start, size, offset) in &self.sections {
            if rva >= start && rva - start < size {
                let position = offset.checked_add((rva - start) as usize).ok_or("PE offset overflow")?;
                let end = offset.checked_add(size as usize).ok_or("PE region overflow")?.min(self.data.len());
                if position < end {
                    return Ok(&self.data[position..end]);
                }
            }
        }
        Err(format!("unmapped PE RVA {rva:#x}"))
    }

    fn string(&self, rva: u64) -> Result<&'a str> {
        ascii_string(self.region(rva)?)
    }

    fn directory(&self, index: usize) -> Result<(u64, usize)> {
        if index >= self.directories {
            return Ok((0, 0));
        }
        let offset = self.optional + self.directory_offset + index * 8;
        Ok((u64::from(dword(self.data, offset)?), dword(self.data, offset + 4)? as usize))
    }

    fn file_sections(&self) -> Result<Vec<FileSection<'a>>> {
        let header = self.optional - 24;
        let table = self.optional + usize::from(word(self.data,header + 20)?);
        self.sections.iter().enumerate().map(|(i,&(rva,size,raw))| {
            let end = raw.checked_add(size as usize).ok_or("section size overflow")?.min(self.data.len());
            Ok(FileSection {
                start: self.base + rva, raw, size: size as usize,
                body: self.data.get(raw..end).unwrap_or(&[]),
                executable: dword(self.data,table + i*40 + 36)? & 0x20000000 != 0,
            })
        }).collect()
    }
}

/// Read the RSDS identifier from a PE32 CodeView debug directory.
pub(crate) fn codeview_identity(image:&[u8])->Result<([u8;16],u32)>{
    read_codeview(&Pe::new(image)?)
}

fn read_codeview(pe:&Pe<'_>)->Result<([u8;16],u32)>{
    let image=pe.data;
    let (rva,size)=pe.directory(6)?;
    if rva==0||size==0||size%28!=0{return Err("missing or malformed PE debug directory".into());}
    let records=pe.region(rva)?.get(..size).ok_or("truncated PE debug directory")?;
    let mut result=None;
    for record in records.chunks_exact(28){
        if dword(record,12)?!=2{continue;}
        let size=dword(record,16)? as usize;
        let offset=dword(record,24)? as usize;
        let body=bytes(image,offset,size)?;
        if !body.starts_with(b"RSDS"){continue;}
        let guid=bytes(body,4,16)?.try_into().unwrap();
        let age=dword(body,20)?;
        let identity=(guid,age);
        if result.is_some_and(|previous|previous!=identity){return Err("ambiguous RSDS debug identity".into());}
        result=Some(identity);
    }
    result.ok_or_else(||"no RSDS debug identity in PE image".into())
}

/// Read-only native debug inventory; guest mappings remain PE32-only.
pub(crate) fn native_debug_sections(image:&[u8])->Result<(u16,([u8;16],u32),Vec<FileSection<'_>>)>{
    let pe=Pe::parse(image,true)?;
    let machine=word(image,pe.optional-20)?;
    if !matches!((machine,pe.directory_offset),(0x14c,96)|(0x8664,112)){
        return Err("unsupported or inconsistent native PE architecture".into());
    }
    Ok((machine,read_codeview(&pe)?,pe.file_sections()?))
}

pub(crate) struct FileSection<'a> {
    pub(crate) start: u64,
    pub(crate) raw: usize,
    pub(crate) size: usize,
    pub(crate) body: &'a [u8],
    pub(crate) executable: bool,
}

struct InstructionRange<'a>{
    start:u64,
    declared_size:u64,
    body:&'a [u8],
}

pub(crate) struct FileMappings<'a> {
    pe: Pe<'a>,
    instruction_ranges:Vec<InstructionRange<'a>>,
}

impl<'a> FileMappings<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Result<Self> {
        let pe = Pe::new(data)?;
        if word(data, pe.optional - 20)? != 0x14c {
            return Err("expected a 32-bit x86 executable".into());
        }
        Ok(Self::from_pe(pe))
    }

    fn from_pe(pe:Pe<'a>)->Self{
        // Compute file-backed section slices once rather than for every instruction.
        // Preserve section order and declared ranges, including truncated sections.
        let instruction_ranges=pe.sections.iter().map(|&(rva,size,raw)|{
            let end=raw.saturating_add(size as usize).min(pe.data.len());
            InstructionRange{start:pe.base+rva,declared_size:size,body:pe.data.get(raw..end).unwrap_or(&[])}
        }).collect();
        Self{pe,instruction_ranges}
    }

    pub(crate) fn base(&self)->u64{self.pe.base}

    pub(crate) fn reference_layout(&self)->Value{
        json!({"base":self.pe.base,"pe_offset":self.pe.optional-24,"header_size":self.pe.headers,
            "sections":self.pe.sections})
    }

    pub(crate) fn entry_point(&self)->Result<u64>{
        Ok(self.pe.base+u64::from(dword(self.pe.data,self.pe.optional+16)?))
    }

    /// Inventory numeric RT_MANIFEST resources from the original PE32 image.
    /// Keep byte digests, decoded XML and language identity for activation-context
    /// work; do not assume resource 1, 2 or 3 exists.
    pub(crate) fn manifest_resources(&self) -> Result<Value> {
        use sha2::{Digest,Sha256};
        let (rva,size)=self.pe.directory(2)?;
        if rva==0{return Ok(json!([]));}
        let tree=bytes(self.pe.region(rva)?,0,size)?;
        let entries=|offset:usize|->Result<Vec<(u32,u32)>>{
            let header=bytes(tree,offset,16)?;
            let named=usize::from(word(header,12)?);
            let ids=usize::from(word(header,14)?);
            let rows=bytes(tree,offset+16,(named+ids)*8)?;
            rows.chunks_exact(8).skip(named).map(|row|Ok((dword(row,0)?,dword(row,4)?))).collect()
        };
        let mut manifests=Vec::new();
        for (kind,offset) in entries(0)?{
            if kind!=24{continue;}
            if offset&0x80000000==0{return Err("manifest type is not a resource directory".into());}
            for (id,language_dir) in entries((offset&0x7fffffff) as usize)?{
                if language_dir&0x80000000==0{return Err("manifest resource has no language directory".into());}
                for (language,leaf) in entries((language_dir&0x7fffffff) as usize)?{
                    if leaf&0x80000000!=0{return Err("manifest language entry is not resource data".into());}
                    let data=bytes(tree,leaf as usize,16)?;
                    let address=u64::from(dword(data,0)?);
                    let length=dword(data,4)? as usize;
                    let code_page=dword(data,8)?;
                    let body=bytes(self.pe.region(address)?,0,length)?;
                    let xml=if body.starts_with(&[0xff,0xfe]){
                        let pairs=body[2..].chunks_exact(2);
                        if !pairs.remainder().is_empty(){None}else{
                            String::from_utf16(&pairs.map(|p|u16::from_le_bytes([p[0],p[1]])).collect::<Vec<_>>()).ok()
                        }
                    }else{
                        std::str::from_utf8(body).ok().map(str::to_owned)
                    };
                    manifests.push(json!({"resource_id":id,"language":language,"rva":address,
                        "size":length,"code_page":code_page,"sha256":format!("{:x}",Sha256::digest(body)),"xml":xml}));
                }
            }
        }
        Ok(json!(manifests))
    }

    pub(crate) fn headers(&self) -> &'a [u8] {
        &self.pe.data[..self.pe.headers.min(self.pe.data.len())]
    }

    pub(crate) fn sections(&self) -> Result<Vec<FileSection<'a>>> {
        self.pe.file_sections()
    }

    pub(crate) fn region(&self, address: u64) -> Option<&'a [u8]> {
        self.pe.region(address.checked_sub(self.pe.base)?).ok()
    }

    pub(crate) fn exact_body(&self, start: u64, end: u64) -> Option<&'a [u8]> {
        if start >= end { return None; }
        let start = start.checked_sub(self.pe.base)?;
        let end = end.checked_sub(self.pe.base)?;
        for &(rva, size, offset) in &self.pe.sections {
            if rva <= start && end <= rva.checked_add(size)? {
                let begin = offset.checked_add(usize::try_from(start - rva).ok()?)?;
                let finish = begin.checked_add(usize::try_from(end - start).ok()?)?;
                return self.pe.data.get(begin..finish);
            }
        }
        None
    }

    #[inline]
    pub(crate) fn address_bytes(&self,address:u64)->&'a [u8]{
        for range in &self.instruction_ranges{
            let delta=address.wrapping_sub(range.start);
            if delta<range.declared_size{
                let first=delta as usize;
                return range.body.get(first..first.saturating_add(15).min(range.body.len())).unwrap_or(&[]);
            }
        }
        &[]
    }
}

pub struct ExecutableSection<'a> {
    pub name: String,
    pub start: u64,
    pub body: &'a [u8],
}

pub fn executable_sections(data: &[u8]) -> Result<(u64, Vec<ExecutableSection<'_>>)> {
    let pe = Pe::new(data)?;
    let header = pe.optional - 24;
    if word(data, header + 4)? != 0x14c {
        return Err("expected a 32-bit x86 executable".into());
    }
    let table = pe.optional + usize::from(word(data, header + 20)?);
    let entry = u64::from(dword(data, pe.optional + 16)?);
    let mut sections = Vec::new();
    for (i, &(rva, size, offset)) in pe.sections.iter().enumerate() {
        let header = table + i * 40;
        if dword(data, header + 36)? & 0x20000000 == 0 || offset >= data.len() {
            continue;
        }
        let name = bytes(data, header, 8)?;
        let end = name.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        let name = name[..end].iter().map(|&b| if b.is_ascii() { char::from(b) } else { '\u{fffd}' }).collect();
        let end = offset.checked_add(size as usize).ok_or("PE section size overflow")?.min(data.len());
        sections.push(ExecutableSection { name, start: pe.base + rva, body: &data[offset..end] });
    }
    Ok((if entry == 0 { 0 } else { pe.base + entry }, sections))
}

fn visit_imports(data: &[u8], mut visit: impl FnMut(u64, &str, Option<&str>, Option<u64>, bool)) -> Result<()> {
    let pe = Pe::new(data)?;
    if word(data, pe.optional - 20)? != 0x14c {
        return Err("guest import inventory requires a PE32 x86 image".into());
    }
    for (directory, width, delay) in [(1, 20, false), (13, 32, true)] {
        let (rva, size) = pe.directory(directory)?;
        if rva == 0 { continue; }
        let mut terminated = false;
        for i in 0..size / width {
            let descriptor = bytes(pe.region(rva + (i * width) as u64)?, 0, width)?;
            if descriptor.iter().all(|&b| b == 0) {
                terminated = true;
                break;
            }
            let field = |index: usize| dword(descriptor, index * 4).map(u64::from);
            let va = delay && field(0)? & 1 == 0;
            let to_rva = |value: u64| -> Result<u64> {
                if va { value.checked_sub(pe.base).ok_or_else(|| "invalid delay import VA".into()) }
                else { Ok(value) }
            };
            let (name, iat, lookup) = if delay {
                (to_rva(field(1)?)?, to_rva(field(3)?)?, to_rva(field(4)?)?)
            } else {
                let iat = field(4)?;
                let lookup = field(0)?;
                (field(3)?, iat, if lookup == 0 { iat } else { lookup })
            };
            if name == 0 || iat == 0 || lookup == 0 {
                return Err("incomplete import descriptor".into());
            }
            let dll = pe.string(name)?.to_ascii_lowercase();
            let table = pe.region(lookup)?;
            let mut end_found = false;
            for (index, word) in table.chunks_exact(4).enumerate() {
                let entry = u64::from(u32::from_le_bytes(word.try_into().unwrap()));
                if entry == 0 {
                    end_found = true;
                    break;
                }
                let ordinal = (entry & 0x80000000 != 0).then_some(entry & 0xffff);
                let name = if ordinal.is_none() {Some(pe.string(to_rva(entry)? + 2)?)} else {None};
                let slot = u32::try_from(pe.base + iat + index as u64 * 4)
                    .map_err(|_| "import slot exceeds PE32 guest address space")?;
                visit(u64::from(slot), &dll, name, ordinal, delay);
            }
            if !end_found {
                return Err(format!("unterminated import lookup table for {dll}"));
            }
        }
        if !terminated {
            return Err("unterminated import descriptor table".into());
        }
    }
    Ok(())
}

pub fn imports(data: &[u8]) -> Result<BTreeMap<u64,Value>> {
    let mut slots = BTreeMap::new();
    visit_imports(data, |slot, dll, name, ordinal, delay| {
        slots.insert(slot, json!({"dll":dll,"name":name,"ordinal":ordinal,"delay":delay}));
    })?;
    Ok(slots)
}

pub fn import_slots(data: &[u8]) -> Result<BTreeSet<u64>> {
    let mut slots = BTreeSet::new();
    visit_imports(data, |slot, _, _, _, _| {
        slots.insert(slot);
    })?;
    Ok(slots)
}

pub fn exports(data: &[u8]) -> Result<BTreeMap<u64, Value>> {
    let pe = Pe::new(data)?;
    let (rva,size) = pe.directory(0)?;
    let mut exports = BTreeMap::new();
    if rva == 0 { return Ok(exports); }
    if size < 40 { return Err("truncated export directory".into()); }
    let table = bytes(pe.region(rva)?,0,40)?;
    let field = |at: usize| dword(table,at).map(u64::from);
    let base = field(16)?;
    let functions = field(20)? as usize;
    let names = field(24)? as usize;
    let eat = field(28)?;
    let name_table = field(32)?;
    let ordinal_table = field(36)?;
    let addresses = if functions == 0 { &[][..] } else {
        let region = pe.region(eat)?;
        if functions > region.len() / 4 {
            return Err("truncated export address table".into());
        }
        &region[..functions * 4]
    };
    for (i, row) in addresses.chunks_exact(4).enumerate() {
        let address = u64::from(dword(row,0)?);
        if address == 0 { continue; }
        let forwarder = if rva <= address && address < rva + size as u64 {
            let region = pe.region(address)?;
            let remaining = (rva + size as u64 - address) as usize;
            Some(ascii_string(&region[..remaining.min(region.len())])?)
        } else { None };
        exports.insert(base+i as u64,json!({"rva":address,"names":[],"forwarder":forwarder}));
    }
    let (name_rvas, ordinals) = if names == 0 { (&[][..], &[][..]) } else {
        let rvas = pe.region(name_table)?;
        let ordinals = pe.region(ordinal_table)?;
        if names > (rvas.len()/4).min(ordinals.len()/2) {
            return Err("truncated export name table".into());
        }
        (&rvas[..names*4], &ordinals[..names*2])
    };
    for (name_row, ordinal_row) in name_rvas.chunks_exact(4).zip(ordinals.chunks_exact(2)) {
        let name_rva = u64::from(dword(name_row,0)?);
        let ordinal = base + u64::from(word(ordinal_row,0)?);
        let entry = exports.get_mut(&ordinal).ok_or("invalid named export ordinal")?;
        entry["names"].as_array_mut().unwrap().push(json!(pe.string(name_rva)?));
    }
    Ok(exports)
}

pub(crate) fn x86_code_ranges(data: &[u8]) -> Result<Vec<(u64,u64)>> {
    let pe = Pe::new(data)?;
    if word(data,pe.optional - 20)? != 0x14c {return Ok(Vec::new());}
    let mappings = FileMappings::from_pe(pe);
    let base = mappings.pe.base;
    Ok(mappings.sections()?.into_iter().filter(|s| s.executable && s.raw < data.len())
        .map(|s| (s.start-base,s.start-base+s.body.len() as u64)).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn put(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn fixture() -> Vec<u8> {
        let mut data = vec![0; 0x400];
        data[..2].copy_from_slice(b"MZ");
        put(&mut data, 0x3c, 0x80);
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
        data[0x86] = 1;
        data[0x94] = 0xe0;
        data[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
        put(&mut data, 0xb4, 0x400000);
        put(&mut data, 0xd4, 0x200);
        put(&mut data, 0xf4, 16);
        put(&mut data, 0x184, 0x1000);
        put(&mut data, 0x188, 0x200);
        put(&mut data, 0x18c, 0x200);
        data
    }

    #[test]
    fn prepared_instruction_ranges_match_original_mapping(){
        fn previous<'a>(pe:&Pe<'a>,address:u64)->&'a [u8]{
            let Some(rva)=address.checked_sub(pe.base)else{return &[];};
            for &(start,size,offset) in &pe.sections{
                if rva>=start&&rva-start<size{
                    let delta=(rva-start) as usize;
                    let first=offset.saturating_add(delta);
                    let last=first.saturating_add((size as usize-delta).min(15)).min(pe.data.len());
                    return pe.data.get(first..last).unwrap_or(&[]);
                }
            }
            &[]
        }
        for (size,raw) in [(0x200,0x200),(0x300,0x200),(0x200,0x500),(0,0x200)]{
            let mut data=fixture();
            put(&mut data,0x188,size);
            put(&mut data,0x18c,raw);
            for (i,byte) in data[0x200..].iter_mut().enumerate(){*byte=(i%251) as u8;}
            let mapped=FileMappings::new(&data).unwrap();
            for pc in (0x400ff0..0x401310).chain([0,0x3fffff,u64::MAX]){
                assert_eq!(mapped.address_bytes(pc),previous(&mapped.pe,pc),"{pc:#x}");
            }
        }
    }

    #[test]
    fn manifest_inventory_keeps_numeric_resource_and_language_identity(){
        let mut image=fixture();
        // Resource directory at RVA 0x1000, with RT_MANIFEST/3/1033.
        put(&mut image,0x108,0x1000);
        put(&mut image,0x10c,0x80);
        for (offset,id,child) in [(0x200,24,0x80000020),(0x220,3,0x80000040),(0x240,1033,0x60)]{
            image[offset+14..offset+16].copy_from_slice(&1u16.to_le_bytes());
            put(&mut image,offset+16,id);
            put(&mut image,offset+20,child);
        }
        let xml=b"<assembly/>";
        put(&mut image,0x260,0x1080);
        put(&mut image,0x264,xml.len() as u32);
        put(&mut image,0x268,65001);
        image[0x280..0x280+xml.len()].copy_from_slice(xml);
        let rows=FileMappings::new(&image).unwrap().manifest_resources().unwrap();
        assert_eq!(rows[0]["resource_id"],3);
        assert_eq!(rows[0]["language"],1033);
        assert_eq!(rows[0]["xml"],"<assembly/>");
        put(&mut image,0x264,0xffff);
        assert!(FileMappings::new(&image).unwrap().manifest_resources().is_err());
    }

    #[test]
    fn guest_imports_reject_wrong_machine_and_optional_header(){
        let mut data=fixture();
        data[0x84..0x86].copy_from_slice(&0x1c4u16.to_le_bytes());
        assert!(imports(&data).is_err());
        data[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        data[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        assert!(imports(&data).is_err());
    }

    #[test]
    fn normal_and_delay_slots() {
        let mut data = fixture();
        assert!(import_slots(&data).unwrap().is_empty());
        put(&mut data, 0x100, 0x1000);
        put(&mut data, 0x104, 40);
        for (i, value) in [0x1040, 0, 0, 0x1080, 0x1060].into_iter().enumerate() {
            put(&mut data, 0x200 + i * 4, value);
        }
        put(&mut data, 0x240, 0x10a0);
        put(&mut data, 0x244, 0x80000007);
        data[0x280..0x28d].copy_from_slice(b"KERNEL32.dll\0");
        data[0x2a2..0x2af].copy_from_slice(b"GetTickCount\0");
        assert_eq!(import_slots(&data).unwrap(), BTreeSet::from([0x401060, 0x401064]));
        put(&mut data, 0x160, 0x1100);
        put(&mut data, 0x164, 64);
        for (i, value) in [1, 0x1080, 0, 0x1160, 0x1040, 0, 0, 0].into_iter().enumerate() {
            put(&mut data, 0x300 + i * 4, value);
        }
        assert_eq!(import_slots(&data).unwrap(), BTreeSet::from([0x401060, 0x401064, 0x401160, 0x401164]));
        put(&mut data, 0x104, 20);
        assert!(import_slots(&data).is_err());
    }

    #[test]
    fn slot_walk_matches_inventory_for_fallback_and_legacy_delay() {
        let mut data = fixture();
        put(&mut data,0x100,0x1000);
        put(&mut data,0x104,40);
        for (i,value) in [0,0,0,0x1080,0x1060].into_iter().enumerate() {
            put(&mut data,0x200+i*4,value);
        }
        put(&mut data,0x260,0x10a0);
        put(&mut data,0x264,0x80000007);
        data[0x280..0x28d].copy_from_slice(b"KERNEL32.dll\0");
        data[0x2a2..0x2af].copy_from_slice(b"GetTickCount\0");
        put(&mut data,0x160,0x1100);
        put(&mut data,0x164,64);
        for (i,value) in [0,0x401080,0,0x401160,0x401040,0,0,0].into_iter().enumerate() {
            put(&mut data,0x300+i*4,value);
        }
        put(&mut data,0x240,0x4010a0);
        put(&mut data,0x244,0x80000007);
        let inventory = imports(&data).unwrap();
        assert_eq!(inventory[&0x401160]["delay"],true);
        assert_eq!(inventory[&0x401160]["name"],"GetTickCount");
        assert_eq!(inventory[&0x401164]["ordinal"],7);
        let slots = import_slots(&data).unwrap();
        assert_eq!(slots,BTreeSet::from([0x401060,0x401064,0x401160,0x401164]));
        assert_eq!(slots,inventory.into_keys().collect::<BTreeSet<_>>());
        data[0x2a2] = 0xff;
        assert_eq!(import_slots(&data).unwrap_err(),imports(&data).unwrap_err());
    }

    #[test]
    fn named_imports_and_export_forwarders() {
        let mut data = fixture();
        put(&mut data,0x100,0x1000);
        put(&mut data,0x104,40);
        for (i,value) in [0x1040,0,0,0x1080,0x1060].into_iter().enumerate() {
            put(&mut data,0x200+i*4,value);
        }
        put(&mut data,0x240,0x10a0);
        put(&mut data,0x244,0x80000007);
        data[0x280..0x28d].copy_from_slice(b"KERNEL32.dll\0");
        data[0x2a2..0x2af].copy_from_slice(b"GetTickCount\0");
        let imports = imports(&data).unwrap();
        assert_eq!(imports[&0x401060],json!({"dll":"kernel32.dll","name":"GetTickCount","ordinal":null,"delay":false}));
        assert_eq!(imports[&0x401064],json!({"dll":"kernel32.dll","name":null,"ordinal":7,"delay":false}));
        let data = export_fixture();
        let exports = exports(&data).unwrap();
        assert_eq!(exports[&5],json!({"rva":0x1100,"names":["First"],"forwarder":null}));
        assert_eq!(exports[&7],json!({"rva":0x1080,"names":["Second"],"forwarder":"OTHER.Func"}));
        assert_eq!(exports.len(),2);
    }

    #[test]
    fn export_forwarder_must_end_within_directory() {
        let mut data = export_fixture();
        put(&mut data,0x248,0x10fc);
        data[0x2fc..0x300].copy_from_slice(b"X.Y\0");
        assert_eq!(exports(&data).unwrap()[&7]["forwarder"],"X.Y");
        data[0x2ff] = b'Z';
        assert!(exports(&data).is_err());
    }

    #[test]
    fn exports_validate_table_lengths_and_allow_empty_tables() {
        let mut data = export_fixture();
        put(&mut data,0x214,0xffff);
        assert!(exports(&data).is_err());
        put(&mut data,0x214,3);
        put(&mut data,0x218,0xffff);
        assert!(exports(&data).is_err());
        put(&mut data,0x218,0);
        put(&mut data,0x220,0);
        put(&mut data,0x224,0);
        assert_eq!(exports(&data).unwrap().len(),2);
        put(&mut data,0x214,0);
        put(&mut data,0x21c,0);
        assert!(exports(&data).unwrap().is_empty());
    }

    pub(crate) fn export_fixture() -> Vec<u8> {
        let mut data = fixture();
        put(&mut data,0xf8,0x1000);
        put(&mut data,0xfc,0x100);
        for (i,value) in [5,3,2,0x1040,0x1050,0x1060].into_iter().enumerate() {
            put(&mut data,0x210+i*4,value);
        }
        for (i,value) in [0x1100,0,0x1080].into_iter().enumerate() {
            put(&mut data,0x240+i*4,value);
        }
        put(&mut data,0x250,0x1090);
        put(&mut data,0x254,0x10a0);
        data[0x262..0x264].copy_from_slice(&2u16.to_le_bytes());
        data[0x280..0x28b].copy_from_slice(b"OTHER.Func\0");
        data[0x290..0x296].copy_from_slice(b"First\0");
        data[0x2a0..0x2a7].copy_from_slice(b"Second\0");
        data
    }
}
