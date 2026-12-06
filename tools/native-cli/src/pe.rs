//! PE32 import-slot discovery without loading the executable.
use std::collections::BTreeSet;

type Result<T> = std::result::Result<T, String>;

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

struct Pe<'a> {
    data: &'a [u8],
    base: u64,
    headers: usize,
    optional: usize,
    directories: usize,
    sections: Vec<(u64, u64, usize)>,
}

impl<'a> Pe<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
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
        if optional_size < 96 || word(data, optional)? != 0x10b {
            return Err("inventory requires PE32".into());
        }
        bytes(data, optional, optional_size)?;
        let base = u64::from(dword(data, optional + 28)?);
        let headers = dword(data, optional + 60)? as usize;
        let directories = (dword(data, optional + 92)? as usize).min((optional_size - 96) / 8);
        let mut sections = Vec::with_capacity(section_count);
        for i in 0..section_count {
            let at = optional + optional_size + i * 40;
            bytes(data, at, 40)?;
            sections.push((u64::from(dword(data, at + 12)?),
                           u64::from(dword(data, at + 16)?),
                           dword(data, at + 20)? as usize));
        }
        Ok(Self { data, base, headers, optional, directories, sections })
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
        let region = self.region(rva)?;
        let end = region.iter().position(|&b| b == 0).ok_or("unterminated PE string")?;
        if !region[..end].is_ascii() {
            return Err("non-ASCII PE string".into());
        }
        Ok(std::str::from_utf8(&region[..end]).unwrap())
    }

    fn directory(&self, index: usize) -> Result<(u64, usize)> {
        if index >= self.directories {
            return Ok((0, 0));
        }
        let offset = self.optional + 96 + index * 8;
        Ok((u64::from(dword(self.data, offset)?), dword(self.data, offset + 4)? as usize))
    }
}

pub(crate) struct FileSection<'a> {
    pub(crate) start: u64,
    pub(crate) raw: usize,
    pub(crate) size: usize,
    pub(crate) body: &'a [u8],
    pub(crate) executable: bool,
}

pub(crate) struct FileMappings<'a> {
    pe: Pe<'a>,
}

impl<'a> FileMappings<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Result<Self> {
        let pe = Pe::new(data)?;
        if word(data, pe.optional - 20)? != 0x14c {
            return Err("expected a 32-bit x86 executable".into());
        }
        Ok(Self { pe })
    }

    pub(crate) fn sections(&self) -> Result<Vec<FileSection<'a>>> {
        let header = self.pe.optional - 24;
        let table = self.pe.optional + usize::from(word(self.pe.data,header + 20)?);
        self.pe.sections.iter().enumerate().map(|(i,&(rva,size,raw))| {
            let end = raw.checked_add(size as usize).ok_or("section size overflow")?.min(self.pe.data.len());
            Ok(FileSection {
                start: self.pe.base + rva, raw, size: size as usize,
                body: self.pe.data.get(raw..end).unwrap_or(&[]),
                executable: dword(self.pe.data,table + i*40 + 36)? & 0x20000000 != 0,
            })
        }).collect()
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

    pub(crate) fn address_bytes(&self, address: u64) -> &'a [u8] {
        let Some(rva) = address.checked_sub(self.pe.base) else { return &[]; };
        for &(start, size, offset) in &self.pe.sections {
            if rva >= start && rva - start < size {
                let delta = (rva - start) as usize;
                let first = offset.saturating_add(delta);
                let last = first.saturating_add((size as usize - delta).min(15)).min(self.pe.data.len());
                return self.pe.data.get(first..last).unwrap_or(&[]);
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

pub fn import_slots(data: &[u8]) -> Result<BTreeSet<u64>> {
    let pe = Pe::new(data)?;
    let mut slots = BTreeSet::new();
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
            let dll = pe.string(name)?;
            let table = pe.region(lookup)?;
            let mut end_found = false;
            for (index, word) in table.chunks_exact(4).enumerate() {
                let entry = u64::from(u32::from_le_bytes(word.try_into().unwrap()));
                if entry == 0 {
                    end_found = true;
                    break;
                }
                if entry & 0x80000000 == 0 {
                    pe.string(to_rva(entry)? + 2)?;
                }
                slots.insert(pe.base + iat + index as u64 * 4);
            }
            if !end_found {
                return Err(format!("unterminated import lookup table for {dll}"));
            }
        }
        if !terminated {
            return Err("unterminated import descriptor table".into());
        }
    }
    Ok(slots)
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
}
