use serde_json::{json, Value};
use std::collections::HashMap;

type Result<T> = std::result::Result<T, String>;

fn bytes(data: &[u8], offset: usize, count: usize) -> Result<&[u8]> {
    data.get(offset..offset.checked_add(count).ok_or("offset overflow")?)
        .ok_or_else(|| format!("truncated metadata at 0x{offset:x}"))
}

fn word(data: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(bytes(data, offset, 2)?.try_into().unwrap()))
}

fn dword(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(bytes(data, offset, 4)?.try_into().unwrap()))
}

fn cstring(data: &[u8], offset: usize) -> Result<&str> {
    let tail = data.get(offset..).ok_or("invalid string offset")?;
    let end = tail.iter().position(|&b| b == 0).ok_or("unterminated string")?;
    std::str::from_utf8(&tail[..end]).map_err(|e| e.to_string())
}

fn metadata_root(image: &[u8]) -> Result<&[u8]> {
    if bytes(image, 0, 2)? != b"MZ" {
        return Err("not a PE file".into());
    }
    let pe = dword(image, 0x3c)? as usize;
    if bytes(image, pe, 4)? != b"PE\0\0" {
        return Err("invalid PE signature".into());
    }
    let sections = word(image, pe + 6)? as usize;
    let optional_size = word(image, pe + 20)? as usize;
    let optional = bytes(image, pe + 24, optional_size)?;
    let directories = match word(optional, 0)? {
        0x10b => 96,
        0x20b => 112,
        _ => return Err("unsupported PE optional header".into()),
    };
    if dword(optional, directories - 4)? <= 14 {
        return Err("missing CLI directory".into());
    }
    let map = |rva: u32, size: usize| -> Result<&[u8]> {
        for i in 0..sections {
            let section = bytes(image, pe + 24 + optional_size + i * 40, 40)?;
            let address = dword(section, 12)?;
            let raw_size = dword(section, 16)? as usize;
            if let Some(delta) = rva.checked_sub(address) {
                let delta = delta as usize;
                if delta <= raw_size && size <= raw_size - delta {
                    return bytes(image, dword(section, 20)? as usize + delta, size);
                }
            }
        }
        Err(format!("unmapped metadata RVA 0x{rva:x}"))
    };
    let cli = map(dword(optional, directories + 14 * 8)?, 16)?;
    map(dword(cli, 8)?, dword(cli, 12)? as usize)
}

fn compressed(data: &mut &[u8]) -> Result<u32> {
    let first = *data.first().ok_or("truncated compressed integer")?;
    let (size, mask) = match first {
        0..=0x7f => (1, 0x7f),
        0x80..=0xbf => (2, 0x3f),
        0xc0..=0xdf => (4, 0x1f),
        _ => return Err("invalid compressed integer".into()),
    };
    let mut value = (first & mask) as u32;
    for &byte in &bytes(data, 0, size)?[1..] {
        value = (value << 8) | byte as u32;
    }
    *data = &data[size..];
    Ok(value)
}

#[derive(Default)]
struct Table {
    offset: usize,
    widths: Vec<usize>,
    stride: usize,
}

struct Metadata<'a> {
    tables: &'a [u8],
    strings: &'a [u8],
    blobs: &'a [u8],
    counts: [u32; 64],
    layout: Vec<Table>,
}

impl<'a> Metadata<'a> {
    fn new(root: &'a [u8]) -> Result<Self> {
        if bytes(root, 0, 4)? != b"BSJB" {
            return Err("invalid CLI metadata signature".into());
        }
        let mut offset = 16 + (dword(root, 12)? as usize + 3) / 4 * 4;
        let count = word(root, offset + 2)?;
        offset += 4;
        let mut streams = HashMap::new();
        for _ in 0..count {
            let start = dword(root, offset)? as usize;
            let size = dword(root, offset + 4)? as usize;
            let name = cstring(root, offset + 8)?;
            streams.insert(name, bytes(root, start, size)?);
            offset += 8 + (name.len() + 1 + 3) / 4 * 4;
        }
        Self::from_streams(
            streams.get("#~").copied().ok_or("missing compressed metadata tables")?,
            streams.get("#Strings").copied().ok_or("missing strings heap")?,
            streams.get("#Blob").copied().ok_or("missing blob heap")?,
        )
    }

    fn from_streams(tables: &'a [u8], strings: &'a [u8], blobs: &'a [u8]) -> Result<Self> {
        let heap_sizes = bytes(tables, 6, 1)?[0];
        let valid = u64::from_le_bytes(bytes(tables, 8, 8)?.try_into().unwrap());
        let mut counts = [0u32; 64];
        let mut offset = 24;
        for (i, count) in counts.iter_mut().enumerate() {
            if valid & (1u64 << i) != 0 {
                *count = dword(tables, offset)?;
                offset += 4;
            }
        }
        if [3, 5, 7, 19, 22].iter().any(|&i| counts[i] != 0) {
            return Err("indirect metadata pointer tables are unsupported".into());
        }
        if heap_sizes & 0x40 != 0 {
            offset += 4;
        }
        let heap = |mask| if heap_sizes & mask != 0 { 4 } else { 2 };
        let (s, g, b) = (heap(1), heap(2), heap(4));
        let index = |t: usize| if counts[t] < 65536 { 2 } else { 4 };
        let coded = |bits: u32, targets: &[usize]| {
            if targets.iter().all(|&t| counts[t] < (1u32 << (16 - bits))) { 2 } else { 4 }
        };
        let type_ref = coded(2, &[2, 1, 27]);
        let attribute_parent = coded(5, &[6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17,
            26, 27, 32, 35, 38, 39, 40, 42, 44, 43]);
        // ECMA-335 table schemas through ImplMap. Later tables only affect coded-index widths.
        let schemas = vec![
            vec![2, s, g, g, g],                                   // Module
            vec![coded(2, &[0, 26, 35, 1]), s, s],                 // TypeRef
            vec![4, s, s, type_ref, index(4), index(6)],            // TypeDef
            vec![index(4)],                                        // FieldPtr
            vec![2, s, b],                                         // Field
            vec![index(6)],                                        // MethodPtr
            vec![4, 2, 2, s, b, index(8)],                          // MethodDef
            vec![index(8)],                                        // ParamPtr
            vec![2, 2, s],                                         // Param
            vec![index(2), type_ref],                              // InterfaceImpl
            vec![coded(3, &[2, 1, 26, 6, 27]), s, b],              // MemberRef
            vec![2, coded(2, &[4, 8, 23]), b],                     // Constant
            vec![attribute_parent, coded(3, &[6, 10]), b],          // CustomAttribute
            vec![coded(1, &[4, 8]), b],                             // FieldMarshal
            vec![2, coded(2, &[2, 6, 32]), b],                     // DeclSecurity
            vec![2, 4, index(2)],                                  // ClassLayout
            vec![4, index(4)],                                     // FieldLayout
            vec![b],                                               // StandAloneSig
            vec![index(2), index(20)],                             // EventMap
            vec![index(20)],                                       // EventPtr
            vec![2, s, type_ref],                                  // Event
            vec![index(2), index(23)],                             // PropertyMap
            vec![index(23)],                                       // PropertyPtr
            vec![2, s, b],                                         // Property
            vec![2, index(6), coded(1, &[20, 23])],                // MethodSemantics
            vec![index(2), coded(1, &[6, 10]), coded(1, &[6, 10])], // MethodImpl
            vec![s],                                               // ModuleRef
            vec![b],                                               // TypeSpec
            vec![2, coded(1, &[4, 6]), s, index(26)],              // ImplMap
        ];
        let mut layout = Vec::new();
        for (i, widths) in schemas.into_iter().enumerate() {
            let stride: usize = widths.iter().sum();
            let size = stride.checked_mul(counts[i] as usize).ok_or("table size overflow")?;
            bytes(tables, offset, size)?;
            layout.push(Table { offset, widths, stride });
            offset += size;
        }
        Ok(Self { tables, strings, blobs, counts, layout })
    }

    fn row(&self, table: usize, id: u32) -> Result<Vec<u32>> {
        if id == 0 || id > self.counts[table] {
            return Err(format!("invalid metadata row {table}:{id}"));
        }
        let layout = &self.layout[table];
        let mut offset = layout.offset + (id as usize - 1) * layout.stride;
        let mut result = Vec::with_capacity(layout.widths.len());
        for &width in &layout.widths {
            result.push(if width == 2 { word(self.tables, offset)? as u32 }
                else { dword(self.tables, offset)? });
            offset += width;
        }
        Ok(result)
    }

    fn string(&self, id: u32) -> Result<&str> {
        cstring(self.strings, id as usize)
    }

    fn blob(&self, id: u32) -> Result<&[u8]> {
        let mut tail = self.blobs.get(id as usize..).ok_or("invalid blob offset")?;
        let size = compressed(&mut tail)? as usize;
        bytes(tail, 0, size)
    }

    fn name(&self, table: usize, id: u32) -> Result<String> {
        let row = self.row(table, id)?;
        let name = self.string(row[1])?;
        let namespace = self.string(row[2])?;
        Ok(if namespace.is_empty() { name.to_owned() } else { format!("{namespace}.{name}") })
    }

    fn type_name(&self, token: u32, depth: usize) -> Result<String> {
        match token & 3 {
            0 => self.name(2, token >> 2),
            1 => self.name(1, token >> 2),
            2 => {
                let mut blob = self.blob(self.row(27, token >> 2)?[0])?;
                self.signature_type(&mut blob, depth + 1)
            }
            _ => Err("invalid TypeDefOrRef token".into()),
        }
    }

    fn signature_type(&self, data: &mut &[u8], depth: usize) -> Result<String> {
        if depth > 64 {
            return Err("signature nesting too deep".into());
        }
        let (&kind, rest) = data.split_first().ok_or("truncated type signature")?;
        *data = rest;
        let primitive = match kind {
            0x01 => "Void", 0x02 => "Boolean", 0x03 => "Char",
            0x04 => "SByte", 0x05 => "Byte", 0x06 => "Int16", 0x07 => "UInt16",
            0x08 => "Int32", 0x09 => "UInt32", 0x0a => "Int64", 0x0b => "UInt64",
            0x0c => "Single", 0x0d => "Double", 0x0e => "String",
            0x16 => "TypedReference", 0x18 => "IntPtr", 0x19 => "UIntPtr",
            0x1c => "Object", _ => "",
        };
        if !primitive.is_empty() {
            return Ok(primitive.to_owned());
        }
        match kind {
            0x0f | 0x10 | 0x1d => {
                let element = self.signature_type(data, depth + 1)?;
                let suffix = match kind { 0x0f => "*", 0x10 => "&", _ => "[]" };
                Ok(format!("{element}{suffix}"))
            }
            0x11 | 0x12 => self.type_name(compressed(data)?, depth),
            0x13 | 0x1e => Ok(format!("{}{}", if kind == 0x13 { "!" } else { "!!" }, compressed(data)?)),
            0x14 => {
                let element = self.signature_type(data, depth + 1)?;
                let rank = compressed(data)?;
                if rank == 0 || rank > 1024 {
                    return Err("invalid array rank".into());
                }
                for _ in 0..compressed(data)? { compressed(data)?; }
                for _ in 0..compressed(data)? { compressed(data)?; }
                Ok(format!("{element}[{}]", ",".repeat(rank as usize - 1)))
            }
            0x15 => {
                let generic = self.signature_type(data, depth + 1)?;
                let mut arguments = Vec::new();
                for _ in 0..compressed(data)? {
                    arguments.push(self.signature_type(data, depth + 1)?);
                }
                Ok(format!("{generic}<{}>", arguments.join(",")))
            }
            0x1b => {
                let (convention, result, parameters) = self.signature(data, depth + 1)?;
                Ok(format!("fnptr[{convention}]({})->{result}", parameters.join(",")))
            }
            0x1f | 0x20 => {
                compressed(data)?;
                self.signature_type(data, depth + 1)
            }
            0x45 => self.signature_type(data, depth + 1),
            _ => Err(format!("unsupported signature element 0x{kind:02x}")),
        }
    }

    fn signature(&self, data: &mut &[u8], depth: usize) -> Result<(&'static str, String, Vec<String>)> {
        let (&header, rest) = data.split_first().ok_or("missing signature header")?;
        *data = rest;
        let convention = match header & 0xf {
            0 => "Default", 1 => "CDecl", 2 => "StdCall", 3 => "ThisCall",
            4 => "FastCall", 5 => "VarArgs", 9 => "Unmanaged",
            _ => return Err(format!("unsupported signature header 0x{header:02x}")),
        };
        if header & 0x10 != 0 { compressed(data)?; }
        let count = compressed(data)?;
        let result = self.signature_type(data, depth + 1)?;
        let mut parameters = Vec::new();
        for _ in 0..count {
            if data.first() == Some(&0x41) { *data = &data[1..]; }
            parameters.push(self.signature_type(data, depth + 1)?);
        }
        Ok((convention, result, parameters))
    }

    fn methods(&self) -> Result<Value> {
        let mut owners = vec![0; self.counts[6] as usize + 1];
        for id in 1..=self.counts[2] {
            let first = self.row(2, id)?[5];
            let end = if id < self.counts[2] { self.row(2, id + 1)?[5] } else { self.counts[6] + 1 };
            if first == 0 || end < first || end > self.counts[6] + 1 {
                return Err("invalid method ownership range".into());
            }
            owners[first as usize..end as usize].fill(id);
        }
        let mut imports = HashMap::new();
        for id in 1..=self.counts[28] {
            let row = self.row(28, id)?;
            if row[1] & 1 == 1 {
                imports.insert(row[1] >> 1, row);
            }
        }
        let mut attributes: HashMap<u32, Vec<String>> = HashMap::new();
        for id in 1..=self.counts[12] {
            let row = self.row(12, id)?;
            if !matches!(row[0] & 31, 0 | 4) {
                continue;
            }
            let constructor = row[1] >> 3;
            let name = match row[1] & 7 {
                2 => {
                    let owner = *owners.get(constructor as usize).ok_or("invalid constructor")?;
                    self.name(2, owner)?
                }
                3 => {
                    let parent = self.row(10, constructor)?[0];
                    match parent & 7 {
                        0 => self.name(2, parent >> 3)?,
                        1 => self.name(1, parent >> 3)?,
                        _ => continue,
                    }
                }
                _ => continue,
            };
            if !name.is_empty() {
                attributes.entry(row[0]).or_default().push(name);
            }
        }
        let mut methods = Vec::new();
        for id in 1..=self.counts[6] {
            let row = self.row(6, id)?;
            if row[2] & 0x2000 == 0 {
                continue;
            }
            let import = imports.get(&id).ok_or("missing P/Invoke map")?;
            let mut signature = self.blob(row[4])?;
            let (convention, result, parameter_types) = self.signature(&mut signature, 0)
                .map_err(|error| format!("method {id}: {error}"))?;
            if !signature.is_empty() {
                return Err(format!("trailing signature data in method {id}"));
            }
            let first = row[5];
            let end = if id < self.counts[6] { self.row(6, id + 1)?[5] } else { self.counts[8] + 1 };
            if first == 0 || end < first || end > self.counts[8] + 1 {
                return Err("invalid parameter ownership range".into());
            }
            let mut parameters = Vec::new();
            for param in first..end {
                let p = self.row(8, param)?;
                let sequence = p[1];
                if sequence == 0 { continue; }
                let ty = parameter_types.get(sequence as usize - 1).ok_or("invalid parameter sequence")?;
                parameters.push((sequence, json!({
                    "sequence": sequence,
                    "name": self.string(p[2])?,
                    "attributes": flags(p[0], PARAM_FLAGS),
                    "type": ty,
                    "custom_attributes": attributes.get(&(param << 5 | 4)).cloned().unwrap_or_default(),
                })));
            }
            parameters.sort_by_key(|(sequence, _)| *sequence);
            methods.push(json!({
                "owner": self.name(2, owners[id as usize])?,
                "name": self.string(row[3])?,
                "native_name": self.string(import[2])?,
                "module": self.string(self.row(26, import[3])?[0])?,
                "import_attributes": flags(import[0], IMPORT_FLAGS),
                "signature_calling_convention": convention,
                "return_type": result,
                "parameters": parameters.into_iter().map(|(_, p)| p).collect::<Vec<_>>(),
                "custom_attributes": attributes.get(&(id << 5)).cloned().unwrap_or_default(),
            }));
        }
        Ok(json!({ "methods": methods }))
    }
}

const PARAM_FLAGS: &[(u32, &str)] = &[
    (1, "In"), (2, "Out"), (4, "Lcid"), (8, "Retval"), (16, "Optional"),
    (0x1000, "HasDefault"), (0x2000, "HasFieldMarshal"), (0x4000, "Reserved3"),
    (0x8000, "Reserved4"), (0xf000, "ReservedMask"),
];

const IMPORT_FLAGS: &[(u32, &str)] = &[
    (1, "ExactSpelling"), (2, "CharSetAnsi"), (4, "CharSetUnicode"), (6, "CharSetMask"),
    (0x10, "BestFitMappingEnable"), (0x20, "BestFitMappingDisable"), (0x30, "BestFitMappingMask"),
    (0x40, "SetLastError"), (0x100, "CallingConventionWinApi"), (0x200, "CallingConventionCDecl"),
    (0x300, "CallingConventionStdCall"), (0x400, "CallingConventionThisCall"),
    (0x500, "CallingConventionFastCall"), (0x700, "CallingConventionMask"),
    (0x1000, "ThrowOnUnmappableCharEnable"), (0x2000, "ThrowOnUnmappableCharDisable"),
    (0x3000, "ThrowOnUnmappableCharMask"),
];

fn flags(value: u32, names: &[(u32, &str)]) -> String {
    if value == 0 { return "None".into(); }
    let mut remaining = value;
    let mut parts = Vec::new();
    for &(bit, name) in names.iter().rev() {
        if remaining & bit == bit {
            parts.push(name);
            remaining &= !bit;
        }
    }
    if remaining != 0 { return value.to_string(); }
    parts.reverse();
    parts.join(", ")
}

pub fn export(image: &[u8]) -> Result<Value> {
    Metadata::new(metadata_root(image)?)?.methods()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_integers_and_flags() {
        let mut data = &[0x7f, 0x80, 0x80, 0xc0, 0x00, 0x40, 0x00][..];
        assert_eq!(compressed(&mut data).unwrap(), 127);
        assert_eq!(compressed(&mut data).unwrap(), 128);
        assert_eq!(compressed(&mut data).unwrap(), 16384);
        assert!(compressed(&mut data).is_err());
        assert!(compressed(&mut &[0x80][..]).is_err());
        assert_eq!(flags(0x341, IMPORT_FLAGS), "ExactSpelling, SetLastError, CallingConventionStdCall");
        assert_eq!(flags(0x13, PARAM_FLAGS), "In, Out, Optional");
        assert_eq!(flags(0x80, PARAM_FLAGS), "128");
    }

    #[test]
    fn signatures_and_pinvoke_metadata() {
        let strings = b"\0Apis\0Test\0Method\0Native\0module.dll\0arg\0Attribute\0";
        let blobs = [0, 5, 0, 1, 8, 0x0f, 9];
        let valid = [1usize, 2, 6, 8, 10, 12, 26, 28];
        let mut tables = vec![0u8; 24];
        let mask = valid.iter().fold(0u64, |mask, &i| mask | (1 << i));
        tables[8..16].copy_from_slice(&mask.to_le_bytes());
        for _ in valid { tables.extend(1u32.to_le_bytes()); }
        let mut row = |words: &[u16]| {
            for word in words { tables.extend(word.to_le_bytes()); }
        };
        row(&[0, 40, 6]); // TypeRef: Test.Attribute
        row(&[0, 0, 1, 6, 0, 1, 1]); // TypeDef
        row(&[0, 0, 0, 0x2000, 11, 1, 1]); // MethodDef
        row(&[1, 1, 36]); // Param
        row(&[9, 0, 0]); // MemberRef, TypeRef parent
        row(&[36, 11, 0]); // CustomAttribute, Param parent
        row(&[25]); // ModuleRef
        row(&[0x100, 3, 18, 1]); // ImplMap
        let metadata = Metadata::from_streams(&tables, strings, &blobs).unwrap();
        let report = metadata.methods().unwrap();
        assert_eq!(report, json!({"methods": [{
            "owner": "Test.Apis", "name": "Method", "native_name": "Native",
            "module": "module.dll", "import_attributes": "CallingConventionWinApi",
            "signature_calling_convention": "Default", "return_type": "Int32",
            "parameters": [{"sequence": 1, "name": "arg", "attributes": "In",
                "type": "UInt32*", "custom_attributes": ["Test.Attribute"]}],
            "custom_attributes": [],
        }]}));
        let mut signature = &[0x1b, 2, 1, 1, 0x10, 8][..];
        assert_eq!(metadata.signature_type(&mut signature, 0).unwrap(), "fnptr[StdCall](Int32&)->Void");
        assert!(signature.is_empty());
    }
}
