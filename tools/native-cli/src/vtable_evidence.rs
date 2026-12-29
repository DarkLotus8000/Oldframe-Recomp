//! Read-only PE32 MSVC RTTI and indexed virtual-function prefix evidence.
use crate::{coverage::{decode, Index}, executable_gaps::Decoder, pe::{FileMappings, FileSection}};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

fn word(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from(u32::from_le_bytes(data.get(offset..offset.checked_add(4)?)?.try_into().ok()?)))
}

fn data_at<'a>(sections: &[FileSection<'a>], address: u64) -> Option<&'a [u8]> {
    sections.iter().filter(|section| !section.executable).find_map(|section| {
        let offset = usize::try_from(address.checked_sub(section.start)?).ok()?;
        section.body.get(offset..).filter(|bytes| !bytes.is_empty())
    })
}

fn type_name<'a>(sections: &[FileSection<'a>], address: u64) -> Option<&'a str> {
    let bytes = data_at(sections, address)?.get(8..)?;
    let length = bytes.iter().take(4096).position(|&byte| byte == 0)?;
    let name = &bytes[..length];
    if !(name.starts_with(b".?AV") || name.starts_with(b".?AU"))
        || !name.ends_with(b"@@") || !name.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    std::str::from_utf8(name).ok()
}

fn locator(sections: &[FileSection<'_>], address: u64) -> Option<Value> {
    if address % 4 != 0 { return None; }
    let body = data_at(sections, address)?;
    // PE32 MSVC CompleteObjectLocator has absolute pointers, not the
    // image-relative PE32+ layout. Validate both linked descriptors.
    if word(body, 0)? != 0 { return None; }
    let object_offset = word(body, 4)?;
    let constructor_displacement = word(body, 8)?;
    let descriptor = word(body, 12)?;
    let hierarchy = word(body, 16)?;
    let name = type_name(sections, descriptor)?;
    let hierarchy_data = data_at(sections, hierarchy)?;
    if word(hierarchy_data, 0)? != 0 { return None; }
    let attributes = word(hierarchy_data, 4)?;
    let count = usize::try_from(word(hierarchy_data, 8)?).ok()?;
    if count == 0 { return None; }
    let array = data_at(sections, word(hierarchy_data, 12)?)?.get(..count.checked_mul(4)?)?;
    let mut bases = Vec::new();
    for (index, row) in array.chunks_exact(4).enumerate() {
        let base_descriptor = word(row, 0)?;
        let base = data_at(sections, base_descriptor)?.get(..24)?;
        let base_type = word(base, 0)?;
        if index == 0 && base_type != descriptor { return None; }
        let contained_bases = word(base, 4)?;
        if contained_bases > (count - index - 1) as u64 { return None; }
        // PMD offsets are signed; pdisp == -1 denotes a non-virtual base.
        // Keep the original values, not a guessed complete object layout.
        let signed = |offset| word(base, offset).map(|value| value as u32 as i32);
        bases.push(json!({"descriptor":base_descriptor,"type_descriptor":base_type,
            "type_name":type_name(sections, base_type)?,"contained_bases":contained_bases,
            "member_displacement":signed(8)?,"vbtable_displacement":signed(12)?,
            "displacement_inside_vbtable":signed(16)?,"attributes":word(base,20)?}));
    }
    Some(json!({"locator":address,"type_descriptor":descriptor,"type_name":name,
        "object_offset":object_offset,"constructor_displacement":constructor_displacement,
        "class_hierarchy":hierarchy,"hierarchy_attributes":attributes,"base_descriptors":bases}))
}

fn scan(sections: &[FileSection<'_>], indexed: &HashSet<u64>) -> Vec<Value> {
    let mut result = Vec::new();
    for section in sections.iter().filter(|section| !section.executable) {
        let aligned = ((4 - section.start % 4) % 4) as usize;
        let Some(body) = section.body.get(aligned..) else { continue; };
        for offset in (0..body.len().saturating_sub(7)).step_by(4) {
            let first = word(body, offset + 4).unwrap();
            if !indexed.contains(&first) { continue; }
            let Some(mut evidence) = locator(sections, word(body, offset).unwrap()) else { continue; };
            let prefix: Vec<_> = body[offset+4..].chunks_exact(4).map(|row| word(row, 0).unwrap())
                .take_while(|target| indexed.contains(target)).collect();
            evidence["vtable"] = json!(section.start + (aligned + offset + 4) as u64);
            evidence["indexed_function_prefix"] = json!(prefix);
            result.push(evidence);
        }
    }
    result.sort_by_key(|row| row["vtable"].as_u64().unwrap());
    result
}

// Match only uniquely described RTTI tables within each image. Addresses,
// function slots and native layouts from other engine generations are not
// transferred as proof. Keep signed PMD values and base ordering.
fn identities(tables:&[Value])->BTreeMap<u64,Value>{
    let mut groups=BTreeMap::<String,Vec<(u64,Value)>>::new();
    for row in tables{
        let bases:Vec<_>=row["base_descriptors"].as_array().unwrap().iter().map(|base|
            json!([base["type_name"],base["contained_bases"],base["member_displacement"],
                base["vbtable_displacement"],base["displacement_inside_vbtable"],base["attributes"]])).collect();
        let identity=json!({"type_name":row["type_name"],"object_offset":row["object_offset"],
            "constructor_displacement":row["constructor_displacement"],
            "hierarchy_attributes":row["hierarchy_attributes"],"bases":bases});
        groups.entry(identity.to_string()).or_default().push((row["vtable"].as_u64().unwrap(),identity));
    }
    groups.into_values().filter(|rows|rows.len()==1).map(|mut rows|rows.pop().unwrap()).collect()
}

pub(crate) fn unique_table_identities(sections:&[FileSection<'_>],indexed:&HashSet<u64>)->BTreeMap<u64,Value>{
    identities(&scan(sections,indexed))
}

// Exact indexed code references to recovered vtables can identify candidate
// initializers and serialization helpers, even when class names have no PDB.
fn table_references(mapped:&FileMappings<'_>,sections:&[FileSection<'_>],index:&Index,tables:&mut [Value])
    -> Result<(),String>{
    let wanted:HashSet<_>=tables.iter().filter_map(|row|row["vtable"].as_u64()).collect();
    if wanted.is_empty(){return Ok(());}
    let mut hits=HashMap::new();
    for section in sections.iter().filter(|section|section.executable){
        for (offset,bytes) in section.body.windows(4).enumerate(){
            let target=u64::from(u32::from_le_bytes(bytes.try_into().unwrap()));
            if wanted.contains(&target){hits.insert(section.start+offset as u64,target);}
        }
    }
    let possible:HashSet<_>=hits.keys().flat_map(|&location|(1..=11)
        .filter_map(move |delta|location.checked_sub(delta))).collect();
    let mut decoder=Decoder::with_details()?;
    let mut decoded=HashMap::new();
    let mut references=BTreeMap::<(u64,u64,u64,&str),BTreeSet<u64>>::new();
    for function in &index.functions{
        for pc in decode(&function.instruction_deltas,function.start)?{
            if !possible.contains(&pc){continue;}
            let operands=match decoded.entry(pc){
                std::collections::hash_map::Entry::Occupied(entry)=>entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry)=>entry.insert(
                    decoder.operand_references(mapped.address_bytes(pc),pc)?.into_iter()
                        .filter(|(location,target,_)|hits.get(location)==Some(target)).collect::<Vec<_>>()),
            };
            for &(location,target,kind) in operands.iter(){
                references.entry((target,pc,location,kind)).or_default().insert(function.start);
            }
        }
    }
    let mut by_table=BTreeMap::<u64,Vec<Value>>::new();
    for ((target,pc,location,kind),owners) in references{
        by_table.entry(target).or_default().push(json!({"instruction":pc,
            "operand_location":location,"kind":kind,"indexed_functions":owners}));
    }
    for table in tables{
        let address=table["vtable"].as_u64().ok_or("missing vtable address")?;
        table["indexed_code_references"]=json!(by_table.remove(&address).unwrap_or_default());
    }
    Ok(())
}

pub fn report(image: &[u8], index: &Index) -> Result<Value, String> {
    report_with_references(image,index,false)
}

pub fn report_with_references(image: &[u8], index: &Index, references:bool) -> Result<Value, String> {
    let mapped = FileMappings::new(image)?;
    let sections = mapped.sections()?;
    let indexed: HashSet<_> = index.function_starts().filter(|&start| sections.iter().any(|section|
        section.executable && start >= section.start && start - section.start < section.body.len() as u64
    )).collect();
    let mut tables = scan(&sections, &indexed);
    if references{table_references(&mapped,&sections,index,&mut tables)?;}
    Ok(json!({"executable_sha256":index.executable_sha256,
        "status":"rtti_and_indexed_prefix_evidence_not_verified_object_layout",
        "rtti_vtable_candidates":tables.len(),"tables":tables}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rtti_and_stops_at_unindexed_slots() {
        let mut data = [0u8; 256];
        let put = |data: &mut [u8], offset: usize, value: u32| {
            data[offset..offset+4].copy_from_slice(&value.to_le_bytes());
        };
        // Raw function-pointer arrays alone are not RTTI-backed candidates.
        for (offset, value) in [(0,0x500000),(4,0x500004),(16,0x401040),
            (20,0x500000),(24,0x500004),(28,0x500008),(32,0x500000),
            (64+12,0x401080),(64+16,0x4010a0),
            (160+8,1),(160+12,0x4010c0),(192,0x4010d0),(208,0x401080),(220,0xffff_ffff)] {
            put(&mut data, offset, value);
        }
        data[136..145].copy_from_slice(b".?AVFoo@@");
        fn section(body: &[u8]) -> FileSection<'_> {
            FileSection {start:0x401000,raw:0,size:body.len(),body,executable:false}
        }
        let indexed = HashSet::from([0x500000,0x500004]);
        let result = scan(&[section(&data)], &indexed);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0]["vtable"], 0x401014);
        assert_eq!(result[0]["type_name"], ".?AVFoo@@");
        assert_eq!(result[0]["indexed_function_prefix"], json!([0x500000,0x500004]));
        assert_eq!(result[0]["base_descriptors"][0]["vbtable_displacement"], -1);
        assert_eq!(result[0]["base_descriptors"][0]["member_displacement"], 0);
        let identity=identities(&result);
        assert_eq!(identity.len(),1);
        let mut moved=result[0].clone();
        moved["vtable"]=json!(0x601014);
        moved["locator"]=json!(0x601040);
        moved["base_descriptors"][0]["descriptor"]=json!(0x6010d0);
        assert_eq!(identities(&[moved.clone()])[&0x601014],identity[&0x401014]);
        assert!(identities(&[result[0].clone(),moved.clone()]).is_empty());
        moved["object_offset"]=json!(4);
        assert_eq!(identities(&[result[0].clone(),moved]).len(),2);
        put(&mut data, 212, 1);
        assert!(scan(&[section(&data)], &indexed).is_empty());
        put(&mut data, 212, 0);
        put(&mut data, 208, 0x401090);
        assert!(scan(&[section(&data)], &indexed).is_empty());
    }
}
