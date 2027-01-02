//! Manifest-based extension inventory and bounded file-signature evidence.
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},fs::File,io::Read,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

pub(super) fn extension(path:&str)->String{
    let name=path.rsplit(['/','\\']).next().unwrap_or("");
    match name.rsplit_once('.'){
        Some((stem,ext)) if !stem.is_empty()&&!ext.is_empty()=>format!(".{}",ext.to_ascii_lowercase()),
        _=>"(none)".to_owned(),
    }
}

// Recognize a bounded, plausible common header without assigning meaning to
// its type code. The same prefix shape does not establish version compatibility.
pub(super) fn common_header(data:&[u8])->Option<Value>{
    let mut pos=16usize;
    fn word(data:&[u8],pos:&mut usize)->Option<u32>{
        let end=pos.checked_add(4)?;
        let value=u32::from_le_bytes(data.get(*pos..end)?.try_into().ok()?);
        *pos=end;
        Some(value)
    }
    let count=word(data,&mut pos)?;
    if !(1..=1500).contains(&count){return None;}
    for _ in 0..count{
        let length=word(data,&mut pos)? as usize;
        if !(1..=200).contains(&length){return None;}
        let end=pos.checked_add(length)?;
        let path=std::str::from_utf8(data.get(pos..end)?).ok()?;
        if !path.starts_with('/')||path.chars().any(char::is_control){return None;}
        pos=end;
    }
    let attributes=word(data,&mut pos)? as usize;
    let end=pos.checked_add(attributes)?;
    if attributes!=0{
        std::str::from_utf8(data.get(pos..end)?).ok()?;
        if *data.get(end)?!=0{return None;}
        pos=end.checked_add(1)?;
    }
    let raw_type=word(data,&mut pos)?;
    Some(json!({"kind":"common_header_candidate","source_paths":count,"attribute_bytes":attributes,
        "type":raw_type&0xffff,"raw_type":raw_type,"header_bytes":pos}))
}

fn signature(data:&[u8])->Value{
    let kind=if data.starts_with(b"\x89PNG\r\n\x1a\n"){"png"}
        else if data.starts_with(b"DDS "){"dds"}
        else if data.starts_with(b"OggS"){"ogg"}
        else if data.starts_with(b"fLaC"){"flac"}
        else if data.starts_with(b"RIFF")&&data.get(8..12).is_some_and(|x|x==b"WAVE"){"wave"}
        else if data.starts_with(b"RIFF"){"riff"}
        else if data.starts_with(b"\xff\xd8\xff"){"jpeg"}
        else if data.starts_with(b"GIF87a")||data.starts_with(b"GIF89a"){"gif"}
        else if data.starts_with(b"PK\x03\x04"){"zip"}
        else if data.starts_with(b"\x1bLua"){"lua_bytecode"}
        else if data.starts_with(b"\x7fELF"){"elf"}
        else if data.is_empty(){"empty"}
        else if let Some(header)=common_header(data){return header;}
        else{"unknown"};
    json!({"kind":kind})
}

// Validate the full ICO directory against the file length, not just its
// short magic (which can also occur in compressed texture data).
fn ico_directory(prefix:&[u8],size:u64)->bool{
    if !prefix.starts_with(b"\0\0\x01\0"){return false;}
    let Some(count)=prefix.get(4..6).map(|v|u16::from_le_bytes(v.try_into().unwrap()) as usize) else{return false};
    let end=6+count*16;
    if count==0||end>prefix.len(){return false;}
    prefix[6..end].chunks_exact(16).all(|entry|{
        let length=u64::from(u32::from_le_bytes(entry[8..12].try_into().unwrap()));
        let offset=u64::from(u32::from_le_bytes(entry[12..16].try_into().unwrap()));
        entry[3]==0&&length>0&&offset>=end as u64&&offset+length<=size
    })
}

// Recognize uncompressed Windows BMPs by their declared dimensions,
// palette and bounded pixel payload; a two-byte magic alone is ambiguous.
fn bmp_file(prefix:&[u8],size:u64)->bool{
    if !prefix.starts_with(b"BM")||prefix.len()<54{return false;}
    let word=|i:usize|u32::from_le_bytes(prefix[i..i+4].try_into().unwrap());
    let short=|i:usize|u16::from_le_bytes(prefix[i..i+2].try_into().unwrap());
    let (dib,offset)=(u64::from(word(14)),u64::from(word(10)));
    let (width,height)=(word(18) as i32,word(22) as i32);
    let bpp=short(28);
    if u64::from(word(2))!=size||word(6)!=0||dib<40||14+dib>offset||
        width<=0||height==0||short(26)!=1||!matches!(bpp,1|4|8|16|24|32)||word(30)!=0{return false;}
    let colors=u64::from(word(46));
    let palette=if bpp<=8{
        let limit=1u64<<bpp;
        if colors>limit{return false;}
        if colors==0{limit}else{colors}
    }else{colors};
    if offset<14+dib+palette*4||offset>size{return false;}
    let stride=(u64::from(width as u32)*u64::from(bpp)).div_ceil(32)*4;
    let Some(pixels)=stride.checked_mul(u64::from(height.unsigned_abs()))else{return false;};
    let declared=u64::from(word(34));
    pixels<=size-offset&&(declared==0||declared>=pixels&&declared<=size-offset)
}

// Two supplied header samples have a 164-byte type-specific body. Report
// only the observed layout fields, and require consistent mip dimensions.
// Normal maps with a perturbation source embed the original source path
// before the statistics. Validate it against the common header and keep
// the mip-table and statistics shifts separate.
fn texture_body_shifts(data:&[u8],signature:&Value)->Option<(usize,usize)>{
    let offset=usize::try_from(signature["header_bytes"].as_u64()?).ok()?;
    let body=data.get(offset..)?;
    let words=usize::try_from(u32::from_le_bytes(body.get(4..8)?.try_into().ok()?)).ok()?;
    let shift=words.checked_mul(4)?;
    let fixed=164usize.checked_add(shift)?;
    if body.len()==fixed{return Some((shift,0));}
    if signature["type"]!=184||signature["source_paths"]!=2{return None;}
    let at=68usize.checked_add(shift)?;
    let length=usize::try_from(u32::from_le_bytes(body.get(at..at.checked_add(4)?)?.try_into().ok()?)).ok()?;
    if length==0||fixed.checked_add(length)?!=body.len(){return None;}
    let common_length=usize::try_from(u32::from_le_bytes(data.get(20..24)?.try_into().ok()?)).ok()?;
    let start=at.checked_add(4)?;
    if common_length!=length||body.get(start..start.checked_add(length)?)?!=data.get(24..24usize.checked_add(length)?)?{
        return None;
    }
    Some((shift,length))
}

fn texture_layout(data:&[u8],signature:&Value)->Option<Value>{
    let kind=signature["type"].as_u64()?;
    if !matches!(kind,163|164|171|175|184){return None;}
    let offset=usize::try_from(signature["header_bytes"].as_u64()?).ok()?;
    let body=data.get(offset..)?;
    let (shift,_)=texture_body_shifts(data,signature)?;
    let word=|i:usize|u32::from(u16::from_le_bytes([body[i+shift],body[i+shift+1]]));
    let(source_w,source_h,base_w,base_h)=(word(17),word(19),word(21),word(23));
    if [source_w,source_h,base_w,base_h].into_iter().any(|v|v==0||v>8192){return None;}
    let extra=body[1];
    if extra>13{return None;}
    let(w,h)=(base_w.checked_mul(1<<extra)?,base_h.checked_mul(1<<extra)?);
    if w>source_w||h>source_h||source_w%w!=0||source_h%h!=0||
        source_w/w!=source_h/h||!(source_w/w).is_power_of_two(){return None;}
    let count=32-base_w.max(base_h).leading_zeros();
    if u32::from(body[0])!=count&&!(body[0]==1&&extra==0){return None;}
    if kind==164&&(body[0]!=1||extra!=0||body[3]!=2){return None;}
    if kind==175&&(signature["source_paths"]!=6||w!=h||source_w!=source_h){return None;}
    let mut layout=json!({"width":w,"height":h,"source_width":source_w,"source_height":source_h,
        "base_width":base_w,"base_height":base_h,
        "base_mip_count":body[0],"additional_mip_count":extra,"format_code":body[3]});
    if kind==175{layout["faces"]=json!(6);}
    Some(layout)
}

// Type 170 stores a single BGRA volume with an embedded RGB reference.
// Check the total file size even when only the bounded prefix was probed.
fn volume_layout(data:&[u8],signature:&Value,size:u64)->Option<Value>{
    if signature["raw_type"]!=170||signature["source_paths"]!=1{return None;}
    let offset=usize::try_from(signature["header_bytes"].as_u64()?).ok()?;
    let body=data.get(offset..)?;
    let word=|i:usize|body.get(i..i+2).map(|p|u32::from(u16::from_le_bytes([p[0],p[1]])));
    if body.len()<165||body[..8]!=[1,0,1,10,0,0,0,0]||body[160..162]!=[1,0]||body[164]!=0{return None;}
    let(w,h,depth)=(word(21)?,word(23)?,word(162)?);
    if w==0||h==0||depth==0||depth>256||w>8192||h>8192||word(17)?!=w||word(19)?!=h{return None;}
    let bytes=u64::from(w).checked_mul(u64::from(h))?.checked_mul(u64::from(depth))?.checked_mul(4)?;
    if bytes>64*1024*1024||size!=offset as u64+169+bytes{return None;}
    Some(json!({"width":w,"height":h,"base_width":w,"base_height":h,"depth":depth,
        "base_mip_count":1,"additional_mip_count":0,"format_code":10}))
}

// Four arrays of channel statistics: mean, standard deviation, min and max.
// These provide independent evidence for single-level payloads.
fn texture_statistics(data:&[u8],signature:&Value)->Option<[[f64;4];4]>{
    let offset=usize::try_from(signature["header_bytes"].as_u64()?).ok()?;
    let body=data.get(offset..)?;
    let (shift,perturb)=texture_body_shifts(data,signature)?;
    let start=96usize.checked_add(shift)?.checked_add(perturb)?;
    let mut stats=[[0.0;4];4];
    for (i,value) in stats.iter_mut().flatten().enumerate(){
        let at=start+i*4;
        *value=f64::from(f32::from_le_bytes(body.get(at..at+4)?.try_into().ok()?));
        if !value.is_finite()||*value<0.0||*value>1.001{return None;}
    }
    Some(stats)
}

pub fn probe_file(path:&Path)->Result<Value>{
    let mut file=File::open(path)?;
    let size=file.metadata()?.len();
    let mut prefix=Vec::with_capacity(4096);
    (&mut file).take(4096).read_to_end(&mut prefix)?;
    let mut report=if ico_directory(&prefix,size){json!({"kind":"ico"})}
        else if bmp_file(&prefix,size){json!({"kind":"bmp"})}else{signature(&prefix)};
    if let Some(layout)=texture_layout(&prefix,&report).or_else(||volume_layout(&prefix,&report,size)){
        if let Some(stats)=texture_statistics(&prefix,&report){report["texture_statistics"]=json!(stats);}
        report["texture_layout_candidate"]=layout;
    }
    report["size"]=json!(size);
    report["prefix_bytes"]=json!(prefix.len());
    Ok(report)
}

#[derive(Default)]
struct Extension{
    entries:u64,bytes:u64,
    archives:BTreeMap<String,u64>,
    signatures:BTreeMap<String,u64>,
    common_types:BTreeMap<u64,u64>,
    samples:Vec<Value>,
}

/// Use original logical paths rather than physical fallback .bin names.
/// The default only reads manifests; --probe performs bounded payload reads.
pub fn inventory(source:&Path,probe:bool)->Result<Value>{
    super::check_source(source,true)?;
    let root=super::read_manifest(&source.join("manifest.json"))?;
    if root["version"]!=3||root["complete"]!=true{return Err("expected a complete merged version 3 export".into());}
    super::check_source(&source.join("_oldframe"),true)?;
    let mut extensions=BTreeMap::<String,Extension>::new();
    let mut extensionless=Vec::new();
    let mut checked=BTreeSet::new();
    let mut errors=Vec::new();
    let(mut entries,mut bytes,mut failed)=(0u64,0u64,0u64);
    if probe{println!("Asset inventory: 0/{} entries inspected",root["entry_count"]);}
    for (i,archive) in root["archives"].as_array().ok_or("missing archive inventory")?.iter().enumerate(){
        let manifest=super::archive_manifest(i);
        if archive["manifest"]!=manifest||archive["status"]!="exported"{return Err("invalid merged archive manifest".into());}
        let table=super::read_manifest(&source.join(manifest))?;
        let rows=table["entries"].as_array().ok_or("missing archived entries")?;
        if archive["entry_count"]!=rows.len(){return Err("inconsistent merged entry count".into());}
        let archive_name=archive["toc"].as_str().ok_or("missing archive name")?;
        for (ordinal,row) in rows.iter().enumerate(){
            let logical=row["path"].as_str().ok_or("missing logical path")?;
            let physical=row["file"].as_str().ok_or("missing exported filename")?;
            if row["ordinal"]!=ordinal{return Err("invalid entry ordinal".into());}
            let size=row["size"].as_u64().ok_or("missing asset size")?;
            let ext=extension(logical);
            let stats=extensions.entry(ext.clone()).or_default();
            stats.entries+=1;
            stats.bytes=stats.bytes.checked_add(size).ok_or("asset size overflow")?;
            *stats.archives.entry(archive_name.to_owned()).or_default()+=1;
            let mut evidence=json!({"path":logical,"file":physical,"archive":archive_name,"size":size});
            if probe{
                let result=(||->Result<Value>{
                    let path=super::legacy_file(source,physical,&mut checked)?;
                    let signature=probe_file(&path)?;
                    if signature["size"]!=size{return Err("exported size differs from manifest".into());}
                    Ok(signature)
                })();
                match result{
                    Ok(found)=>{
                        let kind=found["kind"].as_str().unwrap_or("unknown");
                        *stats.signatures.entry(kind.to_owned()).or_default()+=1;
                        if let Some(value)=found["type"].as_u64(){*stats.common_types.entry(value).or_default()+=1;}
                        evidence["signature"]=found;
                    }
                    Err(error)=>{
                        failed+=1;
                        if errors.len()<16{errors.push(json!({"file":physical,"error":error.to_string()}));}
                        *stats.signatures.entry("probe_error".to_owned()).or_default()+=1;
                    }
                }
            }
            if stats.samples.len()<3{stats.samples.push(evidence.clone());}
            if ext=="(none)"{extensionless.push(evidence);}
            entries+=1;
            bytes=bytes.checked_add(size).ok_or("asset size overflow")?;
            if probe&&entries%1000==0{println!("Asset inventory: {entries}/{} entries inspected",root["entry_count"]);}
        }
    }
    if root["entry_count"]!=entries{return Err("inconsistent merged export entry count".into());}
    let extension_count=extensions.len()-if extensions.contains_key("(none)"){1}else{0};
    let extensions:Vec<_>=extensions.into_iter().map(|(extension,stats)|{
        let mut row=json!({"extension":extension,"entries":stats.entries,"bytes":stats.bytes,
            "archives":stats.archives,"samples":stats.samples});
        if probe{
            row["signatures"]=json!(stats.signatures);
            row["common_header_types"]=json!(stats.common_types);
        }
        row
    }).collect();
    Ok(json!({"entries":entries,"bytes":bytes,"extension_count":extension_count,
        "extensionless_count":extensionless.len(),"extensions":extensions,"extensionless":extensionless,
        "probed":probe,"probe_errors":failed,"sample_errors":errors}))
}

pub fn extension_summary(source:&Path)->Result<Value>{
    let report=inventory(source,false)?;
    let mut extensions=BTreeMap::new();
    for row in report["extensions"].as_array().ok_or("missing extension inventory")?{
        let ext=row["extension"].as_str().ok_or("missing extension")?;
        if ext!="(none)"{extensions.insert(ext,row["entries"].as_u64().ok_or("missing extension count")?);}
    }
    Ok(json!({"extension_count":report["extension_count"],"extensionless_entries":report["extensionless_count"],
        "total_entries":report["entries"],"extensions":extensions}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn ico_requires_valid_directory_and_image_extent(){
        let mut bytes=vec![0u8;22];
        bytes[..6].copy_from_slice(b"\0\0\x01\0\x01\0");
        bytes[6]=32;
        bytes[7]=32;
        bytes[14..18].copy_from_slice(&40u32.to_le_bytes());
        bytes[18..22].copy_from_slice(&22u32.to_le_bytes());
        assert!(ico_directory(&bytes,62));
        assert!(!ico_directory(&bytes,61));
        assert!(!ico_directory(&bytes[..21],62));
        bytes[18..22].copy_from_slice(&21u32.to_le_bytes());
        assert!(!ico_directory(&bytes,62));
    }

    #[test]
    fn bitmap_requires_bounded_dimensions_palette_and_pixels(){
        // 9x9 RGB24, 28-byte rows and two trailing bytes.
        let mut bytes=vec![0u8;308];
        bytes[..2].copy_from_slice(b"BM");
        for (i,v) in [(2,308u32),(10,54),(14,40),(18,9),(22,9),(34,254)]{
            bytes[i..i+4].copy_from_slice(&v.to_le_bytes());
        }
        bytes[26..28].copy_from_slice(&1u16.to_le_bytes());
        bytes[28..30].copy_from_slice(&24u16.to_le_bytes());
        assert!(bmp_file(&bytes,308));
        assert!(!bmp_file(&bytes,307));
        bytes[18..22].copy_from_slice(&10u32.to_le_bytes());
        assert!(!bmp_file(&bytes,308));
        bytes[18..22].copy_from_slice(&9u32.to_le_bytes());
        bytes[28..30].copy_from_slice(&8u16.to_le_bytes());
        assert!(!bmp_file(&bytes,308));
        bytes[28..30].copy_from_slice(&24u16.to_le_bytes());
        bytes[30..34].copy_from_slice(&1u32.to_le_bytes());
        assert!(!bmp_file(&bytes,308));
    }

    #[test]
    fn logical_extension_ignores_dots_in_directories_and_case(){
        assert_eq!(extension("/Fixture.v2/Icon.PNG"),".png");
        assert_eq!(extension("/Fixture.v2/NoExtension"),"(none)");
        assert_eq!(extension("/Fixture/.hidden"),"(none)");
        assert_eq!(extension("A\\B.LUA"),".lua");
    }

    #[test]
    fn inventory_counts_manifest_extensions_not_fallback_names(){
        let root=crate::test_scratch("asset-inventory");
        std::fs::create_dir_all(root.join("_oldframe/unmapped/0000")).unwrap();
        std::fs::write(root.join("Icon.png"),b"\x89PNG\r\n\x1a\n").unwrap();
        std::fs::write(root.join("_oldframe/unmapped/0000/00000001.bin"),b"raw").unwrap();
        std::fs::write(root.join("Extensionless"),b"raw").unwrap();
        let manifest="_oldframe/archive-0000.json";
        crate::write_report(&root.join(manifest),&json!({"entries":[
            {"ordinal":0,"path":"/Icon.png","file":"Icon.png","size":8},
            {"ordinal":1,"path":"/Icon.PNG","file":"_oldframe/unmapped/0000/00000001.bin","size":3},
            {"ordinal":2,"path":"/Extensionless","file":"Extensionless","size":3}
        ]})).unwrap();
        crate::write_report(&root.join("manifest.json"),&json!({"version":3,"complete":true,"entry_count":3,
            "archives":[{"toc":"Fixture.toc","manifest":manifest,"status":"exported","entry_count":3}]})).unwrap();
        let report=inventory(&root,true).unwrap();
        assert_eq!(report["extension_count"],1);
        assert_eq!(report["extensionless_count"],1);
        let png=report["extensions"].as_array().unwrap().iter().find(|row|row["extension"]==".png").unwrap();
        assert_eq!(png["entries"],2);
        assert_eq!(png["signatures"]["png"],1);
        assert_eq!(png["signatures"]["unknown"],1);
        assert_eq!(report["probe_errors"],0);
        let summary=extension_summary(&root).unwrap();
        assert_eq!(summary["extension_count"],1);
        assert_eq!(summary["extensionless_entries"],1);
        assert_eq!(summary["extensions"],json!({".png":2}));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn signature_distinguishes_containers_and_common_header_candidates(){
        assert_eq!(signature(b"\x89PNG\r\n\x1a\n")["kind"],"png");
        assert_eq!(signature(b"raw pixels")["kind"],"unknown");
        let mut header=vec![0;16];
        header.extend(1u32.to_le_bytes());
        header.extend(8u32.to_le_bytes());
        header.extend(b"/Fixture");
        header.extend(0u32.to_le_bytes());
        header.extend(123u32.to_le_bytes());
        assert_eq!(signature(&header)["type"],123);
        assert_eq!(signature(&header)["header_bytes"],header.len());
        header.pop();
        assert_eq!(signature(&header)["kind"],"unknown");
    }
    #[test]
    fn perturbation_path_matches_common_header_and_shifts_statistics(){
        let path=b"/Fixture/height.png";
        let normal=b"/Fixture/normal.png";
        let mut header=vec![0;16];
        header.extend(2u32.to_le_bytes());
        for name in [path.as_slice(),normal.as_slice()]{
            header.extend((name.len() as u32).to_le_bytes());
            header.extend(name);
        }
        header.extend(0u32.to_le_bytes());
        header.extend(184u32.to_le_bytes());
        let offset=header.len();
        let mut body=[0;164];
        body[0]=6;
        for at in [17,19,21,23]{body[at..at+2].copy_from_slice(&32u16.to_le_bytes());}
        body[68..72].copy_from_slice(&(path.len() as u32).to_le_bytes());
        body[96..100].copy_from_slice(&0.5f32.to_le_bytes());
        header.extend(&body[..72]);header.extend(path);header.extend(&body[72..]);
        let sig=signature(&header);
        assert_eq!(texture_layout(&header,&sig).unwrap()["base_width"],32);
        assert_eq!(texture_statistics(&header,&sig).unwrap()[0][0],0.5);
        header[offset+72]=b'X';
        assert!(texture_layout(&header,&sig).is_none());
    }

    #[test]
    fn cube_and_volume_headers_require_matching_shape(){
        let mut cube=[0u8;164];
        cube[0]=6;
        for at in [17,19,21,23]{cube[at..at+2].copy_from_slice(&32u16.to_le_bytes());}
        let mut sig=json!({"type":175,"header_bytes":0,"source_paths":6});
        assert_eq!(texture_layout(&cube,&sig).unwrap()["faces"],6);
        sig["source_paths"]=json!(5);
        assert!(texture_layout(&cube,&sig).is_none());
        let mut volume=[0u8;165];
        volume[..8].copy_from_slice(&[1,0,1,10,0,0,0,0]);
        for at in [17,19,21,23]{volume[at..at+2].copy_from_slice(&1u16.to_le_bytes());}
        volume[160]=1;volume[162]=2;
        let sig=json!({"raw_type":170,"source_paths":1,"header_bytes":0});
        assert_eq!(volume_layout(&volume,&sig,177).unwrap()["depth"],2);
        assert!(volume_layout(&volume,&sig,176).is_none());
    }

    #[test]
    fn texture_header_candidate_requires_consistent_mip_dimensions(){
        let mut header=vec![0;16];
        header.extend(1u32.to_le_bytes());
        header.extend(8u32.to_le_bytes());
        header.extend(b"/Fixture");
        header.extend(0u32.to_le_bytes());
        header.extend(163u32.to_le_bytes());
        let offset=header.len();
        let mut body=[0;164];
        body[0]=9;
        body[1]=1;
        for (i,v) in [(17,512u16),(19,512),(21,256),(23,256)]{
            body[i..i+2].copy_from_slice(&v.to_le_bytes());
        }
        header.extend(body);
        let sig=signature(&header);
        let layout=texture_layout(&header,&sig).unwrap();
        assert_eq!(layout["width"],512);
        assert_eq!(layout["base_width"],256);
        assert_eq!(layout["additional_mip_count"],1);
        header[offset+1]=2;
        assert!(texture_layout(&header,&sig).is_none());
        header.truncate(offset);
        let mut body=[0;172];
        body[0]=8;
        body[1]=3;
        body[3]=3;
        body[4]=2;
        for (i,v) in [(25,2048u16),(27,2048),(29,128),(31,128)]{
            body[i..i+2].copy_from_slice(&v.to_le_bytes());
        }
        header.extend(body);
        let layout=texture_layout(&header,&sig).unwrap();
        assert_eq!(layout["width"],1024);
        assert_eq!(layout["source_width"],2048);
        assert_eq!(layout["additional_mip_count"],3);
        header[offset+4]=3;
        assert!(texture_layout(&header,&sig).is_none());
    }

}
