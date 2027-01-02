//! Bounded structural inspection of locally supplied model containers.
//! A filename, common header or standard magic is not a validated mesh.
use super::asset_inventory;
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},fs::File,io::Read,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;
const PREFIX_LIMIT:u64=4096;

fn model_extension(path:&str)->bool{
    matches!(asset_inventory::extension(path).as_str(),".fbx"|".lwo"|".x")
}

fn model_signature(data:&[u8],size:u64)->Value{
    if data.starts_with(b"Kaydara FBX Binary  \0\x1a\0"){
        if let Some(version)=data.get(23..27){
            return json!({"kind":"fbx_binary","version":u32::from_le_bytes(version.try_into().unwrap()),"status":"standard_signature"});
        }
    }
    let ascii=data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let ascii=ascii.strip_prefix(b"\r\n").unwrap_or(ascii);
    if (ascii.starts_with(b"; FBX")||ascii.starts_with(b"FBXHeaderExtension:"))&&
        ascii.windows(b"FBXHeaderExtension:".len()).any(|part|part==b"FBXHeaderExtension:"){
        return json!({"kind":"fbx_ascii","status":"standard_signature"});
    }
    if data.starts_with(b"FORM")&&data.len()>=12{
        let form_size=u64::from(u32::from_be_bytes(data[4..8].try_into().unwrap()));
        if form_size>=4&&form_size+8==size&&matches!(&data[8..12],b"LWOB"|b"LWO2"|b"LWO3"){
            return json!({"kind":"lightwave_object","form":std::str::from_utf8(&data[8..12]).unwrap(),"status":"standard_signature"});
        }
    }
    if data.starts_with(b"xof ")&&data.len()>=16&&matches!(&data[4..8],b"0302"|b"0303")&&
        matches!(&data[8..12],b"txt "|b"bin "|b"tzip"|b"bzip")&&matches!(&data[12..16],b"0032"|b"0064"){
        return json!({"kind":"directx_x","version":std::str::from_utf8(&data[4..8]).unwrap(),
            "encoding":std::str::from_utf8(&data[8..12]).unwrap(),"float_bits":std::str::from_utf8(&data[12..16]).unwrap(),"status":"standard_signature"});
    }
    if let Some(mut header)=asset_inventory::common_header(data){
        header["status"]=json!("common_header_candidate");
        return header;
    }
    if data.is_empty(){json!({"kind":"empty","status":"empty"})}
    else{json!({"kind":"unknown","status":"unknown_payload"})}
}

fn hex_prefix(data:&[u8])->String{
    use std::fmt::Write;
    let mut result=String::with_capacity(data.len().min(128)*2);
    for &byte in data.iter().take(128){let _=write!(result,"{byte:02x}");}
    result
}

fn probe(path:&Path,size:u64)->Result<(Value,Value)>{
    let mut file=File::open(path)?;
    if file.metadata()?.len()!=size{return Err("exported size differs from manifest".into());}
    let mut prefix=Vec::with_capacity(PREFIX_LIMIT as usize);
    (&mut file).take(PREFIX_LIMIT).read_to_end(&mut prefix)?;
    if prefix.len() as u64!=size.min(PREFIX_LIMIT){return Err("incomplete model prefix read".into());}
    let mut signature=model_signature(&prefix,size);
    signature["prefix_bytes"]=json!(prefix.len());
    let mut evidence=json!({"prefix_hex":hex_prefix(&prefix)});
    if let Some(body)=signature["header_bytes"].as_u64().and_then(|offset|usize::try_from(offset).ok()).and_then(|offset|prefix.get(offset..)){
        evidence["body_prefix_hex"]=json!(hex_prefix(body));
    }
    Ok((signature,evidence))
}

fn archive_category(archive:&str)->(&str,&str){
    match archive.split_once('.'){
        Some((role,category)) if matches!(role,"H"|"B"|"F")=>(role,category),
        _=>("other",archive),
    }
}

pub fn inspect(source:&Path)->Result<Value>{
    super::check_source(source,true)?;
    super::check_source(&source.join("_oldframe"),true)?;
    let root=super::read_manifest(&source.join("manifest.json"))?;
    if root["version"]!=3||root["complete"]!=true{return Err("expected a complete merged version 3 export".into());}
    let mut models=Vec::new();
    let mut inspected_entries=0usize;
    for (index,archive) in root["archives"].as_array().ok_or("missing archive inventory")?.iter().enumerate(){
        let manifest=super::archive_manifest(index);
        if archive["manifest"]!=manifest||archive["status"]!="exported"{return Err("invalid merged archive manifest".into());}
        let table=super::read_manifest(&source.join(manifest))?;
        let rows=table["entries"].as_array().ok_or("missing archived entries")?;
        if archive["entry_count"]!=rows.len(){return Err("inconsistent merged entry count".into());}
        let archive_name=archive["toc"].as_str().ok_or("missing archive name")?;
        for (ordinal,row) in rows.iter().enumerate(){
            inspected_entries+=1;
            if row["ordinal"]!=ordinal{return Err("invalid entry ordinal".into());}
            let path=row["path"].as_str().ok_or("missing logical path")?;
            if !model_extension(path){continue;}
            let file=row["file"].as_str().ok_or("missing exported filename")?;
            let size=row["size"].as_u64().ok_or("missing asset size")?;
            let(role,category)=archive_category(archive_name);
            models.push(json!({"path":path,"file":file,"size":size,"extension":asset_inventory::extension(path),
                "archive":archive_name,"archive_index":index,"ordinal":ordinal,"archive_role":role,"archive_category":category}));
        }
    }
    if root["entry_count"]!=inspected_entries{return Err("inconsistent merged export entry count".into());}
    let total=models.len();
    let mut checked=BTreeSet::new();
    let mut logical=BTreeSet::new();
    let mut stats=BTreeMap::<String,usize>::new();
    let mut groups=BTreeMap::<(String,String,String,Option<u64>),Vec<usize>>::new();
    let mut families=BTreeMap::<(String,String),Vec<usize>>::new();
    let mut evidence=Vec::with_capacity(total);
    println!("Model inspection: 0/{total} candidate entries inspected");
    for (index,row) in models.iter_mut().enumerate(){
        let file=row["file"].as_str().ok_or("missing exported filename")?;
        let size=row["size"].as_u64().ok_or("missing asset size")?;
        let result=super::legacy_file(source,file,&mut checked).and_then(|path|probe(&path,size));
        let (signature,sample)=match result{
            Ok(value)=>value,
            Err(error)=>(json!({"kind":"probe_error","status":"probe_error","error":error.to_string()}),Value::Null),
        };
        let kind=signature["kind"].as_str().ok_or("missing model signature")?;
        let status=signature["status"].as_str().ok_or("missing model probe status")?;
        *stats.entry(status.to_owned()).or_default()+=1;
        let path=row["path"].as_str().ok_or("missing logical path")?.to_owned();
        logical.insert(path.clone());
        let category=row["archive_category"].as_str().ok_or("missing archive category")?.to_owned();
        families.entry((category,path)).or_default().push(index);
        groups.entry((row["archive"].as_str().unwrap().to_owned(),row["extension"].as_str().unwrap().to_owned(),kind.to_owned(),signature["type"].as_u64())).or_default().push(index);
        row["signature"]=signature;
        evidence.push(sample);
        if (index+1)%100==0||index+1==total{println!("Model inspection: {}/{total} candidate entries inspected",index+1);}
    }
    let groups:Vec<_>=groups.into_iter().map(|((archive,extension,kind,header_type),mut members)|{
        members.sort_unstable_by_key(|&index|(models[index]["size"].as_u64().unwrap_or(0),index));
        let positions=BTreeSet::from([0,members.len()/2,members.len()-1]);
        let samples:Vec<_>=positions.into_iter().map(|position|{
            let index=members[position];
            json!({"entry_index":index,"evidence":evidence[index]})
        }).collect();
        json!({"archive":archive,"extension":extension,"kind":kind,"header_type":header_type,"entries":members.len(),
            "minimum_size":models[members[0]]["size"],"maximum_size":models[*members.last().unwrap()]["size"],"samples":samples})
    }).collect();
    let mut paired=0usize;
    let mut ambiguous=0usize;
    let families:Vec<_>=families.into_iter().map(|((category,path),members)|{
        let mut roles=BTreeMap::<String,usize>::new();
        for &index in &members{*roles.entry(models[index]["archive_role"].as_str().unwrap().to_owned()).or_default()+=1;}
        if roles.contains_key("H")&&roles.contains_key("B"){paired+=1;}
        if roles.values().any(|&count|count>1){ambiguous+=1;}
        json!({"archive_category":category,"path":path,"entry_indices":members,"roles":roles})
    }).collect();
    Ok(json!({"version":1,"candidate_entries":total,"logical_paths":logical.len(),"family_count":families.len(),
        "header_base_families":paired,"families_with_duplicate_roles":ambiguous,"standard_signatures":stats.get("standard_signature").copied().unwrap_or(0),
        "probe_errors":stats.get("probe_error").copied().unwrap_or(0),"statuses":stats,"groups":groups,"families":families,"models":models,
        "prefix_read_limit":PREFIX_LIMIT,"sample_prefix_limit":128}))
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn standard_signatures_require_complete_headers(){
        let mut fbx=b"Kaydara FBX Binary  \0\x1a\0".to_vec();
        assert_eq!(model_signature(&fbx,fbx.len() as u64)["kind"],"unknown");
        fbx.extend(7400u32.to_le_bytes());
        assert_eq!(model_signature(&fbx,fbx.len() as u64)["version"],7400);
        let ascii=b"; FBX 7.4.0 project file\nFBXHeaderExtension: {";
        assert_eq!(model_signature(ascii,ascii.len() as u64)["kind"],"fbx_ascii");
        assert_eq!(model_signature(b"FORM\0\0\0\x04LWO2",12)["kind"],"lightwave_object");
        assert_eq!(model_signature(b"FORM\0\0\0\x04LWO2",13)["kind"],"unknown");
        assert_eq!(model_signature(b"xof 0303txt 0032",16)["kind"],"directx_x");
        assert_eq!(model_signature(b"xof 0303bad 0032",16)["kind"],"unknown");
        assert_eq!(model_signature(b"arbitrary model bytes",21)["status"],"unknown_payload");
        assert!(model_extension("nested/mesh.FBX"));
        assert!(!model_extension("nested/texture.png"));
    }

    #[test]
    fn model_inventory_keeps_duplicate_roles_and_distinct_categories(){
        let root=crate::test_scratch("model-inventory");
        std::fs::create_dir_all(root.join("_oldframe")).unwrap();
        let mut archives=Vec::new();
        let mut header=vec![0;16];
        header.extend(1u32.to_le_bytes());
        header.extend(9u32.to_le_bytes());
        header.extend(b"/mesh.fbx");
        header.extend(0u32.to_le_bytes());
        header.extend(42u32.to_le_bytes());
        header.extend([1,2,3,4]);
        let fixtures=[("B.Geometry.toc",vec![("mesh.fbx",b"opaque payload".to_vec()),("mesh.fbx",b"another payload".to_vec()),("texture.png",vec![0;4])]),
            ("H.Geometry.toc",vec![("mesh.fbx",header)]),("B.Other.toc",vec![("mesh.fbx",b"xof 0303txt 0032".to_vec())])];
        for (index,(archive,files)) in fixtures.into_iter().enumerate(){
            let manifest=super::super::archive_manifest(index);
            let mut rows=Vec::new();
            for (ordinal,(path,data)) in files.into_iter().enumerate(){
                let file=format!("asset-{index}-{ordinal}.bin");
                std::fs::write(root.join(&file),&data).unwrap();
                rows.push(json!({"ordinal":ordinal,"path":path,"file":file,"size":data.len()}));
            }
            archives.push(json!({"toc":archive,"status":"exported","manifest":manifest,"entry_count":rows.len()}));
            crate::write_report(&root.join(manifest),&json!({"entries":rows})).unwrap();
        }
        crate::write_report(&root.join("manifest.json"),&json!({"version":3,"complete":true,"entry_count":5,"archives":archives})).unwrap();
        let report=inspect(&root).unwrap();
        assert_eq!(report["candidate_entries"],4);
        assert_eq!(report["logical_paths"],1);
        assert_eq!(report["family_count"],2);
        assert_eq!(report["header_base_families"],1);
        assert_eq!(report["families_with_duplicate_roles"],1);
        assert_eq!(report["standard_signatures"],1);
        assert_eq!(report["statuses"]["common_header_candidate"],1);
        assert_eq!(report["probe_errors"],0);
        assert_eq!(report["models"][2]["signature"]["type"],42);
        std::fs::remove_dir_all(root).unwrap();
    }
}
