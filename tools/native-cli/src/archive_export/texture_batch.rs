//! Conservative batch previews of locally supplied block-compressed files.
use super::{asset_inventory,texture_blocks};
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn image_extension(path:&str)->bool{
    matches!(asset_inventory::extension(path).as_str(),
        ".png"|".bmp"|".tga"|".dds"|".jpg"|".jpeg"|".tif"|".tiff"|".gif"|".webp"|".ico")
}

pub fn preview(source:&Path,output:&Path)->Result<Value>{
    super::check_source(source,true)?;
    let root=super::read_manifest(&source.join("manifest.json"))?;
    if root["version"]!=3||root["complete"]!=true{return Err("expected a complete merged version 3 export".into());}
    super::check_source(&source.join("_oldframe"),true)?;
    let mut entries=Vec::new();
    let mut count=0usize;
    for (i,archive) in root["archives"].as_array().ok_or("missing archive inventory")?.iter().enumerate(){
        let manifest=super::archive_manifest(i);
        if archive["manifest"]!=manifest||archive["status"]!="exported"{return Err("invalid merged archive manifest".into());}
        let table=super::read_manifest(&source.join(manifest))?;
        let rows=table["entries"].as_array().ok_or("missing archived entries")?;
        if archive["entry_count"]!=rows.len(){return Err("inconsistent merged entry count".into());}
        for (ordinal,row) in rows.iter().enumerate(){
            let logical=row["path"].as_str().ok_or("missing logical path")?;
            if row["ordinal"]!=ordinal{return Err("invalid entry ordinal".into());}
            count+=1;
            if !image_extension(logical){continue;}
            entries.push(json!({"path":logical,"file":row["file"],"archive":archive["toc"],"size":row["size"]}));
        }
    }
    if root["entry_count"]!=count{return Err("inconsistent merged export entry count".into());}
    let parent=output.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if fs::canonicalize(parent)?.starts_with(fs::canonicalize(source)?){
        return Err("preview output must be outside the source directory".into());
    }
    fs::create_dir(output)?;
    let total=entries.len();
    let mut stats=BTreeMap::<String,usize>::new();
    let mut checked=BTreeSet::new();
    let mut layouts=BTreeMap::new();
    println!("Texture previews: 0/{total} entries inspected");
    for (i,row) in entries.iter_mut().enumerate(){
        let result=(||->Result<()>{
            let physical=row["file"].as_str().ok_or("missing exported filename")?.to_owned();
            let input=super::legacy_file(source,&physical,&mut checked)?;
            let signature=asset_inventory::probe_file(&input)?;
            if signature["size"]!=row["size"]{return Err("exported size differs from manifest".into());}
            let status=match signature["kind"].as_str().unwrap_or("unknown"){
                "png"|"dds"|"jpeg"|"gif"|"bmp"|"webp"=>"already_standard",
                "common_header_candidate"=>"metadata_candidate",
                "unknown"=>{
                    let size=usize::try_from(row["size"].as_u64().ok_or("missing asset size")?)?;
                    let dims=layouts.entry(size).or_insert_with(||texture_blocks::candidate_dimensions(size));
                    if dims.is_empty(){"unsupported_size"}
                    else{
                        let mut data=fs::read(&input)?;
                        if data.len()!=size{return Err("exported size changed during preview".into());}
                        if let Some(candidate)=texture_blocks::preview_candidate(&mut data,dims)?{
                            let filename=format!("{physical}.preview.png");
                            let destination=output.join(&filename);
                            fs::create_dir_all(destination.parent().ok_or("missing output parent")?)?;
                            let mut file=fs::OpenOptions::new().write(true).create_new(true).open(destination)?;
                            std::io::Write::write_all(&mut file,&candidate.png)?;
                            row["preview"]=json!(filename);
                            row["width"]=json!(candidate.width);
                            row["height"]=json!(candidate.height);
                            row["mip_count"]=json!(candidate.mip_count);
                            row["mip_order"]=json!(if candidate.smallest_first{"smallest-first"}else{"largest-first"});
                            row["mip_error_ratio"]=json!(candidate.mip_error);
                            row["interpretation"]=json!(if candidate.normal_like{"normal-like alpha/green"}else{"raw RGBA"});
                            "reordered_dxt5_candidate"
                        }else{"unresolved_layout"}
                    }
                }
                _=>"unsupported_signature",
            };
            row["status"]=json!(status);
            Ok(())
        })();
        if let Err(error)=result{
            row["status"]=json!("error");
            row["error"]=json!(error.to_string());
        }
        let status=row["status"].as_str().unwrap_or("error");
        *stats.entry(status.to_owned()).or_default()+=1;
        if (i+1)%100==0||i+1==total{println!("Texture previews: {}/{total} entries inspected; {} previews",i+1,
            stats.get("reordered_dxt5_candidate").copied().unwrap_or(0));}
    }
    let report=json!({"entries":total,"previews":stats.get("reordered_dxt5_candidate").copied().unwrap_or(0),
        "errors":stats.get("error").copied().unwrap_or(0),"statuses":stats,"textures":entries});
    crate::write_report(&output.join("manifest.json"),&report)?;
    Ok(report)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn reports_standard_and_unresolved_inputs_without_overwriting(){
        let root=crate::test_scratch("texture-batch");
        let source=root.join("source");
        fs::create_dir_all(source.join("_oldframe")).unwrap();
        fs::write(source.join("a.png"),b"\x89PNG\r\n\x1a\n").unwrap();
        fs::write(source.join("b.bmp"),b"unknown").unwrap();
        fs::write(source.join("other.txt"),b"ignored").unwrap();
        let manifest="_oldframe/archive-0000.json";
        crate::write_report(&source.join(manifest),&json!({"entries":[
            {"ordinal":0,"path":"/a.png","file":"a.png","size":8},
            {"ordinal":1,"path":"/b.BMP","file":"b.bmp","size":7},
            {"ordinal":2,"path":"/other.txt","file":"other.txt","size":7}
        ]})).unwrap();
        crate::write_report(&source.join("manifest.json"),&json!({"version":3,"complete":true,"entry_count":3,
            "archives":[{"toc":"Fixture.toc","manifest":manifest,"status":"exported","entry_count":3}]})).unwrap();
        let output=root.join("previews");
        let report=preview(&source,&output).unwrap();
        assert_eq!(report["entries"],2);
        assert_eq!(report["statuses"]["already_standard"],1);
        assert_eq!(report["statuses"]["unsupported_size"],1);
        assert_eq!(report["previews"],0);
        assert_eq!(report["errors"],0);
        assert!(preview(&source,&output).is_err());
        assert!(preview(&source,&source.join("previews")).is_err());
        assert_eq!(fs::read(source.join("b.bmp")).unwrap(),b"unknown");
        fs::remove_dir_all(root).unwrap();
    }
}
