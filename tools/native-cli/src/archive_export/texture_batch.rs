//! Conservative batch previews of locally supplied block-compressed files.
use super::{asset_inventory,texture_blocks};
use super::texture_blocks::BlockFormat;
use serde_json::{json,Value};
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path};

type Result<T>=std::result::Result<T,Box<dyn std::error::Error>>;

fn image_extension(path:&str)->bool{
    matches!(asset_inventory::extension(path).as_str(),
        ".png"|".bmp"|".tga"|".dds"|".jpg"|".jpeg"|".tif"|".tiff"|".gif"|".webp"|".ico")
}

fn metadata_codec_matches(format:BlockFormat,kind:Option<u64>,code:Option<u64>)->bool{
    (matches!(kind,Some(163|184))||kind==Some(164)&&format==BlockFormat::ReorderedDxt3)&&match format{
        BlockFormat::Bc1|BlockFormat::ReorderedBc1=>matches!(code,Some(0|1)),
        BlockFormat::ReorderedDxt5=>code==Some(3),
        BlockFormat::ReorderedDxt3=>code==Some(2),
        BlockFormat::Bgra8=>code==Some(10),
        _=>false,
    }
}

// Use exact metadata to disambiguate equal-size rectangular mip chains
// before evaluating their spatial agreement. BC1 still tests both layouts.
fn metadata_candidates(signature:&Value,size:usize)->Option<Vec<(BlockFormat,u32,u32)>>{
    let layout=&signature["texture_layout_candidate"];
    let code=layout["format_code"].as_u64()?;
    let count=usize::try_from(layout["base_mip_count"].as_u64()?).ok()?;
    let formats:&[BlockFormat]=match code{
        0|1 if count>1=>&[BlockFormat::Bc1,BlockFormat::ReorderedBc1],
        2=>&[BlockFormat::ReorderedDxt3],
        3 if count>1=>&[BlockFormat::ReorderedDxt5],
        10=>&[BlockFormat::Bgra8],
        _=>return None,
    };
    let w=u32::try_from(layout["base_width"].as_u64()?).ok()?;
    let h=u32::try_from(layout["base_height"].as_u64()?).ok()?;
    let dims:Vec<_>=formats.iter().copied().filter(|&format|
        metadata_codec_matches(format,signature["type"].as_u64(),Some(code)))
        .flat_map(|format|texture_blocks::metadata_dimensions(format,w,h,count,size)).collect();
    // Preserve the established inference path for BC1/DXT5
    // when the metadata cannot describe the complete payload.
    if dims.is_empty()&&matches!(code,0|1|3){None}else{Some(dims)}
}

fn preview_count(stats:&BTreeMap<String,usize>)->usize{
    ["bc1_candidate","reordered_dxt5_candidate","reordered_dxt3_candidate","bgra_candidate"]
        .into_iter().map(|name|stats.get(name).copied().unwrap_or(0)).sum()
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
    // Match variants using the archive category as well as the logical path.
    // Repeated entries in a single archive are ambiguous and cannot be paired.
    let mut lookup=BTreeMap::<(String,String),Option<Value>>::new();
    for row in &entries{
        let archive=row["archive"].as_str().ok_or("missing archive name")?.to_owned();
        let logical=row["path"].as_str().ok_or("missing logical path")?.to_owned();
        lookup.entry((archive,logical)).and_modify(|v|*v=None).or_insert_with(||Some(row.clone()));
    }
    let mut consumed=BTreeSet::new();
    let mut additional_checks=BTreeMap::<String,&str>::new();
    let mut diagnostic_previews=0usize;
    let mut standard_copies=0usize;
    let mut header_cache=BTreeMap::<String,Value>::new();
    let total=entries.len();
    let mut stats=BTreeMap::<String,usize>::new();
    let mut checked=BTreeSet::new();
    let mut layouts=BTreeMap::new();
    println!("Texture previews: 0/{total} entries inspected");
    for (i,row) in entries.iter_mut().enumerate(){
        let result=(||->Result<()>{
            let physical=row["file"].as_str().ok_or("missing exported filename")?.to_owned();
            let input=super::legacy_file(source,&physical,&mut checked)?;
            let signature=if let Some(header)=header_cache.get(&physical){header.clone()}else{
                let signature=asset_inventory::probe_file(&input)?;
                if row["archive"].as_str().is_some_and(|archive|archive.starts_with("H.")){
                    header_cache.insert(physical.clone(),signature.clone());
                }
                signature
            };
            if signature["size"]!=row["size"]{return Err("exported size differs from manifest".into());}
            let status=match signature["kind"].as_str().unwrap_or("unknown"){
                "png"|"dds"|"jpeg"|"gif"|"webp"=>"already_standard",
                kind@("ico"|"bmp")=>{
                    let filename=format!("{physical}.preview.{kind}");
                    let destination=output.join(&filename);
                    fs::create_dir_all(destination.parent().ok_or("missing output parent")?)?;
                    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(destination)?;
                    std::io::copy(&mut fs::File::open(&input)?,&mut file)?;
                    row["preview"]=json!(filename);
                    standard_copies+=1;
                    "already_standard"
                },
                "common_header_candidate"=>{
                    if let Some(layout)=signature.get("texture_layout_candidate"){
                        row["texture_layout_candidate"]=layout.clone();
                        row["metadata_type"]=signature["type"].clone();
                    }
                    "metadata_candidate"
                },
                "unknown"=>{
                    let archive=row["archive"].as_str().ok_or("missing archive name")?;
                    let logical=row["path"].as_str().ok_or("missing logical path")?;
                    let companion=|prefix:&str,suffix:&str|lookup.get(&(format!("{prefix}.{suffix}"),logical.to_owned())).and_then(Option::as_ref);
                    if let Some(suffix)=archive.strip_prefix("F."){
                        if companion("B",suffix).is_some(){
                            row["status"]=json!("additional_payload");
                            return Ok(());
                        }
                    }
                    let size=usize::try_from(row["size"].as_u64().ok_or("missing asset size")?)?;
                    // Metadata distinguishes codecs with identical block sizes.
                    // Cache H probes for their own manifest rows and F checks.
                    let header=if let Some(suffix)=archive.strip_prefix("B."){
                        if let (Some(_),Some(h))=(companion("B",suffix),companion("H",suffix)){
                            let name=h["file"].as_str().ok_or("missing metadata filename")?.to_owned();
                            if !header_cache.contains_key(&name){
                                let signature=asset_inventory::probe_file(&super::legacy_file(source,&name,&mut checked)?)?;
                                header_cache.insert(name.clone(),signature);
                            }
                            let signature=header_cache.get(&name).ok_or("missing metadata probe")?;
                            if signature["size"]!=h["size"]{return Err("exported metadata size differs from manifest".into());}
                            Some((name,signature))
                        }else{None}
                    }else{None};
                    let special=header.as_ref().and_then(|(_,signature)|metadata_candidates(signature,size));
                    let dims=if let Some(dimensions)=&special{dimensions}else{
                        layouts.entry(size).or_insert_with(||texture_blocks::candidate_dimensions(size))
                    };
                    if dims.is_empty(){"unsupported_size"}
                    else{
                        let data=fs::read(&input)?;
                        if data.len()!=size{return Err("exported size changed during preview".into());}
                        let single=header.as_ref().is_some_and(|(_,h)|special.is_some()&&h["texture_layout_candidate"]["base_mip_count"]==1);
                        let preview=if single{
                            let (_,h)=header.as_ref().ok_or("missing metadata")?;
                            let(format,w,hgt)=dims[0];
                            match serde_json::from_value::<[[f64;4];4]>(h["texture_statistics"].clone()){
                                Ok(stats)=>texture_blocks::preview_single_level(&data,format,w,hgt,&stats)?,
                                Err(_)=>None,
                            }
                        }else{texture_blocks::preview_candidate(&data,dims)?};
                        if let Some(mut candidate)=preview{
                            let mut extra_evidence=None;
                            if let Some(suffix)=archive.strip_prefix("B."){
                                if let Some(extra)=companion("F",suffix){
                                    let name=extra["file"].as_str().ok_or("missing additional mip filename")?;
                                    let reason=additional_checks.entry(name.to_owned()).or_insert("base_order_unsupported");
                                    if candidate.smallest_first&&companion("B",suffix).is_some(){
                                        *reason="missing_or_ambiguous_metadata";
                                        if let Some((header_file,header))=&header{
                                            let layout=&header["texture_layout_candidate"];
                                            let extra_count=layout["additional_mip_count"].as_u64().unwrap_or(0) as usize;
                                            let codec_matches=metadata_codec_matches(candidate.format,header["type"].as_u64(),layout["format_code"].as_u64());
                                            *reason=if layout.is_null(){"unsupported_metadata_layout"}else{"metadata_codec_mismatch"};
                                            if codec_matches{
                                                *reason="metadata_dimensions_mismatch";
                                                if let Some((width,height,expected))=texture_blocks::additional_size(&candidate,extra_count){
                                                    if layout["base_mip_count"]==candidate.mip_count&&
                                                        layout["base_width"]==candidate.width&&layout["base_height"]==candidate.height&&
                                                        layout["width"]==width&&layout["height"]==height{
                                                        *reason="payload_size_mismatch";
                                                        if extra["size"]==expected{
                                                            *reason="payload_read_failed";
                                                            let mut high=fs::read(super::legacy_file(source,name,&mut checked)?)?;
                                                            *reason=if high.len()==expected{"mip_agreement_failed"}else{"payload_size_mismatch"};
                                                            if let Some(score)=texture_blocks::extend_mips(&data,&mut high,&mut candidate,extra_count)?{
                                                                extra_evidence=Some((name.to_owned(),header_file.clone(),score,extra_count));
                                                                *reason="verified";
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    row["additional_mip_status"]=json!(*reason);
                                }
                            }
                            if let Some((file,metadata,error,count))=extra_evidence{
                                row["additional_mip_count"]=json!(count);
                                row["additional_mip_file"]=json!(file);
                                row["metadata_file"]=json!(metadata);
                                row["additional_mip_error_ratio"]=json!(error);
                            }
                            let filename=format!("{physical}.preview.png");
                            let destination=output.join(&filename);
                            fs::create_dir_all(destination.parent().ok_or("missing output parent")?)?;
                            let mut file=fs::OpenOptions::new().write(true).create_new(true).open(destination)?;
                            std::io::Write::write_all(&mut file,&candidate.png)?;
                            row["preview"]=json!(filename);
                            if let Some(file)=row["additional_mip_file"].as_str(){consumed.insert(file.to_owned());}
                            row["block_layout"]=json!(candidate.format.name());
                            if special.is_some(){
                                if let Some((header_file,_))=&header{row["metadata_file"]=json!(header_file);}
                            }
                            if let Some((rgb,alpha))=candidate.diagnostics{
                                for (kind,bytes) in [("rgb",rgb),("alpha",alpha)]{
                                    let name=format!("{physical}.{kind}-preview.png");
                                    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(output.join(&name))?;
                                    std::io::Write::write_all(&mut file,&bytes)?;
                                    row[format!("{kind}_preview")]=json!(name);
                                    diagnostic_previews+=1;
                                }
                            }
                            row["width"]=json!(candidate.width);
                            row["height"]=json!(candidate.height);
                            row["mip_count"]=json!(candidate.mip_count);
                            row["mip_order"]=json!(if candidate.smallest_first{"smallest-first"}else{"largest-first"});
                            if single{row["layout_evidence"]=json!("matching channel statistics");}
                            else{row["mip_error_ratio"]=json!(candidate.mip_error);}
                            row["interpretation"]=json!(if candidate.normal_like{"normal-like alpha/green"}else{"raw RGBA"});
                            if let Some(stats)=candidate.channels{
                                row["rgba_channels"]=json!({"min":stats.min,"max":stats.max,
                                    "transparent_pixels":stats.transparent_pixels,"black_rgb_pixels":stats.black_rgb_pixels});
                            }
                            match candidate.format{
                                BlockFormat::Bc1|BlockFormat::ReorderedBc1=>"bc1_candidate",
                                BlockFormat::ReorderedDxt3=>"reordered_dxt3_candidate",
                                BlockFormat::Bgra8=>"bgra_candidate",
                                _=>"reordered_dxt5_candidate",
                            }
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
            preview_count(&stats));}
    }
    let mut unused_mips=BTreeMap::<String,usize>::new();
    for row in &mut entries{
        if row["status"]!="additional_payload"{continue;}
        let file=row["file"].as_str().ok_or("missing additional mip filename")?;
        if consumed.contains(file){
            if let Some(count)=stats.get_mut("additional_payload"){*count-=1;}
            row["status"]=json!("used_additional_mip");
            *stats.entry("used_additional_mip".to_owned()).or_default()+=1;
        }else{
            let reason=additional_checks.get(file).copied().unwrap_or("base_preview_unavailable");
            let reason=if reason=="verified"{"base_preview_write_failed"}else{reason};
            row["reason"]=json!(reason);
            *unused_mips.entry(reason.to_owned()).or_default()+=1;
        }
    }
    stats.retain(|_,count|*count!=0);
    let report=json!({"entries":total,"previews":preview_count(&stats),
        "unused_additional_mips":unused_mips,"diagnostic_previews":diagnostic_previews,"standard_copies":standard_copies,"errors":stats.get("error").copied().unwrap_or(0),"statuses":stats,"textures":entries});
    crate::write_report(&output.join("manifest.json"),&report)?;
    Ok(report)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn texture_metadata_types_accept_only_matching_block_codecs(){
        for kind in [163,184]{
            assert!(metadata_codec_matches(BlockFormat::Bc1,Some(kind),Some(0)));
            assert!(metadata_codec_matches(BlockFormat::Bc1,Some(kind),Some(1)));
            assert!(metadata_codec_matches(BlockFormat::ReorderedBc1,Some(kind),Some(0)));
            assert!(metadata_codec_matches(BlockFormat::ReorderedDxt5,Some(kind),Some(3)));
            assert!(metadata_codec_matches(BlockFormat::ReorderedDxt3,Some(kind),Some(2)));
            assert!(metadata_codec_matches(BlockFormat::Bgra8,Some(kind),Some(10)));
            assert!(!metadata_codec_matches(BlockFormat::ReorderedDxt3,Some(kind),Some(3)));
            assert!(!metadata_codec_matches(BlockFormat::ReorderedDxt5,Some(kind),Some(0)));
            assert!(!metadata_codec_matches(BlockFormat::Bc1,Some(kind),Some(3)));
            assert!(!metadata_codec_matches(BlockFormat::Bc1,Some(kind),Some(2)));
            assert!(!metadata_codec_matches(BlockFormat::Bc5,Some(kind),Some(0)));
        }
        assert!(metadata_codec_matches(BlockFormat::ReorderedDxt3,Some(164),Some(2)));
        assert!(!metadata_codec_matches(BlockFormat::Bgra8,Some(164),Some(10)));
        assert!(!metadata_codec_matches(BlockFormat::Bc1,Some(185),Some(0)));
        assert!(!metadata_codec_matches(BlockFormat::Bc1,None,Some(0)));
        assert!(!metadata_codec_matches(BlockFormat::Bc1,Some(184),None));
    }

    #[test]
    fn exact_metadata_limits_rectangular_chain_candidates(){
        let mut header=json!({"type":163,"texture_layout_candidate":{
            "format_code":3,"base_width":128,"base_height":256,"base_mip_count":9}});
        let candidates=metadata_candidates(&header,43728).unwrap();
        assert_eq!(candidates.len(),1);
        assert!(candidates[0].0==BlockFormat::ReorderedDxt5);
        assert_eq!((candidates[0].1,candidates[0].2),(128,256));
        assert!(metadata_candidates(&header,43729).is_none());
        header["texture_layout_candidate"]["format_code"]=json!(0);
        let candidates=metadata_candidates(&header,21864).unwrap();
        assert_eq!(candidates.len(),2);
        assert!(candidates.iter().all(|&(f,w,h)|matches!(f,BlockFormat::Bc1|BlockFormat::ReorderedBc1)&&w==128&&h==256));
    }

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
